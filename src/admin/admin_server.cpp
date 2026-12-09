#include "admin/admin_server.hpp"

#include "http/parser.hpp"
#include "http/serializer.hpp"
#include "net/socket.hpp"
#include "net/transport.hpp"
#include "util/logger.hpp"
#include "util/string_util.hpp"

#include <array>
#include <cerrno>
#include <cstring>
#include <format>
#include <iterator>
#include <optional>
#include <sys/epoll.h>
#include <sys/uio.h>
#include <utility>

namespace httpccache::admin {

namespace {

constexpr std::array<std::string_view, kLatencyBucketBoundsUs.size()> kLatencyBucketLabels = {
    "0.0005",
    "0.001",
    "0.002",
    "0.005",
    "0.01",
    "0.025",
    "0.05",
    "0.1",
    "0.25",
    "0.5",
    "1",
};

static_assert(kLatencyBucketLabels.size() + 1 == kLatencyBucketCount);

[[nodiscard]] std::string_view admin_reason_phrase(uint16_t status) noexcept {
    if (status == 401) {
        return "Unauthorized";
    }
    return http::default_reason_phrase(status);
}

// Constant-time byte comparison that prevents timing side channels on bearer token verification.
[[nodiscard]] bool constant_time_equals(std::string_view provided,
                                        std::string_view expected) noexcept {
    const size_t p_len = provided.size();
    const size_t e_len = expected.size();
    volatile uint8_t diff = (p_len == e_len) ? 0u : 1u;
    for (size_t i = 0; i < e_len; ++i) {
        const uint8_t ca = (i < p_len) ? static_cast<uint8_t>(provided[i]) : 0u;
        const uint8_t cb = static_cast<uint8_t>(expected[i]);
        diff = static_cast<uint8_t>(diff | static_cast<uint8_t>(ca ^ cb));
    }
    return diff == 0u;
}

// Escape Prometheus text exposition 0.0.4 label values: backslash, double-quote, and newline.
void append_escaped_prom_label(std::string& out, std::string_view value) {
    for (char c : value) {
        switch (c) {
            case '\\': out.append("\\\\"); break;
            case '"':  out.append("\\\""); break;
            case '\n': out.append("\\n");  break;
            default:   out.push_back(c);   break;
        }
    }
}

[[nodiscard]] bool contains_control_chars(std::string_view sv) noexcept {
    for (char c : sv) {
        const auto uc = static_cast<unsigned char>(c);
        if (uc < 0x20u || uc == 0x7Fu) {
            return true;
        }
    }
    return false;
}

// RFC 3986 percent-decoding for query parameter values (keeps '+' literal; rejects NUL/CR/LF).
[[nodiscard]] std::optional<std::string> percent_decode_param(std::string_view raw) {
    std::string out;
    out.reserve(raw.size());
    for (size_t i = 0; i < raw.size(); ++i) {
        char c = raw[i];
        if (c == '%') {
            if (i + 2 >= raw.size()) {
                return std::nullopt;
            }
            const auto hi = hex_value(raw[i + 1]);
            const auto lo = hex_value(raw[i + 2]);
            if (!hi || !lo) {
                return std::nullopt;
            }
            c = static_cast<char>((static_cast<unsigned int>(*hi) << 4u) |
                                  static_cast<unsigned int>(*lo));
            i += 2;
        }
        const auto uc = static_cast<unsigned char>(c);
        if (uc < 0x20u || uc == 0x7Fu) {
            return std::nullopt;
        }
        out.push_back(c);
    }
    return out;
}

void split_whitespace_tokens(std::string_view raw, std::vector<std::string>& out) {
    size_t i = 0;
    while (i < raw.size()) {
        while (i < raw.size() && is_ows(raw[i])) {
            ++i;
        }
        const size_t start = i;
        while (i < raw.size() && !is_ows(raw[i])) {
            ++i;
        }
        if (i > start) {
            out.emplace_back(raw.substr(start, i - start));
        }
    }
}

[[nodiscard]] http::ParserLimits make_admin_parser_limits() noexcept {
    http::ParserLimits limits{};
    limits.max_request_line_bytes = 4 * 1024;
    limits.max_header_bytes = AdminServer::kMaxHeaderBytes;
    limits.max_single_header_bytes = AdminServer::kMaxHeaderBytes;
    limits.max_headers_count = 64;
    limits.max_chunk_ext_bytes = 256;
    limits.max_trailer_bytes = 1024;
    limits.reject_dot_segments = true;
    return limits;
}

} // namespace

struct AdminServer::AdminConn {
    enum class State : uint8_t {
        ReadingHead = 0,
        ReadingBody,
        Writing,
    };

    uint64_t id{0};
    net::PlainTcpTransport transport;
    net::FdToken fd_tok{};
    net::TimerHandle timeout_timer{};
    http::HttpParser parser;
    State state{State::ReadingHead};
    size_t body_bytes_read{0};
    std::string write_buf;
    size_t write_offset{0};
    bool closed{false};

    AdminConn(uint64_t conn_id, UniqueFd fd)
        : id(conn_id),
          transport(std::move(fd)),
          parser(http::HttpParser::Mode::Request, make_admin_parser_limits()) {}
};

AdminServer::AdminServer(config::AdminConfig cfg, proxy::AdminHooks hooks)
    : cfg_(std::move(cfg)),
      hooks_(std::move(hooks)),
      auth_token_(cfg_.auth_token) {}

AdminServer::~AdminServer() {
    stop();
}

VoidResult AdminServer::start() {
    if (started_) {
        return {};
    }

    struct RollbackGuard {
        AdminServer& self;
        bool armed{true};
        ~RollbackGuard() noexcept {
            if (!armed) return;
            self.shutdown_connections();
            self.reactor_.reset();
            self.bound_port_.store(0, std::memory_order_release);
            self.stop_requested_.store(false, std::memory_order_release);
            self.started_ = false;
        }
    } guard{*this};

    stop_requested_.store(false, std::memory_order_release);
    closed_ids_.clear();
    closed_ids_.reserve(kMaxConnections * 2);
    conns_.clear();
    active_conn_count_ = 0;

    reactor_ = std::make_unique<net::Reactor>();
    if (auto r = reactor_->init(); !r) {
        return r;
    }

    auto lfd = net::create_listen_socket(
        cfg_.listen, /*reuseport=*/false, static_cast<int>(kMaxConnections));
    if (!lfd) {
        return std::unexpected(lfd.error());
    }
    listen_fd_ = std::move(*lfd);

    const uint16_t port = net::get_bound_port(listen_fd_.get());
    bound_port_.store(port, std::memory_order_release);

    auto ltok = reactor_->add_fd(listen_fd_.get(), EPOLLIN, [this](uint32_t) { on_accept(); });
    if (!ltok) {
        return std::unexpected(ltok.error());
    }
    listen_tok_ = *ltok;

    reactor_->set_wakeup_handler([this]() {
        if (stop_requested_.load(std::memory_order_acquire)) {
            shutdown_connections();
            reactor_->stop();
        }
    });
    reactor_->set_post_tick_handler([this]() noexcept { reap_closed_conns(); });

    thread_ = std::jthread([this]() { run_loop(); });
    started_ = true;
    guard.armed = false;

    log_info("admin", "admin_server started listen={}:{}", cfg_.listen.host, port);
    return {};
}

void AdminServer::stop() noexcept {
    if (!started_) {
        return;
    }
    stop_requested_.store(true, std::memory_order_release);
    if (reactor_) {
        reactor_->notify_wakeup();
    }
    try {
        if (thread_.joinable()) {
            thread_.join();
        }
    } catch (...) {
    }
    shutdown_connections();
    reactor_.reset();
    bound_port_.store(0, std::memory_order_release);
    started_ = false;
}

void AdminServer::update_auth_token(std::string_view token) {
    std::scoped_lock lk(auth_mu_);
    auth_token_.assign(token);
}

std::string AdminServer::copy_auth_token() const {
    std::scoped_lock lk(auth_mu_);
    return auth_token_;
}

void AdminServer::run_loop() {
    while (!stop_requested_.load(std::memory_order_acquire)) {
        try {
            reactor_->run();
            break;
        } catch (const std::exception& ex) {
            try {
                log_error("admin", "admin_loop exception={}", ex.what());
            } catch (...) {
            }
        } catch (...) {
        }
    }
    shutdown_connections();
}

void AdminServer::shutdown_connections() noexcept {
    if (reactor_) {
        reactor_->cancel_timer(accept_resume_timer_);
        reactor_->remove_fd(listen_tok_);
    } else {
        accept_resume_timer_ = net::TimerHandle{};
        listen_tok_ = net::FdToken{};
    }
    listen_fd_.reset();

    for (auto& [id, conn] : conns_) {
        if (!conn) continue;
        conn->closed = true;
        if (reactor_) {
            reactor_->cancel_timer(conn->timeout_timer);
            reactor_->remove_fd(conn->fd_tok);
        }
        conn->transport.close();
    }
    conns_.clear();
    closed_ids_.clear();
    active_conn_count_ = 0;
}

void AdminServer::reap_closed_conns() noexcept {
    if (closed_ids_.empty()) {
        return;
    }
    for (uint64_t id : closed_ids_) {
        conns_.erase(id);
    }
    closed_ids_.clear();
}

void AdminServer::close_conn(AdminConn& conn) noexcept {
    if (conn.closed) {
        return;
    }
    conn.closed = true;
    if (active_conn_count_ > 0) {
        --active_conn_count_;
    }
    if (reactor_) {
        reactor_->cancel_timer(conn.timeout_timer);
        reactor_->remove_fd(conn.fd_tok);
    }
    conn.transport.close();
    if (closed_ids_.size() < closed_ids_.capacity()) {
        closed_ids_.push_back(conn.id);
    } else {
        // Fallback: if closed_ids_ ever filled up in a single tick, erase already-closed entries
        // lazily on the next reap pass or during shutdown.
        try {
            closed_ids_.push_back(conn.id);
        } catch (...) {
        }
    }
}

void AdminServer::on_accept() {
    if (!listen_fd_.valid() || stop_requested_.load(std::memory_order_acquire)) {
        return;
    }

    constexpr size_t kMaxAcceptBatch = 64;
    std::string peer_ip;
    for (size_t i = 0; i < kMaxAcceptBatch; ++i) {
        auto acc = net::accept_nonblocking(listen_fd_.get(), peer_ip);
        if (!acc) {
            log_warn("admin", "accept_failed error={}", acc.error().message);
            if (acc.error().sys_errno == EMFILE || acc.error().sys_errno == ENFILE) {
                reactor_->mod_fd(listen_tok_, 0);
                reactor_->cancel_timer(accept_resume_timer_);
                accept_resume_timer_ = reactor_->schedule_after(
                    std::chrono::milliseconds(100), [this]() {
                        accept_resume_timer_ = net::TimerHandle{};
                        if (listen_tok_.valid() && !stop_requested_.load(std::memory_order_acquire)) {
                            reactor_->mod_fd(listen_tok_, EPOLLIN);
                        }
                    });
            }
            break;
        }
        if (!acc->valid()) {
            break;
        }

        if (active_conn_count_ >= kMaxConnections) {
            log_warn("admin", "admin_connection_limit_reached max={} peer={}",
                     kMaxConnections, peer_ip);
            continue; // UniqueFd closes immediately on scope exit
        }

        const uint64_t id = next_conn_id_++;
        auto conn = std::make_unique<AdminConn>(id, std::move(*acc));
        AdminConn* raw = conn.get();

        auto tok = reactor_->add_fd(
            raw->transport.fd(), EPOLLIN,
            [this, raw](uint32_t ev) { on_conn_event(*raw, ev); });
        if (!tok) {
            log_warn("admin", "admin_add_fd_failed error={}", tok.error().message);
            continue;
        }
        raw->fd_tok = *tok;

        try {
            raw->timeout_timer = reactor_->schedule_after(kConnTimeout, [this, raw]() {
                raw->timeout_timer = net::TimerHandle{};
                if (!raw->closed) {
                    close_conn(*raw);
                }
            });
            conns_.emplace(id, std::move(conn));
            ++active_conn_count_;
        } catch (...) {
            reactor_->cancel_timer(raw->timeout_timer);
            reactor_->remove_fd(raw->fd_tok);
            raw->transport.close();
            break;
        }
    }
}

void AdminServer::on_conn_event(AdminConn& conn, uint32_t events) {
    if (conn.closed) {
        return;
    }

    if (conn.state == AdminConn::State::Writing) {
        if ((events & (EPOLLERR | EPOLLHUP)) != 0u) {
            close_conn(conn);
            return;
        }
        if ((events & EPOLLOUT) != 0u) {
            on_conn_write(conn);
        }
        return;
    }

    if ((events & (EPOLLIN | EPOLLHUP | EPOLLERR)) != 0u) {
        on_conn_read(conn);
        if (!conn.closed && conn.state != AdminConn::State::Writing &&
            (events & (EPOLLERR | EPOLLHUP)) != 0u) {
            close_conn(conn);
        }
    }
}

void AdminServer::on_conn_read(AdminConn& conn) {
    std::array<std::byte, 4096> buf{};

    while (!conn.closed && conn.state != AdminConn::State::Writing) {
        const net::IoResult rd = conn.transport.read(buf);
        switch (rd.status) {
            case net::IoStatus::Ok:
                break;
            case net::IoStatus::WouldBlock:
            case net::IoStatus::WantRead:
            case net::IoStatus::WantWrite:
                return;
            case net::IoStatus::Eof:
            case net::IoStatus::Error:
                close_conn(conn);
                return;
        }

        std::span<const std::byte> data(buf.data(), rd.bytes);

        if (conn.state == AdminConn::State::ReadingHead) {
            const auto res = conn.parser.consume_head(data);
            switch (res.status) {
                case http::HttpParser::StepStatus::NeedMore:
                    continue;
                case http::HttpParser::StepStatus::Error: {
                    const uint16_t status = (res.error == http::ParseError::None)
                                                ? uint16_t{400}
                                                : static_cast<uint16_t>(res.error);
                    const std::string_view extra =
                        (status == 405) ? std::string_view{"Allow: GET, HEAD, POST\r\n"}
                                        : std::string_view{};
                    send_response(conn, status, "text/plain; charset=utf-8",
                                  std::format("{}\n", admin_reason_phrase(status)),
                                  /*head_only=*/false, extra);
                    return;
                }
                case http::HttpParser::StepStatus::HeadComplete:
                case http::HttpParser::StepStatus::BodyComplete:
                    data = data.subspan(res.consumed);
                    break;
            }

            const auto& head = conn.parser.head();
            if (head.framing == http::BodyFraming::ContentLength) {
                if (head.content_length > kMaxBodyBytes) {
                    send_response(conn, 413, "text/plain; charset=utf-8",
                                  "payload too large\n");
                    return;
                }
                if (head.content_length == 0) {
                    dispatch_request(conn);
                    return;
                }
                conn.state = AdminConn::State::ReadingBody;
            } else if (head.framing == http::BodyFraming::Chunked) {
                conn.state = AdminConn::State::ReadingBody;
            } else {
                dispatch_request(conn);
                return;
            }
        }

        if (conn.state == AdminConn::State::ReadingBody) {
            bool body_too_large = false;
            const auto res = conn.parser.consume_body(
                data, [&](std::span<const std::byte> chunk) -> bool {
                    if (conn.body_bytes_read + chunk.size() > kMaxBodyBytes) {
                        body_too_large = true;
                        return false;
                    }
                    conn.body_bytes_read += chunk.size();
                    return true;
                });

            if (body_too_large) {
                send_response(conn, 413, "text/plain; charset=utf-8", "payload too large\n");
                return;
            }

            switch (res.status) {
                case http::HttpParser::StepStatus::NeedMore:
                case http::HttpParser::StepStatus::HeadComplete:
                    continue;
                case http::HttpParser::StepStatus::BodyComplete:
                    dispatch_request(conn);
                    return;
                case http::HttpParser::StepStatus::Error: {
                    const uint16_t status = (res.error == http::ParseError::None)
                                                ? uint16_t{400}
                                                : static_cast<uint16_t>(res.error);
                    send_response(conn, status, "text/plain; charset=utf-8",
                                  std::format("{}\n", admin_reason_phrase(status)));
                    return;
                }
            }
        }
    }
}

void AdminServer::on_conn_write(AdminConn& conn) {
    while (!conn.closed && conn.write_offset < conn.write_buf.size()) {
        struct iovec iv{};
        iv.iov_base = conn.write_buf.data() + conn.write_offset;
        iv.iov_len = conn.write_buf.size() - conn.write_offset;

        const net::IoResult wr = conn.transport.writev(std::span<const struct iovec>{&iv, 1});
        switch (wr.status) {
            case net::IoStatus::Ok:
                conn.write_offset += wr.bytes;
                if (wr.bytes == 0) {
                    reactor_->mod_fd(conn.fd_tok, EPOLLOUT);
                    return;
                }
                break;
            case net::IoStatus::WouldBlock:
            case net::IoStatus::WantWrite:
            case net::IoStatus::WantRead:
                reactor_->mod_fd(conn.fd_tok, EPOLLOUT);
                return;
            case net::IoStatus::Eof:
            case net::IoStatus::Error:
                close_conn(conn);
                return;
        }
    }

    if (!conn.closed && conn.write_offset >= conn.write_buf.size()) {
        conn.transport.shutdown_write();
        close_conn(conn);
    }
}

void AdminServer::send_response(AdminConn& conn,
                                uint16_t status,
                                std::string_view content_type,
                                std::string_view body,
                                bool head_only,
                                std::string_view extra_headers) {
    conn.state = AdminConn::State::Writing;
    conn.write_offset = 0;
    conn.write_buf.clear();
    conn.write_buf.reserve(256 + extra_headers.size() + (head_only ? 0u : body.size()));

    std::format_to(std::back_inserter(conn.write_buf),
                   "HTTP/1.1 {} {}\r\n"
                   "Content-Type: {}\r\n"
                   "Content-Length: {}\r\n",
                   status, admin_reason_phrase(status), content_type, body.size());
    if (!extra_headers.empty()) {
        conn.write_buf.append(extra_headers);
    }
    conn.write_buf.append("Connection: close\r\n\r\n");
    if (!head_only) {
        conn.write_buf.append(body);
    }

    on_conn_write(conn);
}

void AdminServer::dispatch_request(AdminConn& conn) {
    const auto& head = conn.parser.head();
    const std::string_view base = conn.parser.head_buf();
    const std::string_view path = head.path.empty() ? std::string_view{"/"} : head.path.view(base);
    const http::Method method = head.method;
    const bool is_head = (method == http::Method::Head);
    const bool is_get_or_head = (method == http::Method::Get || is_head);

    if (path == "/healthz") {
        if (!is_get_or_head) {
            send_response(conn, 405, "text/plain; charset=utf-8", "method not allowed\n",
                          false, "Allow: GET, HEAD\r\n");
            return;
        }
        handle_healthz(conn, is_head);
        return;
    }

    if (path == "/readyz") {
        if (!is_get_or_head) {
            send_response(conn, 405, "text/plain; charset=utf-8", "method not allowed\n",
                          false, "Allow: GET, HEAD\r\n");
            return;
        }
        handle_readyz(conn, is_head);
        return;
    }

    if (path == "/metrics") {
        if (!is_get_or_head) {
            send_response(conn, 405, "text/plain; charset=utf-8", "method not allowed\n",
                          false, "Allow: GET, HEAD\r\n");
            return;
        }
        handle_metrics(conn, is_head);
        return;
    }

    if (path == "/purge") {
        if (method != http::Method::Post) {
            send_response(conn, 405, "text/plain; charset=utf-8", "method not allowed\n",
                          is_head, "Allow: POST\r\n");
            return;
        }
        handle_purge(conn);
        return;
    }

    send_response(conn, 404, "text/plain; charset=utf-8", "not found\n", is_head);
}

void AdminServer::handle_healthz(AdminConn& conn, bool head_only) {
    send_response(conn, 200, "text/plain; charset=utf-8", "ok\n", head_only);
}

void AdminServer::handle_readyz(AdminConn& conn, bool head_only) {
    const bool draining = hooks_.is_draining ? hooks_.is_draining() : false;
    if (draining) {
        send_response(conn, 503, "text/plain; charset=utf-8", "draining\n", head_only);
        return;
    }

    const std::vector<proxy::BackendHealthMetric> backends =
        hooks_.backend_health ? hooks_.backend_health()
                              : std::vector<proxy::BackendHealthMetric>{};
    if (!backends.empty()) {
        bool any_up = false;
        for (const auto& b : backends) {
            if (b.up) {
                any_up = true;
                break;
            }
        }
        if (!any_up) {
            send_response(conn, 503, "text/plain; charset=utf-8", "no healthy backends\n",
                          head_only);
            return;
        }
    }

    send_response(conn, 200, "text/plain; charset=utf-8", "ready\n", head_only);
}

void AdminServer::handle_metrics(AdminConn& conn, bool head_only) {
    const std::string body = format_prometheus_metrics();
    send_response(conn, 200, "text/plain; version=0.0.4; charset=utf-8", body, head_only);
}

std::string AdminServer::format_prometheus_metrics() const {
    const StatsSnapshot stats =
        hooks_.aggregate_stats ? hooks_.aggregate_stats() : StatsSnapshot{};
    const proxy::CacheMetrics cache =
        hooks_.cache_metrics ? hooks_.cache_metrics() : proxy::CacheMetrics{};
    const std::vector<proxy::BackendHealthMetric> backends =
        hooks_.backend_health ? hooks_.backend_health()
                              : std::vector<proxy::BackendHealthMetric>{};

    std::string out;
    out.reserve(4096 + backends.size() * 96);

    auto emit = [&](std::string_view text) { out.append(text); };

    emit("# HELP httpccache_requests_total Total HTTP requests handled.\n"
         "# TYPE httpccache_requests_total counter\n");
    std::format_to(std::back_inserter(out), "httpccache_requests_total {}\n",
                   stats.requests_total);

    emit("# HELP httpccache_cache_hits_total Total cache hits by tier.\n"
         "# TYPE httpccache_cache_hits_total counter\n");
    std::format_to(std::back_inserter(out),
                   "httpccache_cache_hits_total{{tier=\"l0\"}} {}\n"
                   "httpccache_cache_hits_total{{tier=\"l1\"}} {}\n"
                   "httpccache_cache_hits_total{{tier=\"l2\"}} {}\n",
                   stats.l0_hits, stats.l1_hits, stats.l2_hits);

    emit("# HELP httpccache_cache_misses_total Total cache misses.\n"
         "# TYPE httpccache_cache_misses_total counter\n");
    std::format_to(std::back_inserter(out), "httpccache_cache_misses_total {}\n", stats.misses);

    emit("# HELP httpccache_revalidations_304_total Total 304 Not Modified revalidations.\n"
         "# TYPE httpccache_revalidations_304_total counter\n");
    std::format_to(std::back_inserter(out), "httpccache_revalidations_304_total {}\n",
                   stats.revalidations_304);

    emit("# HELP httpccache_coalesced_total Total requests coalesced via singleflight.\n"
         "# TYPE httpccache_coalesced_total counter\n");
    std::format_to(std::back_inserter(out), "httpccache_coalesced_total {}\n",
                   stats.coalesced_waiters);

    emit("# HELP httpccache_bypasses_total Total cache bypasses.\n"
         "# TYPE httpccache_bypasses_total counter\n");
    std::format_to(std::back_inserter(out), "httpccache_bypasses_total {}\n", stats.bypasses);

    emit("# HELP httpccache_invalidations_total Total unsafe-method cache invalidations.\n"
         "# TYPE httpccache_invalidations_total counter\n");
    std::format_to(std::back_inserter(out), "httpccache_invalidations_total {}\n",
                   stats.invalidations);

    emit("# HELP httpccache_stale_while_revalidate_hits_total Total stale-while-revalidate hits.\n"
         "# TYPE httpccache_stale_while_revalidate_hits_total counter\n");
    std::format_to(std::back_inserter(out), "httpccache_stale_while_revalidate_hits_total {}\n",
                   stats.stale_while_revalidate_hits);

    emit("# HELP httpccache_stale_if_error_hits_total Total stale-if-error hits.\n"
         "# TYPE httpccache_stale_if_error_hits_total counter\n");
    std::format_to(std::back_inserter(out), "httpccache_stale_if_error_hits_total {}\n",
                   stats.stale_if_error_hits);

    emit("# HELP httpccache_upstream_errors_total Total upstream errors.\n"
         "# TYPE httpccache_upstream_errors_total counter\n");
    std::format_to(std::back_inserter(out), "httpccache_upstream_errors_total {}\n",
                   stats.upstream_errors);

    emit("# HELP httpccache_upstream_timeouts_total Total upstream timeouts.\n"
         "# TYPE httpccache_upstream_timeouts_total counter\n");
    std::format_to(std::back_inserter(out), "httpccache_upstream_timeouts_total {}\n",
                   stats.upstream_timeouts);

    emit("# HELP httpccache_client_errors_total Total client errors.\n"
         "# TYPE httpccache_client_errors_total counter\n");
    std::format_to(std::back_inserter(out), "httpccache_client_errors_total {}\n",
                   stats.client_errors);

    emit("# HELP httpccache_evictions_total Total L1 S3-FIFO evictions by queue.\n"
         "# TYPE httpccache_evictions_total counter\n");
    std::format_to(std::back_inserter(out),
                   "httpccache_evictions_total{{queue=\"small\"}} {}\n"
                   "httpccache_evictions_total{{queue=\"main\"}} {}\n",
                   stats.l1_evictions_small, stats.l1_evictions_main);

    emit("# HELP httpccache_purge_requests_total Total admin purge requests processed.\n"
         "# TYPE httpccache_purge_requests_total counter\n");
    std::format_to(std::back_inserter(out), "httpccache_purge_requests_total {}\n",
                   stats.purge_requests);

    emit("# HELP httpccache_purge_evictions_total Total cache entries evicted by purge.\n"
         "# TYPE httpccache_purge_evictions_total counter\n");
    std::format_to(std::back_inserter(out), "httpccache_purge_evictions_total {}\n",
                   stats.purge_evictions);

    // Request duration histogram (running cumulative sums guarantee monotonicity under relaxed reads).
    emit("# HELP httpccache_request_duration_seconds Request handling latency in seconds.\n"
         "# TYPE httpccache_request_duration_seconds histogram\n");
    uint64_t cumulative = 0;
    for (size_t i = 0; i < kLatencyBucketLabels.size(); ++i) {
        cumulative += stats.latency_buckets[i];
        std::format_to(std::back_inserter(out),
                       "httpccache_request_duration_seconds_bucket{{le=\"{}\"}} {}\n",
                       kLatencyBucketLabels[i], cumulative);
    }
    cumulative += stats.latency_buckets[kLatencyBucketLabels.size()];
    const uint64_t sum_secs = stats.latency_sum_us / 1'000'000ULL;
    const uint64_t sum_rem_us = stats.latency_sum_us % 1'000'000ULL;
    std::format_to(std::back_inserter(out),
                   "httpccache_request_duration_seconds_bucket{{le=\"+Inf\"}} {}\n"
                   "httpccache_request_duration_seconds_sum {}.{:06d}\n"
                   "httpccache_request_duration_seconds_count {}\n",
                   cumulative, sum_secs, sum_rem_us, cumulative);

    // Live gauges & L2 metrics.
    emit("# HELP httpccache_active_connections Current active client connections.\n"
         "# TYPE httpccache_active_connections gauge\n");
    std::format_to(std::back_inserter(out), "httpccache_active_connections {}\n",
                   stats.active_connections);

    emit("# HELP httpccache_idle_pool_connections Current idle upstream keep-alive connections.\n"
         "# TYPE httpccache_idle_pool_connections gauge\n");
    std::format_to(std::back_inserter(out), "httpccache_idle_pool_connections {}\n",
                   stats.idle_pool_connections);

    emit("# HELP httpccache_l1_bytes_used Current L1 in-memory cache bytes used.\n"
         "# TYPE httpccache_l1_bytes_used gauge\n");
    std::format_to(std::back_inserter(out), "httpccache_l1_bytes_used {}\n", cache.l1_bytes_used);

    emit("# HELP httpccache_l1_entries Current number of entries stored in L1 cache.\n"
         "# TYPE httpccache_l1_entries gauge\n");
    std::format_to(std::back_inserter(out), "httpccache_l1_entries {}\n", cache.l1_entries);

    emit("# HELP httpccache_inflight_fetch_bytes Current bytes buffered in inflight singleflight fetches.\n"
         "# TYPE httpccache_inflight_fetch_bytes gauge\n");
    std::format_to(std::back_inserter(out), "httpccache_inflight_fetch_bytes {}\n",
                   cache.inflight_fetch_bytes);

    emit("# HELP httpccache_l2_index_entries Current number of entries indexed in L2 disk cache.\n"
         "# TYPE httpccache_l2_index_entries gauge\n");
    std::format_to(std::back_inserter(out), "httpccache_l2_index_entries {}\n",
                   cache.l2_index_entries);

    emit("# HELP httpccache_l2_writes_completed_total Total completed L2 disk cache writes.\n"
         "# TYPE httpccache_l2_writes_completed_total counter\n");
    std::format_to(std::back_inserter(out), "httpccache_l2_writes_completed_total {}\n",
                   cache.l2_writes_completed);

    emit("# HELP httpccache_l2_write_drops_total Total dropped L2 disk cache writes.\n"
         "# TYPE httpccache_l2_write_drops_total counter\n");
    std::format_to(std::back_inserter(out), "httpccache_l2_write_drops_total {}\n",
                   cache.l2_write_drops);

    emit("# HELP httpccache_l2_read_sheds_total Total shed L2 disk cache reads.\n"
         "# TYPE httpccache_l2_read_sheds_total counter\n");
    std::format_to(std::back_inserter(out), "httpccache_l2_read_sheds_total {}\n",
                   cache.l2_read_sheds);

    emit("# HELP httpccache_upstream_backend_up Upstream backend health status (1=up, 0=down).\n"
         "# TYPE httpccache_upstream_backend_up gauge\n");
    for (const auto& b : backends) {
        out.append("httpccache_upstream_backend_up{cluster=\"");
        append_escaped_prom_label(out, b.cluster);
        out.append("\",backend=\"");
        append_escaped_prom_label(out, b.backend);
        out.append("\"} ");
        out.push_back(b.up ? '1' : '0');
        out.push_back('\n');
    }

    return out;
}

void AdminServer::handle_purge(AdminConn& conn) {
    // 1. Fail-closed bearer token authentication.
    const std::string expected_token = copy_auth_token();
    if (expected_token.empty()) {
        send_response(conn, 403, "text/plain; charset=utf-8",
                      "purge disabled: auth_token not configured\n");
        return;
    }

    const auto& head = conn.parser.head();
    const std::string_view base = conn.parser.head_buf();

    const auto auth_headers = head.all_headers(base, "Authorization");
    if (auth_headers.size() != 1) {
        send_response(conn, 401, "text/plain; charset=utf-8", "unauthorized\n",
                      false, "WWW-Authenticate: Bearer realm=\"httpccache-admin\"\r\n");
        return;
    }

    const std::string_view auth_val = trim_ows(auth_headers[0]);
    constexpr std::string_view kBearerPrefix = "Bearer ";
    if (!ascii_istarts_with(auth_val, kBearerPrefix)) {
        send_response(conn, 401, "text/plain; charset=utf-8", "unauthorized\n",
                      false, "WWW-Authenticate: Bearer realm=\"httpccache-admin\"\r\n");
        return;
    }

    const std::string_view provided_token = auth_val.substr(kBearerPrefix.size());
    if (!constant_time_equals(provided_token, expected_token)) {
        send_response(conn, 401, "text/plain; charset=utf-8", "unauthorized\n",
                      false, "WWW-Authenticate: Bearer realm=\"httpccache-admin\"\r\n");
        return;
    }

    // 2. Extract purge target from headers (X-Purge-Host + X-Purge-URI, Surrogate-Key)
    //    or query params (?host=...&uri=..., ?tag=...).
    std::optional<std::string> host_param;
    std::optional<std::string> uri_param;
    std::vector<std::string> tag_params;

    const auto x_hosts = head.all_headers(base, "X-Purge-Host");
    const auto x_uris = head.all_headers(base, "X-Purge-URI");
    if (x_hosts.size() > 1 || x_uris.size() > 1) {
        send_response(conn, 400, "text/plain; charset=utf-8",
                      "duplicate purge headers\n");
        return;
    }
    if (x_hosts.size() == 1) {
        const std::string_view v = trim_ows(x_hosts[0]);
        if (v.empty() || contains_control_chars(v)) {
            send_response(conn, 400, "text/plain; charset=utf-8", "invalid X-Purge-Host\n");
            return;
        }
        host_param = std::string(v);
    }
    if (x_uris.size() == 1) {
        const std::string_view v = trim_ows(x_uris[0]);
        if (v.empty() || contains_control_chars(v)) {
            send_response(conn, 400, "text/plain; charset=utf-8", "invalid X-Purge-URI\n");
            return;
        }
        uri_param = std::string(v);
    }

    for (std::string_view sk : head.all_headers(base, "Surrogate-Key")) {
        for (char c : sk) {
            const auto uc = static_cast<unsigned char>(c);
            if ((uc < 0x20u && c != '\t') || uc == 0x7Fu) {
                send_response(conn, 400, "text/plain; charset=utf-8", "invalid Surrogate-Key\n");
                return;
            }
        }
        split_whitespace_tokens(sk, tag_params);
    }
    const bool saw_header_tag = !tag_params.empty();

    const std::string_view query = head.query.view(base);
    if (!query.empty()) {
        size_t pos = 0;
        while (pos <= query.size()) {
            const size_t amp = query.find('&', pos);
            const std::string_view pair = (amp == std::string_view::npos)
                                              ? query.substr(pos)
                                              : query.substr(pos, amp - pos);
            if (!pair.empty()) {
                const size_t eq = pair.find('=');
                if (eq != std::string_view::npos) {
                    const std::string_view key = pair.substr(0, eq);
                    const std::string_view raw_val = pair.substr(eq + 1);
                    if (key == "host" && !host_param.has_value()) {
                        auto decoded = percent_decode_param(raw_val);
                        if (!decoded || decoded->empty()) {
                            send_response(conn, 400, "text/plain; charset=utf-8",
                                          "invalid host query parameter\n");
                            return;
                        }
                        host_param = std::move(*decoded);
                    } else if (key == "uri" && !uri_param.has_value()) {
                        auto decoded = percent_decode_param(raw_val);
                        if (!decoded || decoded->empty()) {
                            send_response(conn, 400, "text/plain; charset=utf-8",
                                          "invalid uri query parameter\n");
                            return;
                        }
                        uri_param = std::move(*decoded);
                    } else if (key == "tag" && !saw_header_tag) {
                        auto decoded = percent_decode_param(raw_val);
                        if (!decoded || decoded->empty()) {
                            send_response(conn, 400, "text/plain; charset=utf-8",
                                          "invalid tag query parameter\n");
                            return;
                        }
                        split_whitespace_tokens(*decoded, tag_params);
                    }
                }
            }
            if (amp == std::string_view::npos) {
                break;
            }
            pos = amp + 1;
        }
    }

    const bool has_host = host_param.has_value();
    const bool has_uri = uri_param.has_value();
    const bool has_tags = !tag_params.empty();

    // Reject partial URI specification (host without uri, or uri without host).
    if (has_host != has_uri) {
        send_response(conn, 400, "text/plain; charset=utf-8",
                      "both host and uri are required for URI purge\n");
        return;
    }

    if (!has_host && !has_tags) {
        send_response(conn, 400, "text/plain; charset=utf-8",
                      "missing purge target: provide X-Purge-Host+X-Purge-URI, Surrogate-Key, "
                      "or query params (?host=&uri= / ?tag=)\n");
        return;
    }

    uint64_t total_purged = 0;
    if (has_host && has_uri && hooks_.purge_uri) {
        total_purged += hooks_.purge_uri(*host_param, *uri_param);
    }
    if (has_tags && hooks_.purge_tag) {
        for (const auto& tag : tag_params) {
            total_purged += hooks_.purge_tag(tag);
        }
    }

    send_response(conn, 200, "application/json",
                  std::format("{{\"purged\":{}}}\n", total_purged));
}

} // namespace httpccache::admin
