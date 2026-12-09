#include "admin/admin_server.hpp"

#include "http/parser.hpp"
#include "http/serializer.hpp"
#include "net/socket.hpp"
#include "net/transport.hpp"
#ifdef HTTPCCACHE_ENABLE_TLS
#include "net/tls_transport.hpp"
#include <openssl/crypto.h>
#endif
#include "util/hash.hpp"
#include "util/logger.hpp"
#include "util/string_util.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <format>
#include <iterator>
#include <optional>
#include <sys/epoll.h>
#include <sys/uio.h>
#include <unordered_set>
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
    if (status == 429) {
        return "Too Many Requests";
    }
    return http::default_reason_phrase(status);
}

void secure_zero_string(std::string& s) noexcept {
    if (!s.empty()) {
#ifdef HTTPCCACHE_ENABLE_TLS
        OPENSSL_cleanse(s.data(), s.size());
#else
        volatile char* p = s.data();
        for (size_t i = 0; i < s.size(); ++i) {
            p[i] = '\0';
        }
#endif
    }
    s.clear();
}

struct ZeroizeStringGuard {
    std::string& str;
    ~ZeroizeStringGuard() noexcept { secure_zero_string(str); }
};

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

[[nodiscard]] bool is_valid_origin_form_uri(std::string_view uri) noexcept {
    if (uri.empty() || uri.front() != '/') {
        return false;
    }
    for (char c : uri) {
        const auto uc = static_cast<unsigned char>(c);
        if (uc <= 0x20u || uc == 0x7Fu) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] std::optional<std::string> normalize_purge_scheme(std::string_view raw) {
    if (ascii_iequals(raw, "http")) {
        return std::string("http");
    }
    if (ascii_iequals(raw, "https")) {
        return std::string("https");
    }
    return std::nullopt;
}

struct PairViewHash {
    size_t operator()(const std::pair<std::string_view, std::string_view>& p) const noexcept {
        const size_t h1 = std::hash<std::string_view>{}(p.first);
        const size_t h2 = std::hash<std::string_view>{}(p.second);
        return h1 ^ (h2 + 0x9e3779b97f4a7c15ULL + (h1 << 6) + (h1 >> 2));
    }
};

// Returns false if adding unique tokens would exceed AdminServer::kMaxPurgeTagsPerRequest.
[[nodiscard]] bool append_unique_whitespace_tokens(
    std::string_view raw,
    std::vector<std::string>& out,
    std::unordered_set<std::string, TransparentStringHash, TransparentStringEqual>& seen) {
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
            const std::string_view tok = raw.substr(start, i - start);
            if (!seen.contains(tok)) {
                if (out.size() >= AdminServer::kMaxPurgeTagsPerRequest) {
                    return false;
                }
                std::string owned(tok);
                seen.insert(owned);
                out.push_back(std::move(owned));
            }
        }
    }
    return true;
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
        TlsHandshake = 0,
        ReadingHead,
        ReadingBody,
        Writing,
    };

    uint64_t id{0};
    std::unique_ptr<net::Transport> transport;
    std::string peer_ip;
    net::FdToken fd_tok{};
    net::TimerHandle timeout_timer{};
    http::HttpParser parser;
    State state{State::ReadingHead};
    size_t body_bytes_read{0};
    std::string write_buf;
    size_t write_offset{0};
    bool sent_100_continue{false};
    bool read_wants_write{false};
    bool write_wants_read{false};
    bool closed{false};

    AdminConn(uint64_t conn_id, std::unique_ptr<net::Transport> tr, std::string peer)
        : id(conn_id),
          transport(std::move(tr)),
          peer_ip(std::move(peer)),
          parser(http::HttpParser::Mode::Request, make_admin_parser_limits()),
          state(transport && !transport->handshake_done() ? State::TlsHandshake
                                                          : State::ReadingHead) {}
};

AdminServer::AdminServer(config::AdminConfig cfg, proxy::AdminHooks hooks)
    : cfg_(std::move(cfg)),
      hooks_(std::move(hooks)),
      auth_token_(cfg_.auth_token) {
    // Wipe duplicate copy in cfg_ immediately so only auth_token_ holds secret material.
    secure_zero_string(cfg_.auth_token);
}

AdminServer::~AdminServer() {
    stop();
    {
        std::scoped_lock lk(auth_mu_);
        secure_zero_string(auth_token_);
    }
    secure_zero_string(cfg_.auth_token);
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
#ifdef HTTPCCACHE_ENABLE_TLS
            self.tls_ctx_.reset();
#endif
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
    rate_limiter_initialized_ = false;
    rate_limiter_tokens_ = 0.0;

    if (cfg_.tls_enabled) {
#ifdef HTTPCCACHE_ENABLE_TLS
        config::ServerTlsConfig tls_cfg;
        tls_cfg.enabled = true;
        tls_cfg.cert_file = cfg_.tls_cert_file;
        tls_cfg.key_file = cfg_.tls_key_file;
        tls_cfg.min_version = "1.3";
        tls_cfg.client_ca_file = cfg_.tls_client_ca_file;
        tls_cfg.require_client_cert = !cfg_.tls_client_ca_file.empty();
        tls_cfg.http2 = false;
        tls_cfg.session_tickets = false;

        auto ctx = net::TlsServerContext::create(tls_cfg, {"http/1.1"});
        if (!ctx) {
            return std::unexpected(std::move(ctx.error()));
        }
        tls_ctx_ = std::move(*ctx);
#else
        return std::unexpected(Error::make(
            ErrorCode::ConfigError,
            "admin.tls_enabled=true requires a build with HTTPCCACHE_ENABLE_TLS=ON"));
#endif
    }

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

    log_info("admin", "admin_server started listen={}:{} tls={}",
             cfg_.listen.host, port, cfg_.tls_enabled ? "on" : "off");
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
#ifdef HTTPCCACHE_ENABLE_TLS
    tls_ctx_.reset();
#endif
    bound_port_.store(0, std::memory_order_release);
    started_ = false;
}

void AdminServer::update_auth_token(std::string_view token) {
    std::scoped_lock lk(auth_mu_);
    secure_zero_string(auth_token_);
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
        if (conn->transport) {
            conn->transport->close();
        }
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
    if (conn.transport) {
        conn.transport->close();
    }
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
                // #61 LOW-03: Schedule backoff timer BEFORE muting listen_tok_ so OOM in
                // schedule_after() cannot leave the admin listener permanently muted.
                auto new_timer = reactor_->schedule_after(
                    std::chrono::milliseconds(100), [this]() {
                        accept_resume_timer_ = net::TimerHandle{};
                        if (listen_tok_.valid() && !stop_requested_.load(std::memory_order_acquire)) {
                            reactor_->mod_fd(listen_tok_, EPOLLIN);
                        }
                    });
                reactor_->cancel_timer(accept_resume_timer_);
                accept_resume_timer_ = new_timer;
                reactor_->mod_fd(listen_tok_, 0);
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

        std::unique_ptr<net::Transport> transport;
#ifdef HTTPCCACHE_ENABLE_TLS
        if (tls_ctx_) {
            auto tls = net::TlsTransport::create_server(std::move(*acc), tls_ctx_);
            if (!tls) {
                log_warn("admin", "admin_tls_create_failed peer={} error={}",
                         peer_ip, tls.error().message);
                continue;
            }
            transport = std::move(*tls);
        } else {
            transport = std::make_unique<net::PlainTcpTransport>(std::move(*acc));
        }
#else
        transport = std::make_unique<net::PlainTcpTransport>(std::move(*acc));
#endif

        const uint64_t id = next_conn_id_++;
        auto conn = std::make_unique<AdminConn>(id, std::move(transport), peer_ip);
        AdminConn* raw = conn.get();

        auto tok = reactor_->add_fd(
            raw->transport->fd(), EPOLLIN,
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
            raw->transport->close();
            break;
        }
    }
}

void AdminServer::on_conn_handshake(AdminConn& conn) {
    const net::IoResult hr = conn.transport->handshake();
    switch (hr.status) {
        case net::IoStatus::Ok:
            conn.state = AdminConn::State::ReadingHead;
            reactor_->mod_fd(conn.fd_tok, EPOLLIN);
            on_conn_read(conn);
            return;
        case net::IoStatus::WouldBlock:
        case net::IoStatus::WantRead:
            reactor_->mod_fd(conn.fd_tok, EPOLLIN);
            return;
        case net::IoStatus::WantWrite:
            reactor_->mod_fd(conn.fd_tok, EPOLLOUT);
            return;
        case net::IoStatus::Eof:
        case net::IoStatus::Error:
            log_warn("admin", "admin_tls_handshake_failed peer={}",
                     conn.peer_ip.empty() ? std::string_view{"-"} : std::string_view{conn.peer_ip});
            close_conn(conn);
            return;
    }
}

void AdminServer::on_conn_event(AdminConn& conn, uint32_t events) {
    if (conn.closed) {
        return;
    }

    if (conn.state == AdminConn::State::TlsHandshake) {
        if ((events & EPOLLERR) != 0u ||
            ((events & EPOLLHUP) != 0u && (events & EPOLLIN) == 0u)) {
            log_warn("admin", "admin_tls_handshake_failed peer={}",
                     conn.peer_ip.empty() ? std::string_view{"-"} : std::string_view{conn.peer_ip});
            close_conn(conn);
            return;
        }
        on_conn_handshake(conn);
        return;
    }

    if (conn.state == AdminConn::State::Writing) {
        if ((events & EPOLLERR) != 0u ||
            ((events & EPOLLHUP) != 0u && !conn.write_wants_read)) {
            close_conn(conn);
            return;
        }
        if ((events & EPOLLOUT) != 0u ||
            (conn.write_wants_read && (events & EPOLLIN) != 0u)) {
            conn.write_wants_read = false;
            on_conn_write(conn);
        }
        return;
    }

    if (!conn.write_buf.empty() &&
        ((events & EPOLLOUT) != 0u ||
         (conn.write_wants_read && (events & EPOLLIN) != 0u))) {
        conn.write_wants_read = false;
        flush_interim_write(conn);
        if (conn.closed) {
            return;
        }
    }

    if ((events & (EPOLLIN | EPOLLHUP | EPOLLERR)) != 0u ||
        (conn.read_wants_write && (events & EPOLLOUT) != 0u)) {
        conn.read_wants_write = false;
        on_conn_read(conn);
    }

    if (!conn.closed && conn.state != AdminConn::State::Writing && !conn.read_wants_write &&
        conn.transport->has_pending_read_bytes()) {
        on_conn_read(conn);
    }

    if (!conn.closed && conn.state != AdminConn::State::Writing &&
        (events & (EPOLLERR | EPOLLHUP)) != 0u) {
        close_conn(conn);
    }
}

void AdminServer::on_conn_read(AdminConn& conn) {
    std::array<std::byte, 4096> buf{};

    while (!conn.closed && conn.state != AdminConn::State::Writing) {
        const net::IoResult rd = conn.transport->read(buf);
        switch (rd.status) {
            case net::IoStatus::Ok:
                break;
            case net::IoStatus::WouldBlock:
            case net::IoStatus::WantRead: {
                conn.read_wants_write = false;
                uint32_t mask = EPOLLIN;
                if (!conn.write_buf.empty() && !conn.write_wants_read) {
                    mask |= EPOLLOUT;
                }
                reactor_->mod_fd(conn.fd_tok, mask);
                return;
            }
            case net::IoStatus::WantWrite:
                conn.read_wants_write = true;
                reactor_->mod_fd(conn.fd_tok, EPOLLOUT);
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
                    if (conn.parser.head().expect_100_continue && !conn.sent_100_continue) {
                        // #61 LOW-03: Send interim 100 Continue so clients like curl (>1 KiB body)
                        // do not stall for 1s waiting before sending the request body.
                        conn.sent_100_continue = true;
                        conn.write_buf = "HTTP/1.1 100 Continue\r\n\r\n";
                        conn.write_offset = 0;
                        flush_interim_write(conn);
                        if (conn.closed) {
                            return;
                        }
                    }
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

        const net::IoResult wr = conn.transport->writev(std::span<const struct iovec>{&iv, 1});
        switch (wr.status) {
            case net::IoStatus::Ok:
                conn.write_offset += wr.bytes;
                if (wr.bytes == 0) {
                    conn.write_wants_read = false;
                    reactor_->mod_fd(conn.fd_tok, EPOLLOUT);
                    return;
                }
                break;
            case net::IoStatus::WouldBlock:
            case net::IoStatus::WantWrite:
                conn.write_wants_read = false;
                reactor_->mod_fd(conn.fd_tok, EPOLLOUT);
                return;
            case net::IoStatus::WantRead:
                conn.write_wants_read = true;
                reactor_->mod_fd(conn.fd_tok, EPOLLIN);
                return;
            case net::IoStatus::Eof:
            case net::IoStatus::Error:
                close_conn(conn);
                return;
        }
    }

    if (!conn.closed && conn.write_offset >= conn.write_buf.size()) {
        conn.transport->shutdown_write();
        close_conn(conn);
    }
}

void AdminServer::flush_interim_write(AdminConn& conn) {
    while (!conn.closed && conn.write_offset < conn.write_buf.size()) {
        struct iovec iv{};
        iv.iov_base = conn.write_buf.data() + conn.write_offset;
        iv.iov_len = conn.write_buf.size() - conn.write_offset;

        const net::IoResult wr = conn.transport->writev(std::span<const struct iovec>{&iv, 1});
        switch (wr.status) {
            case net::IoStatus::Ok:
                conn.write_offset += wr.bytes;
                if (wr.bytes == 0) {
                    conn.write_wants_read = false;
                    reactor_->mod_fd(conn.fd_tok, EPOLLIN | EPOLLOUT);
                    return;
                }
                break;
            case net::IoStatus::WouldBlock:
            case net::IoStatus::WantWrite:
                conn.write_wants_read = false;
                reactor_->mod_fd(conn.fd_tok, EPOLLIN | EPOLLOUT);
                return;
            case net::IoStatus::WantRead:
                conn.write_wants_read = true;
                reactor_->mod_fd(conn.fd_tok, EPOLLIN);
                return;
            case net::IoStatus::Eof:
            case net::IoStatus::Error:
                close_conn(conn);
                return;
        }
    }

    if (!conn.closed) {
        conn.write_wants_read = false;
        conn.write_buf.clear();
        conn.write_offset = 0;
        reactor_->mod_fd(conn.fd_tok, conn.read_wants_write ? EPOLLOUT : EPOLLIN);
    }
}

void AdminServer::send_response(AdminConn& conn,
                                uint16_t status,
                                std::string_view content_type,
                                std::string_view body,
                                bool head_only,
                                std::string_view extra_headers) {
    conn.state = AdminConn::State::Writing;
    // Preserve any partially-flushed interim 100 Continue prefix to keep the HTTP/1.1 stream valid.
    if (conn.write_offset == 0 || conn.write_offset >= conn.write_buf.size()) {
        conn.write_offset = 0;
        conn.write_buf.clear();
    }
    conn.write_buf.reserve(conn.write_buf.size() + 256 + extra_headers.size() +
                           (head_only ? 0u : body.size()));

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

bool AdminServer::try_consume_rate_limit() noexcept {
    if (cfg_.purge_rate_limit_per_sec == 0) {
        return true;
    }
    const auto now = std::chrono::steady_clock::now();
    const double cap = static_cast<double>(cfg_.purge_rate_limit_per_sec);
    if (!rate_limiter_initialized_) {
        rate_limiter_tokens_ = cap;
        rate_limiter_last_refill_ = now;
        rate_limiter_initialized_ = true;
    } else {
        const double elapsed_s =
            std::chrono::duration<double>(now - rate_limiter_last_refill_).count();
        if (elapsed_s > 0.0) {
            rate_limiter_tokens_ = std::min(cap, rate_limiter_tokens_ + elapsed_s * cap);
            rate_limiter_last_refill_ = now;
        }
    }
    if (rate_limiter_tokens_ < 1.0) {
        return false;
    }
    rate_limiter_tokens_ -= 1.0;
    return true;
}

AdminServer::AuthStatus AdminServer::verify_bearer_auth(const AdminConn& conn) const {
    std::string expected_token = copy_auth_token();
    ZeroizeStringGuard expected_guard{expected_token};
    if (expected_token.empty()) {
        return AuthStatus::Disabled;
    }

    const auto& head = conn.parser.head();
    const std::string_view base = conn.parser.head_buf();

    const auto auth_headers = head.all_headers(base, "Authorization");
    if (auth_headers.size() != 1) {
        return AuthStatus::Unauthorized;
    }

    const std::string_view auth_val = trim_ows(auth_headers[0]);
    constexpr std::string_view kBearerPrefix = "Bearer ";
    if (!ascii_istarts_with(auth_val, kBearerPrefix)) {
        return AuthStatus::Unauthorized;
    }

    const std::string_view provided_token = auth_val.substr(kBearerPrefix.size());
    if (!constant_time_equals(provided_token, expected_token)) {
        return AuthStatus::Unauthorized;
    }
    return AuthStatus::Ok;
}

void AdminServer::handle_healthz(AdminConn& conn, bool head_only) {
    if (hooks_.workers_healthy && !hooks_.workers_healthy()) {
        send_response(conn, 503, "text/plain; charset=utf-8", "unhealthy workers\n", head_only);
        return;
    }
    send_response(conn, 200, "text/plain; charset=utf-8", "ok\n", head_only);
}

void AdminServer::handle_readyz(AdminConn& conn, bool head_only) {
    const bool draining = hooks_.is_draining ? hooks_.is_draining() : false;
    if (draining) {
        send_response(conn, 503, "text/plain; charset=utf-8", "draining\n", head_only);
        return;
    }

    if (hooks_.all_clusters_healthy) {
        if (!hooks_.all_clusters_healthy()) {
            send_response(conn, 503, "text/plain; charset=utf-8", "unhealthy upstream cluster\n",
                          head_only);
            return;
        }
    } else if (hooks_.has_healthy_backend) {
        // #61 PERF-02: Zero-alloc fallback fast path when all_clusters_healthy is unset.
        if (!hooks_.has_healthy_backend()) {
            send_response(conn, 503, "text/plain; charset=utf-8", "no healthy backends\n",
                          head_only);
            return;
        }
    } else if (hooks_.backend_health) {
        const std::vector<proxy::BackendHealthMetric> backends = hooks_.backend_health();
        if (!backends.empty()) {
            std::unordered_map<std::string_view, bool> cluster_up;
            cluster_up.reserve(backends.size());
            for (const auto& b : backends) {
                auto& up = cluster_up[b.cluster];
                if (b.up) {
                    up = true;
                }
            }
            for (const auto& [cluster, up] : cluster_up) {
                (void)cluster;
                if (!up) {
                    send_response(conn, 503, "text/plain; charset=utf-8", "no healthy backends\n",
                                  head_only);
                    return;
                }
            }
        }
    }

    send_response(conn, 200, "text/plain; charset=utf-8", "ready\n", head_only);
}

void AdminServer::handle_metrics(AdminConn& conn, bool head_only) {
    if (cfg_.require_metrics_auth) {
        const std::string_view peer =
            conn.peer_ip.empty() ? std::string_view{"-"} : std::string_view{conn.peer_ip};
        const AuthStatus auth = verify_bearer_auth(conn);
        if (auth != AuthStatus::Ok) {
            if (!try_consume_rate_limit()) {
                log_warn("admin_audit", "action=metrics result=rate_limited peer={}", peer);
                send_response(conn, 429, "text/plain; charset=utf-8", "too many requests\n",
                              head_only, "Retry-After: 1\r\n");
                return;
            }
            if (auth == AuthStatus::Disabled) {
                log_warn("admin_audit", "action=metrics result=auth_disabled peer={}", peer);
                send_response(conn, 403, "text/plain; charset=utf-8",
                              "metrics auth required: auth_token not configured\n", head_only);
                return;
            }
            log_warn("admin_audit", "action=metrics result=auth_failed peer={}", peer);
            send_response(conn, 401, "text/plain; charset=utf-8", "unauthorized\n", head_only,
                          "WWW-Authenticate: Bearer realm=\"httpccache-admin\"\r\n");
            return;
        }
    }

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
    // #61 MED-01: Deduplicate (cluster, backend) pairs so duplicate servers in config never break
    // Prometheus scrapes with "duplicate sample for timestamp".
    std::unordered_set<std::pair<std::string_view, std::string_view>, PairViewHash> seen_backends;
    seen_backends.reserve(backends.size());
    for (const auto& b : backends) {
        if (!seen_backends.emplace(b.cluster, b.backend).second) {
            continue;
        }
        out.append("httpccache_upstream_backend_up{cluster=\"");
        append_escaped_prom_label(out, b.cluster);
        out.append("\",backend=\"");
        append_escaped_prom_label(out, b.backend);
        out.append("\"} ");
        out.push_back(b.up ? '1' : '0');
        out.push_back('\n');
    }

    // v2.1.0 response status-class counters & specific error codes.
    emit("# HELP httpccache_responses_total Total HTTP responses sent by status class.\n"
         "# TYPE httpccache_responses_total counter\n");
    std::format_to(std::back_inserter(out),
                   "httpccache_responses_total{{status_class=\"2xx\"}} {}\n"
                   "httpccache_responses_total{{status_class=\"3xx\"}} {}\n"
                   "httpccache_responses_total{{status_class=\"4xx\"}} {}\n"
                   "httpccache_responses_total{{status_class=\"5xx\"}} {}\n",
                   stats.status_2xx, stats.status_3xx, stats.status_4xx, stats.status_5xx);

    emit("# HELP httpccache_responses_502_total Total 502 Bad Gateway responses sent.\n"
         "# TYPE httpccache_responses_502_total counter\n");
    std::format_to(std::back_inserter(out), "httpccache_responses_502_total {}\n",
                   stats.status_502);

    emit("# HELP httpccache_responses_504_total Total 504 Gateway Timeout responses sent.\n"
         "# TYPE httpccache_responses_504_total counter\n");
    std::format_to(std::back_inserter(out), "httpccache_responses_504_total {}\n",
                   stats.status_504);

    emit("# HELP httpccache_responses_429_total Total 429 Too Many Requests responses sent.\n"
         "# TYPE httpccache_responses_429_total counter\n");
    std::format_to(std::back_inserter(out), "httpccache_responses_429_total {}\n",
                   stats.status_429);

    // v2.1.0 split hit vs miss request latency histograms.
    emit("# HELP httpccache_request_duration_by_outcome_seconds "
         "Request handling latency in seconds split by cache outcome.\n"
         "# TYPE httpccache_request_duration_by_outcome_seconds histogram\n");
    auto emit_outcome_histogram = [&](std::string_view outcome,
                                      const std::array<uint64_t, kLatencyBucketCount>& buckets,
                                      uint64_t sum_us) {
        uint64_t cum = 0;
        for (size_t i = 0; i < kLatencyBucketLabels.size(); ++i) {
            cum += buckets[i];
            std::format_to(
                std::back_inserter(out),
                "httpccache_request_duration_by_outcome_seconds_bucket{{outcome=\"{}\",le=\"{}\"}} {}\n",
                outcome, kLatencyBucketLabels[i], cum);
        }
        cum += buckets[kLatencyBucketLabels.size()];
        const uint64_t secs = sum_us / 1'000'000ULL;
        const uint64_t rem_us = sum_us % 1'000'000ULL;
        std::format_to(
            std::back_inserter(out),
            "httpccache_request_duration_by_outcome_seconds_bucket{{outcome=\"{}\",le=\"+Inf\"}} {}\n"
            "httpccache_request_duration_by_outcome_seconds_sum{{outcome=\"{}\"}} {}.{:06d}\n"
            "httpccache_request_duration_by_outcome_seconds_count{{outcome=\"{}\"}} {}\n",
            outcome, cum, outcome, secs, rem_us, outcome, cum);
    };
    emit_outcome_histogram("hit", stats.hit_latency_buckets, stats.hit_latency_sum_us);
    emit_outcome_histogram("miss", stats.miss_latency_buckets, stats.miss_latency_sum_us);

    // v2.1.0 per-route & per-upstream counters (deduplicated & label-escaped).
    if (hooks_.route_names) {
        const std::vector<std::string> route_names = hooks_.route_names();
        const size_t route_count = std::min(route_names.size(), kMaxMetricRoutes);
        if (route_count > 0) {
            struct RouteAgg {
                std::string_view name;
                EntityStatsSnapshot agg;
            };
            std::vector<RouteAgg> routes;
            routes.reserve(route_count);
            std::unordered_map<std::string_view, size_t> route_idx_map;
            route_idx_map.reserve(route_count);
            for (size_t i = 0; i < route_count; ++i) {
                const std::string_view name = route_names[i];
                auto [it, inserted] = route_idx_map.emplace(name, routes.size());
                if (inserted) {
                    routes.push_back(RouteAgg{.name = name, .agg = stats.route_stats[i]});
                } else {
                    auto& dst = routes[it->second].agg;
                    dst.requests += stats.route_stats[i].requests;
                    dst.hits += stats.route_stats[i].hits;
                    dst.errors_5xx += stats.route_stats[i].errors_5xx;
                }
            }

            emit("# HELP httpccache_route_requests_total Total HTTP requests handled per route.\n"
                 "# TYPE httpccache_route_requests_total counter\n");
            for (const auto& r : routes) {
                out.append("httpccache_route_requests_total{route=\"");
                append_escaped_prom_label(out, r.name);
                std::format_to(std::back_inserter(out), "\"}} {}\n", r.agg.requests);
            }

            emit("# HELP httpccache_route_hits_total Total cache hits per route.\n"
                 "# TYPE httpccache_route_hits_total counter\n");
            for (const auto& r : routes) {
                out.append("httpccache_route_hits_total{route=\"");
                append_escaped_prom_label(out, r.name);
                std::format_to(std::back_inserter(out), "\"}} {}\n", r.agg.hits);
            }

            emit("# HELP httpccache_route_errors_5xx_total Total 5xx responses per route.\n"
                 "# TYPE httpccache_route_errors_5xx_total counter\n");
            for (const auto& r : routes) {
                out.append("httpccache_route_errors_5xx_total{route=\"");
                append_escaped_prom_label(out, r.name);
                std::format_to(std::back_inserter(out), "\"}} {}\n", r.agg.errors_5xx);
            }
        }
    }

    if (hooks_.upstream_names) {
        const std::vector<std::string> upstream_names = hooks_.upstream_names();
        const size_t upstream_count = std::min(upstream_names.size(), kMaxMetricUpstreams);
        if (upstream_count > 0) {
            struct UpstreamAgg {
                std::string_view name;
                EntityStatsSnapshot agg;
            };
            std::vector<UpstreamAgg> upstreams;
            upstreams.reserve(upstream_count);
            std::unordered_map<std::string_view, size_t> upstream_idx_map;
            upstream_idx_map.reserve(upstream_count);
            for (size_t i = 0; i < upstream_count; ++i) {
                const std::string_view name = upstream_names[i];
                auto [it, inserted] = upstream_idx_map.emplace(name, upstreams.size());
                if (inserted) {
                    upstreams.push_back(UpstreamAgg{.name = name, .agg = stats.upstream_stats[i]});
                } else {
                    auto& dst = upstreams[it->second].agg;
                    dst.requests += stats.upstream_stats[i].requests;
                    dst.hits += stats.upstream_stats[i].hits;
                    dst.errors_5xx += stats.upstream_stats[i].errors_5xx;
                }
            }

            emit("# HELP httpccache_upstream_requests_total Total requests dispatched per upstream.\n"
                 "# TYPE httpccache_upstream_requests_total counter\n");
            for (const auto& u : upstreams) {
                out.append("httpccache_upstream_requests_total{upstream=\"");
                append_escaped_prom_label(out, u.name);
                std::format_to(std::back_inserter(out), "\"}} {}\n", u.agg.requests);
            }

            emit("# HELP httpccache_upstream_errors_5xx_total Total 5xx responses per upstream.\n"
                 "# TYPE httpccache_upstream_errors_5xx_total counter\n");
            for (const auto& u : upstreams) {
                out.append("httpccache_upstream_errors_5xx_total{upstream=\"");
                append_escaped_prom_label(out, u.name);
                std::format_to(std::back_inserter(out), "\"}} {}\n", u.agg.errors_5xx);
            }
        }
    }

    // v2.1.0 H2 / TLS / abuse counters & gauges.
    emit("# HELP httpccache_active_h2_streams Current active HTTP/2 streams.\n"
         "# TYPE httpccache_active_h2_streams gauge\n");
    std::format_to(std::back_inserter(out), "httpccache_active_h2_streams {}\n",
                   stats.active_h2_streams);

    emit("# HELP httpccache_h2_stream_cap_rejects_total Total HTTP/2 streams rejected at worker cap.\n"
         "# TYPE httpccache_h2_stream_cap_rejects_total counter\n");
    std::format_to(std::back_inserter(out), "httpccache_h2_stream_cap_rejects_total {}\n",
                   stats.h2_stream_cap_rejects);

    emit("# HELP httpccache_per_ip_conn_rejects_total Total connections rejected by per-IP cap.\n"
         "# TYPE httpccache_per_ip_conn_rejects_total counter\n");
    std::format_to(std::back_inserter(out), "httpccache_per_ip_conn_rejects_total {}\n",
                   stats.per_ip_conn_rejects);

    emit("# HELP httpccache_h2_goaway_sent_total Total HTTP/2 GOAWAY frames sent.\n"
         "# TYPE httpccache_h2_goaway_sent_total counter\n");
    std::format_to(std::back_inserter(out), "httpccache_h2_goaway_sent_total {}\n",
                   stats.h2_goaway_sent);

    emit("# HELP httpccache_h2_rst_streams_total Total HTTP/2 abnormal RST_STREAM events.\n"
         "# TYPE httpccache_h2_rst_streams_total counter\n");
    std::format_to(std::back_inserter(out), "httpccache_h2_rst_streams_total {}\n",
                   stats.h2_rst_streams);

    emit("# HELP httpccache_tls_handshake_errors_total Total TLS handshake errors.\n"
         "# TYPE httpccache_tls_handshake_errors_total counter\n");
    std::format_to(std::back_inserter(out), "httpccache_tls_handshake_errors_total {}\n",
                   stats.tls_handshake_errors);

    // v2.1.0 L2 observability (when l2_stats hook is installed).
    if (hooks_.l2_stats) {
        const proxy::AdminL2Stats l2 = hooks_.l2_stats();
        emit("# HELP httpccache_l2_io_errors_total Total L2 disk I/O errors.\n"
             "# TYPE httpccache_l2_io_errors_total counter\n");
        std::format_to(std::back_inserter(out), "httpccache_l2_io_errors_total {}\n",
                       l2.io_errors);

        emit("# HELP httpccache_l2_crc_errors_total Total L2 disk CRC32C/integrity errors.\n"
             "# TYPE httpccache_l2_crc_errors_total counter\n");
        std::format_to(std::back_inserter(out), "httpccache_l2_crc_errors_total {}\n",
                       l2.crc_errors);

        emit("# HELP httpccache_l2_tombstone_drops_total Total dropped L2 purge tombstones.\n"
             "# TYPE httpccache_l2_tombstone_drops_total counter\n");
        std::format_to(std::back_inserter(out), "httpccache_l2_tombstone_drops_total {}\n",
                       l2.tombstone_drops);

        emit("# HELP httpccache_l2_tag_index_bytes Current L2 surrogate-key tag index bytes.\n"
             "# TYPE httpccache_l2_tag_index_bytes gauge\n");
        std::format_to(std::back_inserter(out), "httpccache_l2_tag_index_bytes {}\n",
                       l2.tag_index_bytes);

        emit("# HELP httpccache_l2_tag_index_sheds_total Total L2 tag-index insertions shed at cap.\n"
             "# TYPE httpccache_l2_tag_index_sheds_total counter\n");
        std::format_to(std::back_inserter(out), "httpccache_l2_tag_index_sheds_total {}\n",
                       l2.tag_index_sheds);
    }

    // v2.1.0 logger drops, TLS cert expiry, and SIGHUP config reload status.
    const auto& logger = Logger::instance();
    emit("# HELP httpccache_logger_dropped_total Total log lines dropped by async logger queue.\n"
         "# TYPE httpccache_logger_dropped_total counter\n");
    std::format_to(std::back_inserter(out),
                   "httpccache_logger_dropped_total{{priority=\"normal\"}} {}\n"
                   "httpccache_logger_dropped_total{{priority=\"priority\"}} {}\n",
                   logger.dropped_normal_total(), logger.dropped_priority_total());

    const int64_t cert_not_after =
        hooks_.tls_cert_not_after_epoch ? hooks_.tls_cert_not_after_epoch() : int64_t{0};
    emit("# HELP httpccache_tls_cert_not_after_seconds Leaf TLS certificate expiration Unix timestamp.\n"
         "# TYPE httpccache_tls_cert_not_after_seconds gauge\n");
    std::format_to(std::back_inserter(out), "httpccache_tls_cert_not_after_seconds {}\n",
                   cert_not_after);

    const bool reload_ok =
        hooks_.config_reload_success ? hooks_.config_reload_success() : true;
    emit("# HELP httpccache_config_reload_success Whether the last config reload succeeded (1=ok, 0=failed).\n"
         "# TYPE httpccache_config_reload_success gauge\n");
    std::format_to(std::back_inserter(out), "httpccache_config_reload_success {}\n",
                   reload_ok ? 1 : 0);

    const uint64_t reload_total =
        hooks_.config_reload_total ? hooks_.config_reload_total() : uint64_t{0};
    emit("# HELP httpccache_config_reload_total Total config reload attempts.\n"
         "# TYPE httpccache_config_reload_total counter\n");
    std::format_to(std::back_inserter(out), "httpccache_config_reload_total {}\n",
                   reload_total);

    return out;
}

void AdminServer::handle_purge(AdminConn& conn) {
    const std::string_view peer =
        conn.peer_ip.empty() ? std::string_view{"-"} : std::string_view{conn.peer_ip};

    // 1. Token-bucket rate limiter on POST /purge (caps both valid purges and auth brute-force).
    if (!try_consume_rate_limit()) {
        log_warn("admin_audit", "action=purge result=rate_limited peer={}", peer);
        send_response(conn, 429, "text/plain; charset=utf-8", "too many requests\n",
                      false, "Retry-After: 1\r\n");
        return;
    }

    // 2. Fail-closed bearer token authentication (constant-time comparison; never logs token).
    const AuthStatus auth = verify_bearer_auth(conn);
    if (auth == AuthStatus::Disabled) {
        log_warn("admin_audit", "action=purge result=auth_disabled peer={}", peer);
        send_response(conn, 403, "text/plain; charset=utf-8",
                      "purge disabled: auth_token not configured\n");
        return;
    }
    if (auth == AuthStatus::Unauthorized) {
        log_warn("admin_audit", "action=purge result=auth_failed peer={}", peer);
        send_response(conn, 401, "text/plain; charset=utf-8", "unauthorized\n",
                      false, "WWW-Authenticate: Bearer realm=\"httpccache-admin\"\r\n");
        return;
    }

    const auto& head = conn.parser.head();
    const std::string_view base = conn.parser.head_buf();

    auto reject_bad_purge = [&](std::string_view reason, std::string_view body) {
        log_warn("admin_audit", "action=purge result=bad_request peer={} reason={}", peer, reason);
        send_response(conn, 400, "text/plain; charset=utf-8", body);
    };

    // 3. Extract purge target from headers (X-Purge-Host + X-Purge-URI [+ X-Purge-Scheme],
    //    Surrogate-Key) or query params (?host=...&uri=...[&scheme=...], ?tag=...).
    std::optional<std::string> host_param;
    std::optional<std::string> uri_param;
    std::optional<std::string> scheme_param;
    std::vector<std::string> tag_params;
    std::unordered_set<std::string, TransparentStringHash, TransparentStringEqual> seen_tags;

    const auto x_hosts = head.all_headers(base, "X-Purge-Host");
    const auto x_uris = head.all_headers(base, "X-Purge-URI");
    const auto x_schemes = head.all_headers(base, "X-Purge-Scheme");
    if (x_hosts.size() > 1 || x_uris.size() > 1 || x_schemes.size() > 1) {
        reject_bad_purge("duplicate_headers", "duplicate purge headers\n");
        return;
    }
    if (x_hosts.size() == 1) {
        const std::string_view v = trim_ows(x_hosts[0]);
        if (v.empty() || contains_control_chars(v)) {
            reject_bad_purge("invalid_host_header", "invalid X-Purge-Host\n");
            return;
        }
        host_param = std::string(v);
    }
    if (x_uris.size() == 1) {
        const std::string_view v = trim_ows(x_uris[0]);
        if (v.empty() || contains_control_chars(v)) {
            reject_bad_purge("invalid_uri_header", "invalid X-Purge-URI\n");
            return;
        }
        uri_param = std::string(v);
    }
    if (x_schemes.size() == 1) {
        const std::string_view v = trim_ows(x_schemes[0]);
        auto norm_scheme = normalize_purge_scheme(v);
        if (!norm_scheme) {
            reject_bad_purge("invalid_scheme_header",
                             "invalid X-Purge-Scheme: expected http or https\n");
            return;
        }
        scheme_param = std::move(*norm_scheme);
    }

    const auto sk_headers = head.all_headers(base, "Surrogate-Key");
    for (std::string_view sk : sk_headers) {
        for (char c : sk) {
            const auto uc = static_cast<unsigned char>(c);
            if ((uc < 0x20u && c != '\t') || uc == 0x7Fu) {
                reject_bad_purge("invalid_surrogate_key", "invalid Surrogate-Key\n");
                return;
            }
        }
        if (!append_unique_whitespace_tokens(sk, tag_params, seen_tags)) {
            reject_bad_purge("too_many_tags", "too many purge tags (max 128)\n");
            return;
        }
    }
    const bool saw_header_tag = !sk_headers.empty();

    // RFC 3986 query decoding: query values are percent-decoded once (e.g., %2F -> /, %2520 -> %20)
    // and then strictly validated (spaces/CTLs in decoded URI are rejected below with 400).
    // Duplicate or header-conflicting host/uri/scheme/tag parameters are rejected with 400.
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
                    if (key == "host") {
                        if (host_param.has_value()) {
                            reject_bad_purge("duplicate_host",
                                             "duplicate or conflicting host parameter\n");
                            return;
                        }
                        auto decoded = percent_decode_param(raw_val);
                        if (!decoded || decoded->empty()) {
                            reject_bad_purge("invalid_host_query",
                                             "invalid host query parameter\n");
                            return;
                        }
                        host_param = std::move(*decoded);
                    } else if (key == "uri") {
                        if (uri_param.has_value()) {
                            reject_bad_purge("duplicate_uri",
                                             "duplicate or conflicting uri parameter\n");
                            return;
                        }
                        auto decoded = percent_decode_param(raw_val);
                        if (!decoded || decoded->empty()) {
                            reject_bad_purge("invalid_uri_query", "invalid uri query parameter\n");
                            return;
                        }
                        uri_param = std::move(*decoded);
                    } else if (key == "scheme") {
                        if (scheme_param.has_value()) {
                            reject_bad_purge("duplicate_scheme",
                                             "duplicate or conflicting scheme parameter\n");
                            return;
                        }
                        auto decoded = percent_decode_param(raw_val);
                        auto norm_scheme = decoded ? normalize_purge_scheme(*decoded) : std::nullopt;
                        if (!norm_scheme) {
                            reject_bad_purge("invalid_scheme_query",
                                             "invalid scheme query parameter: expected http or https\n");
                            return;
                        }
                        scheme_param = std::move(*norm_scheme);
                    } else if (key == "tag") {
                        if (saw_header_tag) {
                            reject_bad_purge("conflicting_tag",
                                             "conflicting Surrogate-Key header and tag query parameter\n");
                            return;
                        }
                        auto decoded = percent_decode_param(raw_val);
                        if (!decoded || decoded->empty()) {
                            reject_bad_purge("invalid_tag_query", "invalid tag query parameter\n");
                            return;
                        }
                        if (!append_unique_whitespace_tokens(*decoded, tag_params, seen_tags)) {
                            reject_bad_purge("too_many_tags", "too many purge tags (max 128)\n");
                            return;
                        }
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
    const bool has_scheme = scheme_param.has_value();
    const bool has_tags = !tag_params.empty();

    // Reject partial URI specification (host without uri, uri without host, or scheme without URI).
    if (has_host != has_uri) {
        reject_bad_purge("partial_uri", "both host and uri are required for URI purge\n");
        return;
    }
    if (has_scheme && !has_host) {
        reject_bad_purge("scheme_without_uri", "scheme parameter requires host and uri\n");
        return;
    }

    if (!has_host && !has_tags) {
        reject_bad_purge(
            "missing_target",
            "missing purge target: provide X-Purge-Host+X-Purge-URI, Surrogate-Key, "
            "or query params (?host=&uri= / ?tag=)\n");
        return;
    }

    if (has_host && has_uri) {
        if (!is_valid_origin_form_uri(*uri_param)) {
            reject_bad_purge(
                "invalid_uri",
                "invalid purge URI: must be origin-form starting with '/' without whitespace\n");
            return;
        }
        std::string norm_host_check;
        const std::string_view validation_scheme =
            has_scheme ? std::string_view{*scheme_param} : std::string_view{"http"};
        if (!http::HttpParser::validate_and_normalize_host(
                *host_param, validation_scheme, norm_host_check)) {
            reject_bad_purge("invalid_host", "invalid purge host\n");
            return;
        }
    }

    if (hooks_.record_purge_request) {
        hooks_.record_purge_request();
    }

    uint64_t total_purged = 0;
    if (has_host && has_uri && hooks_.purge_uri) {
        const std::string_view scheme_arg =
            has_scheme ? std::string_view{*scheme_param} : std::string_view{};
        total_purged += hooks_.purge_uri(*host_param, *uri_param, scheme_arg);
    }
    if (has_tags && hooks_.purge_tag) {
        for (const auto& tag : tag_params) {
            total_purged += hooks_.purge_tag(tag);
        }
    }

    log_info("admin_audit", "action=purge result=ok peer={} host={} uri={} tags={} purged={}",
             peer,
             has_host ? format_logfmt_value(*host_param) : std::string("-"),
             has_uri ? format_safe_log_uri(*uri_param) : std::string("-"),
             tag_params.size(),
             total_purged);

    send_response(conn, 200, "application/json",
                  std::format("{{\"purged\":{}}}\n", total_purged));
}

} // namespace httpccache::admin
