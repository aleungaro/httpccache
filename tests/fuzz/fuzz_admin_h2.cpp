#include "fuzz_targets.hpp"

#include "admin/admin_server.hpp"
#include "cache/key.hpp"
#include "http/cache_control.hpp"
#include "http/parser.hpp"
#include "util/string_util.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

#ifdef HTTPCCACHE_ENABLE_H2
#include "cache/entry.hpp"
#include "cache/manager.hpp"
#include "config/config.hpp"
#include "net/reactor.hpp"
#include "net/transport.hpp"
#include "proxy/h2_session.hpp"
#include "proxy/runtime_snapshot.hpp"
#include "proxy/worker.hpp"
#include "util/clock.hpp"
#include "util/logger.hpp"
#include "util/stats.hpp"
#include "util/unique_fd.hpp"

#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <limits>
#include <memory>
#include <mutex>
#include <nghttp2/nghttp2.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>
#endif

namespace httpccache::fuzz {

namespace {

constexpr size_t kAdminMaxHeaderBytes = admin::AdminServer::kMaxHeaderBytes;
constexpr size_t kAdminMaxPurgeTags = admin::AdminServer::kMaxPurgeTagsPerRequest;

[[nodiscard]] bool has_ctl_or_nul(std::string_view sv) noexcept {
    for (char c : sv) {
        const auto uc = static_cast<unsigned char>(c);
        if (uc < 0x20u || uc == 0x7Fu) {
            return true;
        }
    }
    return false;
}

[[nodiscard]] bool validate_batch_invariants(const admin::BatchPurgeRequest& batch) noexcept {
    if (batch.raw_ops > admin::AdminServer::kMaxPurgeBatchOps) return false;
    if (batch.prefixes.size() > admin::AdminServer::kMaxPurgeBatchPrefixes) return false;
    if (batch.scheme.has_value() && *batch.scheme != "http" && *batch.scheme != "https") {
        return false;
    }
    if (batch.host.has_value() && (batch.host->empty() || has_ctl_or_nul(*batch.host))) {
        return false;
    }
    for (const auto& u : batch.urls) {
        if (!admin::is_valid_admin_origin_uri(u)) return false;
    }
    for (const auto& p : batch.prefixes) {
        if (!admin::is_valid_admin_origin_uri(p)) return false;
    }
    for (const auto& t : batch.tags) {
        if (!admin::is_valid_admin_purge_tag(t)) return false;
    }
    return true;
}

[[nodiscard]] bool split_purge_tags(std::string_view raw,
                                    std::vector<std::string>& out,
                                    std::unordered_set<std::string>& seen) {
    size_t i = 0;
    while (i < raw.size()) {
        while (i < raw.size() && is_ows(raw[i])) ++i;
        const size_t start = i;
        while (i < raw.size() && !is_ows(raw[i])) ++i;
        if (i > start) {
            const std::string_view tok = raw.substr(start, i - start);
            if (!admin::is_valid_admin_purge_tag(tok)) return false;
            std::string owned(tok);
            if (!seen.contains(owned)) {
                if (out.size() >= kAdminMaxPurgeTags) return false;
                seen.insert(owned);
                out.push_back(std::move(owned));
            }
        }
    }
    return true;
}

} // namespace

bool fuzz_admin_request_one(std::span<const uint8_t> data) {
    if (data.empty()) return true;

    // 1. Directly fuzz the production AdminServer RFC 8259 JSON batch purge parser,
    //    Content-Type classifier, PerIpRateLimiter, and constant-time bearer auth verifier.
    {
        const std::string_view raw_sv(reinterpret_cast<const char*>(data.data()), data.size());
        admin::BatchPurgeRequest batch;
        const auto json_res = admin::parse_batch_purge_json(raw_sv, batch);
        if (json_res.ok && !validate_batch_invariants(batch)) {
            return false;
        }
        (void)admin::classify_json_content_type(raw_sv.substr(0, std::min<size_t>(raw_sv.size(), 256)));
        const std::array<std::string_view, 1> single_auth{
            raw_sv.substr(0, std::min<size_t>(raw_sv.size(), 128))};
        (void)admin::verify_bearer_auth_headers(single_auth, "fuzz-secret-token-302");

        // Exercise PerIpRateLimiter bounded LRU eviction, IPv4/IPv6/mapped normalization, and refill.
        admin::PerIpRateLimiter rl(/*max_ips=*/4);
        auto t = std::chrono::steady_clock::time_point{std::chrono::seconds(1000)};
        size_t off = 0;
        for (size_t step = 0; step < 12 && off < data.size(); ++step) {
            const uint8_t ctrl = data[off++];
            const size_t ip_len = std::min<size_t>(ctrl & 0x3Fu, data.size() - off);
            const std::string_view ip_sv(reinterpret_cast<const char*>(data.data() + off), ip_len);
            off += ip_len;
            const uint32_t rate = (ctrl & 0x40u) ? 0u : static_cast<uint32_t>((ctrl & 0x07u) + 1u);
            if ((ctrl & 0x80u) != 0u) {
                t += std::chrono::milliseconds(250);
            }
            (void)rl.try_consume(ip_sv, rate, t);
            if (rl.size() > rl.capacity()) {
                return false;
            }
        }
    }

    http::ParserLimits limits{};
    limits.max_request_line_bytes = 4 * 1024;
    limits.max_header_bytes = kAdminMaxHeaderBytes;
    limits.max_single_header_bytes = kAdminMaxHeaderBytes;
    limits.max_headers_count = 64;
    limits.max_chunk_ext_bytes = 256;
    limits.max_trailer_bytes = 1024;
    limits.reject_dot_segments = true;

    const auto bytes = std::as_bytes(data);
    http::HttpParser p1(http::HttpParser::Mode::Request, limits);
    http::HttpParser p2(http::HttpParser::Mode::Request, limits);
    const auto r1 = p1.consume_head(bytes);
    const auto r2 = p2.consume_head_zero_copy(bytes);
    if (r1.status != r2.status || r1.error != r2.error) {
        return false;
    }
    if (r1.status != http::HttpParser::StepStatus::HeadComplete) {
        return true;
    }

    // 2. If the HTTP request carries a body (fixed or chunked), parse it and feed the
    //    production JSON batch purge parser.
    const auto& head = p1.head();
    if (head.framing == http::BodyFraming::ContentLength ||
        head.framing == http::BodyFraming::Chunked) {
        std::string body_buf;
        auto body_span = bytes.subspan(r1.consumed);
        (void)p1.consume_body(body_span, [&](std::span<const std::byte> chunk) -> bool {
            if (body_buf.size() + chunk.size() > admin::AdminServer::kMaxBodyBytes) {
                return false;
            }
            body_buf.append(reinterpret_cast<const char*>(chunk.data()), chunk.size());
            return true;
        });
        if (!body_buf.empty()) {
            admin::BatchPurgeRequest batch;
            const auto json_res = admin::parse_batch_purge_json(body_buf, batch);
            if (json_res.ok && !validate_batch_invariants(batch)) {
                return false;
            }
        }
    }

    const std::string_view base = p1.head_buf();
    const std::string_view target = head.raw_target.view(base);

    // Split path and query string as AdminServer::dispatch_request / handle_purge do
    const size_t qpos = target.find('?');
    const std::string_view path = (qpos == std::string_view::npos) ? target : target.substr(0, qpos);
    const std::string_view query =
        (qpos == std::string_view::npos) ? std::string_view{} : target.substr(qpos + 1);
    (void)path;

    std::string purge_host;
    std::string purge_uri;
    std::string purge_prefix;
    std::string purge_scheme = "http";

    // Parse query parameters using production AdminServer validators
    size_t pos = 0;
    while (pos < query.size()) {
        const size_t amp = query.find('&', pos);
        const std::string_view kv =
            (amp == std::string_view::npos) ? query.substr(pos) : query.substr(pos, amp - pos);
        const size_t eq = kv.find('=');
        if (eq != std::string_view::npos) {
            const std::string_view k = kv.substr(0, eq);
            const std::string_view v = kv.substr(eq + 1);
            if (auto dec = admin::percent_decode_admin_param(v)) {
                if (has_ctl_or_nul(*dec)) return false; // Oracle: decoder must reject CTL/NUL
                if (k == "host") purge_host = *dec;
                else if (k == "uri" || k == "url") purge_uri = *dec;
                else if (k == "prefix") purge_prefix = *dec;
                else if (k == "scheme") {
                    if (auto norm = admin::normalize_admin_purge_scheme(*dec)) {
                        purge_scheme = *norm;
                    }
                } else if (k == "mode") {
                    (void)admin::parse_admin_purge_mode(*dec);
                }
            }
        }
        if (amp == std::string_view::npos) break;
        pos = amp + 1;
    }

    // Parse Admin purge headers & Bearer auth header using production validators
    std::vector<std::string> tags;
    std::unordered_set<std::string> seen_tags;
    for (const auto& h : head.headers) {
        const std::string_view name = h.name.view(base);
        const std::string_view val = h.value.view(base);
        if (ascii_iequals(name, "X-Purge-Host")) {
            purge_host.assign(trim_ows(val));
        } else if (ascii_iequals(name, "X-Purge-URI") || ascii_iequals(name, "X-Purge-URL")) {
            purge_uri.assign(trim_ows(val));
        } else if (ascii_iequals(name, "X-Purge-Prefix")) {
            purge_prefix.assign(trim_ows(val));
        } else if (ascii_iequals(name, "X-Purge-Scheme")) {
            if (auto norm = admin::normalize_admin_purge_scheme(trim_ows(val))) {
                purge_scheme = *norm;
            }
        } else if (ascii_iequals(name, "X-Purge-Mode")) {
            (void)admin::parse_admin_purge_mode(trim_ows(val));
        } else if (ascii_iequals(name, "Surrogate-Key") || ascii_iequals(name, "X-Purge-Tag")) {
            (void)split_purge_tags(val, tags, seen_tags);
            if (tags.size() > kAdminMaxPurgeTags) return false;
        } else if (ascii_iequals(name, "Content-Type")) {
            (void)admin::classify_json_content_type(val);
        } else if (ascii_iequals(name, "Authorization")) {
            const std::string_view trimmed = trim_ows(val);
            if (trimmed.size() >= 7 && ascii_iequals(trimmed.substr(0, 7), "Bearer ")) {
                const std::string_view tok = trim_ows(trimmed.substr(7));
                (void)tok;
            }
        }
    }

    // Exercise production constant-time bearer auth verifier on parsed Authorization header list.
    {
        const auto auth_headers = head.all_headers(base, "Authorization");
        const bool ok_fixed =
            admin::verify_bearer_auth_headers(auth_headers, "fuzz-secret-token-302");
        if (ok_fixed && auth_headers.size() != 1) {
            return false;
        }
        if (auth_headers.size() == 1) {
            const std::string_view trimmed = trim_ows(auth_headers[0]);
            if (trimmed.size() > 7 && ascii_istarts_with(trimmed, "Bearer ")) {
                const std::string_view exact_tok = trimmed.substr(7);
                if (!admin::verify_bearer_auth_headers(auth_headers, exact_tok)) {
                    return false;
                }
            }
        }
    }

    // Normalize purge host & build GET/HEAD PrimaryKeys when purge target is syntactically valid
    const std::string_view norm_scheme = ascii_iequals(purge_scheme, "https") ? "https" : "http";
    std::string norm_host;
    if (!purge_host.empty() && !has_ctl_or_nul(purge_host) &&
        http::HttpParser::validate_and_normalize_host(purge_host, norm_scheme, norm_host) &&
        admin::is_valid_admin_origin_uri(purge_uri)) {
        cache::PrimaryKey pk_get;
        cache::PrimaryKey pk_head;
        cache::build_primary_key_into(pk_get, http::Method::Get, norm_scheme, norm_host, purge_uri);
        cache::build_primary_key_into(pk_head, http::Method::Head, norm_scheme, norm_host, purge_uri);
        if (pk_get.raw.empty() || pk_head.raw.empty() || pk_get.raw == pk_head.raw) {
            return false;
        }
    }
    if (!purge_prefix.empty()) {
        (void)admin::is_valid_admin_origin_uri(purge_prefix);
    }

    return true;
}

#ifdef HTTPCCACHE_ENABLE_H2
namespace {

constexpr size_t kMaxFuzzWireBytes = 64u * 1024u;
constexpr size_t kMaxMockTxCaptureBytes = 32u * 1024u;

struct MockH2State {
    std::vector<uint8_t> rx;
    size_t rx_off{0};
    size_t max_read_chunk{16384};
    size_t max_write_chunk{0}; // 0 = unlimited
    bool inject_tls_cross_interest{false};
    bool hold_eof{false};
    bool closed{false};
    uint32_t read_calls{0};
    uint32_t write_calls{0};
    size_t tx_bytes{0};
    std::vector<uint8_t> tx_capture;
};

// Zero-socket in-memory net::Transport feeding fuzzed byte slices directly into
// production proxy::Http2ClientSession and capturing outbound H2 frames into a
// bounded discard buffer. Backed by a single eventfd(1) for instant epoll readiness.
class MockH2ClientTransport final : public net::Transport {
public:
    explicit MockH2ClientTransport(std::shared_ptr<MockH2State> state) noexcept
        : state_(std::move(state)),
          efd_(::eventfd(1, EFD_NONBLOCK | EFD_CLOEXEC)) {}

    ~MockH2ClientTransport() override { close(); }

    [[nodiscard]] int fd() const noexcept override { return efd_.get(); }
    [[nodiscard]] bool handshake_done() const noexcept override { return true; }
    [[nodiscard]] std::string_view alpn_protocol() const noexcept override { return "h2"; }
    [[nodiscard]] bool is_tls() const noexcept override { return true; }
    [[nodiscard]] bool is_idle_clean() const noexcept override { return false; }

    [[nodiscard]] bool has_pending_read_bytes() const noexcept override {
        return false;
    }

    [[nodiscard]] net::IoResult read(std::span<std::byte> dst) noexcept override {
        if (!state_ || state_->closed) {
            return net::IoResult::eof();
        }
        ++state_->read_calls;
        // Optionally exercise TLS SSL_read -> WantWrite cross-interest path.
        if (state_->inject_tls_cross_interest && (state_->read_calls % 5u) == 3u &&
            state_->rx_off < state_->rx.size()) {
            return net::IoResult::want_write();
        }
        if (state_->rx_off < state_->rx.size()) {
            const size_t avail = state_->rx.size() - state_->rx_off;
            const size_t step = std::min({avail, dst.size(), state_->max_read_chunk});
            if (step > 0) {
                std::memcpy(dst.data(), state_->rx.data() + state_->rx_off, step);
                state_->rx_off += step;
            }
            return net::IoResult::ok(step);
        }
        if (state_->hold_eof) {
            return net::IoResult::would_block();
        }
        return net::IoResult::eof();
    }

    [[nodiscard]] net::IoResult writev(std::span<const struct iovec> iovs) noexcept override {
        if (!state_ || state_->closed) {
            return net::IoResult::error(EPIPE);
        }
        ++state_->write_calls;
        // Never fail the very first write (initial server SETTINGS preface in start()).
        if (state_->inject_tls_cross_interest && state_->write_calls > 1u &&
            (state_->write_calls % 4u) == 2u) {
            return net::IoResult::want_read();
        }

        size_t budget = (state_->max_write_chunk > 0 && state_->write_calls > 1u)
                            ? state_->max_write_chunk
                            : std::numeric_limits<size_t>::max();
        size_t total = 0;
        for (const auto& iov : iovs) {
            if (iov.iov_len == 0 || budget == 0) {
                continue;
            }
            const size_t take = std::min(iov.iov_len, budget);
            if (state_->tx_capture.size() < kMaxMockTxCaptureBytes) {
                const size_t cap_rem = kMaxMockTxCaptureBytes - state_->tx_capture.size();
                const size_t copy_n = std::min(take, cap_rem);
                const auto* src = static_cast<const uint8_t*>(iov.iov_base);
                try {
                    state_->tx_capture.insert(state_->tx_capture.end(), src, src + copy_n);
                } catch (...) {
                    return net::IoResult::error(ENOMEM);
                }
            }
            total += take;
            budget -= take;
        }
        state_->tx_bytes += total;
        return net::IoResult::ok(total);
    }

    void shutdown_write() noexcept override {}

    void close() noexcept override {
        if (state_) {
            state_->closed = true;
        }
        efd_.reset();
    }

private:
    std::shared_ptr<MockH2State> state_;
    UniqueFd efd_;
};

// Zero-socket in-memory upstream net::Transport pre-seeded into Worker::pool() so POST/PUT/miss
// streams exercise H2StreamTransport::read(), manual nghttp2_session_consume() flow control,
// Expect: 100-continue -> submit_interim_100(), and upstream-to-H2 response bridging without
// opening a single real TCP socket.
class MockUpstreamTransport final : public net::Transport {
public:
    MockUpstreamTransport() noexcept
        : efd_(::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC)) {
        http::ParserLimits lim{};
        lim.max_header_bytes = 32 * 1024;
        lim.max_headers_count = 128;
        lim.max_request_line_bytes = 8 * 1024;
        req_parser_.set_limits(lim);
    }

    ~MockUpstreamTransport() override { close(); }

    [[nodiscard]] int fd() const noexcept override { return efd_.get(); }
    [[nodiscard]] bool handshake_done() const noexcept override { return true; }
    [[nodiscard]] std::string_view alpn_protocol() const noexcept override { return "http/1.1"; }
    [[nodiscard]] bool is_tls() const noexcept override { return false; }
    [[nodiscard]] bool is_idle_clean() const noexcept override {
        return !closed_ && efd_.valid() && !used_;
    }
    [[nodiscard]] bool has_pending_read_bytes() const noexcept override {
        return !closed_ && resp_off_ < resp_buf_.size();
    }

    [[nodiscard]] net::IoResult read(std::span<std::byte> dst) noexcept override {
        if (closed_) {
            return net::IoResult::eof();
        }
        used_ = true;
        if (resp_off_ < resp_buf_.size()) {
            const size_t avail = resp_buf_.size() - resp_off_;
            const size_t take = std::min(avail, dst.size());
            std::memcpy(dst.data(), resp_buf_.data() + resp_off_, take);
            resp_off_ += take;
            return net::IoResult::ok(take);
        }
        if (final_resp_queued_) {
            return net::IoResult::eof();
        }
        drain_efd();
        return net::IoResult::would_block();
    }

    [[nodiscard]] net::IoResult writev(std::span<const struct iovec> iovs) noexcept override {
        if (closed_) {
            return net::IoResult::error(EPIPE);
        }
        used_ = true;
        size_t total = 0;
        try {
            for (const auto& iov : iovs) {
                if (iov.iov_len == 0) {
                    continue;
                }
                total += iov.iov_len;
                if (final_resp_queued_) {
                    continue;
                }
                std::span<const std::byte> cur{
                    static_cast<const std::byte*>(iov.iov_base), iov.iov_len};
                while (!cur.empty() && !final_resp_queued_) {
                    if (!head_done_) {
                        const auto hr = req_parser_.consume_head(cur);
                        cur = cur.subspan(hr.consumed);
                        if (hr.status == http::HttpParser::StepStatus::Error) {
                            queue_final_response(
                                "HTTP/1.1 400 Bad Request\r\nContent-Length: 3\r\n"
                                "Connection: close\r\n\r\nbad");
                            break;
                        }
                        if (hr.status == http::HttpParser::StepStatus::HeadComplete) {
                            head_done_ = true;
                            if (req_parser_.head().expect_100_continue && !sent_100_) {
                                sent_100_ = true;
                                resp_buf_.append("HTTP/1.1 100 Continue\r\n\r\n");
                                signal_efd();
                            }
                            if (req_parser_.state() == http::HttpParser::State::Complete) {
                                queue_final_response(
                                    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
                                    "Connection: close\r\n\r\nok");
                                break;
                            }
                        } else {
                            break;
                        }
                    } else {
                        const auto br = req_parser_.consume_body(
                            cur, [](std::span<const std::byte>) -> bool { return true; });
                        cur = cur.subspan(br.consumed);
                        if (br.status == http::HttpParser::StepStatus::Error) {
                            queue_final_response(
                                "HTTP/1.1 400 Bad Request\r\nContent-Length: 3\r\n"
                                "Connection: close\r\n\r\nbad");
                            break;
                        }
                        if (br.status == http::HttpParser::StepStatus::BodyComplete) {
                            queue_final_response(
                                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
                                "Connection: close\r\n\r\nok");
                            break;
                        }
                        if (br.consumed == 0) {
                            break;
                        }
                    }
                }
            }
        } catch (...) {
            return net::IoResult::error(ENOMEM);
        }
        return net::IoResult::ok(total);
    }

    void shutdown_write() noexcept override {}

    void close() noexcept override {
        closed_ = true;
        efd_.reset();
    }

private:
    void signal_efd() noexcept {
        if (efd_.valid()) {
            const uint64_t one = 1;
            while (::write(efd_.get(), &one, sizeof(one)) < 0 && errno == EINTR) {}
        }
    }

    void drain_efd() noexcept {
        if (efd_.valid()) {
            uint64_t v = 0;
            while (::read(efd_.get(), &v, sizeof(v)) < 0 && errno == EINTR) {}
        }
    }

    void queue_final_response(std::string_view resp) {
        if (!final_resp_queued_) {
            final_resp_queued_ = true;
            resp_buf_.append(resp);
            signal_efd();
        }
    }

    UniqueFd efd_;
    http::HttpParser req_parser_{http::HttpParser::Mode::Request};
    std::string resp_buf_;
    size_t resp_off_{0};
    bool head_done_{false};
    bool sent_100_{false};
    bool final_resp_queued_{false};
    bool used_{false};
    bool closed_{false};
};

std::shared_ptr<const cache::StoredResponse> make_cached_h2_response(uint16_t status,
                                                                     std::string_view reason,
                                                                     std::string_view body,
                                                                     MonotonicNs mono_ns,
                                                                     int64_t wall_s) {
    auto r = std::make_shared<cache::StoredResponse>();
    constexpr int64_t kLongTtlSec = 31'536'000; // 1 year
    r->status_code = status;
    r->reason_phrase = std::string(reason);
    r->etag = "\"h2-fuzz-v1\"";
    r->freshness_lifetime_s = kLongTtlSec;
    r->corrected_initial_age_s = 0;
    r->response_mono_ns = mono_ns;
    r->stored_at_wall_s = wall_s;
    r->expires_at_wall_s = r->stored_at_wall_s + kLongTtlSec;
    r->wire_content_length = body.size();
    r->update_fresh_until();

    std::string hdrs;
    if (status == 204u) {
        hdrs = "Cache-Control: public, max-age=31536000\r\n\r\n";
    } else {
        hdrs = "Content-Type: text/plain\r\nContent-Length: " + std::to_string(body.size()) +
               "\r\nCache-Control: public, max-age=31536000\r\n\r\n";
    }
    const auto body_bytes = std::as_bytes(std::span<const char>{body.data(), body.size()});
    r->pack_storage(hdrs, body_bytes);
    return r;
}

struct H2FuzzRuntime {
    std::shared_ptr<const config::Config> cfg;
    std::shared_ptr<const proxy::RuntimeSnapshot> snapshot;
    cache::CacheManager cache_mgr;
    std::mutex seed_mu;
    std::string large_body;

    H2FuzzRuntime()
        : cfg(build_cfg()),
          snapshot(build_snap(cfg)),
          cache_mgr(cfg->cache, SystemClock::instance()),
          large_body(160u * 1024u, 'H') {
        Logger::instance().set_level(LogLevel::Error);
        seed_cache_locked();
    }

    static std::shared_ptr<const config::Config> build_cfg() {
        auto c = std::make_shared<config::Config>();
        c->server.workers = 1;
        c->server.access_log = false;
        c->server.log_level = LogLevel::Error;
        c->server.max_total_h2_streams = 128;
        c->server.tls.enabled = false;
        c->server.tls.http2 = true;
        c->server.tls.max_concurrent_streams = 32;
        if (auto cidr = config::parse_cidr("10.0.0.0/8")) {
            c->server.trusted_proxies.push_back(*cidr);
        }

        c->limits.max_connections_per_worker = 256;
        c->limits.max_header_bytes = 8 * 1024;
        c->limits.max_headers_count = 32;
        c->limits.max_request_body_bytes = 32 * 1024;
        c->limits.client_header_timeout = std::chrono::milliseconds(1000);
        c->limits.client_body_timeout = std::chrono::milliseconds(1000);
        c->limits.client_write_timeout = std::chrono::milliseconds(1000);
        c->limits.client_idle_timeout = std::chrono::milliseconds(1000);

        c->cache.enabled = true;
        c->cache.max_object_bytes = 256 * 1024;
        c->cache.l0.enabled = true;
        c->cache.l0.max_bytes_per_worker = 64 * 1024;
        c->cache.l0.max_object_bytes = 16 * 1024;
        c->cache.l0.max_entries_per_worker = 16;
        c->cache.l1.max_bytes = 1024 * 1024;
        c->cache.l1.shards = 4;
        c->cache.l2.enabled = false;

        config::UpstreamConfig u{};
        u.name = "origin";
        u.servers.push_back(config::EndpointAddr{.host = "127.0.0.1", .port = 1});
        u.connect_timeout = std::chrono::milliseconds(500);
        u.header_timeout = std::chrono::milliseconds(500);
        u.body_timeout = std::chrono::milliseconds(500);
        u.pool_max_idle_per_worker = 8;
        c->upstreams.push_back(std::move(u));

        config::RouteConfig r1{};
        r1.host = "localhost";
        r1.prefix = "/";
        r1.upstream = "origin";
        r1.cache_enabled = true;
        c->routes.push_back(std::move(r1));

        config::RouteConfig r2{};
        r2.host = "example.com";
        r2.prefix = "/";
        r2.upstream = "origin";
        r2.cache_enabled = true;
        c->routes.push_back(std::move(r2));

        return c;
    }

    static std::shared_ptr<const proxy::RuntimeSnapshot> build_snap(
        const std::shared_ptr<const config::Config>& c) {
        auto res = proxy::build_runtime_snapshot(c, nullptr, {"h2", "http/1.1"});
        if (!res) {
            return nullptr;
        }
        // Set AF_UNSPEC on the fallback resolved address so any unpooled cache miss fails
        // synchronously with EAFNOSUPPORT (zero real network sockets ever created).
        auto mut = std::make_shared<proxy::RuntimeSnapshot>(*(*res));
        if (!mut->clusters.empty() && !mut->clusters[0].backends.empty()) {
            mut->clusters[0].backends[0].resolved.addr.ss_family = AF_UNSPEC;
        }
        return mut;
    }

    void seed_cache_locked() {
        const MonotonicNs mono = std::chrono::duration_cast<std::chrono::nanoseconds>(
                                     std::chrono::steady_clock::now().time_since_epoch())
                                     .count();
        const int64_t wall = std::chrono::duration_cast<std::chrono::seconds>(
                                 std::chrono::system_clock::now().time_since_epoch())
                                 .count();

        auto put = [&](std::string_view host, std::string_view uri, uint16_t status,
                       std::string_view reason, std::string_view body) {
            cache::PrimaryKey pk;
            cache::build_primary_key_into(pk, http::Method::Get, "https", host, uri);
            auto resp = make_cached_h2_response(status, reason, body, mono, wall);
            (void)cache_mgr.store(pk, std::move(resp), std::nullopt, nullptr, mono, wall);
        };

        put("localhost", "/", 200u, "OK", "hello-h2\n");
        put("localhost", "/large", 200u, "OK", large_body);
        put("localhost", "/empty", 204u, "No Content", "");
        put("example.com", "/", 200u, "OK", "ok\n");
    }

    void ensure_seeded() {
        if (cache_mgr.l1().total_entries() < 4u) {
            std::scoped_lock lk(seed_mu);
            if (cache_mgr.l1().total_entries() < 4u) {
                seed_cache_locked();
            }
        }
    }
};

// Lifetime-tracking ClientSession wrapper so the fuzz harness holds only a std::weak_ptr
// (eliminating any raw sess_raw heap-UAF if Worker's 250ms sweep timer reaps pending closes
// and destroys the Http2ClientSession before reactor().run() returns).
class FuzzH2SessionAdapter final : public proxy::ClientSession {
public:
    explicit FuzzH2SessionAdapter(std::shared_ptr<proxy::Http2ClientSession> inner) noexcept
        : inner_(std::move(inner)) {}
    ~FuzzH2SessionAdapter() override = default;

    [[nodiscard]] VoidResult start() override { return inner_->start(); }
    [[nodiscard]] bool is_idle() const noexcept override { return inner_->is_idle(); }
    void mark_force_close() noexcept override { inner_->mark_force_close(); }
    void force_abort_now() noexcept override { inner_->force_abort_now(); }
    void on_coalesce_done(cache::CoalesceNotification notif) noexcept override {
        inner_->on_coalesce_done(std::move(notif));
    }
    void on_disk_read_done(uint64_t flight_id, cache::L2ReadResult result) noexcept override {
        inner_->on_disk_read_done(flight_id, std::move(result));
    }
    void on_pipelined_resume() noexcept override { inner_->on_pipelined_resume(); }
    void on_timeout() noexcept override { inner_->on_timeout(); }
    [[nodiscard]] MonotonicNs deadline_ns() const noexcept override {
        return inner_->deadline_ns();
    }

private:
    std::shared_ptr<proxy::Http2ClientSession> inner_;
};

H2FuzzRuntime& get_h2_fuzz_runtime() {
    static H2FuzzRuntime rt;
    return rt;
}

bool run_h2_session_once(std::span<const uint8_t> wire,
                         size_t read_chunk_size,
                         size_t write_chunk_size,
                         bool trigger_drain,
                         bool trigger_timeout,
                         bool inject_tls_cross_interest,
                         std::string peer_ip,
                         uint32_t max_ticks) {
    auto& rt = get_h2_fuzz_runtime();
    if (!rt.snapshot) {
        return false;
    }
    rt.ensure_seeded();

    // Stepper eventfd(1) keeps epoll_wait non-blocking (~1us/tick) even if the H2 session
    // pauses EPOLLIN/EPOLLOUT while awaiting a deferred stream or timeout.
    UniqueFd stepper_efd(::eventfd(1, EFD_NONBLOCK | EFD_CLOEXEC));
    if (!stepper_efd.valid()) {
        return false;
    }

    WorkerStats stats{};
    proxy::Worker worker(0, rt.cache_mgr, stats, rt.snapshot);
    if (!worker.init_reactor_inline()) {
        return false;
    }

    // Pre-seed 4 in-memory MockUpstreamTransports into Worker::pool() for POST/PUT/miss streams.
    if (!rt.snapshot->clusters.empty() && !rt.snapshot->clusters[0].backends.empty()) {
        const auto& backend = rt.snapshot->clusters[0].backends[0];
        for (int i = 0; i < 4; ++i) {
            auto up = std::make_unique<MockUpstreamTransport>();
            if (up->fd() >= 0) {
                worker.pool().release_transport_by_id(
                    backend.backend_id,
                    backend.endpoint_key,
                    std::move(up),
                    net::FdToken{},
                    /*max_idle=*/8u,
                    std::chrono::milliseconds(60'000));
            }
        }
    }

    auto state = std::make_shared<MockH2State>();
    state->rx.assign(wire.begin(), wire.end());
    state->max_read_chunk = std::max<size_t>(1u, read_chunk_size);
    state->max_write_chunk = write_chunk_size;
    state->inject_tls_cross_interest = inject_tls_cross_interest;
    state->hold_eof = trigger_drain || trigger_timeout;

    auto transport = std::make_unique<MockH2ClientTransport>(state);
    if (transport->fd() < 0) {
        return false;
    }

    const uint64_t cid = worker.next_conn_id();
    auto sess = std::make_shared<proxy::Http2ClientSession>(
        worker, cid, std::move(transport), std::move(peer_ip));
    std::weak_ptr<proxy::Http2ClientSession> sess_weak = sess;

    if (!worker.adopt_client_session(cid, std::make_unique<FuzzH2SessionAdapter>(std::move(sess)))) {
        return false;
    }

    uint32_t ticks = 0;
    uint32_t idle_ticks = 0;
    size_t last_rx_off = 0;
    size_t last_tx_bytes = state->tx_bytes;
    bool drain_triggered = false;
    bool timeout_triggered = false;

    auto stepper_tok = worker.reactor().add_fd(
        stepper_efd.get(), EPOLLIN,
        [&](uint32_t) {
            ++ticks;
            const bool progressed =
                (state->rx_off != last_rx_off) || (state->tx_bytes != last_tx_bytes);
            last_rx_off = state->rx_off;
            last_tx_bytes = state->tx_bytes;
            idle_ticks = progressed ? 0u : (idle_ticks + 1u);

            auto live = sess_weak.lock();
            if (state->closed || !live) {
                worker.reactor().stop();
                return;
            }
            if (trigger_drain && !drain_triggered &&
                (state->rx_off >= (state->rx.size() / 2u) || idle_ticks >= 1u)) {
                drain_triggered = true;
                live->mark_force_close();
                return;
            }
            if (state->rx_off >= state->rx.size() && state->hold_eof && idle_ticks >= 1u) {
                if (trigger_timeout && !timeout_triggered) {
                    timeout_triggered = true;
                    live->on_timeout();
                }
                state->hold_eof = false;
                return;
            }
            if (idle_ticks >= 4u || ticks >= max_ticks) {
                worker.reactor().stop();
            }
        });
    if (!stepper_tok) {
        if (auto live = sess_weak.lock()) {
            live->force_abort_now();
        }
        return false;
    }

    worker.reactor().run();
    worker.reactor().remove_fd(*stepper_tok);

    // Deterministic clean teardown before Worker destroys virtual_conns_ and conns_.
    if (auto live = sess_weak.lock()) {
        live->force_abort_now();
    }

    // Production invariants:
    // 1. Every admitted H2 stream MUST release its worker-wide active_h2_streams slot.
    if (stats.active_h2_streams.load(std::memory_order_relaxed) != 0) {
        return false;
    }
    // 2. Transport MUST be closed cleanly on teardown.
    if (!state->closed) {
        return false;
    }
    // 3. Server MUST have emitted at least its initial SETTINGS preface.
    if (state->tx_bytes == 0) {
        return false;
    }
    return true;
}

} // namespace

bool fuzz_h2_frames_one(std::span<const uint8_t> data) {
    if (data.empty()) {
        return true;
    }

    static constexpr std::string_view kClientPreface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    const size_t capped_len = std::min(data.size(), kMaxFuzzWireBytes);
    const uint8_t flags = data[0];
    const bool prepend_preface = (flags & 0x01u) != 0u;
    const bool trigger_drain = (flags & 0x02u) != 0u;
    const bool inject_cross_io = (flags & 0x04u) != 0u;
    const bool trigger_timeout = (flags & 0x08u) != 0u;
    const bool trusted_peer = (flags & 0x10u) != 0u;

    std::vector<uint8_t> framed;
    if (prepend_preface) {
        framed.reserve(kClientPreface.size() + capped_len - 1u);
        framed.insert(framed.end(), kClientPreface.begin(), kClientPreface.end());
        framed.insert(framed.end(), data.begin() + 1, data.begin() + static_cast<ptrdiff_t>(capped_len));
    } else {
        framed.assign(data.begin(), data.begin() + static_cast<ptrdiff_t>(capped_len));
    }

    const std::string peer_ip = trusted_peer ? "10.0.0.1" : "198.51.100.42";

    // Pass 1: Coalesced full-buffer delivery into production Http2ClientSession
    // (exercises burst attacks: Rapid Reset, CONTINUATION flood, control-frame floods).
    if (!run_h2_session_once(framed,
                             std::max<size_t>(1u, framed.size()),
                             /*write_chunk_size=*/0u,
                             trigger_drain,
                             trigger_timeout,
                             /*inject_tls_cross_interest=*/false,
                             peer_ip,
                             /*max_ticks=*/48u)) {
        return false;
    }

    // Pass 2: Split-chunk interleaved delivery with optional partial writes & TLS cross-interest
    // (exercises frame-header boundary splits, out_buf_ buffering, and deferred stream dispatch).
    const size_t split_chunk = std::max<size_t>(13u, (framed.size() + 23u) / 24u);
    const size_t write_chunk = inject_cross_io ? 257u : 0u;
    if (!run_h2_session_once(framed,
                             split_chunk,
                             write_chunk,
                             trigger_drain,
                             trigger_timeout,
                             inject_cross_io,
                             peer_ip,
                             /*max_ticks=*/64u)) {
        return false;
    }

    return true;
}
#endif

} // namespace httpccache::fuzz

#if defined(HTTPCCACHE_LIBFUZZER_ADMIN)
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    const std::span<const uint8_t> input{data, size};
    if (!httpccache::fuzz::fuzz_admin_request_one(input)) {
        __builtin_trap();
    }
    return 0;
}
#elif defined(HTTPCCACHE_LIBFUZZER_H2)
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
#ifdef HTTPCCACHE_ENABLE_H2
    const std::span<const uint8_t> input{data, size};
    if (!httpccache::fuzz::fuzz_h2_frames_one(input)) {
        __builtin_trap();
    }
#else
    (void)data;
    (void)size;
#endif
    return 0;
}
#elif defined(HTTPCCACHE_LIBFUZZER)
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    const std::span<const uint8_t> input{data, size};
    if (!httpccache::fuzz::fuzz_admin_request_one(input)) {
        __builtin_trap();
    }
#ifdef HTTPCCACHE_ENABLE_H2
    if (!httpccache::fuzz::fuzz_h2_frames_one(input)) {
        __builtin_trap();
    }
#endif
    return 0;
}
#endif
