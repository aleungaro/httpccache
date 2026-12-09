#pragma once

#include "config/config.hpp"
#include "net/reactor.hpp"
#ifdef HTTPCCACHE_ENABLE_TLS
#include "net/tls_context.hpp"
#endif
#include "proxy/admin_hooks.hpp"
#include "util/error.hpp"
#include "util/unique_fd.hpp"

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <vector>

namespace httpccache::admin {

struct BatchPurgeRequest {
    std::optional<bool> soft{};
    std::optional<std::string> scheme{};
    std::optional<std::string> host{};
    std::vector<std::string> urls{};
    std::vector<std::string> prefixes{};
    std::vector<std::string> tags{};
    size_t raw_ops{0};
};

struct BatchPurgeParseResult {
    bool ok{false};
    std::string error_reason{};
    std::string error_message{};
};

// Production RFC 8259 JSON batch purge parser & validators (also exercised directly by fuzzers).
[[nodiscard]] BatchPurgeParseResult parse_batch_purge_json(std::string_view src,
                                                           BatchPurgeRequest& out);
[[nodiscard]] std::optional<std::string> percent_decode_admin_param(std::string_view raw);
[[nodiscard]] bool is_valid_admin_origin_uri(std::string_view uri) noexcept;
[[nodiscard]] bool is_valid_admin_purge_tag(std::string_view tag) noexcept;
[[nodiscard]] std::optional<std::string> normalize_admin_purge_scheme(std::string_view raw);
[[nodiscard]] std::optional<bool> parse_admin_purge_mode(std::string_view raw) noexcept;

// Dedicated lightweight single-thread HTTP/1.1 admin server
// (/healthz, /readyz, /metrics, POST /purge).
class AdminServer {
public:
    static constexpr size_t kMaxHeaderBytes = 8 * 1024;
    static constexpr size_t kMaxBodyBytes = 64 * 1024;
    static constexpr size_t kMaxConnections = 64;
    static constexpr size_t kMaxPurgeTagsPerRequest = 128;
    static constexpr size_t kMaxPurgeBatchOps = 256;
    static constexpr size_t kMaxPurgeBatchPrefixes = 16;
    static constexpr size_t kMaxPurgeUriBytes = 4096;
    static constexpr std::chrono::milliseconds kConnTimeout{5'000};

    AdminServer(config::AdminConfig cfg, proxy::AdminHooks hooks);
    ~AdminServer();

    AdminServer(const AdminServer&) = delete;
    AdminServer& operator=(const AdminServer&) = delete;

    [[nodiscard]] VoidResult start();
    void stop() noexcept;
    void update_auth_token(std::string_view token);
#ifdef HTTPCCACHE_ENABLE_TLS
    void update_tls_context(std::shared_ptr<const net::TlsServerContext> ctx);
    [[nodiscard]] int64_t tls_cert_not_after_epoch() const noexcept;
#endif
    [[nodiscard]] uint16_t bound_port() const noexcept {
        return bound_port_.load(std::memory_order_acquire);
    }

private:
    struct AdminConn;
    enum class AuthStatus : uint8_t {
        Ok = 0,
        Disabled,
        Unauthorized,
    };

    void run_loop();
    void shutdown_connections() noexcept;
    void reap_closed_conns() noexcept;
    void on_accept();
    void close_conn(AdminConn& conn) noexcept;
    void on_conn_event(AdminConn& conn, uint32_t events);
    void on_conn_handshake(AdminConn& conn);
    void on_conn_read(AdminConn& conn);
    void on_conn_write(AdminConn& conn);
    void flush_interim_write(AdminConn& conn);
    void send_response(AdminConn& conn,
                       uint16_t status,
                       std::string_view content_type,
                       std::string_view body,
                       bool head_only = false,
                       std::string_view extra_headers = {});
    void dispatch_request(AdminConn& conn);
    void handle_healthz(AdminConn& conn, bool head_only);
    void handle_readyz(AdminConn& conn, bool head_only);
    void handle_metrics(AdminConn& conn, bool head_only);
    void handle_purge(AdminConn& conn);

    [[nodiscard]] bool try_consume_rate_limit() noexcept;
    [[nodiscard]] bool try_consume_auth_fail_rate_limit() noexcept;
    [[nodiscard]] AuthStatus verify_bearer_auth(const AdminConn& conn) const;
    [[nodiscard]] std::string copy_auth_token() const;
    [[nodiscard]] std::string format_prometheus_metrics() const;

    config::AdminConfig cfg_;
    proxy::AdminHooks hooks_;

    mutable std::mutex auth_mu_;
    std::string auth_token_;

#ifdef HTTPCCACHE_ENABLE_TLS
    mutable std::mutex tls_mu_;
    std::shared_ptr<const net::TlsServerContext> tls_ctx_;
    std::atomic<int64_t> tls_cert_not_after_epoch_{0};
#endif

    // Single-threaded token-bucket rate limiters:
    // separated so unauthenticated auth-failure floods cannot starve authenticated POST /purge.
    bool rate_limiter_initialized_{false};
    double rate_limiter_tokens_{0.0};
    std::chrono::steady_clock::time_point rate_limiter_last_refill_{};
    bool auth_fail_limiter_initialized_{false};
    double auth_fail_tokens_{0.0};
    std::chrono::steady_clock::time_point auth_fail_last_refill_{};

    std::unique_ptr<net::Reactor> reactor_;
    UniqueFd listen_fd_;
    net::FdToken listen_tok_{};
    net::TimerHandle accept_resume_timer_{};
    std::unordered_map<uint64_t, std::unique_ptr<AdminConn>> conns_;
    std::vector<uint64_t> closed_ids_;
    bool needs_full_reap_{false};
    size_t active_conn_count_{0};
    uint64_t next_conn_id_{1};

    std::atomic<uint16_t> bound_port_{0};
    std::atomic<bool> stop_requested_{false};
    bool started_{false};
    std::jthread thread_;
};

} // namespace httpccache::admin
