#pragma once

#include "admin/admin_server.hpp"
#include "cache/manager.hpp"
#include "config/config.hpp"
#include "net/signal_watcher.hpp"
#include "proxy/admin_hooks.hpp"
#include "proxy/runtime_snapshot.hpp"
#include "proxy/worker.hpp"
#include "upstream/dns_refresher.hpp"
#include "upstream/health.hpp"
#include "util/error.hpp"
#include "util/stats.hpp"

#include <array>
#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace httpccache::proxy {

// Top-level daemon orchestrator owning CacheManager, HealthChecker, Worker threads,
// SignalWatcher, SIGHUP hot-reload, SIGUSR1 stats dump, and SIGTERM graceful drain.
class Server {
public:
    Server(std::shared_ptr<const config::Config> initial_cfg,
           std::string config_path = {},
           std::optional<LogLevel> cli_log_level_override = std::nullopt,
           std::optional<LogLevel> initial_file_log_level = std::nullopt);
    ~Server();

    Server(const Server&) = delete;
    Server& operator=(const Server&) = delete;

    // Optional Wave C hooks: configure TLS ALPN protocol list (e.g. {"h2", "http/1.1"}) and
    // non-HTTP/1.1 ALPN session handoff handler before start().
    void set_tls_alpn_protocols(std::vector<std::string> protocols) {
        tls_alpn_protocols_ = std::move(protocols);
    }
    void set_alpn_handoff_handler(Worker::AlpnHandoffHandler handler) noexcept {
        alpn_handoff_handler_ = std::move(handler);
    }

    // Bind listeners, open L2 disk cache (if enabled), start HealthChecker & Worker threads.
    [[nodiscard]] VoidResult start();

    // Run foreground signal-handling loop (SIGHUP / SIGUSR1 / SIGTERM / SIGINT) until shutdown.
    [[nodiscard]] VoidResult run_signal_loop();

    // Programmatic hot-reload (called by SIGHUP or integration tests).
    [[nodiscard]] VoidResult reload_from_file(std::string_view path);
    [[nodiscard]] VoidResult reload_from_config(const config::Config& candidate);

    // Graceful drain & clean shutdown (idempotent).
    void shutdown_gracefully();

    [[nodiscard]] uint16_t bound_port() const noexcept { return bound_port_; }
    [[nodiscard]] uint16_t admin_bound_port() const noexcept {
        return admin_server_ ? admin_server_->bound_port() : 0;
    }
    [[nodiscard]] StatsSnapshot stats_snapshot() const noexcept;
    void log_stats_summary() const;

private:
    struct SignalLoopDnsBridge;

    [[nodiscard]] std::shared_ptr<const RuntimeSnapshot> load_active_snapshot() const noexcept;
    void store_active_snapshot(std::shared_ptr<const RuntimeSnapshot> snap) noexcept;
    [[nodiscard]] bool apply_dns_refresh_sync(
        const upstream::DnsRefresher::ResolvedMap& resolved_map);
#ifdef HTTPCCACHE_ENABLE_TLS
    using TlsFilesDigest = std::array<unsigned char, 32>;
    void configure_tls_watcher(uint32_t interval_ms, std::optional<TlsFilesDigest> baseline);
    void stop_tls_watcher() noexcept;
    void tls_watch_loop();
    void reload_tls_files_sync(const TlsFilesDigest& observed_fp);
#endif

    std::string config_path_;
    std::optional<LogLevel> cli_log_level_override_;
    std::optional<LogLevel> last_file_log_level_;
    mutable std::mutex snapshot_mu_;
    std::shared_ptr<const RuntimeSnapshot> active_snapshot_;
    std::mutex reload_apply_mu_;

    std::unique_ptr<cache::CacheManager> cache_mgr_;
    std::unique_ptr<upstream::HealthChecker> health_checker_;
    std::unique_ptr<upstream::DnsRefresher> dns_refresher_;
    std::unique_ptr<admin::AdminServer> admin_server_;
    std::shared_ptr<SignalLoopDnsBridge> dns_bridge_;
    std::vector<WorkerStats> worker_stats_;
    WorkerStats admin_purge_stats_{};
    std::vector<std::unique_ptr<Worker>> workers_;

    std::vector<std::string> tls_alpn_protocols_{"http/1.1"};
    Worker::AlpnHandoffHandler alpn_handoff_handler_;

    std::atomic<bool> draining_{false};
    std::atomic<bool> last_reload_success_{true};
    std::atomic<uint64_t> reload_total_{0};
#ifdef HTTPCCACHE_ENABLE_TLS
    std::mutex tls_watch_mu_;
    std::condition_variable tls_watch_cv_;
    std::thread tls_watch_thread_;
    uint32_t tls_watch_interval_ms_{0};
    std::optional<TlsFilesDigest> tls_watch_baseline_{};
    bool tls_watch_stop_{false};
#endif
    uint16_t bound_port_{0};
    bool started_{false};
    bool stopped_{false};
};

} // namespace httpccache::proxy
