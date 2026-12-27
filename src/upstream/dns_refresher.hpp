#pragma once

#include "config/config.hpp"
#include "net/socket.hpp"
#include "util/error.hpp"
#include "util/hash.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace httpccache::upstream {

// Background DNS re-resolver for hostname-based upstream endpoints.
// Runs a coordinator thread with bounded parallel resolution workers (up to kMaxConcurrentResolves)
// holding only std::shared_ptr<SharedState> (never raw `this`), so a slow/blackholed DNS zone
// never head-of-line blocks other clusters. Periodically re-resolves non-numeric hostnames with
// dns_refresh_interval > 0 via net::resolve_endpoint_all(). Baselines are seeded from published
// RuntimeSnapshots, IP changes only commit to last_ips once snapshot publication succeeds,
// transient DNS failures preserve last-known-good addresses, and stop() detaches safely after
// wait_timeout if ::getaddrinfo() is stuck during SIGTERM graceful shutdown.
class DnsRefresher {
public:
    static constexpr size_t kMaxConcurrentResolves = 4;
    using ResolvedMap = std::unordered_map<std::string,
                                           std::vector<net::ResolvedAddr>,
                                           TransparentStringHash,
                                           TransparentStringEqual>;
    using ChangeCallback = std::function<void()>;
    using PublishCallback = std::function<bool(const ResolvedMap&)>;
    using ResolverFn =
        std::function<Result<std::vector<net::ResolvedAddr>>(const config::EndpointAddr&)>;

    DnsRefresher();
    explicit DnsRefresher(std::nullptr_t, ResolverFn resolver = nullptr);
    explicit DnsRefresher(ChangeCallback on_change, ResolverFn resolver = nullptr);
    explicit DnsRefresher(PublishCallback on_publish, ResolverFn resolver = nullptr);
    ~DnsRefresher();

    DnsRefresher(const DnsRefresher&) = delete;
    DnsRefresher& operator=(const DnsRefresher&) = delete;

    [[nodiscard]] VoidResult start(std::shared_ptr<const config::Config> cfg,
                                   std::optional<ResolvedMap> initial_baselines = std::nullopt);
    void update_config(std::shared_ptr<const config::Config> cfg,
                       std::optional<ResolvedMap> baselines = std::nullopt);
    void seed_baselines(ResolvedMap baselines);
    [[nodiscard]] ResolvedMap snapshot_resolved() const;

    // Non-blocking wakeup signaling the background thread to stop without joining.
    void request_stop() noexcept;

    // Signal stop and wait up to wait_timeout for the worker thread to finish; if still blocked
    // in ::getaddrinfo(), detach safely so SIGTERM shutdown never hangs.
    // Returns true if joined cleanly, false if detached after timeout.
    bool stop(std::chrono::milliseconds wait_timeout = std::chrono::milliseconds(250));

    [[nodiscard]] bool detached_on_stop() const noexcept { return detached_on_stop_; }

private:
    struct SharedState;
    static void run_loop(std::shared_ptr<SharedState> st);

    std::shared_ptr<SharedState> state_;
    std::thread thread_;
    bool started_{false};
    bool detached_on_stop_{false};
};

} // namespace httpccache::upstream
