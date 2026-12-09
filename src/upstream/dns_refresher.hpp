#pragma once

#include "config/config.hpp"
#include "net/socket.hpp"
#include "util/error.hpp"

#include <condition_variable>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

namespace httpccache::upstream {

// Background DNS re-resolver for hostname-based upstream endpoints.
// Runs on a single dedicated std::jthread (isolated from worker and HealthChecker reactors),
// periodically re-resolving non-numeric hostnames with dns_refresh_interval > 0 via
// net::resolve_endpoint_all() and invoking on_change() whenever any hostname's resolved IP set
// changes. Transient DNS failures preserve the last-known-good IP set.
class DnsRefresher {
public:
    using ChangeCallback = std::function<void()>;
    using ResolverFn =
        std::function<Result<std::vector<net::ResolvedAddr>>(const config::EndpointAddr&)>;

    explicit DnsRefresher(ChangeCallback on_change = nullptr, ResolverFn resolver = nullptr);
    ~DnsRefresher();

    DnsRefresher(const DnsRefresher&) = delete;
    DnsRefresher& operator=(const DnsRefresher&) = delete;

    [[nodiscard]] VoidResult start(std::shared_ptr<const config::Config> cfg);
    void update_config(std::shared_ptr<const config::Config> cfg);
    void stop();

private:
    void run_loop(std::stop_token st);

    ChangeCallback on_change_;
    ResolverFn resolver_;

    std::mutex mu_;
    std::condition_variable_any cv_;
    std::shared_ptr<const config::Config> cfg_;
    uint64_t config_gen_{0};
    bool started_{false};
    bool stop_requested_{false};
    std::jthread thread_;
};

} // namespace httpccache::upstream
