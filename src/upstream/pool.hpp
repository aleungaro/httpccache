#pragma once

#include "net/reactor.hpp"
#include "util/hash.hpp"
#include "util/unique_fd.hpp"

#include <chrono>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace httpccache::upstream {

// Strictly per-worker keep-alive connection pool keyed by canonical EndpointKey ("host:port").
// Idle sockets remain registered in the worker's epoll Reactor with EPOLLIN|EPOLLRDHUP so
// backend FIN/RSTs are evicted proactively before any transaction reuses them.
class UpstreamPool {
public:
    explicit UpstreamPool(net::Reactor& reactor) noexcept : reactor_(reactor) {}
    ~UpstreamPool() { close_all(); }

    UpstreamPool(const UpstreamPool&) = delete;
    UpstreamPool& operator=(const UpstreamPool&) = delete;

    struct PooledConn {
        UniqueFd fd;
        net::FdToken tok;
    };

    // Pop the freshest (LIFO) warm idle socket WITH its live Reactor FdToken (zero epoll_ctl).
    [[nodiscard]] PooledConn acquire_with_token(std::string_view endpoint_key);

    // Pop the freshest (LIFO) warm idle socket (detaches FdToken).
    [[nodiscard]] UniqueFd acquire(std::string_view endpoint_key);

    // Return a provably clean HTTP/1.1 keep-alive socket keeping its Reactor FdToken registered.
    void release_with_token(const std::string& endpoint_key,
                            UniqueFd fd,
                            net::FdToken tok,
                            uint32_t max_idle,
                            std::chrono::milliseconds idle_timeout);

    // Return a provably clean, framing-complete HTTP/1.1 keep-alive socket to the pool.
    void release(const std::string& endpoint_key,
                 UniqueFd fd,
                 uint32_t max_idle,
                 std::chrono::milliseconds idle_timeout);

    // Purge all idle sockets for one backend (called on Healthy -> Unhealthy transition).
    void purge_endpoint(std::string_view endpoint_key);

    // Prune idle sockets for endpoints removed during SIGHUP reload while keeping unchanged ones warm.
    void prune_except(const std::unordered_set<std::string>& active_endpoints);

    // Close all pooled idle sockets (called on SIGTERM graceful drain).
    void close_all();

    [[nodiscard]] size_t total_idle() const noexcept;

private:
    struct IdleEntry {
        uint64_t id{0};
        std::string endpoint_key;
        UniqueFd fd;
        net::FdToken tok;
        net::TimerHandle timer;
    };

    void evict_entry(const std::string& endpoint_key, uint64_t entry_id);
    void teardown_entry(IdleEntry& e);

    net::Reactor& reactor_;
    uint64_t next_id_{1};
    std::unordered_map<std::string, std::vector<std::unique_ptr<IdleEntry>>,
                       TransparentStringHash, TransparentStringEqual>
        pools_;
};

} // namespace httpccache::upstream
