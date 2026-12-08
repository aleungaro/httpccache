#pragma once

#include "net/reactor.hpp"
#include "util/clock.hpp"
#include "util/hash.hpp"
#include "util/unique_fd.hpp"

#include <chrono>
#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace httpccache::upstream {

// Strictly per-worker keep-alive connection pool keyed by canonical EndpointKey ("host:port").
// Idle sockets remain registered in the worker's epoll Reactor with EPOLLIN|EPOLLRDHUP so
// backend FIN/RSTs are evicted proactively before any transaction reuses them.
// PERF2-07: Value-stored IdleEntry, SBO-fitting epoll callbacks (0 heap allocs), sweep-based
// idle expiry (0 TimerHeap ops per acquire/release), and dense bucket_id indexing.
// SEC2-CRIT-02: MSG_PEEK probe on acquire discards sockets with stale EOF or unsolicited bytes.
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

    // Pop the freshest (LIFO) clean, unexpired idle socket WITH its live Reactor FdToken.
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

    // Expire idle sockets past their deadline (called from Worker's periodic 100ms sweep).
    void sweep_expired(MonotonicNs now_ns);

    // Purge all idle sockets for one backend (called on Healthy -> Unhealthy or DNS IP change).
    void purge_endpoint(std::string_view endpoint_key);

    // Prune idle sockets for endpoints removed during SIGHUP reload while keeping unchanged ones warm.
    void prune_except(const std::unordered_set<std::string>& active_endpoints);

    // Close all pooled idle sockets (called on SIGTERM graceful drain).
    void close_all();

    [[nodiscard]] size_t total_idle() const noexcept;

private:
    struct IdleEntry {
        uint64_t id{0};
        UniqueFd fd;
        net::FdToken tok;
        MonotonicNs expire_mono_ns{0};
    };

    struct Bucket {
        std::string endpoint_key;
        std::vector<IdleEntry> entries;
    };

    void evict_entry(uint32_t bucket_id, uint64_t entry_id);
    void teardown_entry(IdleEntry& e);
    [[nodiscard]] uint32_t get_or_create_bucket(const std::string& endpoint_key);

    net::Reactor& reactor_;
    uint64_t next_id_{1};
    std::vector<Bucket> buckets_;
    std::unordered_map<std::string, uint32_t, TransparentStringHash, TransparentStringEqual>
        key_to_bucket_;
};

} // namespace httpccache::upstream
