#pragma once

#include "net/reactor.hpp"
#include "util/clock.hpp"
#include "util/hash.hpp"
#include "util/unique_fd.hpp"

#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace httpccache::upstream {

struct ClusterInfo;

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
        uint64_t purge_epoch{0};
    };

    // PERF3-M4: Map dense RuntimeSnapshot backend_id -> bucket_id (0 SipHash on acquire/release).
    void sync_backends(const std::vector<ClusterInfo>& clusters);

    // Pop the freshest (LIFO) clean, unexpired idle socket WITH its live Reactor FdToken.
    [[nodiscard]] PooledConn acquire_with_token(std::string_view endpoint_key);
    [[nodiscard]] PooledConn acquire_by_id(uint32_t backend_id, std::string_view endpoint_key);

    // Current monotonic purge epoch for an endpoint (used to reject recycling sockets checked out
    // prior to a SIGHUP DNS IP change or active health failure, SEC3-MED-04).
    [[nodiscard]] uint64_t current_purge_epoch(uint32_t backend_id,
                                               std::string_view endpoint_key) noexcept;

    // Pop the freshest (LIFO) warm idle socket (detaches FdToken).
    [[nodiscard]] UniqueFd acquire(std::string_view endpoint_key);

    // Return a provably clean HTTP/1.1 keep-alive socket keeping its Reactor FdToken registered.
    void release_with_token(const std::string& endpoint_key,
                            UniqueFd fd,
                            net::FdToken tok,
                            uint32_t max_idle,
                            std::chrono::milliseconds idle_timeout,
                            std::optional<uint64_t> expected_purge_epoch = std::nullopt);
    void release_by_id(uint32_t backend_id,
                       const std::string& endpoint_key,
                       UniqueFd fd,
                       net::FdToken tok,
                       uint32_t max_idle,
                       std::chrono::milliseconds idle_timeout,
                       std::optional<uint64_t> expected_purge_epoch = std::nullopt);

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
        uint64_t purge_epoch{1};
        std::vector<IdleEntry> entries;
    };

    void evict_entry(uint32_t bucket_id, uint64_t entry_id);
    void teardown_entry(IdleEntry& e);
    [[nodiscard]] uint32_t get_or_create_bucket(const std::string& endpoint_key);
    [[nodiscard]] PooledConn acquire_from_bucket(uint32_t bid);
    void release_to_bucket(uint32_t bid,
                           UniqueFd fd,
                           net::FdToken tok,
                           uint32_t max_idle,
                           std::chrono::milliseconds idle_timeout,
                           std::optional<uint64_t> expected_purge_epoch);

    net::Reactor& reactor_;
    uint64_t next_id_{1};
    uint64_t next_purge_epoch_{1}; // Pool-wide monotonic epoch across prune + bucket reallocation
    size_t total_idle_{0};
    std::vector<Bucket> buckets_;
    std::vector<uint32_t> free_buckets_;
    std::vector<uint32_t> dense_bucket_ids_; // backend_id -> bucket_id
    std::unordered_map<std::string, uint32_t, TransparentStringHash, TransparentStringEqual>
        key_to_bucket_;
};

} // namespace httpccache::upstream
