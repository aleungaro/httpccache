#pragma once

#include "cache/coalesce.hpp"
#include "cache/l0_hot_cache.hpp"
#include "cache/l1_s3fifo.hpp"
#include "cache/l2_disk.hpp"
#include "cache/policy.hpp"
#include "config/config.hpp"
#include "util/clock.hpp"
#include "util/error.hpp"
#include "util/stats.hpp"

#include <atomic>
#include <memory>
#include <vector>

namespace httpccache::cache {

enum class PurgeMode : uint8_t {
    Hard = 0,
    Soft = 1,
};

// Canonicalize a purge target URI or prefix identically to live request target normalization
// (unreserved %xx decoding, // collapsing, and dot-segment collapsing when reject_dot_segments
// is false). Callers (e.g. admin /purge) MUST run this BEFORE route matching and query
// normalization so routes match the canonical path.
[[nodiscard]] std::string canonicalize_purge_target_uri(std::string_view target_uri,
                                                        bool reject_dot_segments);

// Unified caching facade coordinating L0 hot caches, 64-shard S3-FIFO L1,
// 256-bucket invalidation epochs, Singleflight coalescing, optional L2 disk tier,
// and bounded global in-flight fetch assembly memory.
class CacheManager {
public:
    CacheManager(const config::CacheConfig& cfg, IClock& clock);
    ~CacheManager();

    CacheManager(const CacheManager&) = delete;
    CacheManager& operator=(const CacheManager&) = delete;

    [[nodiscard]] VoidResult start();
    void shutdown();

    // Create a thread-local L0HotCache bound to this CacheManager's InvalEpochTable.
    [[nodiscard]] std::unique_ptr<L0HotCache> create_l0_cache() const;

    [[nodiscard]] L1S3FifoCache& l1() noexcept { return l1_; }
    [[nodiscard]] CoalesceTable& coalesce() noexcept { return coalesce_; }
    [[nodiscard]] L2DiskCache* l2() noexcept { return l2_.get(); }
    [[nodiscard]] const L2DiskCache* l2() const noexcept { return l2_.get(); }
    [[nodiscard]] L2DiskCache::Stats l2_stats() const noexcept {
        return l2_ ? l2_->stats() : L2DiskCache::Stats{};
    }
    [[nodiscard]] const InvalEpochTable& inval_epochs() const noexcept { return inval_epochs_; }
    [[nodiscard]] bool reject_dot_segments() const noexcept {
        return reject_dot_segments_.load(std::memory_order_relaxed);
    }

    // Store a response into L1 and asynchronously demote any evicted fresh Main entries to L2.
    [[nodiscard]] StoreStatus store_detailed(const PrimaryKey& key,
                                             std::shared_ptr<const StoredResponse> resp,
                                             std::optional<uint64_t> expected_epoch,
                                             WorkerStats* stats = nullptr,
                                             MonotonicNs now_mono_ns = 0,
                                             int64_t now_wall_s = 0);

    bool store(const PrimaryKey& key,
               std::shared_ptr<const StoredResponse> resp,
               std::optional<uint64_t> expected_epoch,
               WorkerStats* stats = nullptr,
               MonotonicNs now_mono_ns = 0,
               int64_t now_wall_s = 0) {
        return store_detailed(key, std::move(resp), expected_epoch, stats, now_mono_ns,
                              now_wall_s) == StoreStatus::Stored;
    }

    // Invalidate all GET/HEAD PrimaryKeys across L1, L0 (via epoch bump), and L2 index.
    void invalidate_keys(std::span<const PrimaryKey> keys, WorkerStats* stats = nullptr);

    // Purge all entries carrying a Surrogate-Key tag across L1, L0 (via epoch bump),
    // and L2 (via hard or soft tombstone). Returns number of affected entries.
    uint64_t purge_tag(std::string_view tag,
                       PurgeMode mode = PurgeMode::Hard,
                       WorkerStats* stats = nullptr);
    uint64_t purge_tag(std::string_view tag, WorkerStats* stats) {
        return purge_tag(tag, PurgeMode::Hard, stats);
    }

    // Purge GET and HEAD entries for (scheme, normalized_authority, target_uri) across
    // L1, L0 (via epoch bump), and L2 (via hard or soft tombstone). Returns number of affected entries.
    uint64_t purge_uri(std::string_view scheme,
                       std::string_view normalized_authority,
                       std::string_view target_uri,
                       PurgeMode mode = PurgeMode::Hard,
                       WorkerStats* stats = nullptr);
    uint64_t purge_uri(std::string_view scheme,
                       std::string_view normalized_authority,
                       std::string_view target_uri,
                       WorkerStats* stats) {
        return purge_uri(scheme, normalized_authority, target_uri, PurgeMode::Hard, stats);
    }

    // Hard- or soft-purge all entries matching exact normalized (scheme, host) and
    // target_uri starting with uri_prefix across L1, L0 (via epoch bump), and L2.
    uint64_t purge_prefix(std::string_view scheme,
                          std::string_view normalized_authority,
                          std::string_view uri_prefix,
                          PurgeMode mode = PurgeMode::Hard,
                          WorkerStats* stats = nullptr,
                          size_t max_entries = 10000);

    // Live SIGHUP update of L1 memory ceiling & Singleflight/in-flight limits.
    void apply_live_config(const config::CacheConfig& cfg);

    // Global in-flight fetch assembly memory reservation (prevents OOM during miss storms).
    [[nodiscard]] bool try_reserve_inflight_bytes(size_t bytes) noexcept;
    void release_inflight_bytes(size_t bytes) noexcept;
    [[nodiscard]] uint64_t inflight_fetch_bytes() const noexcept {
        return inflight_fetch_bytes_.load(std::memory_order_relaxed);
    }

private:
    config::CacheConfig cfg_;
    IClock& clock_;
    InvalEpochTable inval_epochs_{};
    L1S3FifoCache l1_;
    CoalesceTable coalesce_;
    std::unique_ptr<L2DiskCache> l2_;

    std::atomic<bool> reject_dot_segments_;
    std::atomic<uint64_t> max_inflight_fetch_bytes_;
    alignas(64) std::atomic<uint64_t> inflight_fetch_bytes_{0};
};

} // namespace httpccache::cache
