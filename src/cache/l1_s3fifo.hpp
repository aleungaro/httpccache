#pragma once

#include "cache/entry.hpp"
#include "cache/key.hpp"
#include "util/clock.hpp"
#include "util/hash.hpp"

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace httpccache::cache {

inline constexpr size_t kNumEpochSlots = 256;
inline constexpr size_t kHardMaxVariantsPerKey = 16;

// Cache-line-aligned invalidation epoch bucket.
// Mutated ONLY while holding the owning L1 CacheShard::mu_ (4 buckets per 64-shard L1).
// Read lock-free (MESI S-state) on every L0 hot-cache hit for linearizable §4.4 invalidation.
struct alignas(64) InvalEpochSlot {
    std::atomic<uint64_t> epoch{1};
};

using InvalEpochTable = std::array<InvalEpochSlot, kNumEpochSlots>;

struct L1DemoteCandidate {
    PrimaryKey key;
    std::shared_ptr<const StoredResponse> response;
};

struct L1LookupResult {
    enum class Status : uint8_t { Miss = 0, Hit, HitForMiss };

    Status status{Status::Miss};
    std::shared_ptr<const StoredResponse> response;
    uint64_t observed_epoch{0};
    bool eligible_for_l0{false};
    std::vector<std::string> known_vary_names;
};

struct L1Options {
    uint64_t max_bytes{512ULL * 1024 * 1024};
    uint32_t shards{64};
    uint32_t max_variants_per_key{8};
    uint64_t max_object_bytes{2ULL * 1024 * 1024};
    uint64_t l0_max_object_bytes{64ULL * 1024};
    int64_t min_l2_ttl_s{30};
};

struct L1EvictionCounters {
    uint64_t small_evictions{0};
    uint64_t main_evictions{0};
};

// Sharded shared L1 RAM cache with byte-budgeted S3-FIFO eviction, per-variant Vary indexing,
// bounded HitForMiss negative entries, and linearizable 256-bucket invalidation epochs.
class L1S3FifoCache {
public:
    L1S3FifoCache(L1Options opts, InvalEpochTable& inval_epochs);
    ~L1S3FifoCache();

    L1S3FifoCache(const L1S3FifoCache&) = delete;
    L1S3FifoCache& operator=(const L1S3FifoCache&) = delete;

    [[nodiscard]] uint64_t current_epoch(uint64_t primary_hash) const noexcept {
        return inval_epochs_[primary_hash & (kNumEpochSlots - 1)].epoch.load(
            std::memory_order_acquire);
    }

    // Look up a matching variant for primary_key + request headers.
    [[nodiscard]] L1LookupResult lookup(const PrimaryKey& key,
                                        const http::ParsedHead& req,
                                        std::string_view req_base,
                                        MonotonicNs now_mono_ns);

    // Insert or replace a variant in L1. If `expected_epoch` is set and the key's epoch
    // advanced since the upstream fetch began, skips storing (returns false) to prevent
    // pre-mutation stale write-back. Any evicted fresh Main entries are appended to `demote_out`.
    bool put(const PrimaryKey& key,
             std::shared_ptr<const StoredResponse> resp,
             std::optional<uint64_t> expected_epoch,
             MonotonicNs now_mono_ns,
             std::vector<L1DemoteCandidate>* demote_out = nullptr,
             L1EvictionCounters* evict_out = nullptr);

    // Store a bounded HitForMiss negative marker inside S3-FIFO (prevents uncacheable storms).
    void put_hit_for_miss(const PrimaryKey& key, int64_t ttl_s, MonotonicNs now_mono_ns);

    // Evict all variants of primary_key and bump its invalidation epoch under shard lock.
    void invalidate(const PrimaryKey& key);

    // Evict a single matching variant (e.g., 304 added no-store) and bump invalidation epoch.
    void invalidate_variant(const PrimaryKey& key, const VaryRule& vary);

    // Live SIGHUP budget adjustment (triggers soft eviction across shards).
    void set_max_bytes(uint64_t new_max_bytes,
                       MonotonicNs now_mono_ns,
                       std::vector<L1DemoteCandidate>* demote_out = nullptr);

    [[nodiscard]] size_t total_bytes_used() const noexcept;
    [[nodiscard]] size_t total_entries() const noexcept;

private:
    enum class QueueTag : uint8_t { None = 0, Small, Main };
    enum class EntryKind : uint8_t { Response = 0, HitForMiss };

    struct CacheEntry {
        CacheEntry* prev{nullptr};
        CacheEntry* next{nullptr};

        std::string primary_key;
        uint64_t primary_hash{0};
        uint64_t variant_fp{0};

        VaryRule vary;
        EntryKind kind{EntryKind::Response};
        QueueTag queue{QueueTag::None};
        uint8_t freq{0}; // Guarded by Shard::mu_, saturated in [0, 3]

        MonotonicNs hfm_expires_mono_ns{0};
        size_t charge_bytes{0};
        std::shared_ptr<const StoredResponse> response;
    };

    struct PrimaryBucket {
        std::array<CacheEntry*, kHardMaxVariantsPerKey> variants{};
        uint8_t count{0};
        std::vector<std::string> known_vary_names;
    };

    struct IntrusiveList {
        CacheEntry* head{nullptr};
        CacheEntry* tail{nullptr};
        size_t count{0};

        void push_front(CacheEntry* e) noexcept;
        CacheEntry* pop_back() noexcept;
        void unlink(CacheEntry* e) noexcept;
        [[nodiscard]] bool empty() const noexcept { return head == nullptr; }
    };

    class GhostQueue {
    public:
        explicit GhostQueue(size_t cap);
        bool erase_if_present(uint64_t fp);
        void push(uint64_t fp);

    private:
        std::vector<uint64_t> ring_;
        size_t head_{0};
        size_t size_{0};
        size_t cap_{0};
        std::unordered_set<uint64_t> index_;
    };

    struct alignas(64) Shard {
        mutable std::mutex mu_;
        size_t budget_bytes{0};
        size_t small_budget_bytes{0};
        size_t small_bytes{0};
        size_t main_bytes{0};

        IntrusiveList small;
        IntrusiveList main;
        GhostQueue ghost{1024};
        std::unordered_map<std::string, PrimaryBucket, TransparentStringHash, TransparentStringEqual>
            primary_index;
    };

    [[nodiscard]] size_t shard_index(uint64_t primary_hash) const noexcept {
        return static_cast<size_t>(primary_hash & shard_mask_);
    }

    static void unlink_from_bucket(Shard& shard, CacheEntry* entry) noexcept;
    void evict_until_within_budget(Shard& shard,
                                   MonotonicNs now_mono_ns,
                                   std::vector<std::unique_ptr<CacheEntry>>& deferred_drops,
                                   std::vector<L1DemoteCandidate>* demote_out,
                                   L1EvictionCounters* evict_out);
    void evict_from_small(Shard& shard,
                          std::vector<std::unique_ptr<CacheEntry>>& deferred_drops,
                          L1EvictionCounters* evict_out);
    void evict_from_main(Shard& shard,
                         MonotonicNs now_mono_ns,
                         std::vector<std::unique_ptr<CacheEntry>>& deferred_drops,
                         std::vector<L1DemoteCandidate>* demote_out,
                         L1EvictionCounters* evict_out);

    L1Options opts_;
    InvalEpochTable& inval_epochs_;
    uint64_t shard_mask_{0};
    std::vector<std::unique_ptr<Shard>> shards_;
};

} // namespace httpccache::cache
