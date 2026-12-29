#pragma once

#include "cache/entry.hpp"
#include "cache/key.hpp"
#include "util/clock.hpp"
#include "util/hash.hpp"

#include <array>
#include <atomic>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace httpccache::cache {

inline constexpr size_t kNumEpochSlots = 8192;
inline constexpr size_t kHardMaxVariantsPerKey = 16;

// Pre-hashed map key reusing the already-computed SipHash-2-4 PrimaryKey::hash
// (zero redundant SipHash calls inside L0/L1 lookup paths while keeping full SipHash DoS protection).
struct PrehashedKey {
    std::string raw;
    uint64_t hash{0};

    [[nodiscard]] bool operator==(const PrehashedKey& o) const noexcept {
        return hash == o.hash && raw == o.raw;
    }
};

struct PrehashedKeyView {
    std::string_view raw;
    uint64_t hash{0};
};

struct PrehashedKeyHash {
    using is_transparent = void;

    [[nodiscard]] size_t operator()(const PrehashedKey& k) const noexcept {
        return static_cast<size_t>(k.hash);
    }
    [[nodiscard]] size_t operator()(const PrehashedKeyView& k) const noexcept {
        return static_cast<size_t>(k.hash);
    }
};

struct PrehashedKeyEqual {
    using is_transparent = void;

    [[nodiscard]] bool operator()(const PrehashedKey& a, const PrehashedKey& b) const noexcept {
        return a.hash == b.hash && a.raw == b.raw;
    }
    [[nodiscard]] bool operator()(const PrehashedKey& a, const PrehashedKeyView& b) const noexcept {
        return a.hash == b.hash && a.raw == b.raw;
    }
    [[nodiscard]] bool operator()(const PrehashedKeyView& a, const PrehashedKey& b) const noexcept {
        return a.hash == b.hash && a.raw == b.raw;
    }
    [[nodiscard]] bool operator()(const PrehashedKeyView& a,
                                  const PrehashedKeyView& b) const noexcept {
        return a.hash == b.hash && a.raw == b.raw;
    }
};

// Cache-line-aligned invalidation epoch bucket.
// Mutated ONLY while holding the owning L1 CacheShard::mu_ (64 buckets per 64-shard L1).
// Read lock-free (MESI S-state) on every L0 hot-cache hit for linearizable §4.4 invalidation.
struct alignas(64) InvalEpochSlot {
    std::atomic<uint64_t> epoch{1};
};

using InvalEpochTable = std::array<InvalEpochSlot, kNumEpochSlots>;

struct L1DemoteCandidate {
    PrimaryKey key;
    std::shared_ptr<const StoredResponse> response;
    uint64_t observed_epoch{0};
    uint64_t put_seq{0};         // Per-shard monotonic sequence for L2 overwrite ordering (CONF-MED-06)
    uint64_t bulk_purge_gen{0};  // Monotonic bulk-purge generation when entry was stored in L1
};

enum class StoreStatus : uint8_t {
    Stored = 0,
    EpochMismatch,
    Rejected,
};

struct L1PutResult {
    StoreStatus status{StoreStatus::Rejected};
    uint64_t put_seq{0};
    bool bumped_epoch{false};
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

    // CONF-HIGH-02: Dekker-ordered epoch load paired with mark_head_entries_seen() (seq_cst)
    // and invalidate()'s seq_cst epoch increment so HEAD requests never race past POST invalidation.
    [[nodiscard]] uint64_t current_epoch_seq_cst(uint64_t primary_hash) const noexcept {
        return inval_epochs_[primary_hash & (kNumEpochSlots - 1)].epoch.load(
            std::memory_order_seq_cst);
    }

    // Look up a matching variant for primary_key + request headers.
    [[nodiscard]] L1LookupResult lookup(const PrimaryKey& key,
                                        const http::ParsedHead& req,
                                        std::string_view req_base,
                                        MonotonicNs now_mono_ns);

    // Insert or replace a variant in L1. Distinguishes EpochMismatch from size/budget Rejected
    // and returns the per-shard monotonic put_seq assigned under shard.mu_.
    [[nodiscard]] L1PutResult put_detailed(const PrimaryKey& key,
                                           std::shared_ptr<const StoredResponse> resp,
                                           std::optional<uint64_t> expected_epoch,
                                           MonotonicNs now_mono_ns,
                                           std::vector<L1DemoteCandidate>* demote_out = nullptr,
                                           L1EvictionCounters* evict_out = nullptr,
                                           bool force_bump_epoch = false);

    bool put(const PrimaryKey& key,
             std::shared_ptr<const StoredResponse> resp,
             std::optional<uint64_t> expected_epoch,
             MonotonicNs now_mono_ns,
             std::vector<L1DemoteCandidate>* demote_out = nullptr,
             L1EvictionCounters* evict_out = nullptr) {
        return put_detailed(key, std::move(resp), expected_epoch, now_mono_ns, demote_out,
                            evict_out)
                   .status == StoreStatus::Stored;
    }

    // Store a bounded HitForMiss negative marker inside S3-FIFO (prevents uncacheable storms).
    void put_hit_for_miss(const PrimaryKey& key, int64_t ttl_s, MonotonicNs now_mono_ns);

    // Evict all variants of primary_key and bump its invalidation epoch under shard lock.
    void invalidate(const PrimaryKey& key);
    // Same as invalidate(), returning the number of evicted Response entries.
    size_t invalidate_counted(const PrimaryKey& key);

    // Mark all variants of primary_key immediately stale (preserving SWR/SIE windows)
    // and bump inval_epochs_ so worker L0 hot caches stop serving them as fresh.
    // Returns the number of Response entries marked stale.
    size_t soft_invalidate(const PrimaryKey& key, int64_t now_s, MonotonicNs now_mono_ns);

    // Purge all entries tagged with a Surrogate-Key across shards in O(shards + K),
    // bumping inval_epochs_ for each affected key (auto-invalidating L0), and returning
    // all affected PrimaryKeys.
    [[nodiscard]] std::vector<PrimaryKey> purge_tag(std::string_view tag);

    // Soft-purge all entries tagged with a Surrogate-Key across shards, clamping freshness
    // to stale while preserving SWR/SIE windows and tag index links, bumping inval_epochs_.
    [[nodiscard]] std::vector<PrimaryKey> soft_invalidate_tag(std::string_view tag,
                                                              int64_t now_s,
                                                              MonotonicNs now_mono_ns);

    // Hard- or soft-invalidate all entries matching exact normalized (scheme, host) and
    // target_uri starting with uri_prefix across all shards (capped at max_entries),
    // bumping inval_epochs_ for every affected bucket. If `truncated_out` is non-null, sets
    // it to true iff at least one additional matching entry remained past `max_entries`.
    size_t invalidate_prefix(std::string_view scheme,
                             std::string_view host,
                             std::string_view uri_prefix,
                             bool soft,
                             int64_t now_s,
                             size_t max_entries = 10000,
                             MonotonicNs now_mono_ns = 0,
                             std::vector<PrimaryKey>* affected_keys_out = nullptr,
                             bool* truncated_out = nullptr);

    // Evict a single matching variant (e.g., 304 added no-store) and bump invalidation epoch.
    // When expected_epoch is set, verifies the epoch atomically under shard.mu_ and returns false
    // without mutating L1/epoch if a concurrent write/invalidation already advanced the epoch.
    bool invalidate_variant(const PrimaryKey& key,
                            const VaryRule& vary,
                            std::optional<uint64_t> expected_epoch = std::nullopt);
    // V1610-HIGH-02: Bump key epoch under owning shard lock without evicting L1 entries.
    void bump_epoch(uint64_t primary_hash);

    // Live SIGHUP budget & limit adjustments (triggers soft eviction across shards).
    void set_max_bytes(uint64_t new_max_bytes,
                       MonotonicNs now_mono_ns,
                       std::vector<L1DemoteCandidate>* demote_out = nullptr);
    void update_live_limits(uint32_t max_variants_per_key, uint64_t max_object_bytes) noexcept;

    [[nodiscard]] size_t total_bytes_used() const noexcept;
    [[nodiscard]] size_t total_entries() const noexcept;
    // PERF2-15 + SEC3-HIGH-05 + GAP-MED-10: Check whether any HEAD entry has ever been looked up,
    // stored, or recovered from L2 on restart, using seq_cst for Dekker ordering with invalidate().
    [[nodiscard]] bool has_seen_head_entries() const noexcept {
        return seen_head_entries_.load(std::memory_order_seq_cst);
    }
    // V166-LOW-04: Guard monotonic false->true latch with acquire load to avoid unconditional
    // seq_cst RFO cache-line invalidations on live HEAD traffic while preserving Dekker ordering.
    void mark_head_entries_seen() noexcept {
        if (!seen_head_entries_.load(std::memory_order_acquire)) [[unlikely]] {
            seen_head_entries_.store(true, std::memory_order_seq_cst);
        }
    }
    // V161-MED-06 + V162-MED-02: Track demote_out candidates still in OTHER threads' stack
    // vectors between shard.mu_ release and L2DiskCache::try_enqueue_write_status().
    [[nodiscard]] bool has_other_inflight_demotes(size_t own_count) const noexcept {
        return inflight_demotes_.load(std::memory_order_acquire) > own_count;
    }
    void finish_demote_enqueue(size_t count) noexcept {
        if (count > 0) {
            inflight_demotes_.fetch_sub(count, std::memory_order_release);
        }
    }
    // Monotonic bulk-purge generation (bumped before L1/L2 prefix & tag purges so in-flight
    // stack-local L1->L2 demotes captured before the purge cannot resurrect purged entries in L2).
    [[nodiscard]] uint64_t current_bulk_purge_gen() const noexcept {
        return bulk_purge_gen_.load(std::memory_order_acquire);
    }
    [[nodiscard]] uint64_t current_completed_bulk_purge_gen() const noexcept {
        return l1_completed_bulk_purge_gen_.load(std::memory_order_acquire);
    }
    [[nodiscard]] uint64_t bump_bulk_purge_gen() noexcept {
        return bulk_purge_gen_.fetch_add(1, std::memory_order_seq_cst) + 1;
    }
    // Track active bulk purges with a min-active watermark so surviving L1 entries advance their
    // demote_bulk_gen past completed bulk purges without ever bypassing an in-flight purge.
    [[nodiscard]] uint64_t begin_bulk_purge();
    void finish_bulk_purge(uint64_t gen) noexcept;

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
        // PERF3-M1: Atomic frequency counter allows concurrent shared_lock L1 hits (saturated in [0, 3]).
        std::atomic<uint8_t> freq{0};

        MonotonicNs hfm_expires_mono_ns{0};
        size_t charge_bytes{0};
        uint64_t put_seq{0};
        uint64_t put_bulk_gen{0};
        std::shared_ptr<const StoredResponse> response;
        static constexpr size_t kNoTagPos = std::numeric_limits<size_t>::max();
        // PERF-01: Back-indices parallel to response->surrogate_keys for O(1) swap-pop unlink.
        std::vector<size_t> tag_positions;
    };

    struct TagSlotRef {
        CacheEntry* entry{nullptr};
        uint32_t tag_idx{0};
    };

    // PERF5-H4: Compact 16-byte PrimaryBucket (10x smaller than inline 16-slot array for the
    // common 1-variant non-Vary case; spills to BucketOverflow only on multi-variant or Vary keys).
    struct BucketOverflow {
        std::array<CacheEntry*, kHardMaxVariantsPerKey> variants{};
        std::vector<std::string> known_vary_names;
        uint8_t count{0};
    };

    struct PrimaryBucket {
        CacheEntry* first{nullptr};
        std::unique_ptr<BucketOverflow> extra;

        [[nodiscard]] uint8_t size() const noexcept {
            return extra ? extra->count : (first ? 1u : 0u);
        }
        [[nodiscard]] CacheEntry* at(uint8_t i) const noexcept {
            return extra ? extra->variants[i] : first;
        }
        void push(CacheEntry* e) {
            if (!extra && !first) {
                first = e;
                return;
            }
            if (!extra) {
                extra = std::make_unique<BucketOverflow>();
                extra->variants[0] = first;
                extra->count = 1;
                first = nullptr;
            }
            extra->variants[extra->count++] = e;
        }
        void erase_at(uint8_t i) noexcept {
            if (!extra) {
                first = nullptr;
                return;
            }
            extra->variants[i] = extra->variants[extra->count - 1];
            extra->variants[extra->count - 1] = nullptr;
            --extra->count;
            if (extra->count == 0 && extra->known_vary_names.empty()) {
                extra.reset();
            }
        }
        [[nodiscard]] const std::vector<std::string>& known_vary() const noexcept {
            static const std::vector<std::string> kEmpty;
            return extra ? extra->known_vary_names : kEmpty;
        }
        // V165-LOW-01: Accepts pre-allocated BucketOverflow (built outside shard.mu_) so setting
        // known Vary names is strictly noexcept and never leaks an empty PrimaryBucket on OOM.
        void set_known_vary_noexcept(std::unique_ptr<BucketOverflow>& prealloc) noexcept {
            if (!prealloc) {
                if (extra) extra->known_vary_names.clear();
                return;
            }
            if (!extra) {
                if (first) {
                    prealloc->variants[0] = first;
                    prealloc->count = 1;
                    first = nullptr;
                }
                extra = std::move(prealloc);
            } else {
                extra->known_vary_names.swap(prealloc->known_vary_names);
            }
        }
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

    // Stack-buffered deferred deletion list (0 heap allocs for <=16 drops inside shard.mu_).
    struct SmallDropBuf {
        std::array<CacheEntry*, 16> inline_buf{};
        size_t inline_count{0};
        std::vector<CacheEntry*> overflow;

        void push(CacheEntry* e) {
            if (inline_count < inline_buf.size()) {
                inline_buf[inline_count++] = e;
            } else {
                overflow.push_back(e);
            }
        }
        ~SmallDropBuf() {
            for (size_t i = 0; i < inline_count; ++i) {
                delete inline_buf[i];
            }
            for (CacheEntry* e : overflow) {
                delete e;
            }
        }
    };

    // PERF2-04 + PERF3-H5 + SEC3-MED-08: Lazy-allocated, fixed-capacity open-addressed GhostQueue.
    // Stores ring_idx alongside encoded fp so erase_if_present() clears ring_[ring_idx] in O(1),
    // preventing ghost resurrection or duplicates on rehash while keeping startup RSS at 0 B.
    class GhostQueue {
    public:
        explicit GhostQueue(size_t cap = 0) noexcept : cap_(cap) {}
        bool erase_if_present(uint64_t fp) noexcept;
        void push(uint64_t fp);

    private:
        struct TableSlot {
            uint64_t encoded{0}; // 0 = empty, 1 = tombstone, >=2 = encoded fp
            uint32_t ring_idx{0};
        };

        [[nodiscard]] static uint64_t encode(uint64_t fp) noexcept {
            return fp < 2ULL ? (fp + 2ULL) : fp;
        }
        void ensure_allocated();
        void remove_from_table(uint64_t encoded) noexcept;
        void insert_into_table(uint64_t encoded, uint32_t ring_idx) noexcept;
        void rehash_table() noexcept;

        std::vector<uint64_t> ring_;
        std::vector<TableSlot> table_;
        size_t head_{0};
        size_t size_{0};
        size_t cap_{0};
        size_t tombstones_{0};
    };

    struct alignas(64) Shard {
        mutable std::shared_mutex mu_;
        size_t budget_bytes{0};
        size_t small_budget_bytes{0};
        size_t small_bytes{0};
        size_t main_bytes{0};
        std::atomic<size_t> atomic_bytes{0};
        std::atomic<size_t> atomic_entries{0};
        uint64_t next_put_seq{1}; // Strictly monotonic per shard (all same-key ops serialize here)

        IntrusiveList small;
        IntrusiveList main;
        GhostQueue ghost{0};
        std::unordered_map<PrehashedKey, PrimaryBucket, PrehashedKeyHash, PrehashedKeyEqual>
            primary_index;
        std::unordered_map<std::string, std::vector<TagSlotRef>, TransparentStringHash,
                           TransparentStringEqual>
            tag_index;

        void sync_atomics() noexcept {
            atomic_bytes.store(small_bytes + main_bytes, std::memory_order_relaxed);
            atomic_entries.store(small.count + main.count, std::memory_order_relaxed);
        }
    };

    [[nodiscard]] size_t shard_index(uint64_t primary_hash) const noexcept {
        return static_cast<size_t>(primary_hash & shard_mask_);
    }

    static void index_tags(Shard& shard, CacheEntry* entry);
    static void unlink_from_tag_index(Shard& shard, CacheEntry* entry) noexcept;
    static void unlink_from_bucket(Shard& shard, CacheEntry* entry) noexcept;
    void evict_until_within_budget(Shard& shard,
                                   MonotonicNs now_mono_ns,
                                   SmallDropBuf& deferred_drops,
                                   std::vector<L1DemoteCandidate>* demote_out,
                                   L1EvictionCounters* evict_out);
    void evict_from_small(Shard& shard,
                          SmallDropBuf& deferred_drops,
                          L1EvictionCounters* evict_out);
    using EpochBumpMask = std::array<uint64_t, kNumEpochSlots / 64>;
    void evict_from_main(Shard& shard,
                         MonotonicNs now_mono_ns,
                         SmallDropBuf& deferred_drops,
                         std::vector<L1DemoteCandidate>* demote_out,
                         L1EvictionCounters* evict_out,
                         EpochBumpMask& bumped_epoch_mask);

    L1Options opts_;
    std::atomic<uint32_t> live_max_variants_{8};
    std::atomic<uint64_t> live_max_object_bytes_{2ULL * 1024 * 1024};
    std::atomic<bool> seen_head_entries_{false};
    InvalEpochTable& inval_epochs_;
    uint64_t shard_mask_{0};
    std::vector<std::unique_ptr<Shard>> shards_;
    // V164-LOW-03: Isolate inflight_demotes_ onto its own cache line so L2 demotion traffic never
    // false-shares with read-mostly lookup fields (inval_epochs_, shard_mask_, shards_).
    alignas(64) std::atomic<uint64_t> inflight_demotes_{0};
    alignas(64) std::atomic<uint64_t> bulk_purge_gen_{0};
    alignas(64) std::atomic<uint64_t> l1_completed_bulk_purge_gen_{0};
    std::mutex bulk_purge_mu_;
    std::vector<uint64_t> active_bulk_purges_;
    uint64_t last_tracked_bulk_purge_gen_{0};
};

} // namespace httpccache::cache
