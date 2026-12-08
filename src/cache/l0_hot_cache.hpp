#pragma once

#include "cache/entry.hpp"
#include "cache/key.hpp"
#include "cache/l1_s3fifo.hpp"
#include "util/clock.hpp"
#include "util/hash.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace httpccache::cache {

inline constexpr size_t kHardMaxL0Variants = 8;

struct L0Options {
    bool enabled{true};
    uint64_t budget_bytes{4ULL * 1024 * 1024};
    uint64_t max_object_bytes{64ULL * 1024};
    uint32_t max_variants_per_key{4};
    // PERF5-H2: Cap per-worker L0 entry count (0 = unlimited) to prevent 6x full-working-set
    // replication of cold Zipf tails across all workers.
    uint32_t max_entries{256};
};

// Thread-local lock-free hot-object cache owned exclusively by one WorkerReactor thread.
// PERF2-03: Flat open-addressed power-of-2 hash table with inline single-variant fast path
// (collapses 7 heap pointer chases -> 2 on L0 hot hits) + Clock eviction.
// Linearizable with RFC 9111 §4.4 invalidations via 1 MESI S-state load from InvalEpochTable.
class L0HotCache {
public:
    L0HotCache(L0Options opts, const InvalEpochTable& inval_epochs);
    ~L0HotCache();

    L0HotCache(const L0HotCache&) = delete;
    L0HotCache& operator=(const L0HotCache&) = delete;

    // Fast-path lookup: returns non-null LocalResponsePtr only on fresh, epoch-valid, Vary-matched hit.
    [[nodiscard]] LocalResponsePtr lookup(const PrimaryKey& key,
                                          const http::ParsedHead& req,
                                          std::string_view req_base,
                                          MonotonicNs now_mono_ns) noexcept;

    // PERF4-H2: Per-worker 2-hit local admission filter (4 KiB direct-mapped tag sketch).
    // Prevents cold Zipf tail keys from being cloned 6x across all workers after 1 local hit.
    [[nodiscard]] bool should_admit(uint64_t primary_hash) noexcept {
        if (!opts_.enabled) return false;
        const size_t idx = static_cast<size_t>(primary_hash) & (kAdmitSlots - 1);
        uint16_t tag = static_cast<uint16_t>((primary_hash >> 16) & 0xFFFFu);
        if (tag == 0) tag = 1;
        if (admit_tags_[idx] == tag) {
            return true;
        }
        admit_tags_[idx] = tag;
        return false;
    }

    // Promote a fresh hot L1 entry (<= max_object_bytes) into L0 outside L1 shard lock.
    void promote(const PrimaryKey& key, uint64_t snap_epoch, const StoredResponse& src);

    // PERF5-H2: Bounded periodic sweep evicting stale-epoch zombies without touching live entries.
    void reap_stale_epochs(size_t max_steps = 64) noexcept;

    void clear() noexcept;

    [[nodiscard]] bool enabled() const noexcept { return opts_.enabled; }
    [[nodiscard]] size_t bytes_used() const noexcept { return used_bytes_; }
    [[nodiscard]] size_t entry_count() const noexcept { return entry_count_; }

private:
    struct L0Entry {
        L0Entry* prev{nullptr};
        L0Entry* next{nullptr};

        std::string primary_key;
        uint64_t primary_hash{0};
        uint64_t observed_epoch{0};
        uint16_t epoch_idx{0};
        uint8_t referenced{1}; // Clock hand bit (non-atomic)
        size_t charge_bytes{0};
        LocalResponsePtr resp;
    };

    struct L0Overflow {
        std::array<L0Entry*, kHardMaxL0Variants> variants{};
        uint8_t count{0};
    };

    // Flat open-addressed slot:
    //   state: 0 = Empty, 1 = Tombstone, 2..255 = H2 hash tag (Occupied)
    //   Common single-variant keys store their L0Entry* inline with zero overflow alloc.
    struct FlatSlot {
        uint64_t hash{0};
        L0Entry* first{nullptr};
        std::unique_ptr<L0Overflow> extra; // Allocated only when >1 Vary variant exists
        uint8_t tag{0};

        [[nodiscard]] bool is_empty() const noexcept { return tag == 0; }
        [[nodiscard]] bool is_tombstone() const noexcept { return tag == 1; }
        [[nodiscard]] bool is_occupied() const noexcept { return tag >= 2; }
    };

    [[nodiscard]] static uint8_t make_tag(uint64_t h) noexcept {
        const uint8_t t = static_cast<uint8_t>((h >> 56) & 0xFFu);
        return t < 2u ? static_cast<uint8_t>(t + 2u) : t;
    }

    [[nodiscard]] FlatSlot* find_slot(std::string_view key, uint64_t hash) noexcept;
    [[nodiscard]] FlatSlot* find_or_insert_slot(std::string_view key, uint64_t hash);
    void rehash(size_t new_cap);
    void maybe_grow();

    void link_before_hand(L0Entry* e) noexcept;
    void unlink_from_ring(L0Entry* e) noexcept;
    void remove_from_slot(FlatSlot& slot, L0Entry* e) noexcept;
    void evict_entry(L0Entry* e) noexcept;
    void evict_one_clock() noexcept;

    L0Options opts_;
    const InvalEpochTable& inval_epochs_;
    size_t used_bytes_{0};
    size_t entry_count_{0};
    L0Entry* clock_hand_{nullptr};

    std::vector<FlatSlot> table_;
    size_t occupied_slots_{0};
    size_t tombstone_slots_{0};

    static constexpr size_t kAdmitSlots = 2048; // 4 KiB per worker
    std::array<uint16_t, kAdmitSlots> admit_tags_{};
};

} // namespace httpccache::cache
