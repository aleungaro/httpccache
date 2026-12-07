#pragma once

#include "cache/entry.hpp"
#include "cache/key.hpp"
#include "cache/l1_s3fifo.hpp"
#include "util/clock.hpp"
#include "util/hash.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>

namespace httpccache::cache {

inline constexpr size_t kHardMaxL0Variants = 8;

struct L0Options {
    bool enabled{true};
    uint64_t budget_bytes{4ULL * 1024 * 1024};
    uint64_t max_object_bytes{64ULL * 1024};
    uint32_t max_variants_per_key{4};
};

// Thread-local lock-free hot-object cache owned exclusively by one WorkerReactor thread.
// Zero mutexes, zero atomic writes, zero cross-core cache-line invalidations on hot hits.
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

    // Promote a fresh hot L1 entry (<= max_object_bytes) into L0 outside L1 shard lock.
    void promote(const PrimaryKey& key, uint64_t snap_epoch, const StoredResponse& src);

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
        uint8_t epoch_idx{0};
        uint8_t referenced{1}; // Clock hand bit (non-atomic)
        size_t charge_bytes{0};
        LocalResponsePtr resp;
    };

    struct L0Bucket {
        std::array<L0Entry*, kHardMaxL0Variants> variants{};
        uint8_t count{0};
    };

    void link_before_hand(L0Entry* e) noexcept;
    void unlink_from_ring(L0Entry* e) noexcept;
    void evict_entry(L0Entry* e) noexcept;
    void evict_one_clock() noexcept;

    L0Options opts_;
    const InvalEpochTable& inval_epochs_;
    size_t used_bytes_{0};
    size_t entry_count_{0};
    L0Entry* clock_hand_{nullptr};
    std::unordered_map<std::string, L0Bucket, TransparentStringHash, TransparentStringEqual> index_;
};

} // namespace httpccache::cache
