#pragma once

#include "cache/entry.hpp"
#include "cache/key.hpp"
#include "util/hash.hpp"

#include <array>
#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace httpccache::cache {

enum class CoalesceOutcome : uint8_t {
    CachedHit = 0,    // Consume response after verifying Vary & request Cache-Control
    BypassToUpstream, // Uncacheable / oversized / Hit-for-Miss -> fetch independently
    PromotedToLeader, // Previous leader aborted -> this waiter is now the flight leader
    UpstreamError,    // Upstream failed -> return 502 without retry storm
    RetryLookup,      // PERF5-H1: Leader's store raced with invalidation -> re-enter L1/Singleflight
    UpstreamTimeout,  // Upstream timed out -> return 504 without retry storm
    StaleIfError,     // Leader served RFC 5861 stale-if-error -> waiters check evaluate_stale_if_error()
};

struct CoalesceNotification {
    uint64_t conn_id{0};
    uint64_t flight_id{0};
    uint64_t leader_gen{0}; // Populated on PromotedToLeader (SEC2-CRIT-03)
    CoalesceOutcome outcome{CoalesceOutcome::BypassToUpstream};
    std::string flight_key; // Populated on PromotedToLeader so undeliverable promotions can re-abort
    uint64_t flight_hash{0};
    std::shared_ptr<const StoredResponse> response;
};

using CoalesceWakeupFn = std::function<void(uint16_t reactor_id, CoalesceNotification)>;
using CoalesceBatchWakeupFn =
    std::function<void(uint16_t reactor_id, std::vector<CoalesceNotification>&)>;

struct JoinResult {
    enum class Role : uint8_t { Leader = 0, Waiter, BypassFull };

    Role role{Role::Leader};
    uint64_t flight_id{0};
    uint64_t leader_gen{0}; // Non-zero for Leader (SEC2-CRIT-03)
    uint64_t waiter_id{0};
};

// Build a Vary-aware flight key so concurrent misses for known distinct Vary variants
// (e.g. gzip vs br) execute in parallel without serializing.
[[nodiscard]] std::string make_flight_key(const PrimaryKey& primary_key,
                                          std::span<const std::string> known_vary_names,
                                          const http::ParsedHead& req,
                                          std::string_view req_base,
                                          uint64_t reval_vary_sig_hash = 0);

// 64-shard Singleflight table collapsing concurrent cache misses & revalidations.
// Never holds a shard mutex while invoking wakeup callbacks.
// SEC2-CRIT-03: Tracks monotonic `leader_gen` per flight so stale re-aborts can never kill a
// newly promoted healthy leader.
// PERF2-14: Prehashed key lookup, value-stored Flight (0 make_unique), lock-free wakeup dispatch.
class CoalesceTable {
public:
    static constexpr size_t kNumShards = 64;

    explicit CoalesceTable(uint32_t max_waiters_per_flight = 1024,
                           CoalesceWakeupFn wakeup_fn = nullptr);

    void set_wakeup_fn(CoalesceWakeupFn fn);
    void set_batch_wakeup_fn(CoalesceBatchWakeupFn fn);
    void set_max_waiters(uint32_t max_waiters) noexcept;

    [[nodiscard]] JoinResult join_or_lead(std::string_view flight_key,
                                          uint16_t reactor_id,
                                          uint64_t conn_id,
                                          uint64_t precomputed_hash = 0);

    // Terminal completions invoked by the active flight leader.
    // Returns number of waiters woken. expected_leader_gen == 0 matches any generation (legacy).
    size_t finish_cached(std::string_view flight_key,
                         uint64_t flight_id,
                         std::shared_ptr<const StoredResponse> resp,
                         uint64_t expected_leader_gen = 0,
                         uint64_t precomputed_hash = 0);
    size_t finish_pass(std::string_view flight_key,
                       uint64_t flight_id,
                       uint64_t expected_leader_gen = 0,
                       uint64_t precomputed_hash = 0);
    size_t finish_retry_lookup(std::string_view flight_key,
                               uint64_t flight_id,
                               uint64_t expected_leader_gen = 0,
                               uint64_t precomputed_hash = 0);
    size_t finish_error(std::string_view flight_key,
                        uint64_t flight_id,
                        uint64_t expected_leader_gen = 0,
                        uint64_t precomputed_hash = 0);
    size_t finish_timeout(std::string_view flight_key,
                          uint64_t flight_id,
                          uint64_t expected_leader_gen = 0,
                          uint64_t precomputed_hash = 0);
    size_t finish_stale_if_error(std::string_view flight_key,
                                 uint64_t flight_id,
                                 std::shared_ptr<const StoredResponse> stale_resp = nullptr,
                                 uint64_t expected_leader_gen = 0,
                                 uint64_t precomputed_hash = 0);

    // Called when the leader's client disconnects while upstream fetch is in flight.
    // Returns true if waiters remain (caller should continue as orphan fetch),
    // or false if no waiters existed (flight removed cleanly).
    [[nodiscard]] bool detach_leader(std::string_view flight_key,
                                     uint64_t flight_id,
                                     uint64_t expected_leader_gen = 0,
                                     uint64_t precomputed_hash = 0);

    // Called if a leader/orphan aborts before getting an upstream response:
    // promotes waiters[0] to leader while keeping remaining waiters attached.
    void leader_abort(std::string_view flight_key,
                      uint64_t flight_id,
                      uint64_t expected_leader_gen = 0,
                      uint64_t precomputed_hash = 0);

    // Remove a single waiter that disconnected or timed out.
    void cancel_waiter(std::string_view flight_key,
                       uint64_t flight_id,
                       uint64_t waiter_id,
                       uint64_t precomputed_hash = 0);

    [[nodiscard]] size_t active_flight_count() const noexcept;

private:
    struct WaiterRef {
        uint16_t reactor_id{0};
        uint64_t conn_id{0};
        uint64_t waiter_id{0};
    };

    struct Flight {
        uint64_t flight_id{0};
        uint64_t leader_gen{1};       // Incremented on every leader promotion (SEC2-CRIT-03)
        uint16_t leader_reactor_id{0};
        uint64_t leader_conn_id{0};   // 0 when detached as orphan
        uint64_t leader_waiter_id{0}; // Non-zero if current leader was promoted from a waiter
        std::vector<WaiterRef> waiters;
    };

    // PERF4-M2: Flat open-addressed power-of-2 table per shard (0 hash-node malloc/free under mu).
    struct FlightSlot {
        uint64_t hash{0};
        std::string key;
        Flight flight;
        uint8_t tag{0}; // 0 = Empty, 1 = Tombstone, 2..255 = H2 tag (Occupied)

        [[nodiscard]] bool is_empty() const noexcept { return tag == 0; }
        [[nodiscard]] bool is_tombstone() const noexcept { return tag == 1; }
        [[nodiscard]] bool is_occupied() const noexcept { return tag >= 2; }
    };

    struct alignas(64) Shard {
        mutable std::mutex mu;
        uint64_t next_flight_id{1};
        uint64_t next_waiter_id{1};
        std::vector<FlightSlot> table;
        size_t occupied{0};
        size_t tombstones{0};

        [[nodiscard]] static uint8_t make_tag(uint64_t h) noexcept {
            const uint8_t t = static_cast<uint8_t>((h >> 56) & 0xFFu);
            return t < 2u ? static_cast<uint8_t>(t + 2u) : t;
        }
        [[nodiscard]] FlightSlot* find(std::string_view key, uint64_t h) noexcept;
        [[nodiscard]] FlightSlot* find_or_insert(std::string_view key, uint64_t h, bool& inserted);
        void erase_slot(FlightSlot& slot) noexcept;
        void rehash(size_t new_cap);
    };

    [[nodiscard]] static uint64_t resolve_hash(std::string_view key, uint64_t pre) noexcept {
        return pre != 0 ? pre : hash64(key);
    }

    [[nodiscard]] static bool gen_matches(uint64_t actual, uint64_t expected) noexcept {
        return expected == 0 || actual == expected;
    }

    size_t finish_with_outcome(std::string_view flight_key,
                               uint64_t flight_id,
                               CoalesceOutcome outcome,
                               std::shared_ptr<const StoredResponse> resp,
                               uint64_t expected_leader_gen,
                               uint64_t precomputed_hash);

    [[nodiscard]] const CoalesceWakeupFn* load_wakeup() const noexcept {
        return wakeup_ptr_.load(std::memory_order_acquire);
    }
    [[nodiscard]] const CoalesceBatchWakeupFn* load_batch_wakeup() const noexcept {
        return batch_wakeup_ptr_.load(std::memory_order_acquire);
    }

    std::array<Shard, kNumShards> shards_;
    std::atomic<uint32_t> max_waiters_{1024};

    // PERF2-14 + PERF3-M4: Lock-free read of immutable wakeup callbacks (append-only storage).
    std::mutex cb_mu_;
    std::vector<std::unique_ptr<CoalesceWakeupFn>> wakeup_storage_;
    std::atomic<const CoalesceWakeupFn*> wakeup_ptr_{nullptr};
    std::vector<std::unique_ptr<CoalesceBatchWakeupFn>> batch_wakeup_storage_;
    std::atomic<const CoalesceBatchWakeupFn*> batch_wakeup_ptr_{nullptr};
};

} // namespace httpccache::cache
