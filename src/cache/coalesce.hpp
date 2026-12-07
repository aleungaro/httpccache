#pragma once

#include "cache/entry.hpp"
#include "cache/key.hpp"
#include "util/hash.hpp"

#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace httpccache::cache {

enum class CoalesceOutcome : uint8_t {
    CachedHit = 0,    // Consume response after verifying Vary & request Cache-Control
    BypassToUpstream, // Uncacheable / oversized / Hit-for-Miss -> fetch independently
    PromotedToLeader, // Previous leader aborted -> this waiter is now the flight leader
    UpstreamError,    // Upstream failed -> return 502/504 without retry storm
};

struct CoalesceNotification {
    uint64_t conn_id{0};
    uint64_t flight_id{0};
    CoalesceOutcome outcome{CoalesceOutcome::BypassToUpstream};
    std::string flight_key; // Populated on PromotedToLeader so undeliverable promotions can re-abort
    std::shared_ptr<const StoredResponse> response;
};

using CoalesceWakeupFn = std::function<void(uint16_t reactor_id, CoalesceNotification)>;

struct JoinResult {
    enum class Role : uint8_t { Leader = 0, Waiter, BypassFull };

    Role role{Role::Leader};
    uint64_t flight_id{0};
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
class CoalesceTable {
public:
    static constexpr size_t kNumShards = 64;

    explicit CoalesceTable(uint32_t max_waiters_per_flight = 1024,
                           CoalesceWakeupFn wakeup_fn = nullptr);

    void set_wakeup_fn(CoalesceWakeupFn fn);
    void set_max_waiters(uint32_t max_waiters) noexcept;

    [[nodiscard]] JoinResult join_or_lead(std::string_view flight_key,
                                          uint16_t reactor_id,
                                          uint64_t conn_id);

    // Terminal completions invoked by the active flight leader.
    // Returns number of waiters woken.
    size_t finish_cached(std::string_view flight_key,
                         uint64_t flight_id,
                         std::shared_ptr<const StoredResponse> resp);
    size_t finish_pass(std::string_view flight_key, uint64_t flight_id);
    size_t finish_error(std::string_view flight_key, uint64_t flight_id);

    // Called when the leader's client disconnects while upstream fetch is in flight.
    // Returns true if waiters remain (caller should continue as orphan fetch),
    // or false if no waiters existed (flight removed cleanly).
    [[nodiscard]] bool detach_leader(std::string_view flight_key, uint64_t flight_id);

    // Called if a leader/orphan aborts before getting an upstream response:
    // promotes waiters[0] to leader while keeping remaining waiters attached.
    void leader_abort(std::string_view flight_key, uint64_t flight_id);

    // Remove a single waiter that disconnected or timed out.
    void cancel_waiter(std::string_view flight_key, uint64_t flight_id, uint64_t waiter_id);

    [[nodiscard]] size_t active_flight_count() const noexcept;

private:
    struct WaiterRef {
        uint16_t reactor_id{0};
        uint64_t conn_id{0};
        uint64_t waiter_id{0};
    };

    struct Flight {
        uint64_t flight_id{0};
        uint16_t leader_reactor_id{0};
        uint64_t leader_conn_id{0};   // 0 when detached as orphan
        uint64_t leader_waiter_id{0}; // Non-zero if current leader was promoted from a waiter
        std::vector<WaiterRef> waiters;
    };

    struct alignas(64) Shard {
        mutable std::mutex mu;
        uint64_t next_flight_id{1};
        uint64_t next_waiter_id{1};
        std::unordered_map<std::string, std::unique_ptr<Flight>,
                           TransparentStringHash, TransparentStringEqual>
            flights;
    };

    size_t finish_with_outcome(std::string_view flight_key,
                               uint64_t flight_id,
                               CoalesceOutcome outcome,
                               std::shared_ptr<const StoredResponse> resp);

    [[nodiscard]] Shard& shard_for(std::string_view key) noexcept {
        return shards_[hash64(key) & (kNumShards - 1)];
    }

    std::array<Shard, kNumShards> shards_;
    std::atomic<uint32_t> max_waiters_{1024};
    std::mutex cb_mu_;
    CoalesceWakeupFn wakeup_fn_;
};

} // namespace httpccache::cache
