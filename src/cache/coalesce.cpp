#include "cache/coalesce.hpp"

#include "http/cache_control.hpp"

#include <algorithm>
#include <charconv>

namespace httpccache::cache {

std::string make_flight_key(const PrimaryKey& primary_key,
                            std::span<const std::string> known_vary_names,
                            const http::ParsedHead& req,
                            std::string_view req_base,
                            uint64_t reval_vary_sig_hash) {
    if (known_vary_names.empty() && reval_vary_sig_hash == 0) {
        return primary_key.raw;
    }

    std::string out;
    out.reserve(primary_key.raw.size() + 32);
    out.append(primary_key.raw);
    out.push_back('\x1f');
    if (reval_vary_sig_hash != 0) {
        out.append("r:");
        char hex[20];
        const auto [ptr, ec] = std::to_chars(hex, hex + sizeof(hex), reval_vary_sig_hash, 16);
        if (ec == std::errc{}) {
            const size_t n = static_cast<size_t>(ptr - hex);
            if (n < 16) out.append(16 - n, '0');
            out.append(hex, n);
        }
        return out;
    }

    for (const auto& name : known_vary_names) {
        out.append(name);
        out.push_back('=');
        const auto vals = req.all_headers(req_base, name);
        if (vals.empty()) {
            out.push_back('\x1d');
        } else {
            out.append(http::canonicalize_vary_value(name, vals));
        }
        out.push_back('\x1e');
    }
    return out;
}

CoalesceTable::CoalesceTable(uint32_t max_waiters_per_flight, CoalesceWakeupFn wakeup_fn)
    : max_waiters_(max_waiters_per_flight) {
    if (wakeup_fn) {
        set_wakeup_fn(std::move(wakeup_fn));
    }
}

void CoalesceTable::set_wakeup_fn(CoalesceWakeupFn fn) {
    std::scoped_lock lk(cb_mu_);
    if (!fn) {
        wakeup_ptr_.store(nullptr, std::memory_order_release);
        return;
    }
    wakeup_storage_.push_back(std::make_unique<CoalesceWakeupFn>(std::move(fn)));
    wakeup_ptr_.store(wakeup_storage_.back().get(), std::memory_order_release);
}

void CoalesceTable::set_batch_wakeup_fn(CoalesceBatchWakeupFn fn) {
    std::scoped_lock lk(cb_mu_);
    if (!fn) {
        batch_wakeup_ptr_.store(nullptr, std::memory_order_release);
        return;
    }
    batch_wakeup_storage_.push_back(std::make_unique<CoalesceBatchWakeupFn>(std::move(fn)));
    batch_wakeup_ptr_.store(batch_wakeup_storage_.back().get(), std::memory_order_release);
}

void CoalesceTable::set_max_waiters(uint32_t max_waiters) noexcept {
    max_waiters_.store(max_waiters, std::memory_order_relaxed);
}

JoinResult CoalesceTable::join_or_lead(std::string_view flight_key,
                                       uint16_t reactor_id,
                                       uint64_t conn_id,
                                       uint64_t precomputed_hash) {
    const uint64_t h = resolve_hash(flight_key, precomputed_hash);
    auto& shard = shards_[h & (kNumShards - 1)];
    std::scoped_lock lk(shard.mu);

    const auto it = shard.flights.find(PrehashedFlightKeyView{flight_key, h});
    if (it == shard.flights.end()) {
        Flight f;
        f.flight_id = shard.next_flight_id++;
        f.leader_gen = 1;
        f.leader_reactor_id = reactor_id;
        f.leader_conn_id = conn_id;
        const uint64_t fid = f.flight_id;
        shard.flights.emplace(
            PrehashedFlightKey{.raw = std::string(flight_key), .hash = h}, std::move(f));
        return JoinResult{
            .role = JoinResult::Role::Leader,
            .flight_id = fid,
            .leader_gen = 1,
            .waiter_id = 0,
        };
    }

    auto& f = it->second;
    if (f.waiters.size() >= max_waiters_.load(std::memory_order_relaxed)) {
        return JoinResult{
            .role = JoinResult::Role::BypassFull,
            .flight_id = f.flight_id,
            .leader_gen = 0,
            .waiter_id = 0,
        };
    }

    const uint64_t wid = shard.next_waiter_id++;
    f.waiters.push_back(WaiterRef{
        .reactor_id = reactor_id,
        .conn_id = conn_id,
        .waiter_id = wid,
    });
    return JoinResult{
        .role = JoinResult::Role::Waiter,
        .flight_id = f.flight_id,
        .leader_gen = 0,
        .waiter_id = wid,
    };
}

size_t CoalesceTable::finish_with_outcome(std::string_view flight_key,
                                          uint64_t flight_id,
                                          CoalesceOutcome outcome,
                                          std::shared_ptr<const StoredResponse> resp,
                                          uint64_t expected_leader_gen,
                                          uint64_t precomputed_hash) {
    const uint64_t h = resolve_hash(flight_key, precomputed_hash);
    std::vector<WaiterRef> waiters_to_wake;
    {
        auto& shard = shards_[h & (kNumShards - 1)];
        std::scoped_lock lk(shard.mu);
        const auto it = shard.flights.find(PrehashedFlightKeyView{flight_key, h});
        if (it == shard.flights.end() || it->second.flight_id != flight_id ||
            !gen_matches(it->second.leader_gen, expected_leader_gen)) {
            return 0;
        }
        waiters_to_wake.swap(it->second.waiters);
        shard.flights.erase(it);
    }

    if (waiters_to_wake.empty()) {
        return 0;
    }

    if (const auto* bcb = load_batch_wakeup(); bcb && waiters_to_wake.size() > 1) {
        // PERF3-M4: Group notifications by reactor_id -> 1 Worker::post_batch() per worker!
        std::sort(waiters_to_wake.begin(), waiters_to_wake.end(),
                  [](const WaiterRef& a, const WaiterRef& b) {
                      return a.reactor_id < b.reactor_id;
                  });
        std::vector<CoalesceNotification> batch;
        batch.reserve(waiters_to_wake.size());
        size_t i = 0;
        while (i < waiters_to_wake.size()) {
            const uint16_t rid = waiters_to_wake[i].reactor_id;
            batch.clear();
            while (i < waiters_to_wake.size() && waiters_to_wake[i].reactor_id == rid) {
                batch.push_back(CoalesceNotification{
                    .conn_id = waiters_to_wake[i].conn_id,
                    .flight_id = flight_id,
                    .leader_gen = 0,
                    .outcome = outcome,
                    .flight_key = {},
                    .flight_hash = h,
                    .response = resp,
                });
                ++i;
            }
            (*bcb)(rid, batch);
        }
    } else if (const auto* cb = load_wakeup()) {
        for (const auto& w : waiters_to_wake) {
            (*cb)(w.reactor_id, CoalesceNotification{
                                    .conn_id = w.conn_id,
                                    .flight_id = flight_id,
                                    .leader_gen = 0,
                                    .outcome = outcome,
                                    .flight_key = {},
                                    .flight_hash = h,
                                    .response = resp,
                                });
        }
    }
    return waiters_to_wake.size();
}

size_t CoalesceTable::finish_cached(std::string_view flight_key,
                                    uint64_t flight_id,
                                    std::shared_ptr<const StoredResponse> resp,
                                    uint64_t expected_leader_gen,
                                    uint64_t precomputed_hash) {
    return finish_with_outcome(flight_key, flight_id, CoalesceOutcome::CachedHit, std::move(resp),
                               expected_leader_gen, precomputed_hash);
}

size_t CoalesceTable::finish_pass(std::string_view flight_key,
                                  uint64_t flight_id,
                                  uint64_t expected_leader_gen,
                                  uint64_t precomputed_hash) {
    return finish_with_outcome(flight_key, flight_id, CoalesceOutcome::BypassToUpstream, nullptr,
                               expected_leader_gen, precomputed_hash);
}

size_t CoalesceTable::finish_error(std::string_view flight_key,
                                   uint64_t flight_id,
                                   uint64_t expected_leader_gen,
                                   uint64_t precomputed_hash) {
    return finish_with_outcome(flight_key, flight_id, CoalesceOutcome::UpstreamError, nullptr,
                               expected_leader_gen, precomputed_hash);
}

bool CoalesceTable::detach_leader(std::string_view flight_key,
                                  uint64_t flight_id,
                                  uint64_t expected_leader_gen,
                                  uint64_t precomputed_hash) {
    const uint64_t h = resolve_hash(flight_key, precomputed_hash);
    auto& shard = shards_[h & (kNumShards - 1)];
    std::scoped_lock lk(shard.mu);
    const auto it = shard.flights.find(PrehashedFlightKeyView{flight_key, h});
    if (it == shard.flights.end() || it->second.flight_id != flight_id ||
        !gen_matches(it->second.leader_gen, expected_leader_gen)) {
        return false;
    }
    if (it->second.waiters.empty()) {
        shard.flights.erase(it);
        return false;
    }
    it->second.leader_conn_id = 0; // Detached orphan
    return true;
}

void CoalesceTable::leader_abort(std::string_view flight_key,
                                 uint64_t flight_id,
                                 uint64_t expected_leader_gen,
                                 uint64_t precomputed_hash) {
    const uint64_t h = resolve_hash(flight_key, precomputed_hash);
    std::optional<WaiterRef> promoted;
    uint64_t promoted_gen = 0;
    {
        auto& shard = shards_[h & (kNumShards - 1)];
        std::scoped_lock lk(shard.mu);
        const auto it = shard.flights.find(PrehashedFlightKeyView{flight_key, h});
        if (it == shard.flights.end() || it->second.flight_id != flight_id ||
            !gen_matches(it->second.leader_gen, expected_leader_gen)) {
            return;
        }
        auto& f = it->second;
        if (f.waiters.empty()) {
            shard.flights.erase(it);
            return;
        }
        promoted = f.waiters.front();
        f.waiters.erase(f.waiters.begin());
        // SEC2-CRIT-03: Bump leader_gen on every promotion so stale aborts cannot kill new leader.
        ++f.leader_gen;
        promoted_gen = f.leader_gen;
        f.leader_reactor_id = promoted->reactor_id;
        f.leader_conn_id = promoted->conn_id;
        f.leader_waiter_id = promoted->waiter_id;
    }

    if (promoted) {
        if (const auto* cb = load_wakeup()) {
            (*cb)(promoted->reactor_id, CoalesceNotification{
                                            .conn_id = promoted->conn_id,
                                            .flight_id = flight_id,
                                            .leader_gen = promoted_gen,
                                            .outcome = CoalesceOutcome::PromotedToLeader,
                                            .flight_key = std::string(flight_key),
                                            .flight_hash = h,
                                            .response = nullptr,
                                        });
        }
    }
}

void CoalesceTable::cancel_waiter(std::string_view flight_key,
                                  uint64_t flight_id,
                                  uint64_t waiter_id,
                                  uint64_t precomputed_hash) {
    const uint64_t h = resolve_hash(flight_key, precomputed_hash);
    bool was_promoted_leader = false;
    uint64_t promoted_gen = 0;
    {
        auto& shard = shards_[h & (kNumShards - 1)];
        std::scoped_lock lk(shard.mu);
        const auto it = shard.flights.find(PrehashedFlightKeyView{flight_key, h});
        if (it == shard.flights.end() || it->second.flight_id != flight_id) {
            return;
        }
        auto& f = it->second;
        // SEC-04 + SEC2-CRIT-03: if this waiter was already promoted to leader concurrently before
        // cancelling/disconnecting, trigger leader_abort with its exact leader_gen!
        if (waiter_id != 0 && f.leader_waiter_id == waiter_id) {
            was_promoted_leader = true;
            promoted_gen = f.leader_gen;
        } else {
            auto& waiters = f.waiters;
            for (size_t i = 0; i < waiters.size(); ++i) {
                if (waiters[i].waiter_id == waiter_id) {
                    waiters[i] = waiters.back();
                    waiters.pop_back();
                    return;
                }
            }
        }
    }
    if (was_promoted_leader) {
        leader_abort(flight_key, flight_id, promoted_gen, h);
    }
}

size_t CoalesceTable::active_flight_count() const noexcept {
    size_t total = 0;
    for (const auto& s : shards_) {
        std::scoped_lock lk(s.mu);
        total += s.flights.size();
    }
    return total;
}

} // namespace httpccache::cache
