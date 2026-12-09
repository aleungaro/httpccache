#include "cache/coalesce.hpp"

#include "http/cache_control.hpp"

#include <algorithm>
#include <bit>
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

void CoalesceTable::Shard::rehash(size_t new_cap) {
    new_cap = std::max<size_t>(16u, std::bit_ceil(new_cap));
    std::vector<FlightSlot> next(new_cap);
    const size_t mask = new_cap - 1;
    size_t new_occ = 0;
    for (auto& old : table) {
        if (!old.is_occupied()) continue;
        size_t idx = static_cast<size_t>(old.hash) & mask;
        while (next[idx].is_occupied()) {
            idx = (idx + 1) & mask;
        }
        next[idx] = std::move(old);
        ++new_occ;
    }
    table = std::move(next);
    occupied = new_occ;
    tombstones = 0;
}

CoalesceTable::FlightSlot* CoalesceTable::Shard::find(std::string_view key, uint64_t h) noexcept {
    if (table.empty()) return nullptr;
    const size_t mask = table.size() - 1;
    const uint8_t tag = make_tag(h);
    size_t idx = static_cast<size_t>(h) & mask;
    for (size_t probe = 0; probe < table.size(); ++probe) {
        auto& s = table[idx];
        if (s.is_empty()) return nullptr;
        if (s.tag == tag && s.hash == h && s.key == key) {
            return &s;
        }
        idx = (idx + 1) & mask;
    }
    return nullptr;
}

CoalesceTable::FlightSlot* CoalesceTable::Shard::find_or_insert(
    std::string_view key, uint64_t h, bool& inserted) {
    if (table.empty()) {
        table.resize(16);
    } else if ((occupied + tombstones + 1) * 10 >= table.size() * 7) {
        const size_t target = (occupied * 10 >= table.size() * 5) ? (table.size() * 2) : table.size();
        rehash(target);
    }

    const size_t mask = table.size() - 1;
    const uint8_t tag = make_tag(h);
    size_t idx = static_cast<size_t>(h) & mask;
    FlightSlot* first_tomb = nullptr;

    for (size_t probe = 0; probe < table.size(); ++probe) {
        auto& s = table[idx];
        if (s.is_empty()) {
            FlightSlot* dst = first_tomb ? first_tomb : &s;
            // V165-LOW-02: Assign key BEFORE decrementing tombstones so std::bad_alloc cannot
            // underflow tombstones while dst remains tagged Tombstone.
            dst->key.assign(key);
            if (dst->is_tombstone()) {
                --tombstones;
            }
            dst->hash = h;
            dst->tag = tag;
            dst->flight.flight_id = 0;
            dst->flight.leader_gen = 1;
            dst->flight.leader_reactor_id = 0;
            dst->flight.leader_conn_id = 0;
            dst->flight.leader_waiter_id = 0;
            dst->flight.waiters.clear();
            ++occupied;
            inserted = true;
            return dst;
        }
        if (s.is_tombstone()) {
            if (!first_tomb) first_tomb = &s;
        } else if (s.tag == tag && s.hash == h && s.key == key) {
            inserted = false;
            return &s;
        }
        idx = (idx + 1) & mask;
    }
    rehash(table.size() * 2);
    return find_or_insert(key, h, inserted);
}

void CoalesceTable::Shard::erase_slot(FlightSlot& slot) noexcept {
    if (slot.key.capacity() > 128) {
        std::string{}.swap(slot.key);
    } else {
        slot.key.clear();
    }
    if (slot.flight.waiters.capacity() > 32) {
        std::vector<WaiterRef>{}.swap(slot.flight.waiters);
    } else {
        slot.flight.waiters.clear();
    }
    slot.hash = 0;
    slot.tag = 1; // Tombstone
    --occupied;
    ++tombstones;
}

JoinResult CoalesceTable::join_or_lead(std::string_view flight_key,
                                       uint16_t reactor_id,
                                       uint64_t conn_id,
                                       uint64_t precomputed_hash) {
    const uint64_t h = resolve_hash(flight_key, precomputed_hash);
    const size_t shard_idx = static_cast<size_t>(h & (kNumShards - 1));
    auto& shard = shards_[shard_idx];
    std::scoped_lock lk(shard.mu);

    bool inserted = false;
    FlightSlot* slot = shard.find_or_insert(flight_key, h, inserted);
    if (inserted) {
        auto& f = slot->flight;
        // GAP-CRIT-01: Encode shard index in high byte so flight_id is globally unique across shards!
        const uint64_t seq = shard.next_flight_id++ & ((uint64_t{1} << 56) - 1u);
        f.flight_id = (static_cast<uint64_t>(shard_idx) << 56) | (seq == 0 ? 1u : seq);
        f.leader_gen = 1;
        f.leader_reactor_id = reactor_id;
        f.leader_conn_id = conn_id;
        return JoinResult{
            .role = JoinResult::Role::Leader,
            .flight_id = f.flight_id,
            .leader_gen = 1,
            .waiter_id = 0,
        };
    }

    auto& f = slot->flight;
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
        FlightSlot* slot = shard.find(flight_key, h);
        if (!slot || slot->flight.flight_id != flight_id ||
            !gen_matches(slot->flight.leader_gen, expected_leader_gen)) {
            return 0;
        }
        waiters_to_wake.swap(slot->flight.waiters);
        shard.erase_slot(*slot);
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

size_t CoalesceTable::finish_retry_lookup(std::string_view flight_key,
                                          uint64_t flight_id,
                                          uint64_t expected_leader_gen,
                                          uint64_t precomputed_hash) {
    return finish_with_outcome(flight_key, flight_id, CoalesceOutcome::RetryLookup, nullptr,
                               expected_leader_gen, precomputed_hash);
}

size_t CoalesceTable::finish_error(std::string_view flight_key,
                                   uint64_t flight_id,
                                   uint64_t expected_leader_gen,
                                   uint64_t precomputed_hash) {
    return finish_with_outcome(flight_key, flight_id, CoalesceOutcome::UpstreamError, nullptr,
                               expected_leader_gen, precomputed_hash);
}

size_t CoalesceTable::finish_timeout(std::string_view flight_key,
                                     uint64_t flight_id,
                                     uint64_t expected_leader_gen,
                                     uint64_t precomputed_hash) {
    return finish_with_outcome(flight_key, flight_id, CoalesceOutcome::UpstreamTimeout, nullptr,
                               expected_leader_gen, precomputed_hash);
}

size_t CoalesceTable::finish_stale_if_error(std::string_view flight_key,
                                            uint64_t flight_id,
                                            std::shared_ptr<const StoredResponse> stale_resp,
                                            uint64_t expected_leader_gen,
                                            uint64_t precomputed_hash) {
    return finish_with_outcome(flight_key, flight_id, CoalesceOutcome::StaleIfError,
                               std::move(stale_resp), expected_leader_gen, precomputed_hash);
}

bool CoalesceTable::detach_leader(std::string_view flight_key,
                                  uint64_t flight_id,
                                  uint64_t expected_leader_gen,
                                  uint64_t precomputed_hash) {
    const uint64_t h = resolve_hash(flight_key, precomputed_hash);
    auto& shard = shards_[h & (kNumShards - 1)];
    std::scoped_lock lk(shard.mu);
    FlightSlot* slot = shard.find(flight_key, h);
    if (!slot || slot->flight.flight_id != flight_id ||
        !gen_matches(slot->flight.leader_gen, expected_leader_gen)) {
        return false;
    }
    if (slot->flight.waiters.empty()) {
        shard.erase_slot(*slot);
        return false;
    }
    slot->flight.leader_conn_id = 0; // Detached orphan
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
        FlightSlot* slot = shard.find(flight_key, h);
        if (!slot || slot->flight.flight_id != flight_id ||
            !gen_matches(slot->flight.leader_gen, expected_leader_gen)) {
            return;
        }
        auto& f = slot->flight;
        if (f.waiters.empty()) {
            shard.erase_slot(*slot);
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
        FlightSlot* slot = shard.find(flight_key, h);
        if (!slot || slot->flight.flight_id != flight_id) {
            return;
        }
        auto& f = slot->flight;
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
        total += s.occupied;
    }
    return total;
}

} // namespace httpccache::cache
