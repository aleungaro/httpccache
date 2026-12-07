#include "cache/coalesce.hpp"

#include "http/cache_control.hpp"

#include <format>

namespace httpccache::cache {

std::string make_flight_key(const PrimaryKey& primary_key,
                            std::span<const std::string> known_vary_names,
                            const http::ParsedHead& req,
                            std::string_view req_base,
                            uint64_t reval_vary_sig_hash) {
    if (known_vary_names.empty() && reval_vary_sig_hash == 0) {
        return primary_key.raw;
    }

    std::string out = primary_key.raw;
    out.push_back('\x1f');
    if (reval_vary_sig_hash != 0) {
        out += std::format("r:{:016x}", reval_vary_sig_hash);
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
    : max_waiters_(max_waiters_per_flight), wakeup_fn_(std::move(wakeup_fn)) {}

void CoalesceTable::set_wakeup_fn(CoalesceWakeupFn fn) {
    std::scoped_lock lk(cb_mu_);
    wakeup_fn_ = std::move(fn);
}

void CoalesceTable::set_max_waiters(uint32_t max_waiters) noexcept {
    max_waiters_.store(max_waiters, std::memory_order_relaxed);
}

JoinResult CoalesceTable::join_or_lead(std::string_view flight_key,
                                       uint16_t reactor_id,
                                       uint64_t conn_id) {
    auto& shard = shard_for(flight_key);
    std::scoped_lock lk(shard.mu);

    const auto it = shard.flights.find(flight_key);
    if (it == shard.flights.end()) {
        auto f = std::make_unique<Flight>();
        f->flight_id = shard.next_flight_id++;
        f->leader_reactor_id = reactor_id;
        f->leader_conn_id = conn_id;
        const uint64_t fid = f->flight_id;
        shard.flights.emplace(std::string(flight_key), std::move(f));
        return JoinResult{.role = JoinResult::Role::Leader, .flight_id = fid, .waiter_id = 0};
    }

    auto& f = *it->second;
    if (f.waiters.size() >= max_waiters_.load(std::memory_order_relaxed)) {
        return JoinResult{.role = JoinResult::Role::BypassFull, .flight_id = f.flight_id, .waiter_id = 0};
    }

    const uint64_t wid = shard.next_waiter_id++;
    f.waiters.push_back(WaiterRef{
        .reactor_id = reactor_id,
        .conn_id = conn_id,
        .waiter_id = wid,
    });
    return JoinResult{.role = JoinResult::Role::Waiter, .flight_id = f.flight_id, .waiter_id = wid};
}

size_t CoalesceTable::finish_with_outcome(std::string_view flight_key,
                                          uint64_t flight_id,
                                          CoalesceOutcome outcome,
                                          std::shared_ptr<const StoredResponse> resp) {
    std::vector<WaiterRef> waiters_to_wake;
    {
        auto& shard = shard_for(flight_key);
        std::scoped_lock lk(shard.mu);
        const auto it = shard.flights.find(flight_key);
        if (it == shard.flights.end() || it->second->flight_id != flight_id) {
            return 0;
        }
        waiters_to_wake.swap(it->second->waiters);
        shard.flights.erase(it);
    }

    if (waiters_to_wake.empty()) {
        return 0;
    }

    CoalesceWakeupFn cb;
    {
        std::scoped_lock lk(cb_mu_);
        cb = wakeup_fn_;
    }
    if (cb) {
        for (const auto& w : waiters_to_wake) {
            cb(w.reactor_id, CoalesceNotification{
                                 .conn_id = w.conn_id,
                                 .flight_id = flight_id,
                                 .outcome = outcome,
                                 .flight_key = {},
                                 .response = resp,
                             });
        }
    }
    return waiters_to_wake.size();
}

size_t CoalesceTable::finish_cached(std::string_view flight_key,
                                    uint64_t flight_id,
                                    std::shared_ptr<const StoredResponse> resp) {
    return finish_with_outcome(flight_key, flight_id, CoalesceOutcome::CachedHit, std::move(resp));
}

size_t CoalesceTable::finish_pass(std::string_view flight_key, uint64_t flight_id) {
    return finish_with_outcome(flight_key, flight_id, CoalesceOutcome::BypassToUpstream, nullptr);
}

size_t CoalesceTable::finish_error(std::string_view flight_key, uint64_t flight_id) {
    return finish_with_outcome(flight_key, flight_id, CoalesceOutcome::UpstreamError, nullptr);
}

bool CoalesceTable::detach_leader(std::string_view flight_key, uint64_t flight_id) {
    auto& shard = shard_for(flight_key);
    std::scoped_lock lk(shard.mu);
    const auto it = shard.flights.find(flight_key);
    if (it == shard.flights.end() || it->second->flight_id != flight_id) {
        return false;
    }
    if (it->second->waiters.empty()) {
        shard.flights.erase(it);
        return false;
    }
    it->second->leader_conn_id = 0; // Detached orphan
    return true;
}

void CoalesceTable::leader_abort(std::string_view flight_key, uint64_t flight_id) {
    std::optional<WaiterRef> promoted;
    {
        auto& shard = shard_for(flight_key);
        std::scoped_lock lk(shard.mu);
        const auto it = shard.flights.find(flight_key);
        if (it == shard.flights.end() || it->second->flight_id != flight_id) {
            return;
        }
        auto& f = *it->second;
        if (f.waiters.empty()) {
            shard.flights.erase(it);
            return;
        }
        promoted = f.waiters.front();
        f.waiters.erase(f.waiters.begin());
        f.leader_reactor_id = promoted->reactor_id;
        f.leader_conn_id = promoted->conn_id;
        f.leader_waiter_id = promoted->waiter_id;
    }

    if (promoted) {
        CoalesceWakeupFn cb;
        {
            std::scoped_lock lk(cb_mu_);
            cb = wakeup_fn_;
        }
        if (cb) {
            cb(promoted->reactor_id, CoalesceNotification{
                                         .conn_id = promoted->conn_id,
                                         .flight_id = flight_id,
                                         .outcome = CoalesceOutcome::PromotedToLeader,
                                         .flight_key = std::string(flight_key),
                                         .response = nullptr,
                                     });
        }
    }
}

void CoalesceTable::cancel_waiter(std::string_view flight_key,
                                  uint64_t flight_id,
                                  uint64_t waiter_id) {
    bool was_promoted_leader = false;
    {
        auto& shard = shard_for(flight_key);
        std::scoped_lock lk(shard.mu);
        const auto it = shard.flights.find(flight_key);
        if (it == shard.flights.end() || it->second->flight_id != flight_id) {
            return;
        }
        auto& f = *it->second;
        // SEC-04: if this waiter was already promoted to leader concurrently before
        // cancelling/disconnecting, trigger leader_abort so the flight never blackholes!
        if (waiter_id != 0 && f.leader_waiter_id == waiter_id) {
            was_promoted_leader = true;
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
        leader_abort(flight_key, flight_id);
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
