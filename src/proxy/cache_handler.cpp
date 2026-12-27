#include "proxy/client_conn.hpp"

#include "http/cache_control.hpp"
#include "http/serializer.hpp"
#include "proxy/client_conn_internal.hpp"
#include "proxy/worker.hpp"
#include "util/logger.hpp"

namespace httpccache::proxy {

namespace {

void on_l2_read_trampoline(void* ctx,
                           uint64_t conn_id,
                           uint64_t flight_id,
                           cache::L2ReadResult res) {
    auto* wptr = static_cast<Worker*>(ctx);
    wptr->post(EvDiskReadDone{
        .conn_id = conn_id,
        .flight_id = flight_id,
        .result = std::move(res),
    });
}

void on_l2_read_batch_trampoline(void* ctx, std::span<cache::L2ReadCompletion> items) {
    // PERF4-M1: Direct inbox emplacement without temporary std::vector<WorkerEvent>.
    static_cast<Worker*>(ctx)->post_disk_read_batch(items);
}

} // namespace

void ClientConn::try_serve_from_l0_or_l1() {
    const auto& snap = active_snap();
    const auto& cfg = *snap.cfg;
    const auto& req = req_head();
    const std::string_view req_base = req_head_buf();
    // CONF-MED-04: Always sample current reactor timestamp so RetryLookup re-entry after
    // singleflight wait never evaluates freshness/Age against stale req_start_mono_ns_.
    const MonotonicNs now_ns = worker_.reactor().cached_mono_ns();
    const bool is_range_lookup = (req_cache_mode_ == cache::RequestCacheMode::RangeLookup);

    auto is_only_if_cached = [&]() -> bool {
        if (!cfg.cache.respect_client_cache_control || !req.has_flag(http::kHdrCacheControl)) {
            return false;
        }
        return http::parse_cache_control(req.all_headers(req_base, "Cache-Control")).only_if_cached;
    };

    auto send_only_if_cached_504 = [&]() {
        const std::string cs = cfg.cache.cache_status_header
                                   ? http::format_cache_status({
                                         .proxy_name = cfg.server.via_pseudonym,
                                         .detail = "only-if-cached",
                                     })
                                   : std::string{};
        send_local_error(504, "Gateway Timeout\n", keep_alive_client_, cs);
    };

    auto fallback_range_to_origin_bypass = [&]() {
        if (is_only_if_cached()) {
            send_only_if_cached_504();
            return;
        }
        req_cache_mode_ = cache::RequestCacheMode::Bypass;
        pin_snapshot();
        WorkerStats::inc(worker_.stats().bypasses);
        start_upstream_fetch(/*is_retry=*/false);
    };

    // 1. Thread-local lock-free L0 hot cache (0 locks, 0 atomic writes, 0 heap allocs!).
    auto try_l0_key = [&](const cache::PrimaryKey& key) -> bool {
        if (auto l0_hit = worker_.l0().lookup(key, req, req_base, now_ns)) {
            int64_t age = 0;
            int64_t ttl = 0;
            if (l0_hit->cached_prefix_len > 0 &&
                now_ns >= l0_hit->cached_prefix_sec_start_ns &&
                now_ns < l0_hit->cached_prefix_sec_end_ns) [[likely]] {
                age = l0_hit->cached_prefix_age_s;
                ttl = l0_hit->cached_prefix_ttl_s;
            } else {
                age = l0_hit->current_age_s(now_ns);
                ttl = l0_hit->freshness_lifetime_s > age ? (l0_hit->freshness_lifetime_s - age) : 0;
            }
            const auto action = cache::evaluate_reuse(
                req, req_base, l0_hit->freshness_lifetime_s, age,
                /*requires_revalidation=*/false, l0_hit->forbid_stale, cfg.cache);
            if (action == cache::ReuseAction::ServeFresh) {
                if (is_range_lookup) [[unlikely]] {
                    if (l0_hit->status_code == 200 &&
                        try_serve_range_from_cached(std::move(l0_hit), /*is_l2_hit=*/false, age,
                                                    ttl)) {
                        WorkerStats::inc(worker_.stats().l0_hits);
                        return true;
                    }
                    fallback_range_to_origin_bypass();
                    return true;
                }
                WorkerStats::inc(worker_.stats().l0_hits);
                // PERF3-M2: Direct inline L0 fast path (skips std::variant, 10-field extraction,
                // and flush_to_client() indirection on synchronous hits).
                if (sink_ == nullptr && keep_alive_client_ && req.minor_version == 1 &&
                    client_write_buf_.empty() && !debug_log_enabled() &&
                    cache::evaluate_client_conditionals(
                        req, req_base, l0_hit->status_code, l0_hit->etag,
                        l0_hit->last_modified_epoch_s) == cache::ClientConditionalAction::ServeFull) {
                    serve_l0_fast_hit(std::move(l0_hit), age, ttl);
                } else {
                    serve_cached_hit(std::move(l0_hit), false, false, {}, std::nullopt, false, age, ttl);
                }
                return true;
            }
        }
        return false;
    };

    if (req.method == http::Method::Head) {
        if (try_l0_key(get_key_)) return;
    }
    if (try_l0_key(primary_key_)) return;

    // CONF-HIGH-02: For HEAD requests, mark HEAD seen (seq_cst) BEFORE loading start_inval_epoch_
    // (seq_cst) so concurrent POST invalidations can never skip HEAD even on HEAD-on-stale-GET.
    if (req.method == http::Method::Head) {
        worker_.cache_mgr().l1().mark_head_entries_seen();
        start_inval_epoch_ = worker_.cache_mgr().l1().current_epoch_seq_cst(primary_key_.hash);
    }

    // 2. Shared 64-shard S3-FIFO L1 cache.
    auto handle_l1_hit = [&](const cache::PrimaryKey& key,
                             cache::L1LookupResult& res,
                             bool is_head_on_get) -> bool {
        if (res.status != cache::L1LookupResult::Status::Hit || !res.response) {
            return false;
        }
        const auto& entry = *res.response;
        const int64_t age = entry.current_age_s(now_ns);
        const int64_t ttl =
            entry.freshness_lifetime_s > age ? (entry.freshness_lifetime_s - age) : 0;
        const auto action = cache::evaluate_reuse(
            req, req_base, entry.freshness_lifetime_s, age,
            entry.requires_revalidation, entry.forbid_stale, cfg.cache,
            entry.stale_while_revalidate_s);

        if (is_range_lookup) [[unlikely]] {
            if (action == cache::ReuseAction::ServeFresh && entry.status_code == 200) {
                if (res.eligible_for_l0 && worker_.l0().should_admit(key.hash)) {
                    worker_.l0().promote(key, res.observed_epoch, entry);
                }
                if (try_serve_range_from_cached(std::move(res.response), /*is_l2_hit=*/false, age,
                                                ttl)) {
                    WorkerStats::inc(worker_.stats().l1_hits);
                    return true;
                }
            } else if (action == cache::ReuseAction::OnlyIfCachedMiss) {
                send_only_if_cached_504();
                return true;
            }
            fallback_range_to_origin_bypass();
            return true;
        }

        if (action == cache::ReuseAction::ServeFresh) {
            WorkerStats::inc(worker_.stats().l1_hits);
            if (res.eligible_for_l0 && worker_.l0().should_admit(key.hash)) {
                worker_.l0().promote(key, res.observed_epoch, entry);
                if (debug_log_enabled()) [[unlikely]] {
                    log_debug("cache", "worker={} event=l0_promote host={} uri={}",
                              worker_.id(), format_logfmt_value(target_.normalized_authority),
                              format_safe_log_uri(target_.target_uri));
                }
            }
            serve_cached_hit(
                std::move(res.response), false, false, {}, std::nullopt, false, age, ttl);
            return true;
        }
        if (action == cache::ReuseAction::ServeStaleWhileRevalidate) {
            WorkerStats::inc(worker_.stats().stale_while_revalidate_hits);
            launch_swr_revalidation(
                key, is_head_on_get, res.observed_epoch, res.known_vary_names, res.response);
            serve_cached_hit(
                std::move(res.response), false, false, {}, std::nullopt, false, age, ttl,
                "stale-while-revalidate");
            return true;
        }
        if (action == cache::ReuseAction::OnlyIfCachedMiss) {
            send_only_if_cached_504();
            return true;
        }
        if (action == cache::ReuseAction::Revalidate) {
            consume_pending_head_materialized();
            pin_snapshot();
            auto& up = ensure_up();
            // SEC2-HIGH-08 + SEC3-MED-01: Keep start_inval_epoch_ strictly for primary_key_ and
            // store get_key_'s observed epoch separately in up.get_inval_epoch!
            if (is_head_on_get) {
                up.get_inval_epoch = res.observed_epoch;
            } else {
                start_inval_epoch_ = res.observed_epoch;
            }
            up.stale_entry = std::move(res.response);
            up.head_revalidating_get = is_head_on_get;
            enter_singleflight_or_fetch(res.known_vary_names, up.stale_entry->vary.vary_sig_hash);
            return true;
        }
        return false;
    };

    if (req.method == http::Method::Head) {
        auto get_res = worker_.cache_mgr().l1().lookup(get_key_, req, req_base, now_ns);
        if (handle_l1_hit(get_key_, get_res, /*is_head_on_get=*/true)) {
            return;
        }
    }

    auto l1_res = worker_.cache_mgr().l1().lookup(primary_key_, req, req_base, now_ns);
    if (l1_res.status != cache::L1LookupResult::Status::HitForMiss &&
        handle_l1_hit(primary_key_, l1_res, /*is_head_on_get=*/false)) {
        return;
    }
    if (req.method != http::Method::Head) {
        start_inval_epoch_ = worker_.cache_mgr().l1().current_epoch(primary_key_.hash);
    }

    // RangeLookup on L1 miss: check L2 (if configured & not HitForMiss) without joining
    // singleflight, otherwise fall back cleanly to origin bypass (or 504 on only-if-cached).
    if (is_range_lookup) [[unlikely]] {
        if (l1_res.status != cache::L1LookupResult::Status::HitForMiss &&
            worker_.cache_mgr().l2() != nullptr) {
            consume_pending_head_materialized();
            pin_snapshot();
            start_l2_or_upstream();
            return;
        }
        fallback_range_to_origin_bypass();
        return;
    }

    // Complete L1 miss (including HitForMiss, V161-MED-04): check client only-if-cached before
    // touching L2 or origin per RFC 9111 §5.2.1.7.
    if (is_only_if_cached()) {
        send_only_if_cached_504();
        return;
    }

    if (l1_res.status == cache::L1LookupResult::Status::HitForMiss) {
        pin_snapshot();
        WorkerStats::inc(worker_.stats().misses);
        ensure_up().bypass_coalesce = true;
        start_upstream_fetch(/*is_retry=*/false);
        return;
    }

    pin_snapshot();
    WorkerStats::inc(worker_.stats().misses);
    enter_singleflight_or_fetch(l1_res.known_vary_names, /*reval_vary_sig_hash=*/0);
}

void ClientConn::enter_singleflight_or_fetch(const std::vector<std::string>& known_vary_names,
                                             uint64_t reval_vary_sig_hash) {
    consume_pending_head_materialized();
    pin_snapshot();
    auto& up = ensure_up();
    const auto& cfg = *active_snap().cfg;
    const auto& req = req_head();
    const std::string_view req_base = req_head_buf();

    if (up.bypass_coalesce || req_cache_mode_ == cache::RequestCacheMode::NoCoalesce) {
        start_upstream_fetch(/*is_retry=*/false);
        return;
    }

    const bool unvaried_miss = known_vary_names.empty() && reval_vary_sig_hash == 0;
    if (unvaried_miss) {
        up.flight_key = primary_key_.raw;
        up.flight_hash = primary_key_.hash;
    } else {
        up.flight_key = cache::make_flight_key(
            primary_key_, known_vary_names, req, req_base, reval_vary_sig_hash);
        up.flight_hash = hash64(up.flight_key);
    }

    const auto join = worker_.cache_mgr().coalesce().join_or_lead(
        up.flight_key, worker_.id(), conn_id_, up.flight_hash);

    if (join.role == cache::JoinResult::Role::Leader) {
        up.is_flight_leader = true;
        up.flight_id = join.flight_id;
        up.flight_leader_gen = join.leader_gen;
        start_l2_or_upstream();
        return;
    }

    if (join.role == cache::JoinResult::Role::Waiter) {
        up.is_flight_waiter = true;
        up.was_coalesced_waiter = true;
        up.flight_id = join.flight_id;
        up.waiter_id = join.waiter_id;
        WorkerStats::inc(worker_.stats().coalesced_waiters);
        state_ = State::WaitingCoalesce;
        arm_timer(TimerKind::CoalesceWait, cfg.cache.singleflight_wait_timeout);
        update_client_interest();
        return;
    }

    start_upstream_fetch(/*is_retry=*/false);
}

void ClientConn::start_l2_or_upstream() {
    pin_snapshot();
    auto& up = ensure_up();
    auto* l2 = worker_.cache_mgr().l2();

    // PERF2-05 + GAP-CRIT-01: Single fused index check + read enqueue with strictly monotonic
    // per-ClientConn l2_read_id so timed-out or cross-transaction L2 completions never collide.
    if (!up.stale_entry && l2) {
        const int64_t now_wall = worker_.reactor().cached_wall_epoch_s();
        const uint64_t read_id = ++l2_read_seq_;
        up.l2_read_id = read_id;
        const cache::L2ReadTarget target{
            .fn = &on_l2_read_trampoline,
            .batch_fn = &on_l2_read_batch_trampoline,
            .ctx = &worker_,
            .conn_id = conn_id_,
            .flight_id = read_id,
        };
        if (l2->try_enqueue_read_fused(
                primary_key_, req_head(), req_head_buf(), now_wall, target)) {
            state_ = State::WaitingDiskRead;
            // SEC2-MED-05: Use dedicated DiskRead timer so timeout falls back to upstream cleanly.
            arm_timer(TimerKind::DiskRead, active_snap().cfg->cache.singleflight_wait_timeout);
            update_client_interest();
            return;
        }
        up.l2_read_id = 0;
    }

    if (req_cache_mode_ == cache::RequestCacheMode::RangeLookup) {
        const auto& cfg = *active_snap().cfg;
        const auto& req = req_head();
        const std::string_view req_base = req_head_buf();
        if (cfg.cache.respect_client_cache_control && req.has_flag(http::kHdrCacheControl)) {
            const auto req_cc = http::parse_cache_control(req.all_headers(req_base, "Cache-Control"));
            if (req_cc.only_if_cached) {
                const std::string cs = cfg.cache.cache_status_header
                                           ? http::format_cache_status({
                                                 .proxy_name = cfg.server.via_pseudonym,
                                                 .detail = "only-if-cached",
                                             })
                                           : std::string{};
                send_local_error(504, "Gateway Timeout\n", keep_alive_client_, cs);
                return;
            }
        }
        req_cache_mode_ = cache::RequestCacheMode::Bypass;
        WorkerStats::inc(worker_.stats().bypasses);
    }

    start_upstream_fetch(/*is_retry=*/false);
}

void ClientConn::on_disk_read_done(uint64_t flight_id, cache::L2ReadResult result) noexcept {
    try {
        on_disk_read_done_impl(flight_id, std::move(result));
    } catch (const std::exception& ex) {
        try {
            log_error("conn", "worker={} conn={} disk_read_exception={}", worker_.id(), conn_id_,
                      ex.what());
        } catch (...) {
        }
        destroy_self();
    } catch (...) {
        destroy_self();
    }
}

void ClientConn::on_disk_read_done_impl(uint64_t flight_id, cache::L2ReadResult result) {
    // GAP-CRIT-01: Match strictly against monotonic per-ClientConn l2_read_id!
    if (state_ != State::WaitingDiskRead || !up_ || flight_id == 0 ||
        flight_id != up_->l2_read_id) {
        return;
    }
    up_->l2_read_id = 0;
    cancel_timer();

    const bool is_range_lookup = (req_cache_mode_ == cache::RequestCacheMode::RangeLookup);

    if (result.hit && result.response) {
        const auto& cfg = *active_snap().cfg;
        const auto& req = req_head();
        const std::string_view req_base = req_head_buf();
        const MonotonicNs now_ns = worker_.reactor().cached_mono_ns();

        const uint64_t cur_epoch = worker_.cache_mgr().l1().current_epoch(primary_key_.hash);
        if (cur_epoch == start_inval_epoch_) {
            const int64_t age = result.response->current_age_s(now_ns);
            const int64_t ttl = result.response->freshness_lifetime_s > age
                                    ? (result.response->freshness_lifetime_s - age)
                                    : 0;
            const auto reuse = cache::evaluate_reuse(
                req, req_base, result.response->freshness_lifetime_s, age,
                result.response->requires_revalidation, result.response->forbid_stale, cfg.cache,
                result.response->stale_while_revalidate_s);

            if (reuse == cache::ReuseAction::ServeFresh &&
                (!is_range_lookup || result.response->status_code == 200)) {
                const bool promote_to_l1 = worker_.should_promote_l2(primary_key_.hash);
                bool valid_to_serve = true;
                if (promote_to_l1) {
                    const int64_t now_wall = worker_.reactor().cached_wall_epoch_s();
                    if (!worker_.cache_mgr().store(primary_key_, result.response,
                                                   start_inval_epoch_, &worker_.stats(), now_ns,
                                                   now_wall)) {
                        const uint64_t ep_after =
                            worker_.cache_mgr().l1().current_epoch(primary_key_.hash);
                        if (ep_after != start_inval_epoch_) {
                            start_inval_epoch_ = ep_after;
                            valid_to_serve = false;
                        }
                    }
                } else {
                    const uint64_t ep_now =
                        worker_.cache_mgr().l1().current_epoch(primary_key_.hash);
                    if (ep_now != start_inval_epoch_) {
                        start_inval_epoch_ = ep_now;
                        valid_to_serve = false;
                    }
                }
                if (valid_to_serve) {
                    if (is_range_lookup) {
                        if (try_serve_range_from_cached(std::move(result.response),
                                                        /*is_l2_hit=*/true, age, ttl)) {
                            WorkerStats::inc(worker_.stats().l2_hits);
                            return;
                        }
                    } else {
                        WorkerStats::inc(worker_.stats().l2_hits);
                        release_singleflight_cached_if_leader(result.response);
                        if (orphaned_) {
                            destroy_self();
                            return;
                        }
                        serve_cached_hit(std::move(result.response), /*is_l2_hit=*/true, false, {},
                                         std::nullopt, false, age, ttl);
                        return;
                    }
                }
            } else if (!is_range_lookup && reuse == cache::ReuseAction::ServeStaleWhileRevalidate &&
                       !orphaned_) {
                WorkerStats::inc(worker_.stats().stale_while_revalidate_hits);
                release_singleflight_pass_if_leader();
                launch_swr_revalidation(
                    primary_key_, /*is_head_on_get=*/false, start_inval_epoch_,
                    result.response->vary.header_names, result.response);
                serve_cached_hit(std::move(result.response), /*is_l2_hit=*/true, false, {},
                                 std::nullopt, false, age, ttl, "stale-while-revalidate");
                return;
            } else if (reuse == cache::ReuseAction::OnlyIfCachedMiss) {
                release_singleflight_pass_if_leader();
                if (orphaned_) {
                    destroy_self();
                    return;
                }
                const std::string cs = cfg.cache.cache_status_header
                                           ? http::format_cache_status({
                                                 .proxy_name = cfg.server.via_pseudonym,
                                                 .detail = "only-if-cached",
                                             })
                                           : std::string{};
                send_local_error(504, "Gateway Timeout\n", keep_alive_client_, cs);
                return;
            } else if (!is_range_lookup && reuse == cache::ReuseAction::Revalidate) {
                up_->stale_entry = std::move(result.response);
                start_upstream_fetch(/*is_retry=*/false);
                return;
            }
        } else {
            start_inval_epoch_ = cur_epoch;
        }
    }

    if (is_range_lookup) {
        const auto& cfg = *active_snap().cfg;
        const auto& req = req_head();
        const std::string_view req_base = req_head_buf();
        if (cfg.cache.respect_client_cache_control && req.has_flag(http::kHdrCacheControl)) {
            const auto req_cc = http::parse_cache_control(req.all_headers(req_base, "Cache-Control"));
            if (req_cc.only_if_cached) {
                const std::string cs = cfg.cache.cache_status_header
                                           ? http::format_cache_status({
                                                 .proxy_name = cfg.server.via_pseudonym,
                                                 .detail = "only-if-cached",
                                             })
                                           : std::string{};
                send_local_error(504, "Gateway Timeout\n", keep_alive_client_, cs);
                return;
            }
        }
        req_cache_mode_ = cache::RequestCacheMode::Bypass;
        WorkerStats::inc(worker_.stats().bypasses);
    }

    start_upstream_fetch(/*is_retry=*/false);
}

void ClientConn::on_coalesce_done(cache::CoalesceNotification notif) noexcept {
    try {
        on_coalesce_done_impl(std::move(notif));
    } catch (const std::exception& ex) {
        try {
            log_error("conn", "worker={} conn={} coalesce_exception={}", worker_.id(), conn_id_,
                      ex.what());
        } catch (...) {
        }
        destroy_self();
    } catch (...) {
        destroy_self();
    }
}

void ClientConn::on_coalesce_done_impl(cache::CoalesceNotification notif) {
    if (state_ != State::WaitingCoalesce || !up_ || notif.flight_id != up_->flight_id) {
        // SEC-04 + SEC2-CRIT-03: re-abort with exact leader_gen so healthy leaders are never killed!
        if (notif.outcome == cache::CoalesceOutcome::PromotedToLeader &&
            !notif.flight_key.empty()) {
            worker_.cache_mgr().coalesce().leader_abort(
                notif.flight_key, notif.flight_id, notif.leader_gen, notif.flight_hash);
        }
        return;
    }
    up_->is_flight_waiter = false;
    cancel_timer();

    if (notif.outcome == cache::CoalesceOutcome::CachedHit && notif.response) {
        const auto& cfg = *active_snap().cfg;
        const auto& req = req_head();
        const std::string_view req_base = req_head_buf();
        const MonotonicNs now_ns = worker_.reactor().cached_mono_ns();

        const bool vary_ok = notif.response->vary.matches(req, req_base);
        const int64_t age = notif.response->current_age_s(now_ns);
        const int64_t ttl = notif.response->freshness_lifetime_s > age
                                ? (notif.response->freshness_lifetime_s - age)
                                : 0;
        const auto reuse = cache::evaluate_reuse(
            req, req_base, notif.response->freshness_lifetime_s, age,
            notif.response->requires_revalidation, notif.response->forbid_stale, cfg.cache,
            notif.response->stale_while_revalidate_s);

        if (vary_ok && reuse == cache::ReuseAction::ServeFresh) {
            serve_cached_hit(std::move(notif.response), false, /*collapsed_waiter=*/true,
                             up_->stale_entry ? "stale" : "miss", std::nullopt, true, age, ttl);
            return;
        }

        // CONF-MED-04: Clear stale revalidation context & refresh epoch before bypassing to origin.
        up_->stale_entry.reset();
        up_->head_revalidating_get = false;
        if (req.method == http::Method::Head) {
            worker_.cache_mgr().l1().mark_head_entries_seen();
            start_inval_epoch_ = worker_.cache_mgr().l1().current_epoch_seq_cst(primary_key_.hash);
        } else {
            start_inval_epoch_ = worker_.cache_mgr().l1().current_epoch(primary_key_.hash);
        }
        up_->bypass_coalesce = true;
        start_upstream_fetch(/*is_retry=*/false);
        return;
    }

    if (notif.outcome == cache::CoalesceOutcome::PromotedToLeader) {
        up_->is_flight_leader = true;
        up_->flight_leader_gen = notif.leader_gen;
        up_->was_coalesced_waiter = false;
        const uint64_t cur_primary_ep =
            (req_head().method == http::Method::Head)
                ? (worker_.cache_mgr().l1().mark_head_entries_seen(),
                   worker_.cache_mgr().l1().current_epoch_seq_cst(primary_key_.hash))
                : worker_.cache_mgr().l1().current_epoch(primary_key_.hash);
        const bool get_invalidated =
            up_->head_revalidating_get &&
            (worker_.cache_mgr().l1().current_epoch(get_key_.hash) != up_->get_inval_epoch);
        if (cur_primary_ep != start_inval_epoch_ || get_invalidated) {
            up_->stale_entry.reset();
            up_->head_revalidating_get = false;
            start_inval_epoch_ = cur_primary_ep;
        }
        start_l2_or_upstream();
        return;
    }

    // PERF5-H1: Post-invalidation epoch mismatch -> re-enter L0/L1/Singleflight instead of
    // thundering-herding all waiters directly onto origin!
    if (notif.outcome == cache::CoalesceOutcome::RetryLookup) {
        up_->stale_entry.reset();
        up_->head_revalidating_get = false;
        if (++up_->coalesce_retries_ <= 2) {
            up_->was_coalesced_waiter = false;
            up_->bypass_coalesce = false;
            try_serve_from_l0_or_l1();
            return;
        }
        if (req_head().method == http::Method::Head) {
            worker_.cache_mgr().l1().mark_head_entries_seen();
            start_inval_epoch_ = worker_.cache_mgr().l1().current_epoch_seq_cst(primary_key_.hash);
        } else {
            start_inval_epoch_ = worker_.cache_mgr().l1().current_epoch(primary_key_.hash);
        }
        up_->bypass_coalesce = true;
        start_upstream_fetch(/*is_retry=*/false);
        return;
    }

    if (notif.outcome == cache::CoalesceOutcome::BypassToUpstream) {
        up_->stale_entry.reset();
        up_->head_revalidating_get = false;
        if (req_head().method == http::Method::Head) {
            worker_.cache_mgr().l1().mark_head_entries_seen();
            start_inval_epoch_ = worker_.cache_mgr().l1().current_epoch_seq_cst(primary_key_.hash);
        } else {
            start_inval_epoch_ = worker_.cache_mgr().l1().current_epoch(primary_key_.hash);
        }
        up_->bypass_coalesce = true;
        start_upstream_fetch(/*is_retry=*/false);
        return;
    }

    if (notif.outcome == cache::CoalesceOutcome::StaleIfError) {
        if (try_serve_waiter_stale_if_error(notif.response, /*collapsed_waiter=*/true)) {
            return;
        }
        send_local_error(502, "Bad Gateway\n", keep_alive_client_);
        return;
    }

    if (notif.outcome == cache::CoalesceOutcome::UpstreamTimeout) {
        if (try_serve_waiter_stale_if_error(nullptr, /*collapsed_waiter=*/true)) {
            return;
        }
        send_local_error(504, "Gateway Timeout\n", keep_alive_client_);
        return;
    }

    if (notif.outcome == cache::CoalesceOutcome::UpstreamError) {
        if (try_serve_waiter_stale_if_error(nullptr, /*collapsed_waiter=*/true)) {
            return;
        }
    }

    send_local_error(502, "Bad Gateway\n", keep_alive_client_);
}

bool ClientConn::try_serve_waiter_stale_if_error(
    std::shared_ptr<const cache::StoredResponse> candidate,
    bool collapsed_waiter) {
    if (orphaned_) {
        return false;
    }
    auto stale = candidate ? std::move(candidate) : (up_ ? up_->stale_entry : nullptr);
    if (!stale) {
        return false;
    }
    const auto& cfg = *active_snap().cfg;
    const auto& req = req_head();
    const std::string_view req_base = req_head_buf();
    const MonotonicNs now_ns = worker_.reactor().cached_mono_ns();
    if (!stale->vary.matches(req, req_base)) {
        return false;
    }
    const int64_t age = stale->current_age_s(now_ns);
    if (!cache::evaluate_stale_if_error(*stale, req, req_base, age, cfg.cache)) {
        return false;
    }
    WorkerStats::inc(worker_.stats().stale_if_error_hits);
    if (up_) {
        up_->stale_entry.reset();
    }
    serve_cached_hit(std::move(stale), /*is_l2_hit=*/false, collapsed_waiter, "stale",
                     std::nullopt, /*stored_flag=*/false, age, /*precomputed_ttl_s=*/0,
                     "stale-if-error");
    return true;
}

void ClientConn::release_singleflight_pass_if_leader() {
    if (up_ && up_->is_flight_leader) {
        up_->is_flight_leader = false;
        (void)worker_.cache_mgr().coalesce().finish_pass(
            up_->flight_key, up_->flight_id, up_->flight_leader_gen, up_->flight_hash);
    }
}

void ClientConn::release_singleflight_retry_if_leader() {
    if (up_ && up_->is_flight_leader) {
        up_->is_flight_leader = false;
        (void)worker_.cache_mgr().coalesce().finish_retry_lookup(
            up_->flight_key, up_->flight_id, up_->flight_leader_gen, up_->flight_hash);
    }
}

void ClientConn::release_singleflight_abort_if_leader() {
    if (up_ && up_->is_flight_leader) {
        up_->is_flight_leader = false;
        worker_.cache_mgr().coalesce().leader_abort(
            up_->flight_key, up_->flight_id, up_->flight_leader_gen, up_->flight_hash);
    }
}

void ClientConn::release_singleflight_error_if_leader() {
    if (up_ && up_->is_flight_leader) {
        up_->is_flight_leader = false;
        (void)worker_.cache_mgr().coalesce().finish_error(
            up_->flight_key, up_->flight_id, up_->flight_leader_gen, up_->flight_hash);
    }
}

void ClientConn::release_singleflight_timeout_if_leader() {
    if (up_ && up_->is_flight_leader) {
        up_->is_flight_leader = false;
        (void)worker_.cache_mgr().coalesce().finish_timeout(
            up_->flight_key, up_->flight_id, up_->flight_leader_gen, up_->flight_hash);
    }
}

void ClientConn::release_singleflight_stale_if_error_if_leader(
    std::shared_ptr<const cache::StoredResponse> stale_resp) {
    if (up_ && up_->is_flight_leader) {
        up_->is_flight_leader = false;
        (void)worker_.cache_mgr().coalesce().finish_stale_if_error(
            up_->flight_key, up_->flight_id, std::move(stale_resp), up_->flight_leader_gen,
            up_->flight_hash);
    }
}

void ClientConn::release_singleflight_cached_if_leader(
    std::shared_ptr<const cache::StoredResponse> resp) {
    if (up_ && up_->is_flight_leader) {
        up_->is_flight_leader = false;
        (void)worker_.cache_mgr().coalesce().finish_cached(
            up_->flight_key, up_->flight_id, std::move(resp), up_->flight_leader_gen,
            up_->flight_hash);
    }
}

void ClientConn::launch_swr_revalidation(
    const cache::PrimaryKey& /*lookup_key*/,
    bool is_head_on_get,
    uint64_t observed_epoch,
    std::span<const std::string> known_vary_names,
    const std::shared_ptr<const cache::StoredResponse>& stale_entry) {
    if (!stale_entry || worker_.is_draining() ||
        req_cache_mode_ == cache::RequestCacheMode::NoCoalesce) {
        return;
    }
    try {
        const auto& req = req_head();
        const std::string_view req_base = req_head_buf();
        if (req_base.empty()) return;

        const auto& snap = active_snap();
        if (cluster_idx_ >= snap.clusters.size()) return;

        BackgroundRevalParams rp;
        rp.cluster_idx = cluster_idx_;
        rp.cluster_name = snap.clusters[cluster_idx_].name;
        rp.primary_key = primary_key_;
        rp.get_key = get_key_;
        rp.head_revalidating_get = is_head_on_get;
        rp.start_inval_epoch = is_head_on_get
                                   ? worker_.cache_mgr().l1().current_epoch_seq_cst(primary_key_.hash)
                                   : observed_epoch;
        rp.get_inval_epoch = is_head_on_get ? observed_epoch : 0;
        // V200-CRIT-03 (#60 CRIT-01 / #62 HIGH-02): Always key singleflight off primary_key_
        // (matching enter_singleflight_or_fetch()) so HEAD-on-stale-GET SWR never leads a GET
        // flight and delivers a bodyless HEAD response to coalesced GET waiters!
        const bool unvaried = known_vary_names.empty() && stale_entry->vary.vary_sig_hash == 0;
        if (unvaried) {
            rp.flight_key = primary_key_.raw;
            rp.flight_hash = primary_key_.hash;
        } else {
            rp.flight_key = cache::make_flight_key(
                primary_key_, known_vary_names, req, req_base, stale_entry->vary.vary_sig_hash);
            rp.flight_hash = hash64(rp.flight_key);
        }
        rp.stale_entry = stale_entry;
        rp.route_ttl = route_ttl_;
        rp.upstream_target_uri =
            route_strip_prefix_
                ? upstream::RouteTable::apply_strip_prefix(target_.target_uri, route_matched_prefix_)
                : target_.target_uri;
        rp.normalized_host = target_.normalized_authority;
        rp.peer_ip = peer_ip_;
        rp.scheme = target_.scheme;
        rp.peer_is_trusted = target_.peer_is_trusted;
        rp.req_head = req;
        rp.req_head_buf.assign(req_base.data(), req_base.size());
        worker_.start_background_reval(std::move(rp));
    } catch (...) {
        // Never fail client if background SWR cannot start.
    }
}

} // namespace httpccache::proxy
