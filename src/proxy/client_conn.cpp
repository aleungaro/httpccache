#include "proxy/client_conn.hpp"

#include "http/cache_control.hpp"
#include "http/serializer.hpp"
#include "net/socket.hpp"
#include "proxy/worker.hpp"
#include "util/logger.hpp"
#include "util/string_util.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <format>
#include <sys/epoll.h>
#include <sys/uio.h>

namespace httpccache::proxy {

namespace {

void build_via_header_into(std::string& out,
                           std::string_view upstream_via,
                           std::string_view pseudonym) {
    out.clear();
    if (upstream_via.empty()) {
        if (out.capacity() < pseudonym.size() + 4) out.reserve(pseudonym.size() + 4);
        out.append("1.1 ");
        out.append(pseudonym);
    } else {
        const size_t need = upstream_via.size() + pseudonym.size() + 6;
        if (out.capacity() < need) out.reserve(need);
        out.append(upstream_via);
        out.append(", 1.1 ");
        out.append(pseudonym);
    }
}

http::ParserLimits make_parser_limits(const config::Config& cfg) noexcept {
    http::ParserLimits lim;
    lim.max_request_line_bytes = static_cast<size_t>(cfg.limits.max_request_line_bytes);
    lim.max_header_bytes = static_cast<size_t>(cfg.limits.max_header_bytes);
    lim.max_headers_count = cfg.limits.max_headers_count;
    lim.reject_dot_segments = cfg.cache.reject_dot_segments;
    return lim;
}

void invalidate_l1_and_l2_variant(cache::CacheManager& mgr,
                                  const cache::PrimaryKey& key,
                                  const cache::VaryRule& vary) {
    mgr.l1().invalidate_variant(key, vary);
    if (auto* l2 = mgr.l2()) {
        l2->invalidate(key.hash);
    }
}

void invalidate_l1_and_l2_all(cache::CacheManager& mgr, const cache::PrimaryKey& key) {
    mgr.l1().invalidate(key);
    if (auto* l2 = mgr.l2()) {
        l2->invalidate(key.hash);
    }
}

} // namespace

ClientConn::ClientConn(Worker& worker, uint64_t conn_id, UniqueFd client_fd, std::string peer_ip)
    : worker_(worker),
      conn_id_(conn_id),
      peer_ip_(std::move(peer_ip)),
      client_io_(std::move(client_fd)) {}

ClientConn::~ClientConn() {
    cancel_timer();
    if (is_flight_waiter_) {
        worker_.cache_mgr().coalesce().cancel_waiter(flight_key_, flight_id_, waiter_id_);
        is_flight_waiter_ = false;
    }
    if (is_flight_leader_) {
        worker_.cache_mgr().coalesce().leader_abort(flight_key_, flight_id_);
        is_flight_leader_ = false;
    }
    if (reserved_inflight_bytes_ > 0) {
        worker_.cache_mgr().release_inflight_bytes(reserved_inflight_bytes_);
        reserved_inflight_bytes_ = 0;
    }
    teardown_upstream(/*recycle_to_pool=*/false);
    worker_.reactor().remove_fd(client_tok_);
    client_io_.close();
}

const RuntimeSnapshot& ClientConn::active_snap() const noexcept {
    return txn_snap_ ? *txn_snap_ : *worker_.snapshot();
}

void ClientConn::pin_snapshot() {
    if (!txn_snap_) {
        txn_snap_ = worker_.snapshot();
    }
}

void ClientConn::free_cache_body_buf() noexcept {
    // SEC-13: release vector capacity so idle keep-alive conns never pin multi-MiB heap.
    std::vector<std::byte>{}.swap(cache_body_buf_);
}

void ClientConn::free_pending_body_buf() noexcept {
    std::vector<std::byte>{}.swap(pending_body_buf_);
    pending_body_off_ = 0;
}

VoidResult ClientConn::start() {
    const auto& cfg = *worker_.snapshot()->cfg;
    req_parser_.set_limits(make_parser_limits(cfg));
    req_parser_.reset(http::HttpParser::Mode::Request);
    state_ = State::ReadingReqHeaders;
    header_timer_armed_ = true;
    arm_timer(TimerKind::ClientHeader, cfg.limits.client_header_timeout);

    auto tok = worker_.reactor().add_fd(
        client_io_.fd(), EPOLLIN | EPOLLRDHUP,
        [this](uint32_t ev) { on_client_event(ev); });
    if (!tok) return std::unexpected(tok.error());
    client_tok_ = *tok;
    return {};
}

bool ClientConn::is_idle() const noexcept {
    return state_ == State::ReadingReqHeaders && req_parser_.head_buf().empty() &&
           client_read_buf_.empty() && client_write_buf_.empty() &&
           pending_body_buf_.empty() &&
           std::holds_alternative<std::monostate>(cached_handle_);
}

void ClientConn::force_abort_now() {
    state_ = State::Closed;
    cancel_timer();
    if (is_flight_waiter_) {
        worker_.cache_mgr().coalesce().cancel_waiter(flight_key_, flight_id_, waiter_id_);
        is_flight_waiter_ = false;
    }
    if (is_flight_leader_) {
        worker_.cache_mgr().coalesce().finish_error(flight_key_, flight_id_);
        is_flight_leader_ = false;
    }
    teardown_upstream(false);
    worker_.reactor().remove_fd(client_tok_);
    client_io_.close();
}

void ClientConn::arm_timer(TimerKind kind, std::chrono::milliseconds delay) noexcept {
    // PERF-04: O(1) deadline assignment checked by Worker's 100ms sweep (0 TimerHeap/timerfd syscalls).
    timer_kind_ = kind;
    deadline_ns_ = worker_.reactor().cached_mono_ns() + delay.count() * 1'000'000LL;
}

void ClientConn::cancel_timer() noexcept {
    timer_kind_ = TimerKind::None;
    deadline_ns_ = 0;
}

void ClientConn::abort_client_stall(uint16_t status_if_unsent) {
    // SEC-14: client upload/read stall must NOT penalize a healthy upstream backend!
    if (reserved_inflight_bytes_ > 0) {
        worker_.cache_mgr().release_inflight_bytes(reserved_inflight_bytes_);
        reserved_inflight_bytes_ = 0;
    }
    free_cache_body_buf();
    free_pending_body_buf();
    release_singleflight_pass_if_leader();
    teardown_upstream(/*recycle_to_pool=*/false);
    WorkerStats::inc(worker_.stats().client_errors);

    if (orphaned_ || client_headers_sent_ || status_if_unsent == 0) {
        destroy_self();
        return;
    }
    send_local_error(status_if_unsent,
                     std::string(http::default_reason_phrase(status_if_unsent)) + "\n", false);
}

void ClientConn::on_timeout() {
    if (state_ == State::Closed) return;
    const TimerKind kind = timer_kind_;
    cancel_timer();

    if (orphaned_ || kind == TimerKind::OrphanFetch) {
        if (is_flight_leader_) {
            worker_.cache_mgr().coalesce().leader_abort(flight_key_, flight_id_);
            is_flight_leader_ = false;
        }
        destroy_self();
        return;
    }

    switch (kind) {
        case TimerKind::CoalesceWait:
            if (is_flight_waiter_) {
                worker_.cache_mgr().coalesce().cancel_waiter(flight_key_, flight_id_, waiter_id_);
                is_flight_waiter_ = false;
            }
            send_local_error(504, "Gateway Timeout\n", false);
            return;
        case TimerKind::ClientBody:
            abort_client_stall(408);
            return;
        case TimerKind::ClientWrite:
            if (state_ == State::StreamingUpstreamBody) {
                abort_client_stall(0);
            } else {
                destroy_self();
            }
            return;
        case TimerKind::UpstreamConnect:
            handle_upstream_io_error(/*during_connect=*/true);
            return;
        case TimerKind::UpstreamHeader:
        case TimerKind::UpstreamBody:
            handle_upstream_io_error(/*during_connect=*/false);
            return;
        case TimerKind::Idle:
        case TimerKind::ClientHeader:
        case TimerKind::OrphanFetch:
        case TimerKind::None:
            destroy_self();
            return;
    }
}

void ClientConn::update_client_interest() noexcept {
    if (orphaned_ || !client_tok_.valid() || state_ == State::Closed) return;

    uint32_t mask = EPOLLRDHUP;
    const bool has_pending_write =
        !client_write_buf_.empty() || !pending_body_buf_.empty() ||
        !std::holds_alternative<std::monostate>(cached_handle_);
    if (has_pending_write) {
        mask |= EPOLLOUT;
    }

    const bool want_read =
        (state_ == State::ReadingReqHeaders && client_read_buf_.remaining_capacity() > 0) ||
        (state_ == State::StreamingToUpstream && !upstream_req_body_done_ &&
         upstream_write_buf_.size() < kHighWater && client_read_buf_.remaining_capacity() > 0);
    if (want_read && !client_eof_) {
        mask |= EPOLLIN;
    }

    worker_.reactor().mod_fd(client_tok_, mask);
}

void ClientConn::update_upstream_interest() noexcept {
    if (!upstream_tok_.valid() || state_ == State::Closed) return;

    if (state_ == State::ConnectingUpstream) {
        worker_.reactor().mod_fd(upstream_tok_, EPOLLOUT | EPOLLERR | EPOLLHUP);
        return;
    }

    uint32_t mask = EPOLLRDHUP;
    if (!upstream_write_buf_.empty()) {
        mask |= EPOLLOUT;
    }
    const bool client_backpressured =
        !orphaned_ && !buffering_for_cache_ &&
        (!pending_body_buf_.empty() || client_write_buf_.size() >= kHighWater);
    if (!client_backpressured &&
        (state_ == State::StreamingToUpstream || state_ == State::ReadingUpstreamHeaders ||
         state_ == State::StreamingUpstreamBody)) {
        mask |= EPOLLIN;
    }

    // SEC-14: while client write backpressure pauses upstream reads, run client_write_timeout
    // rather than penalizing a healthy upstream with body_timeout!
    if (state_ == State::StreamingUpstreamBody && !orphaned_) {
        const auto& snap = active_snap();
        if (client_backpressured && timer_kind_ != TimerKind::ClientWrite) {
            arm_timer(TimerKind::ClientWrite, snap.cfg->limits.client_write_timeout);
        } else if (!client_backpressured && timer_kind_ == TimerKind::ClientWrite) {
            arm_timer(TimerKind::UpstreamBody, snap.clusters[cluster_idx_].cfg.body_timeout);
        }
    }

    worker_.reactor().mod_fd(upstream_tok_, mask);
}

void ClientConn::on_client_event(uint32_t events) {
    if (state_ == State::Closed || orphaned_) return;

    if ((events & EPOLLERR) != 0u) {
        close_client_side_or_orphan();
        return;
    }

    if ((events & (EPOLLIN | EPOLLRDHUP | EPOLLHUP)) != 0u) {
        read_from_client();
        if (state_ == State::Closed || orphaned_) return;
    }

    if ((events & EPOLLOUT) != 0u) {
        flush_to_client();
        if (state_ == State::Closed || orphaned_) return;
    }

    if (client_eof_ && state_ == State::ReadingReqHeaders && client_read_buf_.empty()) {
        destroy_self();
        return;
    }

    update_client_interest();
}

void ClientConn::on_pipelined_resume() {
    if (state_ == State::Closed || orphaned_) return;
    if (state_ == State::ReadingReqHeaders && !client_read_buf_.empty()) {
        read_from_client();
        if (state_ != State::Closed && !orphaned_) {
            update_client_interest();
        }
    }
}

void ClientConn::read_from_client() {
    // Pull available bytes from socket into client_read_buf_ (up to hard cap).
    while (!client_eof_ && client_read_buf_.remaining_capacity() > 0) {
        auto dst = client_read_buf_.prepare_write(
            std::min<size_t>(16 * 1024, client_read_buf_.remaining_capacity()));
        if (dst.empty()) break;
        const auto io = client_io_.read(dst);
        if (io.status == net::IoStatus::Ok) {
            client_read_buf_.commit(io.bytes);
            if (io.bytes < dst.size()) break;
        } else if (io.status == net::IoStatus::WouldBlock) {
            break;
        } else if (io.status == net::IoStatus::Eof) {
            client_eof_ = true;
            break;
        } else {
            close_client_side_or_orphan();
            return;
        }
    }

    if (state_ == State::ReadingReqHeaders && !client_read_buf_.empty()) {
        const auto res = req_parser_.consume_head(client_read_buf_.readable());
        client_read_buf_.consume(res.consumed);
        if (res.status == http::HttpParser::StepStatus::Error) {
            WorkerStats::inc(worker_.stats().client_errors);
            send_local_error(
                static_cast<uint16_t>(res.error),
                std::string(http::default_reason_phrase(static_cast<uint16_t>(res.error))) + "\n",
                /*keep_alive=*/false);
            return;
        }
        if (res.status == http::HttpParser::StepStatus::HeadComplete) {
            handle_parsed_request();
            return;
        }
        if (client_eof_) {
            destroy_self();
            return;
        }
        // SEC-12: arm client_header_timeout ONCE per request (strict total deadline against Slowloris).
        if (!header_timer_armed_) {
            header_timer_armed_ = true;
            arm_timer(TimerKind::ClientHeader, worker_.snapshot()->cfg->limits.client_header_timeout);
        }
    } else if (state_ == State::StreamingToUpstream && !upstream_req_body_done_ &&
               !client_read_buf_.empty()) {
        const auto& cfg = *active_snap().cfg;
        // SEC-11 & SEC-02: cap body slice to guaranteed writable headroom in upstream_write_buf_
        // so slow-upstream backpressure never triggers false 400 or dropped framing.
        const size_t avail_write = upstream_write_buf_.remaining_capacity();
        if (avail_write >= 64) {
            const size_t max_in = std::min(client_read_buf_.size(), avail_write - 48);
            const auto slice = client_read_buf_.readable().subspan(0, max_in);
            const uint64_t max_req_body = cfg.limits.max_request_body_bytes;
            const auto res = req_parser_.consume_body(
                slice,
                [this, max_req_body](std::span<const std::byte> chunk) -> bool {
                    req_body_bytes_consumed_ = true;
                    req_body_bytes_received_ += chunk.size();
                    if (req_body_bytes_received_ > max_req_body) {
                        req_body_too_large_ = true;
                        return false;
                    }
                    if (req_parser_.head().framing == http::BodyFraming::Chunked) {
                        const std::string framed = http::format_chunk(chunk);
                        return upstream_write_buf_.append(framed);
                    }
                    return upstream_write_buf_.append(chunk);
                });
            client_read_buf_.consume(res.consumed);
            if (req_body_too_large_) {
                WorkerStats::inc(worker_.stats().client_errors);
                teardown_upstream(false);
                send_local_error(413, "Content Too Large\n", false);
                return;
            }
            if (res.status == http::HttpParser::StepStatus::Error) {
                WorkerStats::inc(worker_.stats().client_errors);
                teardown_upstream(false);
                send_local_error(static_cast<uint16_t>(res.error), "Bad Request\n", false);
                return;
            }
            if (res.status == http::HttpParser::StepStatus::BodyComplete) {
                if (req_parser_.head().framing == http::BodyFraming::Chunked) {
                    if (!upstream_write_buf_.append(http::kFinalChunk)) {
                        teardown_upstream(false);
                        destroy_self();
                        return;
                    }
                }
                upstream_req_body_done_ = true;
                arm_timer(TimerKind::UpstreamHeader,
                          active_snap().clusters[cluster_idx_].cfg.header_timeout);
            }
        }
        send_to_upstream();
    } else if (client_eof_ && state_ != State::ReadingReqHeaders) {
        close_client_side_or_orphan();
    }
}

void ClientConn::handle_parsed_request() {
    // PERF-02: use raw snapshot pointer during synchronous fast path (0 cross-core lock xadd!).
    const auto& snap = active_snap();
    const auto& cfg = *snap.cfg;
    req_start_mono_ns_ = worker_.reactor().cached_mono_ns();
    WorkerStats::inc(worker_.stats().requests_total);

    const auto& req = req_parser_.head();
    const std::string_view req_base = req_parser_.head_buf();

    keep_alive_client_ = req.keep_alive && !force_close_after_txn_ && !worker_.is_draining() &&
                         (requests_served_ + 1 < cfg.limits.max_requests_per_connection);

    // Check declared Content-Length body ceiling
    if (req.has_content_length && req.content_length > cfg.limits.max_request_body_bytes) {
        WorkerStats::inc(worker_.stats().client_errors);
        send_local_error(413, "Content Too Large\n", false);
        return;
    }

    // Via loop detection -> 508 Loop Detected (O(1) bitmask skip when no Via header)
    if (http::check_via_loop(req, req_base, cfg.server.via_pseudonym, cfg.server.max_via_hops)) {
        WorkerStats::inc(worker_.stats().client_errors);
        send_local_error(508, "Loop Detected\n", false);
        return;
    }

    // Normalize scheme, Host authority, and target URI in place (Anti-Differential Invariant)
    if (auto norm = cache::normalize_request_target_into(target_, req, req_base, peer_ip_, cfg.server);
        !norm) {
        WorkerStats::inc(worker_.stats().client_errors);
        const uint16_t code = (norm.error().code == ErrorCode::LimitExceeded) ? 421 : 400;
        send_local_error(code, std::string(http::default_reason_phrase(code)) + "\n", false);
        return;
    }

    // Route lookup (Host + longest segment-boundary prefix)
    const size_t qpos = target_.target_uri.find('?');
    const std::string_view norm_path =
        (qpos == std::string_view::npos) ? std::string_view(target_.target_uri)
                                         : std::string_view(target_.target_uri).substr(0, qpos);
    const auto route = snap.routes.match(target_.normalized_authority, norm_path);
    if (!route) {
        // SEC-01: never reuse keep-alive connection when an unconsumed request body remains!
        const bool can_keep_alive =
            keep_alive_client_ && (req_parser_.state() == http::HttpParser::State::Complete);
        send_local_error(404, "No Route\n", can_keep_alive);
        return;
    }

    cluster_idx_ = route->cluster_idx;
    route_cache_enabled_ = cfg.cache.enabled && route->cache_enabled;
    route_strip_prefix_ = route->strip_prefix;
    if (route_strip_prefix_) {
        route_matched_prefix_.assign(route->matched_prefix);
    }

    req_cache_mode_ = route_cache_enabled_
                          ? cache::classify_request_cache_mode(req, req_base)
                          : cache::RequestCacheMode::Bypass;

    if (req_cache_mode_ == cache::RequestCacheMode::Bypass) {
        pin_snapshot();
        WorkerStats::inc(worker_.stats().bypasses);
        start_upstream_fetch(/*is_retry=*/false);
        return;
    }

    // PERF-03: build PrimaryKey into reusable member string (0 mallocs on steady-state hits).
    cache::build_primary_key_into(
        primary_key_, req.method, target_.scheme, target_.normalized_authority, target_.target_uri);
    if (req.method == http::Method::Head) {
        cache::build_primary_key_into(
            get_key_, http::Method::Get, target_.scheme, target_.normalized_authority,
            target_.target_uri);
    }
    start_inval_epoch_ = worker_.cache_mgr().l1().current_epoch(primary_key_.hash);

    try_serve_from_l0_or_l1();
}

void ClientConn::try_serve_from_l0_or_l1() {
    const auto& cfg = *active_snap().cfg;
    const auto& req = req_parser_.head();
    const std::string_view req_base = req_parser_.head_buf();
    const MonotonicNs now_ns = req_start_mono_ns_;

    // 1. Thread-local lock-free L0 hot cache (0 locks, 0 atomic writes, 0 heap allocs!).
    auto try_l0_key = [&](const cache::PrimaryKey& key) -> bool {
        if (auto l0_hit = worker_.l0().lookup(key, req, req_base, now_ns)) {
            const int64_t age = l0_hit->current_age_s(now_ns);
            const auto action = cache::evaluate_reuse(
                req, req_base, l0_hit->freshness_lifetime_s, age,
                /*requires_revalidation=*/false, l0_hit->forbid_stale, cfg.cache);
            if (action == cache::ReuseAction::ServeFresh) {
                WorkerStats::inc(worker_.stats().l0_hits);
                serve_cached_hit(std::move(l0_hit), false, false, {}, std::nullopt, false);
                return true;
            }
        }
        return false;
    };

    if (req.method == http::Method::Head) {
        if (try_l0_key(get_key_)) return;
    }
    if (try_l0_key(primary_key_)) return;

    // 2. Shared 64-shard S3-FIFO L1 cache.
    auto handle_l1_hit = [&](const cache::PrimaryKey& key,
                             cache::L1LookupResult& res,
                             bool is_head_on_get) -> bool {
        if (res.status != cache::L1LookupResult::Status::Hit || !res.response) {
            return false;
        }
        const auto& entry = *res.response;
        const int64_t age = entry.current_age_s(now_ns);
        const auto action = cache::evaluate_reuse(
            req, req_base, entry.freshness_lifetime_s, age,
            entry.requires_revalidation, entry.forbid_stale, cfg.cache);

        if (action == cache::ReuseAction::ServeFresh) {
            WorkerStats::inc(worker_.stats().l1_hits);
            if (res.eligible_for_l0) {
                worker_.l0().promote(key, res.observed_epoch, entry);
                if (Logger::instance().should_log(LogLevel::Debug)) [[unlikely]] {
                    log_debug("cache", "worker={} event=l0_promote host={} uri={}",
                              worker_.id(), target_.normalized_authority, target_.target_uri);
                }
            }
            // PERF-08: move shared_ptr instead of copying (saves 2 atomic refcount RMWs).
            serve_cached_hit(std::move(res.response), false, false, {}, std::nullopt, false);
            return true;
        }
        if (action == cache::ReuseAction::OnlyIfCachedMiss) {
            const std::string cs = cfg.cache.cache_status_header
                                       ? http::format_cache_status({
                                             .proxy_name = cfg.server.via_pseudonym,
                                             .detail = "only-if-cached",
                                         })
                                       : std::string{};
            send_local_error(504, "Gateway Timeout\n", keep_alive_client_, cs);
            return true;
        }
        if (action == cache::ReuseAction::Revalidate) {
            pin_snapshot();
            stale_entry_ = std::move(res.response);
            head_revalidating_get_ = is_head_on_get;
            enter_singleflight_or_fetch(res.known_vary_names, stale_entry_->vary.vary_sig_hash);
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
    if (l1_res.status == cache::L1LookupResult::Status::HitForMiss) {
        pin_snapshot();
        WorkerStats::inc(worker_.stats().misses);
        bypass_coalesce_ = true;
        start_upstream_fetch(/*is_retry=*/false);
        return;
    }
    if (handle_l1_hit(primary_key_, l1_res, /*is_head_on_get=*/false)) {
        return;
    }

    // Complete L1 miss: check client only-if-cached before touching L2/origin.
    if (req.has_flag(http::kHdrCacheControl)) {
        const auto req_cc = http::parse_cache_control(req.all_headers(req_base, "Cache-Control"));
        if (cfg.cache.respect_client_cache_control && req_cc.only_if_cached) {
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

    pin_snapshot();
    WorkerStats::inc(worker_.stats().misses);
    enter_singleflight_or_fetch(l1_res.known_vary_names, /*reval_vary_sig_hash=*/0);
}

void ClientConn::enter_singleflight_or_fetch(const std::vector<std::string>& known_vary_names,
                                             uint64_t reval_vary_sig_hash) {
    pin_snapshot();
    const auto& cfg = *active_snap().cfg;
    const auto& req = req_parser_.head();
    const std::string_view req_base = req_parser_.head_buf();

    if (bypass_coalesce_ || req_cache_mode_ == cache::RequestCacheMode::NoCoalesce) {
        start_upstream_fetch(/*is_retry=*/false);
        return;
    }

    flight_key_ = cache::make_flight_key(
        primary_key_, known_vary_names, req, req_base, reval_vary_sig_hash);
    const auto join = worker_.cache_mgr().coalesce().join_or_lead(
        flight_key_, worker_.id(), conn_id_);

    if (join.role == cache::JoinResult::Role::Leader) {
        is_flight_leader_ = true;
        flight_id_ = join.flight_id;
        start_l2_or_upstream();
        return;
    }

    if (join.role == cache::JoinResult::Role::Waiter) {
        is_flight_waiter_ = true;
        was_coalesced_waiter_ = true;
        flight_id_ = join.flight_id;
        waiter_id_ = join.waiter_id;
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
    auto* l2 = worker_.cache_mgr().l2();
    const int64_t now_wall = worker_.reactor().now_wall_epoch_s();

    // Only probe L2 on cold misses (not revalidations) when L2 index has a candidate.
    if (!stale_entry_ && l2 && l2->may_contain(primary_key_.hash, now_wall)) {
        std::vector<http::OwnedHeader> req_hdrs;
        const auto& req = req_parser_.head();
        const std::string_view req_base = req_parser_.head_buf();
        req_hdrs.reserve(req.headers.size());
        for (const auto& h : req.headers) {
            req_hdrs.push_back(http::OwnedHeader{
                .name = std::string(h.name.view(req_base)),
                .value = std::string(h.value.view(req_base)),
            });
        }

        const uint64_t cid = conn_id_;
        const uint64_t fid = flight_id_;
        Worker* wptr = &worker_;
        if (l2->try_enqueue_read(primary_key_, std::move(req_hdrs),
                                 [wptr, cid, fid](cache::L2ReadResult res) {
                                     wptr->post(EvDiskReadDone{
                                         .conn_id = cid,
                                         .flight_id = fid,
                                         .result = std::move(res),
                                     });
                                 })) {
            state_ = State::WaitingDiskRead;
            arm_timer(TimerKind::CoalesceWait, active_snap().cfg->cache.singleflight_wait_timeout);
            update_client_interest();
            return;
        }
        WorkerStats::inc(worker_.stats().l2_read_sheds);
    }

    start_upstream_fetch(/*is_retry=*/false);
}

void ClientConn::on_disk_read_done(uint64_t flight_id, cache::L2ReadResult result) {
    if (state_ != State::WaitingDiskRead || flight_id != flight_id_) return;
    cancel_timer();

    if (result.hit && result.response) {
        const auto& cfg = *active_snap().cfg;
        const auto& req = req_parser_.head();
        const std::string_view req_base = req_parser_.head_buf();
        const MonotonicNs now_ns = worker_.reactor().cached_mono_ns();

        // SEC-09: verify invalidation epoch before promoting or serving an L2 entry!
        const uint64_t cur_epoch = worker_.cache_mgr().l1().current_epoch(primary_key_.hash);
        if (cur_epoch == start_inval_epoch_) {
            const int64_t age = result.response->current_age_s(now_ns);
            const auto reuse = cache::evaluate_reuse(
                req, req_base, result.response->freshness_lifetime_s, age,
                result.response->requires_revalidation, result.response->forbid_stale, cfg.cache);

            if (reuse == cache::ReuseAction::ServeFresh) {
                if (worker_.cache_mgr().store(
                        primary_key_, result.response, start_inval_epoch_, &worker_.stats())) {
                    WorkerStats::inc(worker_.stats().l2_hits);
                    release_singleflight_cached_if_leader(result.response);
                    if (orphaned_) {
                        destroy_self();
                        return;
                    }
                    serve_cached_hit(std::move(result.response), /*is_l2_hit=*/true, false, {},
                                     std::nullopt, false);
                    return;
                }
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
            } else if (reuse == cache::ReuseAction::Revalidate) {
                stale_entry_ = std::move(result.response);
                start_upstream_fetch(/*is_retry=*/false);
                return;
            }
        }
        // Invalidated mid-read or client bypass -> refresh from upstream cleanly.
        start_inval_epoch_ = cur_epoch;
    }

    start_upstream_fetch(/*is_retry=*/false);
}

void ClientConn::on_coalesce_done(cache::CoalesceNotification notif) {
    if (state_ != State::WaitingCoalesce || notif.flight_id != flight_id_) {
        // SEC-04: if this waiter timed out / changed state before receiving PromotedToLeader,
        // re-abort the flight immediately so it never blackholes!
        if (notif.outcome == cache::CoalesceOutcome::PromotedToLeader &&
            !notif.flight_key.empty()) {
            worker_.cache_mgr().coalesce().leader_abort(notif.flight_key, notif.flight_id);
        }
        return;
    }
    is_flight_waiter_ = false;
    cancel_timer();

    if (notif.outcome == cache::CoalesceOutcome::CachedHit && notif.response) {
        const auto& cfg = *active_snap().cfg;
        const auto& req = req_parser_.head();
        const std::string_view req_base = req_parser_.head_buf();
        const MonotonicNs now_ns = worker_.reactor().cached_mono_ns();

        const bool vary_ok = notif.response->vary.matches(req, req_base);
        const auto reuse = cache::evaluate_reuse(
            req, req_base, notif.response->freshness_lifetime_s,
            notif.response->current_age_s(now_ns), notif.response->requires_revalidation,
            notif.response->forbid_stale, cfg.cache);

        if (vary_ok && reuse == cache::ReuseAction::ServeFresh) {
            serve_cached_hit(std::move(notif.response), false, /*collapsed_waiter=*/true,
                             stale_entry_ ? "stale" : "miss", std::nullopt, true);
            return;
        }

        bypass_coalesce_ = true;
        start_upstream_fetch(/*is_retry=*/false);
        return;
    }

    if (notif.outcome == cache::CoalesceOutcome::PromotedToLeader) {
        is_flight_leader_ = true;
        was_coalesced_waiter_ = false;
        start_l2_or_upstream();
        return;
    }

    if (notif.outcome == cache::CoalesceOutcome::BypassToUpstream) {
        bypass_coalesce_ = true;
        start_upstream_fetch(/*is_retry=*/false);
        return;
    }

    send_local_error(502, "Bad Gateway\n", keep_alive_client_);
}

void ClientConn::serve_cached_hit(CachedPayloadHandle handle,
                                  bool is_l2_hit,
                                  bool collapsed_waiter,
                                  std::string_view fwd_reason,
                                  std::optional<uint16_t> fwd_status,
                                  bool stored_flag) {
    const auto& cfg = *active_snap().cfg;
    const auto& req = req_parser_.head();
    const std::string_view req_base = req_parser_.head_buf();
    const MonotonicNs now_ns = worker_.reactor().cached_mono_ns();

    uint16_t status_code = 200;
    std::string_view reason;
    std::string_view etag;
    std::optional<int64_t> lm_s;
    std::string_view upstream_via;
    std::span<const http::OwnedHeader> stored_hdrs;
    int64_t age_s = 0;
    int64_t ttl_s = 0;
    size_t sh_len = 0;
    size_t body_len = 0;

    std::visit(
        [&](const auto& ptr) {
            using T = std::decay_t<decltype(ptr)>;
            if constexpr (!std::is_same_v<T, std::monostate>) {
                status_code = ptr->status_code;
                reason = ptr->reason_phrase;
                etag = ptr->etag;
                lm_s = ptr->last_modified_epoch_s;
                upstream_via = ptr->upstream_via;
                stored_hdrs = ptr->headers;
                age_s = ptr->current_age_s(now_ns);
                ttl_s = ptr->remaining_ttl_s(now_ns);
                sh_len = ptr->static_hdr_len;
                body_len = ptr->body_len;
            }
        },
        handle);

    // Evaluate client conditional headers (O(1) bitmask skip when no conditionals present)
    const auto cond = cache::evaluate_client_conditionals(req, req_base, status_code, etag, lm_s);
    if (Logger::instance().should_log(LogLevel::Debug)) [[unlikely]] {
        const bool is_l0 = std::holds_alternative<cache::LocalResponsePtr>(handle);
        std::string_view tier = "l1_hit";
        if (fwd_reason == "stale" && fwd_status == 304) {
            tier = "reval_304";
        } else if (collapsed_waiter) {
            tier = "coalesced";
        } else if (!fwd_reason.empty()) {
            tier = stored_flag ? "miss_stored" : "miss";
        } else if (is_l2_hit) {
            tier = "l2_hit";
        } else if (is_l0) {
            tier = "l0_hit";
        }
        const uint16_t eff_status =
            (cond == cache::ClientConditionalAction::Return412)
                ? 412u
                : (cond == cache::ClientConditionalAction::Return304 ? 304u : status_code);
        const auto& clusters = active_snap().clusters;
        const std::string_view up_name =
            (cluster_idx_ < clusters.size()) ? std::string_view(clusters[cluster_idx_].cfg.name)
                                             : std::string_view("-");
        const std::string_view ep =
            backend_endpoint_key_.empty() ? std::string_view("-") : std::string_view(backend_endpoint_key_);
        const int64_t dur_us =
            std::max<int64_t>(0, (now_ns - req_start_mono_ns_) / 1000LL);
        log_debug("access",
                  "worker={} peer={} method={} host={} uri={} status={} cache={} upstream={} "
                  "backend={} age_s={} ttl_s={} dur_us={}",
                  worker_.id(), peer_ip_, http::to_string(req.method),
                  target_.normalized_authority, target_.target_uri, eff_status, tier,
                  up_name, ep, age_s, ttl_s, dur_us);
    }
    if (cond != cache::ClientConditionalAction::ServeFull) {
        cs_scratch_.clear();
        if (cfg.cache.cache_status_header) {
            const bool pure_hit = fwd_reason.empty();
            http::format_cache_status_into(cs_scratch_, http::CacheStatusInfo{
                .proxy_name = cfg.server.via_pseudonym,
                .hit = pure_hit,
                .ttl_s = pure_hit ? std::optional<int64_t>(ttl_s) : std::nullopt,
                .fwd = fwd_reason,
                .fwd_status = fwd_status,
                .stored = stored_flag,
                .collapsed = collapsed_waiter,
                .detail = is_l2_hit ? "l2-hit" : "",
            });
        }
        if (cond == cache::ClientConditionalAction::Return412) {
            send_local_error(412, "", keep_alive_client_, cs_scratch_);
            return;
        }
        build_via_header_into(via_scratch_, upstream_via, cfg.server.via_pseudonym);
        const std::string r304 = cache::format_cached_304_response(
            stored_hdrs, age_s, via_scratch_, cs_scratch_, keep_alive_client_, req.minor_version);
        if (!client_write_buf_.append(r304)) {
            destroy_self();
            return;
        }
        state_ = State::FlushingClient;
        flush_to_client();
        if (state_ == State::FlushingClient) {
            pin_snapshot();
            arm_timer(TimerKind::ClientWrite, cfg.limits.client_write_timeout);
        }
        return;
    }

    // PERF-03: Zero-allocation per-second cached prefix on L0 HTTP/1.1 keep-alive pure hits!
    const bool pure_hit = fwd_reason.empty();
    if (auto* l0_ptr = std::get_if<cache::LocalResponsePtr>(&handle);
        l0_ptr && *l0_ptr && pure_hit && keep_alive_client_ && req.minor_version == 1 && !is_l2_hit) {
        const auto& lr = **l0_ptr;
        if (lr.cached_prefix_age_s != age_s ||
            lr.cached_prefix_has_cs != cfg.cache.cache_status_header ||
            lr.cached_prefix_via_pseudo != cfg.server.via_pseudonym) {
            build_via_header_into(via_scratch_, upstream_via, cfg.server.via_pseudonym);
            cs_scratch_.clear();
            if (cfg.cache.cache_status_header) {
                http::format_cache_status_into(cs_scratch_, http::CacheStatusInfo{
                    .proxy_name = cfg.server.via_pseudonym,
                    .hit = true,
                    .ttl_s = ttl_s,
                });
            }
            http::format_dynamic_response_prefix_into(lr.cached_prefix, http::DynamicPrefixOptions{
                .status_code = status_code,
                .reason = reason,
                .age_s = age_s,
                .via_value = via_scratch_,
                .cache_status_value = cs_scratch_,
                .keep_alive = true,
                .client_minor_version = 1,
            });
            lr.cached_prefix_age_s = age_s;
            lr.cached_prefix_has_cs = cfg.cache.cache_status_header;
            lr.cached_prefix_via_pseudo.assign(cfg.server.via_pseudonym);
        }
        cached_handle_ = std::move(handle);
        active_prefix_view_ = std::get<cache::LocalResponsePtr>(cached_handle_)->cached_prefix;
    } else {
        build_via_header_into(via_scratch_, upstream_via, cfg.server.via_pseudonym);
        cs_scratch_.clear();
        if (cfg.cache.cache_status_header) {
            http::format_cache_status_into(cs_scratch_, http::CacheStatusInfo{
                .proxy_name = cfg.server.via_pseudonym,
                .hit = pure_hit,
                .ttl_s = pure_hit ? std::optional<int64_t>(ttl_s) : std::nullopt,
                .fwd = fwd_reason,
                .fwd_status = fwd_status,
                .stored = stored_flag,
                .collapsed = collapsed_waiter,
                .detail = is_l2_hit ? "l2-hit" : "",
            });
        }
        http::format_dynamic_response_prefix_into(dynamic_prefix_, http::DynamicPrefixOptions{
            .status_code = status_code,
            .reason = reason,
            .age_s = age_s,
            .via_value = via_scratch_,
            .cache_status_value = cs_scratch_,
            .keep_alive = keep_alive_client_,
            .client_minor_version = req.minor_version,
        });
        cached_handle_ = std::move(handle);
        active_prefix_view_ = dynamic_prefix_;
    }

    prefix_off_ = 0;
    storage_off_ = 0;
    storage_end_ = (req.method == http::Method::Head) ? sh_len : (sh_len + body_len);

    // PERF-04: flush optimistically BEFORE arming write timer (0 timers on synchronous hits!).
    state_ = State::FlushingClient;
    flush_to_client();
    if (state_ == State::FlushingClient) {
        pin_snapshot();
        arm_timer(TimerKind::ClientWrite, cfg.limits.client_write_timeout);
    }
}

void ClientConn::send_local_error(uint16_t status,
                                  std::string_view body,
                                  bool keep_alive,
                                  std::string_view cache_status) {
    if (orphaned_) {
        destroy_self();
        return;
    }
    if (Logger::instance().should_log(LogLevel::Debug)) [[unlikely]] {
        const MonotonicNs now_ns = worker_.reactor().cached_mono_ns();
        const int64_t dur_us = req_start_mono_ns_ > 0
                                   ? std::max<int64_t>(0, (now_ns - req_start_mono_ns_) / 1000LL)
                                   : 0;
        const std::string_view host_sv =
            target_.normalized_authority.empty() ? std::string_view("-")
                                                 : std::string_view(target_.normalized_authority);
        const std::string_view uri_sv =
            target_.target_uri.empty() ? std::string_view("-")
                                       : std::string_view(target_.target_uri);
        log_debug("access",
                  "worker={} peer={} method={} host={} uri={} status={} cache=local_error dur_us={}",
                  worker_.id(), peer_ip_, http::to_string(req_parser_.head().method),
                  host_sv, uri_sv, status, dur_us);
    }
    keep_alive_client_ = keep_alive;
    const std::string raw = http::format_local_response(status, body, keep_alive, cache_status);
    client_write_buf_.clear();
    if (!client_write_buf_.append(raw)) {
        destroy_self();
        return;
    }
    state_ = State::FlushingClient;
    flush_to_client();
    if (state_ == State::FlushingClient) {
        arm_timer(TimerKind::ClientWrite, worker_.snapshot()->cfg->limits.client_write_timeout);
    }
}

void ClientConn::start_upstream_fetch(bool is_retry) {
    pin_snapshot();
    const auto& snap = active_snap();
    const auto& cfg = *snap.cfg;
    const auto& cluster = snap.clusters[cluster_idx_];
    const MonotonicNs now_ns = worker_.reactor().cached_mono_ns();

    const std::optional<size_t> exclude = is_retry ? backend_idx_ : std::nullopt;
    const size_t bidx = worker_.balancer().pick(cluster, now_ns, exclude);
    const auto& backend = cluster.backends[bidx];

    backend_idx_ = bidx;
    backend_endpoint_key_ = backend.endpoint_key;
    upstream_start_mono_ns_ = now_ns;
    upstream_req_bytes_written_ = false;
    upstream_resp_bytes_received_ = false;
    upstream_req_body_done_ = (req_parser_.state() == http::HttpParser::State::Complete);
    upstream_write_buf_.clear();
    upstream_read_buf_.clear();
    free_cache_body_buf();
    free_pending_body_buf();
    buffering_for_cache_ = false;
    stream_chunked_to_client_ = false;
    client_headers_sent_ = false;
    pending_final_chunk_ = false;
    prelim_decision_valid_ = false;

    const auto& req = req_parser_.head();
    const std::string_view req_base = req_parser_.head_buf();

    if (route_strip_prefix_) {
        upstream_target_uri_ =
            upstream::RouteTable::apply_strip_prefix(target_.target_uri, route_matched_prefix_);
    } else {
        upstream_target_uri_.assign(target_.target_uri);
    }

    resp_parser_.set_limits(make_parser_limits(cfg));
    resp_parser_.reset(http::HttpParser::Mode::Response, req.method == http::Method::Head);

    http::UpstreamRequestOptions uopts;
    uopts.method = req.method_raw.view(req_base);
    uopts.target_uri = upstream_target_uri_;
    uopts.normalized_host = target_.normalized_authority;
    uopts.peer_ip = peer_ip_;
    uopts.scheme = target_.scheme;
    uopts.peer_is_trusted = target_.peer_is_trusted;
    uopts.via_pseudonym = cfg.server.via_pseudonym;
    uopts.keep_alive = true;
    uopts.strip_expect = req.expect_100_continue && !client_read_buf_.empty();

    if (stale_entry_) {
        uopts.strip_client_conditionals = true;
        if (!stale_entry_->etag.empty()) uopts.if_none_match = stale_entry_->etag;
        if (!stale_entry_->last_modified.empty()) uopts.if_modified_since = stale_entry_->last_modified;
    }

    const std::string req_head = http::serialize_upstream_request_head(req, req_base, uopts);
    if (!upstream_write_buf_.append(req_head)) {
        release_singleflight_error_if_leader();
        send_local_error(431, "Request Header Fields Too Large\n", false);
        return;
    }

    // SEC-11: drain initial request body bytes checking size limits, headroom, AND parse errors!
    if (!upstream_req_body_done_ && !client_read_buf_.empty()) {
        const size_t avail_write = upstream_write_buf_.remaining_capacity();
        if (avail_write >= 64) {
            const size_t max_in = std::min(client_read_buf_.size(), avail_write - 48);
            const auto slice = client_read_buf_.readable().subspan(0, max_in);
            const uint64_t max_req_body = cfg.limits.max_request_body_bytes;
            const auto br = req_parser_.consume_body(
                slice,
                [this, max_req_body](std::span<const std::byte> chunk) -> bool {
                    req_body_bytes_consumed_ = true;
                    req_body_bytes_received_ += chunk.size();
                    if (req_body_bytes_received_ > max_req_body) {
                        req_body_too_large_ = true;
                        return false;
                    }
                    if (req_parser_.head().framing == http::BodyFraming::Chunked) {
                        return upstream_write_buf_.append(http::format_chunk(chunk));
                    }
                    return upstream_write_buf_.append(chunk);
                });
            client_read_buf_.consume(br.consumed);
            if (req_body_too_large_) {
                WorkerStats::inc(worker_.stats().client_errors);
                release_singleflight_pass_if_leader();
                send_local_error(413, "Content Too Large\n", false);
                return;
            }
            if (br.status == http::HttpParser::StepStatus::Error) {
                WorkerStats::inc(worker_.stats().client_errors);
                release_singleflight_pass_if_leader();
                send_local_error(static_cast<uint16_t>(br.error), "Bad Request\n", false);
                return;
            }
            if (br.status == http::HttpParser::StepStatus::BodyComplete) {
                if (req_parser_.head().framing == http::BodyFraming::Chunked) {
                    if (!upstream_write_buf_.append(http::kFinalChunk)) {
                        release_singleflight_error_if_leader();
                        destroy_self();
                        return;
                    }
                }
                upstream_req_body_done_ = true;
            }
        }
    }

    worker_.balancer().on_request_start(backend_endpoint_key_);
    upstream_started_in_balancer_ = true;

    // PERF-09: acquire warm keep-alive socket WITH live Reactor FdToken (0 epoll_ctl syscalls!).
    upstream::UpstreamPool::PooledConn pooled =
        is_retry ? upstream::UpstreamPool::PooledConn{}
                 : worker_.pool().acquire_with_token(backend_endpoint_key_);
    bool connected_now = false;
    if (pooled.fd.valid()) {
        upstream_reused_ = true;
        connected_now = true;
        upstream_io_ = net::PlainTcpTransport(std::move(pooled.fd));
        const uint32_t init_ev = EPOLLOUT | EPOLLIN | EPOLLRDHUP;
        if (pooled.tok.valid()) {
            upstream_tok_ = pooled.tok;
            worker_.reactor().rebind_cb(
                upstream_tok_, init_ev, [this](uint32_t ev) { on_upstream_event(ev); });
        } else {
            auto tok = worker_.reactor().add_fd(
                upstream_io_.fd(), init_ev, [this](uint32_t ev) { on_upstream_event(ev); });
            if (!tok) {
                handle_upstream_io_error(/*during_connect=*/true);
                return;
            }
            upstream_tok_ = *tok;
        }
    } else {
        upstream_reused_ = false;
        auto conn_res = net::connect_nonblocking(backend.resolved, connected_now);
        if (!conn_res) {
            handle_upstream_io_error(/*during_connect=*/true);
            return;
        }
        upstream_io_ = net::PlainTcpTransport(std::move(*conn_res));
        const uint32_t init_ev = connected_now ? (EPOLLOUT | EPOLLIN | EPOLLRDHUP)
                                               : (EPOLLOUT | EPOLLERR | EPOLLHUP);
        auto tok = worker_.reactor().add_fd(
            upstream_io_.fd(), init_ev, [this](uint32_t ev) { on_upstream_event(ev); });
        if (!tok) {
            handle_upstream_io_error(/*during_connect=*/true);
            return;
        }
        upstream_tok_ = *tok;
    }

    if (connected_now) {
        state_ = State::StreamingToUpstream;
        if (!upstream_req_body_done_) {
            arm_timer(TimerKind::ClientBody, cfg.limits.client_body_timeout);
        } else {
            arm_timer(TimerKind::UpstreamHeader, cluster.cfg.header_timeout);
        }
        send_to_upstream();
    } else {
        state_ = State::ConnectingUpstream;
        arm_timer(TimerKind::UpstreamConnect, cluster.cfg.connect_timeout);
    }
    if (Logger::instance().should_log(LogLevel::Debug)) [[unlikely]] {
        log_debug("upstream",
                  "worker={} event=fetch upstream={} backend={} reused={} retry={} uri={}",
                  worker_.id(), cluster.cfg.name, backend_endpoint_key_,
                  upstream_reused_ ? 1 : 0, is_retry ? 1 : 0, upstream_target_uri_);
    }
    update_client_interest();
}

void ClientConn::on_upstream_event(uint32_t events) {
    if (state_ == State::Closed) return;

    if (state_ == State::ConnectingUpstream) {
        if ((events & (EPOLLERR | EPOLLHUP)) != 0u ||
            net::check_connect_error(upstream_io_.fd()) != 0) {
            handle_upstream_io_error(/*during_connect=*/true);
            return;
        }
        state_ = State::StreamingToUpstream;
        const auto& snap = active_snap();
        if (!upstream_req_body_done_) {
            arm_timer(TimerKind::ClientBody, snap.cfg->limits.client_body_timeout);
        } else {
            arm_timer(TimerKind::UpstreamHeader, snap.clusters[cluster_idx_].cfg.header_timeout);
        }
        send_to_upstream();
        return;
    }

    if ((events & EPOLLERR) != 0u) {
        handle_upstream_io_error(false);
        return;
    }

    if ((events & EPOLLOUT) != 0u && !upstream_write_buf_.empty()) {
        send_to_upstream();
        if (state_ == State::Closed || !upstream_tok_.valid()) return;
    }

    if ((events & (EPOLLIN | EPOLLRDHUP | EPOLLHUP)) != 0u) {
        read_from_upstream();
        if (state_ == State::Closed || !upstream_tok_.valid()) return;
    }

    update_upstream_interest();
    update_client_interest();
}

void ClientConn::send_to_upstream() {
    while (!upstream_write_buf_.empty()) {
        const auto span = upstream_write_buf_.readable();
        struct iovec iov{};
        iov.iov_base = const_cast<std::byte*>(span.data());
        iov.iov_len = span.size();

        const auto io = upstream_io_.writev(std::span<const struct iovec>{&iov, 1});
        if (io.status == net::IoStatus::Ok) {
            if (io.bytes > 0) upstream_req_bytes_written_ = true;
            upstream_write_buf_.consume(io.bytes);
            if (io.bytes < span.size()) break;
        } else if (io.status == net::IoStatus::WouldBlock) {
            break;
        } else {
            handle_upstream_io_error(false);
            return;
        }
    }

    if (upstream_write_buf_.empty() && upstream_req_body_done_ &&
        state_ == State::StreamingToUpstream) {
        state_ = State::ReadingUpstreamHeaders;
    }
    update_upstream_interest();
    update_client_interest();
}

void ClientConn::read_from_upstream() {
    bool upstream_eof = false;

    // SEC-02: cap read chunk to 16 KiB when streaming unbuffered so client_write_buf_
    // (128 KiB cap, paused at 64 KiB) always has ample headroom for chunk framing + kFinalChunk.
    const size_t max_read_this_tick =
        (!buffering_for_cache_ && state_ == State::StreamingUpstreamBody)
            ? std::min<size_t>(16 * 1024, upstream_read_buf_.remaining_capacity())
            : upstream_read_buf_.remaining_capacity();
    size_t read_total = 0;

    while (read_total < max_read_this_tick && upstream_read_buf_.remaining_capacity() > 0) {
        const size_t want = std::min<size_t>(16 * 1024, max_read_this_tick - read_total);
        auto dst = upstream_read_buf_.prepare_write(want);
        if (dst.empty()) break;

        const auto io = upstream_io_.read(dst);
        if (io.status == net::IoStatus::Ok) {
            upstream_resp_bytes_received_ = true;
            upstream_read_buf_.commit(io.bytes);
            read_total += io.bytes;
            if (io.bytes < dst.size()) break;
        } else if (io.status == net::IoStatus::WouldBlock) {
            break;
        } else if (io.status == net::IoStatus::Eof) {
            upstream_eof = true;
            break;
        } else {
            handle_upstream_io_error(false);
            return;
        }
    }

    // Process headers (looping in case 1xx interim + final response arrived in same read)
    while ((state_ == State::StreamingToUpstream || state_ == State::ReadingUpstreamHeaders) &&
           !upstream_read_buf_.empty()) {
        const auto res = resp_parser_.consume_head(upstream_read_buf_.readable());
        upstream_read_buf_.consume(res.consumed);
        if (res.status == http::HttpParser::StepStatus::Error) {
            handle_upstream_io_error(false);
            return;
        }
        if (res.status == http::HttpParser::StepStatus::HeadComplete) {
            handle_upstream_headers();
            if (state_ == State::Closed || !upstream_tok_.valid()) return;
            if (state_ != State::ReadingUpstreamHeaders) break;
        } else {
            break;
        }
    }

    // Process body bytes
    if (state_ == State::StreamingUpstreamBody) {
        if (!upstream_read_buf_.empty()) {
            const auto res = resp_parser_.consume_body(
                upstream_read_buf_.readable(),
                [this](std::span<const std::byte> chunk) -> bool {
                    handle_upstream_body_chunk(chunk);
                    return state_ != State::Closed;
                });
            upstream_read_buf_.consume(res.consumed);
            if (state_ == State::Closed) return;
            if (res.status == http::HttpParser::StepStatus::Error) {
                handle_upstream_io_error(false);
                return;
            }
            if (res.status == http::HttpParser::StepStatus::BodyComplete) {
                finish_upstream_response();
                return;
            }
        }

        if (upstream_eof) {
            if (resp_parser_.head().framing == http::BodyFraming::CloseDelimited) {
                (void)resp_parser_.finish_close_delimited();
                finish_upstream_response();
                return;
            }
            handle_upstream_io_error(false);
            return;
        }
    } else if (upstream_eof) {
        handle_upstream_io_error(false);
        return;
    }

    if (!orphaned_ && (!client_write_buf_.empty() || !pending_body_buf_.empty())) {
        flush_to_client();
    }
}

bool ClientConn::append_passthrough_response_headers(std::string_view fwd_reason,
                                                     bool include_content_length) {
    const auto& cfg = *active_snap().cfg;
    const auto& req = req_parser_.head();
    const auto& resp = resp_parser_.head();
    const std::string_view resp_base = resp_parser_.head_buf();

    const auto nominated = http::collect_connection_nominated(resp, resp_base);
    auto is_nom = [&](std::string_view n) {
        for (const auto& s : nominated) {
            if (ascii_iequals(s, n)) return true;
        }
        return false;
    };

    cs_scratch_.clear();
    if (cfg.cache.cache_status_header) {
        http::format_cache_status_into(cs_scratch_, http::CacheStatusInfo{
            .proxy_name = cfg.server.via_pseudonym,
            .fwd = fwd_reason,
            .fwd_status = resp.status_code,
        });
    }

    std::string hdrs;
    hdrs.reserve(512);
    const std::string_view reason =
        resp.reason.empty() ? http::default_reason_phrase(resp.status_code)
                            : resp.reason.view(resp_base);
    hdrs += std::format("HTTP/1.{} {} {}\r\n", req.minor_version == 0 ? 0 : 1,
                        resp.status_code, reason);

    std::string up_via;
    for (const auto& h : resp.headers) {
        const std::string_view name = h.name.view(resp_base);
        const std::string_view val = h.value.view(resp_base);
        if (http::is_fixed_hop_by_hop(name) || is_nom(name) ||
            ascii_iequals(name, "Content-Length")) {
            continue;
        }
        if (ascii_iequals(name, "Via")) {
            if (!up_via.empty()) up_via += ", ";
            up_via.append(val);
            continue;
        }
        hdrs += name;
        hdrs += ": ";
        hdrs += val;
        hdrs += "\r\n";
    }
    build_via_header_into(via_scratch_, up_via, cfg.server.via_pseudonym);
    hdrs.append("Via: ");
    hdrs.append(via_scratch_);
    hdrs.append("\r\n");
    if (!cs_scratch_.empty()) {
        hdrs.append("Cache-Status: ");
        hdrs.append(cs_scratch_);
        hdrs.append("\r\n");
    }
    const bool suppress_cl = (resp.status_code == 204 ||
                              (resp.status_code >= 100 && resp.status_code <= 199));
    if (include_content_length && resp.has_content_length && !suppress_cl) {
        hdrs += std::format("Content-Length: {}\r\n", resp.content_length);
    } else if (stream_chunked_to_client_) {
        hdrs += "Transfer-Encoding: chunked\r\n";
    }
    hdrs += keep_alive_client_ ? "Connection: keep-alive\r\n\r\n" : "Connection: close\r\n\r\n";

    if (!client_write_buf_.append(hdrs)) {
        return false;
    }
    client_headers_sent_ = true;
    return true;
}

void ClientConn::handle_upstream_headers() {
    const auto& snap = active_snap();
    const auto& cfg = *snap.cfg;
    const auto& req = req_parser_.head();
    const std::string_view req_base = req_parser_.head_buf();
    const auto& resp = resp_parser_.head();
    const std::string_view resp_base = resp_parser_.head_buf();

    // Relay 1xx interim responses (e.g. 100 Continue) without caching (SEC-17 & SEC-20).
    if (resp.status_code >= 100 && resp.status_code <= 199) {
        if (resp.status_code == 100 && req.minor_version >= 1 && !orphaned_) {
            if (!client_write_buf_.append("HTTP/1.1 100 Continue\r\n\r\n")) {
                teardown_upstream(false);
                destroy_self();
                return;
            }
            flush_to_client();
            if (state_ == State::Closed) return;
        }
        resp_parser_.reset(http::HttpParser::Mode::Response, req.method == http::Method::Head);
        // SEC-20: keep State::StreamingToUpstream if client body is still being uploaded!
        if (upstream_req_body_done_ && upstream_write_buf_.empty()) {
            state_ = State::ReadingUpstreamHeaders;
        }
        return;
    }

    // SEC-01: if upstream replied early before the client finished sending its request body,
    // force Connection: close on client so leftover body bytes can never be smuggled as req #2!
    if (!upstream_req_body_done_) {
        keep_alive_client_ = false;
    }

    // RFC 9111 §4.4: unsafe method returning 2xx/3xx invalidates target + same-origin Location/Content-Location
    if (!http::is_safe_method(req.method) && resp.status_code >= 200 && resp.status_code <= 399) {
        const auto keys = cache::collect_invalidation_keys(
            req.method, resp.status_code, target_, resp, resp_base);
        worker_.cache_mgr().invalidate_keys(keys, &worker_.stats());
        if (Logger::instance().should_log(LogLevel::Debug)) [[unlikely]] {
            log_debug("cache", "worker={} event=invalidate method={} status={} host={} uri={} keys={}",
                      worker_.id(), http::to_string(req.method), resp.status_code,
                      target_.normalized_authority, target_.target_uri, keys.size());
        }
    }

    // Handle 304 Not Modified on conditional revalidation
    if (stale_entry_ && resp.status_code == 304) {
        const MonotonicNs resp_mono = worker_.reactor().cached_mono_ns();
        const int64_t resp_wall = worker_.reactor().now_wall_epoch_s();
        auto merged = cache::merge_304_response(
            *stale_entry_, req, req_base, resp, resp_base,
            req_start_mono_ns_, resp_mono, resp_wall, cfg.cache);

        const cache::PrimaryKey& store_key = head_revalidating_get_ ? get_key_ : primary_key_;
        if (merged.etag_mismatch || merged.should_evict || !merged.updated) {
            // SEC-09: invalidate both L1 and L2!
            invalidate_l1_and_l2_variant(worker_.cache_mgr(), store_key, stale_entry_->vary);
            release_singleflight_pass_if_leader();
        } else {
            WorkerStats::inc(worker_.stats().revalidations_304);
            // SEC-18: if 304 changed Vary, evict old stale variant so it can't keep serving!
            if (merged.updated->vary != stale_entry_->vary) {
                invalidate_l1_and_l2_variant(worker_.cache_mgr(), store_key, stale_entry_->vary);
                start_inval_epoch_ = worker_.cache_mgr().l1().current_epoch(store_key.hash);
            }
            (void)worker_.cache_mgr().store(
                store_key, merged.updated, start_inval_epoch_, &worker_.stats());
            release_singleflight_cached_if_leader(merged.updated);
        }

        const bool recycle = resp.keep_alive && upstream_req_body_done_ &&
                             upstream_read_buf_.empty() && !worker_.is_draining();
        teardown_upstream(recycle);

        if (orphaned_) {
            destroy_self();
            return;
        }
        if (merged.updated) {
            serve_cached_hit(std::move(merged.updated), false, false, "stale", 304,
                             !merged.should_evict);
        } else {
            send_local_error(502, "Bad Gateway\n", false);
        }
        return;
    }

    // If HEAD revalidated a stale GET and got 200, invalidate the outdated GET entry in L1+L2 (SEC-09).
    if (head_revalidating_get_ && stale_entry_ && resp.status_code == 200) {
        invalidate_l1_and_l2_all(worker_.cache_mgr(), get_key_);
    }

    // Decide whether to buffer this response for L1 storage OR immediately fan-out & stream pass-through
    const size_t declared_len = resp.has_content_length ? static_cast<size_t>(resp.content_length) : 0;
    const MonotonicNs now_mono = worker_.reactor().cached_mono_ns();
    const int64_t now_wall = worker_.reactor().now_wall_epoch_s();
    prelim_decision_ = cache::evaluate_storability(
        req, req_base, resp, resp_base, declared_len, /*complete=*/true,
        req_start_mono_ns_, now_mono, now_wall, cfg.cache);
    prelim_decision_valid_ = resp.has_content_length;

    const bool can_buffer =
        route_cache_enabled_ && req_cache_mode_ != cache::RequestCacheMode::Bypass &&
        prelim_decision_.should_store && resp.framing != http::BodyFraming::CloseDelimited &&
        (!resp.has_content_length || resp.content_length <= cfg.cache.max_object_bytes);

    if (can_buffer) {
        const size_t reserve_sz = resp.has_content_length ? declared_len : 16 * 1024;
        if (worker_.cache_mgr().try_reserve_inflight_bytes(reserve_sz)) {
            reserved_inflight_bytes_ = reserve_sz;
            buffering_for_cache_ = true;
            if (resp.has_content_length) {
                cache_body_buf_.reserve(declared_len);
            }
        }
    }

    if (!buffering_for_cache_) {
        if (stale_entry_) {
            invalidate_l1_and_l2_variant(
                worker_.cache_mgr(),
                head_revalidating_get_ ? get_key_ : primary_key_,
                stale_entry_->vary);
        }
        if (prelim_decision_.should_mark_hit_for_miss &&
            req_cache_mode_ == cache::RequestCacheMode::Cacheable) {
            worker_.cache_mgr().l1().put_hit_for_miss(primary_key_, 30, now_mono);
        }
        release_singleflight_pass_if_leader();

        if (orphaned_) {
            teardown_upstream(false);
            destroy_self();
            return;
        }

        const std::string_view fwd =
            (req_cache_mode_ == cache::RequestCacheMode::Bypass)
                ? "bypass"
                : (stale_entry_ ? "stale" : "miss");

        const bool is_bodyless = (resp_parser_.state() == http::HttpParser::State::Complete &&
                                  !resp.has_content_length);
        stream_chunked_to_client_ =
            !is_bodyless && !resp.has_content_length && req.minor_version == 1;
        if (!is_bodyless && !resp.has_content_length && req.minor_version == 0) {
            keep_alive_client_ = false;
        }

        if (!append_passthrough_response_headers(fwd, /*include_content_length=*/true)) {
            teardown_upstream(false);
            destroy_self();
            return;
        }
    }

    if (resp_parser_.state() == http::HttpParser::State::Complete) {
        finish_upstream_response();
        return;
    }

    state_ = State::StreamingUpstreamBody;
    arm_timer(TimerKind::UpstreamBody, snap.clusters[cluster_idx_].cfg.body_timeout);
}

void ClientConn::handle_upstream_body_chunk(std::span<const std::byte> data) {
    if (data.empty()) return;

    if (buffering_for_cache_) {
        const size_t max_obj = static_cast<size_t>(active_snap().cfg->cache.max_object_bytes);
        const size_t new_len = cache_body_buf_.size() + data.size();
        if (new_len <= max_obj) {
            if (new_len > reserved_inflight_bytes_) {
                const size_t delta = new_len - reserved_inflight_bytes_;
                if (worker_.cache_mgr().try_reserve_inflight_bytes(delta)) {
                    reserved_inflight_bytes_ += delta;
                } else {
                    switch_buffered_to_passthrough();
                }
            }
            if (buffering_for_cache_) {
                cache_body_buf_.insert(cache_body_buf_.end(), data.begin(), data.end());
                return;
            }
        } else {
            switch_buffered_to_passthrough();
        }
    }

    if (state_ == State::Closed) return;

    if (orphaned_) {
        teardown_upstream(false);
        destroy_self();
        return;
    }

    // SEC-02: if pending_body_buf_ is still draining, append cleanly to it instead of overflowing
    // client_write_buf_; otherwise check client_write_buf_.append() return value strictly!
    if (!pending_body_buf_.empty()) {
        pending_body_buf_.insert(pending_body_buf_.end(), data.begin(), data.end());
    } else if (stream_chunked_to_client_) {
        const std::string framed = http::format_chunk(data);
        if (!client_write_buf_.append(framed)) {
            teardown_upstream(false);
            destroy_self();
            return;
        }
    } else {
        if (!client_write_buf_.append(data)) {
            teardown_upstream(false);
            destroy_self();
            return;
        }
    }

    flush_to_client();
    if (state_ != State::Closed) {
        update_upstream_interest();
    }
}

void ClientConn::switch_buffered_to_passthrough() {
    buffering_for_cache_ = false;
    if (reserved_inflight_bytes_ > 0) {
        worker_.cache_mgr().release_inflight_bytes(reserved_inflight_bytes_);
        reserved_inflight_bytes_ = 0;
    }
    worker_.cache_mgr().l1().put_hit_for_miss(
        primary_key_, 30, worker_.reactor().cached_mono_ns());
    release_singleflight_pass_if_leader();

    if (orphaned_) {
        free_cache_body_buf();
        return;
    }

    const auto& req = req_parser_.head();
    stream_chunked_to_client_ = (req.minor_version == 1);
    if (!stream_chunked_to_client_) keep_alive_client_ = false;

    // SEC-20: use unified header serializer (strips Connection-nominated headers & emits Via).
    if (!append_passthrough_response_headers(stale_entry_ ? "stale" : "miss",
                                             /*include_content_length=*/false)) {
        free_cache_body_buf();
        teardown_upstream(false);
        destroy_self();
        return;
    }

    // SEC-02: move buffered prefix (up to 2 MiB!) into pending_body_buf_ and drain incrementally
    // via flush_to_client() instead of overflowing 128 KiB client_write_buf_!
    if (!cache_body_buf_.empty()) {
        pending_body_buf_ = std::move(cache_body_buf_);
        pending_body_off_ = 0;
        free_cache_body_buf();
        drain_pending_body_into_write_buf();
    }
}

void ClientConn::drain_pending_body_into_write_buf() {
    while (pending_body_off_ < pending_body_buf_.size()) {
        const size_t avail = client_write_buf_.remaining_capacity();
        if (avail < 64) break;
        const size_t rem = pending_body_buf_.size() - pending_body_off_;
        const size_t chunk_cap = stream_chunked_to_client_ ? (avail - 32) : avail;
        const size_t take = std::min<size_t>({rem, chunk_cap, 32 * 1024});
        const std::span<const std::byte> slice{pending_body_buf_.data() + pending_body_off_, take};
        bool ok = false;
        if (stream_chunked_to_client_) {
            ok = client_write_buf_.append(http::format_chunk(slice));
        } else {
            ok = client_write_buf_.append(slice);
        }
        if (!ok) break;
        pending_body_off_ += take;
    }

    if (pending_body_off_ >= pending_body_buf_.size() && !pending_body_buf_.empty()) {
        free_pending_body_buf();
    }

    if (pending_body_buf_.empty() && pending_final_chunk_) {
        if (client_write_buf_.append(http::kFinalChunk)) {
            pending_final_chunk_ = false;
        }
    }
}

void ClientConn::finish_upstream_response() {
    const auto& snap = active_snap();
    const auto& cfg = *snap.cfg;
    const auto& req = req_parser_.head();
    const std::string_view req_base = req_parser_.head_buf();
    const auto& resp = resp_parser_.head();
    const std::string_view resp_base = resp_parser_.head_buf();

    const bool recycle = resp.keep_alive && resp.framing != http::BodyFraming::CloseDelimited &&
                         upstream_req_body_done_ && upstream_read_buf_.empty() &&
                         !worker_.is_draining();
    const bool is_5xx = (resp.status_code >= 500 && resp.status_code <= 599);
    const MonotonicNs resp_mono = worker_.reactor().cached_mono_ns();
    const int64_t resp_wall = worker_.reactor().now_wall_epoch_s();

    if (upstream_started_in_balancer_) {
        const double rtt_us =
            static_cast<double>(std::max<MonotonicNs>(1, resp_mono - upstream_start_mono_ns_)) / 1000.0;
        worker_.balancer().on_request_done(
            backend_endpoint_key_, is_5xx, rtt_us, snap.clusters[cluster_idx_].cfg, resp_mono);
        upstream_started_in_balancer_ = false;
    }
    teardown_upstream(recycle);

    if (buffering_for_cache_) {
        buffering_for_cache_ = false;
        // PERF-12: reuse prelim_decision_ when Content-Length matched actual body size.
        const cache::StoreDecision decision =
            (prelim_decision_valid_ && resp.has_content_length &&
             cache_body_buf_.size() == resp.content_length)
                ? prelim_decision_
                : cache::evaluate_storability(req, req_base, resp, resp_base,
                                              cache_body_buf_.size(), /*complete=*/true,
                                              req_start_mono_ns_, resp_mono, resp_wall, cfg.cache);

        auto stored_resp = cache::build_stored_response(
            resp, resp_base, cache_body_buf_, decision, resp_mono, resp_wall);

        free_cache_body_buf();
        if (reserved_inflight_bytes_ > 0) {
            worker_.cache_mgr().release_inflight_bytes(reserved_inflight_bytes_);
            reserved_inflight_bytes_ = 0;
        }

        bool stored = false;
        if (decision.should_store) {
            stored = worker_.cache_mgr().store(
                primary_key_, stored_resp, start_inval_epoch_, &worker_.stats());
        }

        if (stored) {
            release_singleflight_cached_if_leader(stored_resp);
        } else {
            release_singleflight_pass_if_leader();
        }

        if (orphaned_) {
            destroy_self();
            return;
        }

        const std::string_view fwd = stale_entry_ ? "stale" : "miss";
        serve_cached_hit(std::move(stored_resp), false, false, fwd, resp.status_code, stored);
        return;
    }

    if (orphaned_) {
        free_pending_body_buf();
        destroy_self();
        return;
    }

    if (Logger::instance().should_log(LogLevel::Debug)) [[unlikely]] {
        const std::string_view cache_label =
            (req_cache_mode_ == cache::RequestCacheMode::Bypass) ? "bypass" : "miss";
        const int64_t dur_us =
            std::max<int64_t>(0, (resp_mono - req_start_mono_ns_) / 1000LL);
        log_debug("access",
                  "worker={} peer={} method={} host={} uri={} status={} cache={} upstream={} "
                  "backend={} dur_us={}",
                  worker_.id(), peer_ip_, http::to_string(req.method),
                  target_.normalized_authority, target_.target_uri, resp.status_code,
                  cache_label, snap.clusters[cluster_idx_].cfg.name, backend_endpoint_key_, dur_us);
    }

    if (stream_chunked_to_client_) {
        if (!pending_body_buf_.empty() || !client_write_buf_.append(http::kFinalChunk)) {
            pending_final_chunk_ = true;
        }
    }
    state_ = State::FlushingClient;
    flush_to_client();
    if (state_ == State::FlushingClient) {
        arm_timer(TimerKind::ClientWrite, cfg.limits.client_write_timeout);
    }
}

void ClientConn::handle_upstream_io_error(bool during_connect) {
    // SEC-29: prevent spurious re-entry after Closed.
    if (state_ == State::Closed) return;

    const auto& snap = active_snap();
    const MonotonicNs now_ns = worker_.reactor().cached_mono_ns();
    if (upstream_started_in_balancer_) {
        const double rtt_us =
            static_cast<double>(std::max<MonotonicNs>(1, now_ns - upstream_start_mono_ns_)) / 1000.0;
        worker_.balancer().on_request_done(
            backend_endpoint_key_, /*failure=*/true, rtt_us,
            snap.clusters[cluster_idx_].cfg, now_ns);
        upstream_started_in_balancer_ = false;
    }
    teardown_upstream(/*recycle_to_pool=*/false);

    // SEC-11: never retry if request body bytes were already drained from client_read_buf_!
    const bool body_safe_to_retry = !req_body_bytes_consumed_;
    const bool can_retry_stale =
        upstream_reused_ && !upstream_retried_ && !upstream_resp_bytes_received_ &&
        body_safe_to_retry &&
        (http::is_idempotent_method(req_parser_.head().method) || !upstream_req_bytes_written_);
    const bool can_failover =
        during_connect && !upstream_retried_ && !client_headers_sent_ && body_safe_to_retry &&
        snap.clusters[cluster_idx_].backends.size() > 1 &&
        (http::is_idempotent_method(req_parser_.head().method) || !upstream_req_bytes_written_);

    if (can_retry_stale || can_failover) {
        if (Logger::instance().should_log(LogLevel::Debug)) [[unlikely]] {
            log_debug("upstream",
                      "worker={} event=retry backend={} during_connect={} stale_reused={}",
                      worker_.id(), backend_endpoint_key_, during_connect ? 1 : 0,
                      upstream_reused_ ? 1 : 0);
        }
        upstream_retried_ = true;
        start_upstream_fetch(/*is_retry=*/true);
        return;
    }

    if (Logger::instance().should_log(LogLevel::Debug)) [[unlikely]] {
        log_debug("upstream", "worker={} event=error backend={} during_connect={}",
                  worker_.id(), backend_endpoint_key_, during_connect ? 1 : 0);
    }
    WorkerStats::inc(worker_.stats().upstream_errors);
    free_cache_body_buf();
    free_pending_body_buf();
    if (reserved_inflight_bytes_ > 0) {
        worker_.cache_mgr().release_inflight_bytes(reserved_inflight_bytes_);
        reserved_inflight_bytes_ = 0;
    }
    release_singleflight_error_if_leader();

    if (orphaned_ || client_headers_sent_) {
        destroy_self();
        return;
    }

    send_local_error(502, "Bad Gateway\n", false);
}

void ClientConn::teardown_upstream(bool recycle_to_pool) {
    if (upstream_started_in_balancer_) {
        const auto& snap = active_snap();
        const MonotonicNs now_ns = worker_.reactor().cached_mono_ns();
        const double rtt_us =
            static_cast<double>(std::max<MonotonicNs>(1, now_ns - upstream_start_mono_ns_)) / 1000.0;
        worker_.balancer().on_request_done(
            backend_endpoint_key_, /*failure=*/false, rtt_us,
            snap.clusters[cluster_idx_].cfg, now_ns);
        upstream_started_in_balancer_ = false;
    }

    if (recycle_to_pool && upstream_io_.fd() >= 0 && txn_snap_) {
        // PERF-09: hand live FdToken back to UpstreamPool without epoll_ctl DEL + ADD!
        const auto& ucfg = txn_snap_->clusters[cluster_idx_].cfg;
        net::FdToken tok = upstream_tok_;
        upstream_tok_ = net::FdToken{};
        worker_.pool().release_with_token(backend_endpoint_key_, upstream_io_.release_fd(), tok,
                                          ucfg.pool_max_idle_per_worker, ucfg.pool_idle_timeout);
    } else {
        worker_.reactor().remove_fd(upstream_tok_);
        upstream_io_.close();
    }
}

void ClientConn::flush_to_client() {
    if (orphaned_ || state_ == State::Closed) return;

    // Path A: 2-iovec writev for cached responses (L0 LocalResponsePtr or L1 StoredResponse)
    if (!std::holds_alternative<std::monostate>(cached_handle_)) {
        const std::byte* storage_base = nullptr;
        std::visit(
            [&](const auto& ptr) {
                using T = std::decay_t<decltype(ptr)>;
                if constexpr (!std::is_same_v<T, std::monostate>) {
                    storage_base = ptr->storage.get();
                }
            },
            cached_handle_);

        constexpr size_t kMaxTickWriteBytes = 256 * 1024;
        size_t written_this_tick = 0;

        while (prefix_off_ < active_prefix_view_.size() || storage_off_ < storage_end_) {
            std::array<struct iovec, 2> iovs{};
            size_t count = 0;
            if (prefix_off_ < active_prefix_view_.size()) {
                iovs[count].iov_base = const_cast<char*>(active_prefix_view_.data() + prefix_off_);
                iovs[count].iov_len = active_prefix_view_.size() - prefix_off_;
                ++count;
            }
            if (storage_off_ < storage_end_) {
                iovs[count].iov_base = const_cast<std::byte*>(storage_base + storage_off_);
                iovs[count].iov_len = storage_end_ - storage_off_;
                ++count;
            }

            const auto io = client_io_.writev(std::span<const struct iovec>{iovs.data(), count});
            if (io.status == net::IoStatus::Ok) {
                size_t rem = io.bytes;
                written_this_tick += io.bytes;
                if (prefix_off_ < active_prefix_view_.size()) {
                    const size_t p_take = std::min(rem, active_prefix_view_.size() - prefix_off_);
                    prefix_off_ += p_take;
                    rem -= p_take;
                }
                if (rem > 0 && storage_off_ < storage_end_) {
                    const size_t s_take = std::min(rem, storage_end_ - storage_off_);
                    storage_off_ += s_take;
                }
                // Keep draining until EAGAIN or per-tick fairness cap (256 KiB):
                // loopback 64 KiB writes often return a short write at skb boundary without EAGAIN!
                if (io.bytes == 0 || written_this_tick >= kMaxTickWriteBytes) {
                    break;
                }
            } else if (io.status == net::IoStatus::WouldBlock) {
                break;
            } else {
                destroy_self();
                return;
            }
        }

        if (prefix_off_ == active_prefix_view_.size() && storage_off_ == storage_end_) {
            active_prefix_view_ = {};
            cached_handle_ = std::monostate{};
            finish_transaction();
            return;
        }
        update_client_interest();
        return;
    }

    // Path B: Buffered stream / pending passthrough body / local error writev
    drain_pending_body_into_write_buf();

    while (!client_write_buf_.empty()) {
        const auto span = client_write_buf_.readable();
        struct iovec iov{};
        iov.iov_base = const_cast<std::byte*>(span.data());
        iov.iov_len = span.size();

        const auto io = client_io_.writev(std::span<const struct iovec>{&iov, 1});
        if (io.status == net::IoStatus::Ok) {
            client_write_buf_.consume(io.bytes);
            if (!pending_body_buf_.empty() || pending_final_chunk_) {
                drain_pending_body_into_write_buf();
            }
            if (io.bytes < span.size()) break;
        } else if (io.status == net::IoStatus::WouldBlock) {
            break;
        } else {
            close_client_side_or_orphan();
            return;
        }
    }

    if (state_ == State::StreamingUpstreamBody && pending_body_buf_.empty() &&
        client_write_buf_.size() <= kLowWater) {
        update_upstream_interest();
    }

    if (state_ == State::FlushingClient && client_write_buf_.empty() &&
        pending_body_buf_.empty() && !pending_final_chunk_) {
        finish_transaction();
        return;
    }

    update_client_interest();
}

void ClientConn::finish_transaction() {
    cancel_timer();
    if (orphaned_) {
        destroy_self();
        return;
    }
    ++requests_served_;
    const auto& cfg = *worker_.snapshot()->cfg;

    if (!keep_alive_client_ || force_close_after_txn_ || worker_.is_draining() || client_eof_ ||
        requests_served_ >= cfg.limits.max_requests_per_connection) {
        destroy_self();
        return;
    }

    reset_transaction_state();
    state_ = State::ReadingReqHeaders;
    arm_timer(TimerKind::Idle, cfg.limits.client_idle_timeout);
    update_client_interest();

    // SEC-15: defer pipelined continuation onto next tick (zero synchronous recursion!).
    if (!client_read_buf_.empty()) {
        const uint64_t cid = conn_id_;
        Worker* wptr = &worker_;
        worker_.reactor().defer([wptr, cid]() { wptr->resume_pipelined(cid); });
    }
}

void ClientConn::reset_transaction_state() {
    const auto& cfg = *worker_.snapshot()->cfg;
    req_parser_.set_limits(make_parser_limits(cfg));
    req_parser_.reset(http::HttpParser::Mode::Request);
    txn_snap_.reset();
    stale_entry_.reset();
    header_timer_armed_ = false;
    head_revalidating_get_ = false;
    bypass_coalesce_ = false;
    was_coalesced_waiter_ = false;
    route_strip_prefix_ = false;
    req_body_bytes_received_ = 0;
    req_body_bytes_consumed_ = false;
    req_body_too_large_ = false;
    flight_key_.clear();
    flight_id_ = 0;
    waiter_id_ = 0;
    is_flight_leader_ = false;
    is_flight_waiter_ = false;
    backend_idx_.reset();
    backend_endpoint_key_.clear();
    upstream_reused_ = false;
    upstream_retried_ = false;
    upstream_req_bytes_written_ = false;
    upstream_resp_bytes_received_ = false;
    upstream_req_body_done_ = false;
    buffering_for_cache_ = false;
    stream_chunked_to_client_ = false;
    client_headers_sent_ = false;
    pending_final_chunk_ = false;
    prelim_decision_valid_ = false;
    free_cache_body_buf();
    free_pending_body_buf();
    if (reserved_inflight_bytes_ > 0) {
        worker_.cache_mgr().release_inflight_bytes(reserved_inflight_bytes_);
        reserved_inflight_bytes_ = 0;
    }
    // SEC-13: release oversized idle I/O buffers cleanly.
    client_read_buf_.shrink_if_over(32 * 1024);
    client_write_buf_.shrink_if_over(32 * 1024);
    upstream_write_buf_.shrink_if_over(32 * 1024);
    upstream_read_buf_.shrink_if_over(32 * 1024);
}

void ClientConn::release_singleflight_pass_if_leader() {
    if (is_flight_leader_) {
        is_flight_leader_ = false;
        (void)worker_.cache_mgr().coalesce().finish_pass(flight_key_, flight_id_);
    }
}

void ClientConn::release_singleflight_error_if_leader() {
    if (is_flight_leader_) {
        is_flight_leader_ = false;
        (void)worker_.cache_mgr().coalesce().finish_error(flight_key_, flight_id_);
    }
}

void ClientConn::release_singleflight_cached_if_leader(
    std::shared_ptr<const cache::StoredResponse> resp) {
    if (is_flight_leader_) {
        is_flight_leader_ = false;
        (void)worker_.cache_mgr().coalesce().finish_cached(flight_key_, flight_id_, std::move(resp));
    }
}

void ClientConn::close_client_side_or_orphan() {
    if (is_flight_leader_ && !orphaned_ &&
        (state_ == State::WaitingDiskRead || state_ == State::ConnectingUpstream ||
         state_ == State::StreamingToUpstream || state_ == State::ReadingUpstreamHeaders ||
         (state_ == State::StreamingUpstreamBody && buffering_for_cache_))) {
        if (worker_.cache_mgr().coalesce().detach_leader(flight_key_, flight_id_)) {
            orphaned_ = true;
            worker_.reactor().remove_fd(client_tok_);
            client_io_.close();
            client_read_buf_.clear();
            client_write_buf_.clear();
            free_pending_body_buf();
            active_prefix_view_ = {};
            cached_handle_ = std::monostate{};
            arm_timer(TimerKind::OrphanFetch, active_snap().cfg->cache.orphan_fetch_timeout);
            return;
        }
        is_flight_leader_ = false;
    }

    destroy_self();
}

void ClientConn::destroy_self() {
    if (state_ == State::Closed) return;
    state_ = State::Closed;
    cancel_timer();
    if (is_flight_waiter_) {
        worker_.cache_mgr().coalesce().cancel_waiter(flight_key_, flight_id_, waiter_id_);
        is_flight_waiter_ = false;
    }
    if (is_flight_leader_) {
        worker_.cache_mgr().coalesce().leader_abort(flight_key_, flight_id_);
        is_flight_leader_ = false;
    }
    free_cache_body_buf();
    free_pending_body_buf();
    if (reserved_inflight_bytes_ > 0) {
        worker_.cache_mgr().release_inflight_bytes(reserved_inflight_bytes_);
        reserved_inflight_bytes_ = 0;
    }
    teardown_upstream(/*recycle_to_pool=*/false);
    worker_.reactor().remove_fd(client_tok_);
    client_io_.close();
    worker_.close_connection(conn_id_);
}

} // namespace httpccache::proxy
