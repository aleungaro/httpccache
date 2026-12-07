#include "proxy/client_conn.hpp"

#include "http/cache_control.hpp"
#include "http/serializer.hpp"
#include "net/socket.hpp"
#include "proxy/worker.hpp"
#include "util/string_util.hpp"

#include <algorithm>
#include <array>
#include <format>
#include <sys/epoll.h>
#include <sys/uio.h>

namespace httpccache::proxy {

namespace {

std::string build_via_header(std::string_view upstream_via, std::string_view pseudonym) {
    if (upstream_via.empty()) {
        return std::format("1.1 {}", pseudonym);
    }
    return std::format("{}, 1.1 {}", upstream_via, pseudonym);
}

http::ParserLimits make_parser_limits(const config::Config& cfg) noexcept {
    http::ParserLimits lim;
    lim.max_request_line_bytes = static_cast<size_t>(cfg.limits.max_request_line_bytes);
    lim.max_header_bytes = static_cast<size_t>(cfg.limits.max_header_bytes);
    lim.max_headers_count = cfg.limits.max_headers_count;
    lim.reject_dot_segments = cfg.cache.reject_dot_segments;
    return lim;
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

VoidResult ClientConn::start() {
    const auto& cfg = *worker_.snapshot()->cfg;
    req_parser_.set_limits(make_parser_limits(cfg));
    req_parser_.reset(http::HttpParser::Mode::Request);
    state_ = State::ReadingReqHeaders;
    arm_timer(cfg.limits.client_header_timeout);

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

void ClientConn::arm_timer(std::chrono::milliseconds delay) {
    cancel_timer();
    txn_timer_ = worker_.reactor().schedule_after(delay, [this]() {
        if (state_ == State::Closed) return;
        if (orphaned_) {
            // Orphan leader timed out: promote first waiter and shut down.
            if (is_flight_leader_) {
                worker_.cache_mgr().coalesce().leader_abort(flight_key_, flight_id_);
                is_flight_leader_ = false;
            }
            destroy_self();
            return;
        }
        if (state_ == State::WaitingCoalesce) {
            if (is_flight_waiter_) {
                worker_.cache_mgr().coalesce().cancel_waiter(flight_key_, flight_id_, waiter_id_);
                is_flight_waiter_ = false;
            }
            send_local_error(504, "Gateway Timeout\n", false);
            return;
        }
        if (state_ == State::ConnectingUpstream || state_ == State::StreamingToUpstream ||
            state_ == State::ReadingUpstreamHeaders || state_ == State::StreamingUpstreamBody) {
            handle_upstream_io_error(state_ == State::ConnectingUpstream);
            return;
        }
        // Client header/idle/write timeout -> close cleanly.
        destroy_self();
    });
}

void ClientConn::cancel_timer() noexcept {
    worker_.reactor().cancel_timer(txn_timer_);
}

void ClientConn::update_client_interest() noexcept {
    if (orphaned_ || !client_tok_.valid() || state_ == State::Closed) return;

    uint32_t mask = EPOLLRDHUP;
    const bool has_pending_write =
        !client_write_buf_.empty() || !std::holds_alternative<std::monostate>(cached_handle_);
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
    const bool client_backpressured = !orphaned_ && !buffering_for_cache_ &&
                                      client_write_buf_.size() >= kHighWater;
    if (!client_backpressured &&
        (state_ == State::StreamingToUpstream || state_ == State::ReadingUpstreamHeaders ||
         state_ == State::StreamingUpstreamBody)) {
        mask |= EPOLLIN;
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
            send_local_error(static_cast<uint16_t>(res.error),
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
        // Switch from idle timeout to header timeout once first request bytes arrive
        arm_timer(worker_.snapshot()->cfg->limits.client_header_timeout);
    } else if (state_ == State::StreamingToUpstream && !upstream_req_body_done_ &&
               !client_read_buf_.empty()) {
        const auto res = req_parser_.consume_body(
            client_read_buf_.readable(),
            [this](std::span<const std::byte> chunk) -> bool {
                if (req_parser_.head().framing == http::BodyFraming::Chunked) {
                    const std::string framed = http::format_chunk(chunk);
                    return upstream_write_buf_.append(framed);
                }
                return upstream_write_buf_.append(chunk);
            });
        client_read_buf_.consume(res.consumed);
        if (res.status == http::HttpParser::StepStatus::Error) {
            WorkerStats::inc(worker_.stats().client_errors);
            teardown_upstream(false);
            send_local_error(static_cast<uint16_t>(res.error), "Bad Request\n", false);
            return;
        }
        if (res.status == http::HttpParser::StepStatus::BodyComplete) {
            if (req_parser_.head().framing == http::BodyFraming::Chunked) {
                (void)upstream_write_buf_.append(http::kFinalChunk);
            }
            upstream_req_body_done_ = true;
        }
        send_to_upstream();
    } else if (client_eof_ && state_ != State::ReadingReqHeaders) {
        // Client disconnected mid-flight!
        close_client_side_or_orphan();
    }
}

void ClientConn::handle_parsed_request() {
    txn_snap_ = worker_.snapshot();
    const auto& cfg = *txn_snap_->cfg;
    req_start_mono_ns_ = worker_.reactor().now_mono_ns();
    WorkerStats::inc(worker_.stats().requests_total);

    const auto& req = req_parser_.head();
    const std::string_view req_base = req_parser_.head_buf();

    keep_alive_client_ = req.keep_alive && !force_close_after_txn_ && !worker_.is_draining() &&
                         (requests_served_ + 1 < cfg.limits.max_requests_per_connection);

    // Check request body ceiling
    if (req.has_content_length && req.content_length > cfg.limits.max_request_body_bytes) {
        WorkerStats::inc(worker_.stats().client_errors);
        send_local_error(413, "Content Too Large\n", false);
        return;
    }

    // Via loop detection -> 508 Loop Detected
    if (http::check_via_loop(req, req_base, cfg.server.via_pseudonym, cfg.server.max_via_hops)) {
        WorkerStats::inc(worker_.stats().client_errors);
        send_local_error(508, "Loop Detected\n", false);
        return;
    }

    // Normalize scheme, Host authority, and target URI (Anti-Differential Invariant)
    auto norm = cache::normalize_request_target(req, req_base, peer_ip_, cfg.server);
    if (!norm) {
        WorkerStats::inc(worker_.stats().client_errors);
        const uint16_t code = (norm.error().code == ErrorCode::LimitExceeded) ? 421 : 400;
        send_local_error(code, std::string(http::default_reason_phrase(code)) + "\n", false);
        return;
    }
    target_ = std::move(*norm);

    // Route lookup (Host + longest segment-boundary prefix)
    const size_t qpos = target_.target_uri.find('?');
    const std::string_view norm_path =
        (qpos == std::string::npos) ? std::string_view(target_.target_uri)
                                    : std::string_view(target_.target_uri).substr(0, qpos);
    const auto route = txn_snap_->routes.match(target_.normalized_authority, norm_path);
    if (!route) {
        send_local_error(404, "No Route\n", keep_alive_client_);
        return;
    }

    cluster_idx_ = route->cluster_idx;
    route_cache_enabled_ = cfg.cache.enabled && route->cache_enabled;
    upstream_target_uri_ = route->strip_prefix
                               ? upstream::RouteTable::apply_strip_prefix(target_.target_uri,
                                                                          route->matched_prefix)
                               : target_.target_uri;

    req_cache_mode_ = route_cache_enabled_
                          ? cache::classify_request_cache_mode(req, req_base)
                          : cache::RequestCacheMode::Bypass;

    if (req_cache_mode_ == cache::RequestCacheMode::Bypass) {
        WorkerStats::inc(worker_.stats().bypasses);
        start_upstream_fetch(/*is_retry=*/false);
        return;
    }

    primary_key_ = cache::build_primary_key(
        req.method, target_.scheme, target_.normalized_authority, target_.target_uri);
    get_key_ = (req.method == http::Method::Get)
                   ? primary_key_
                   : cache::build_primary_key(
                         http::Method::Get, target_.scheme, target_.normalized_authority,
                         target_.target_uri);
    start_inval_epoch_ = worker_.cache_mgr().l1().current_epoch(primary_key_.hash);

    try_serve_from_l0_or_l1();
}

void ClientConn::try_serve_from_l0_or_l1() {
    const auto& cfg = *txn_snap_->cfg;
    const auto& req = req_parser_.head();
    const std::string_view req_base = req_parser_.head_buf();
    const MonotonicNs now_ns = worker_.reactor().now_mono_ns();

    // 1. Check thread-local lock-free L0 hot cache (0 locks, 0 atomic writes!).
    //    For HEAD requests, check GET key first (RFC 9111 §4.3.5), then HEAD key.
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

    // 2. Check shared 64-shard S3-FIFO L1 cache.
    auto handle_l1_hit = [&](const cache::PrimaryKey& key,
                             const cache::L1LookupResult& res,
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
            }
            serve_cached_hit(res.response, false, false, {}, std::nullopt, false);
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
            stale_entry_ = res.response;
            head_revalidating_get_ = is_head_on_get;
            enter_singleflight_or_fetch(res.known_vary_names, entry.vary.vary_sig_hash);
            return true;
        }
        return false;
    };

    if (req.method == http::Method::Head) {
        const auto get_res = worker_.cache_mgr().l1().lookup(get_key_, req, req_base, now_ns);
        if (handle_l1_hit(get_key_, get_res, /*is_head_on_get=*/true)) {
            return;
        }
    }

    const auto l1_res = worker_.cache_mgr().l1().lookup(primary_key_, req, req_base, now_ns);
    if (l1_res.status == cache::L1LookupResult::Status::HitForMiss) {
        WorkerStats::inc(worker_.stats().misses);
        bypass_coalesce_ = true;
        start_upstream_fetch(/*is_retry=*/false);
        return;
    }
    if (handle_l1_hit(primary_key_, l1_res, /*is_head_on_get=*/false)) {
        return;
    }

    // Complete L1 miss: check client only-if-cached before touching L2/origin.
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

    WorkerStats::inc(worker_.stats().misses);
    enter_singleflight_or_fetch(l1_res.known_vary_names, /*reval_vary_sig_hash=*/0);
}

void ClientConn::enter_singleflight_or_fetch(const std::vector<std::string>& known_vary_names,
                                             uint64_t reval_vary_sig_hash) {
    const auto& cfg = *txn_snap_->cfg;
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
        arm_timer(cfg.cache.singleflight_wait_timeout);
        update_client_interest();
        return;
    }

    // BypassFull: waiter cap reached -> fetch directly
    start_upstream_fetch(/*is_retry=*/false);
}

void ClientConn::start_l2_or_upstream() {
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
            arm_timer(txn_snap_->cfg->cache.singleflight_wait_timeout);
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
        WorkerStats::inc(worker_.stats().l2_hits);
        (void)worker_.cache_mgr().store(
            primary_key_, result.response, start_inval_epoch_, &worker_.stats());
        release_singleflight_cached_if_leader(result.response);
        if (orphaned_) {
            destroy_self();
            return;
        }
        serve_cached_hit(std::move(result.response), /*is_l2_hit=*/true, false, {},
                         std::nullopt, false);
        return;
    }

    // L2 miss / corrupt / expired -> seamlessly fetch from upstream under the same flight.
    start_upstream_fetch(/*is_retry=*/false);
}

void ClientConn::on_coalesce_done(cache::CoalesceNotification notif) {
    if (state_ != State::WaitingCoalesce || notif.flight_id != flight_id_) return;
    is_flight_waiter_ = false;
    cancel_timer();

    if (notif.outcome == cache::CoalesceOutcome::CachedHit && notif.response) {
        const auto& cfg = *txn_snap_->cfg;
        const auto& req = req_parser_.head();
        const std::string_view req_base = req_parser_.head_buf();
        const MonotonicNs now_ns = worker_.reactor().now_mono_ns();

        // Security invariant: NEVER fan out leader's response if Vary or client Cache-Control mismatches!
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

        // Vary or request Cache-Control mismatch -> independent upstream fetch without coalescing.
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

    // UpstreamError -> return 502 without triggering a retry storm.
    send_local_error(502, "Bad Gateway\n", keep_alive_client_);
}

void ClientConn::serve_cached_hit(CachedPayloadHandle handle,
                                  bool is_l2_hit,
                                  bool collapsed_waiter,
                                  std::string_view fwd_reason,
                                  std::optional<uint16_t> fwd_status,
                                  bool stored_flag) {
    const auto& cfg = *txn_snap_->cfg;
    const auto& req = req_parser_.head();
    const std::string_view req_base = req_parser_.head_buf();
    const MonotonicNs now_ns = worker_.reactor().now_mono_ns();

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

    const std::string via_val = build_via_header(upstream_via, cfg.server.via_pseudonym);

    std::string cs_val;
    if (cfg.cache.cache_status_header) {
        const bool pure_hit = fwd_reason.empty();
        cs_val = http::format_cache_status(http::CacheStatusInfo{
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

    // Evaluate client conditional headers (If-Match -> 412, If-None-Match/IMS -> 304)
    const auto cond = cache::evaluate_client_conditionals(req, req_base, status_code, etag, lm_s);
    if (cond == cache::ClientConditionalAction::Return412) {
        send_local_error(412, "", keep_alive_client_, cs_val);
        return;
    }
    if (cond == cache::ClientConditionalAction::Return304) {
        const std::string r304 =
            cache::format_cached_304_response(stored_hdrs, age_s, via_val, cs_val, keep_alive_client_);
        (void)client_write_buf_.append(r304);
        state_ = State::FlushingClient;
        arm_timer(cfg.limits.client_write_timeout);
        flush_to_client();
        return;
    }

    // 2-iovec writev emission: dynamic prefix + contiguous [static_headers][body]
    dynamic_prefix_ = http::format_dynamic_response_prefix(http::DynamicPrefixOptions{
        .status_code = status_code,
        .reason = reason,
        .age_s = age_s,
        .via_value = via_val,
        .cache_status_value = cs_val,
        .keep_alive = keep_alive_client_,
        .client_minor_version = req.minor_version,
    });
    prefix_off_ = 0;
    storage_off_ = 0;
    storage_end_ = (req.method == http::Method::Head) ? sh_len : (sh_len + body_len);
    cached_handle_ = std::move(handle);

    state_ = State::FlushingClient;
    arm_timer(cfg.limits.client_write_timeout);
    flush_to_client();
}

void ClientConn::send_local_error(uint16_t status,
                                  std::string_view body,
                                  bool keep_alive,
                                  std::string_view cache_status) {
    if (orphaned_) {
        destroy_self();
        return;
    }
    keep_alive_client_ = keep_alive;
    const std::string raw = http::format_local_response(status, body, keep_alive, cache_status);
    client_write_buf_.clear();
    (void)client_write_buf_.append(raw);
    state_ = State::FlushingClient;
    arm_timer(worker_.snapshot()->cfg->limits.client_write_timeout);
    flush_to_client();
}

void ClientConn::start_upstream_fetch(bool is_retry) {
    const auto& cfg = *txn_snap_->cfg;
    const auto& cluster = txn_snap_->clusters[cluster_idx_];
    const MonotonicNs now_ns = worker_.reactor().now_mono_ns();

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
    cache_body_buf_.clear();
    buffering_for_cache_ = false;
    stream_chunked_to_client_ = false;
    client_headers_sent_ = false;

    const auto& req = req_parser_.head();
    const std::string_view req_base = req_parser_.head_buf();

    resp_parser_.set_limits(make_parser_limits(cfg));
    resp_parser_.reset(http::HttpParser::Mode::Response, req.method == http::Method::Head);

    // Prepare outgoing HTTP/1.1 upstream request head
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
    (void)upstream_write_buf_.append(req_head);

    // If any request body bytes already arrived with headers, drain them into upstream_write_buf_.
    if (!upstream_req_body_done_ && !client_read_buf_.empty()) {
        const auto br = req_parser_.consume_body(
            client_read_buf_.readable(),
            [this](std::span<const std::byte> chunk) -> bool {
                if (req_parser_.head().framing == http::BodyFraming::Chunked) {
                    return upstream_write_buf_.append(http::format_chunk(chunk));
                }
                return upstream_write_buf_.append(chunk);
            });
        client_read_buf_.consume(br.consumed);
        if (br.status == http::HttpParser::StepStatus::BodyComplete) {
            if (req_parser_.head().framing == http::BodyFraming::Chunked) {
                (void)upstream_write_buf_.append(http::kFinalChunk);
            }
            upstream_req_body_done_ = true;
        }
    }

    worker_.balancer().on_request_start(backend_endpoint_key_);
    upstream_started_in_balancer_ = true;

    // Try warm keep-alive socket from per-worker UpstreamPool first (skip pool on retry).
    UniqueFd ufd = is_retry ? UniqueFd{} : worker_.pool().acquire(backend_endpoint_key_);
    bool connected_now = false;
    if (ufd.valid()) {
        upstream_reused_ = true;
        connected_now = true;
    } else {
        upstream_reused_ = false;
        auto conn_res = net::connect_nonblocking(backend.resolved, connected_now);
        if (!conn_res) {
            handle_upstream_io_error(/*during_connect=*/true);
            return;
        }
        ufd = std::move(*conn_res);
    }

    upstream_io_ = net::PlainTcpTransport(std::move(ufd));
    const uint32_t init_ev = connected_now ? (EPOLLOUT | EPOLLIN | EPOLLRDHUP)
                                           : (EPOLLOUT | EPOLLERR | EPOLLHUP);
    auto tok = worker_.reactor().add_fd(
        upstream_io_.fd(), init_ev, [this](uint32_t ev) { on_upstream_event(ev); });
    if (!tok) {
        handle_upstream_io_error(/*during_connect=*/true);
        return;
    }
    upstream_tok_ = *tok;

    if (connected_now) {
        state_ = State::StreamingToUpstream;
        arm_timer(cluster.cfg.header_timeout);
        send_to_upstream();
    } else {
        state_ = State::ConnectingUpstream;
        arm_timer(cluster.cfg.connect_timeout);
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
        arm_timer(txn_snap_->clusters[cluster_idx_].cfg.header_timeout);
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

    while (upstream_read_buf_.remaining_capacity() > 0) {
        auto dst = upstream_read_buf_.prepare_write(
            std::min<size_t>(16 * 1024, upstream_read_buf_.remaining_capacity()));
        if (dst.empty()) break;

        const auto io = upstream_io_.read(dst);
        if (io.status == net::IoStatus::Ok) {
            upstream_resp_bytes_received_ = true;
            upstream_read_buf_.commit(io.bytes);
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
            // Premature EOF before Content-Length or final chunk -> abort cleanly!
            handle_upstream_io_error(false);
            return;
        }
    } else if (upstream_eof) {
        handle_upstream_io_error(false);
        return;
    }

    if (!orphaned_ && !client_write_buf_.empty()) {
        flush_to_client();
    }
}

void ClientConn::handle_upstream_headers() {
    const auto& cfg = *txn_snap_->cfg;
    const auto& req = req_parser_.head();
    const std::string_view req_base = req_parser_.head_buf();
    const auto& resp = resp_parser_.head();
    const std::string_view resp_base = resp_parser_.head_buf();

    // Relay 1xx interim responses (e.g. 100 Continue) without caching
    if (resp.status_code >= 100 && resp.status_code <= 199) {
        if (resp.status_code == 100 && !orphaned_) {
            (void)client_write_buf_.append("HTTP/1.1 100 Continue\r\n\r\n");
            flush_to_client();
        }
        resp_parser_.reset(http::HttpParser::Mode::Response, req.method == http::Method::Head);
        state_ = State::ReadingUpstreamHeaders;
        return;
    }

    // RFC 9111 §4.4: unsafe method returning 2xx/3xx invalidates target + same-origin Location/Content-Location
    if (!http::is_safe_method(req.method) && resp.status_code >= 200 && resp.status_code <= 399) {
        const auto keys = cache::collect_invalidation_keys(
            req.method, resp.status_code, target_, resp, resp_base);
        worker_.cache_mgr().invalidate_keys(keys, &worker_.stats());
    }

    // Handle 304 Not Modified on conditional revalidation
    if (stale_entry_ && resp.status_code == 304) {
        const MonotonicNs resp_mono = worker_.reactor().now_mono_ns();
        const int64_t resp_wall = worker_.reactor().now_wall_epoch_s();
        auto merged = cache::merge_304_response(
            *stale_entry_, req, req_base, resp, resp_base,
            req_start_mono_ns_, resp_mono, resp_wall, cfg.cache);

        const cache::PrimaryKey& store_key = head_revalidating_get_ ? get_key_ : primary_key_;
        if (merged.etag_mismatch || merged.should_evict || !merged.updated) {
            worker_.cache_mgr().l1().invalidate_variant(store_key, stale_entry_->vary);
            release_singleflight_pass_if_leader();
        } else {
            WorkerStats::inc(worker_.stats().revalidations_304);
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

    // If HEAD revalidated a stale GET and got 200, invalidate the outdated GET entry (RFC 9111 §4.3.5)
    if (head_revalidating_get_ && stale_entry_ && resp.status_code == 200) {
        worker_.cache_mgr().l1().invalidate(get_key_);
    }

    // Decide whether to buffer this response for L1 storage OR immediately fan-out & stream pass-through
    const size_t declared_len = resp.has_content_length ? static_cast<size_t>(resp.content_length) : 0;
    const auto prelim = cache::evaluate_storability(
        req, req_base, resp, resp_base, declared_len, /*complete=*/true,
        req_start_mono_ns_, worker_.reactor().now_mono_ns(),
        worker_.reactor().now_wall_epoch_s(), cfg.cache);

    const bool can_buffer =
        route_cache_enabled_ && req_cache_mode_ != cache::RequestCacheMode::Bypass &&
        prelim.should_store && resp.framing != http::BodyFraming::CloseDelimited &&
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
        // Early uncacheable / oversized fan-out: wake waiters IMMEDIATELY!
        if (stale_entry_) {
            worker_.cache_mgr().l1().invalidate_variant(
                head_revalidating_get_ ? get_key_ : primary_key_, stale_entry_->vary);
        }
        if (prelim.should_mark_hit_for_miss && req_cache_mode_ == cache::RequestCacheMode::Cacheable) {
            worker_.cache_mgr().l1().put_hit_for_miss(
                primary_key_, 30, worker_.reactor().now_mono_ns());
        }
        release_singleflight_pass_if_leader();

        if (orphaned_) {
            teardown_upstream(false);
            destroy_self();
            return;
        }

        // Immediately emit response headers to client and stream body pass-through.
        const std::string_view fwd =
            (req_cache_mode_ == cache::RequestCacheMode::Bypass)
                ? "bypass"
                : (stale_entry_ ? "stale" : "miss");
        const std::string cs = cfg.cache.cache_status_header
                                   ? http::format_cache_status({
                                         .proxy_name = cfg.server.via_pseudonym,
                                         .fwd = fwd,
                                         .fwd_status = resp.status_code,
                                     })
                                   : std::string{};

        // Determine client framing for streaming pass-through
        const bool is_bodyless = (resp_parser_.state() == http::HttpParser::State::Complete &&
                                  !resp.has_content_length);
        stream_chunked_to_client_ =
            !is_bodyless && !resp.has_content_length && req.minor_version == 1;
        if (!is_bodyless && !resp.has_content_length && req.minor_version == 0) {
            keep_alive_client_ = false;
        }

        const auto nominated = http::collect_connection_nominated(resp, resp_base);
        auto is_nom = [&](std::string_view n) {
            for (const auto& s : nominated) {
                if (ascii_iequals(s, n)) return true;
            }
            return false;
        };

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
        hdrs += std::format("Via: {}\r\n", build_via_header(up_via, cfg.server.via_pseudonym));
        if (!cs.empty()) {
            hdrs += std::format("Cache-Status: {}\r\n", cs);
        }
        if (resp.has_content_length) {
            hdrs += std::format("Content-Length: {}\r\n", resp.content_length);
        } else if (stream_chunked_to_client_) {
            hdrs += "Transfer-Encoding: chunked\r\n";
        }
        hdrs += keep_alive_client_ ? "Connection: keep-alive\r\n\r\n" : "Connection: close\r\n\r\n";

        (void)client_write_buf_.append(hdrs);
        client_headers_sent_ = true;
    }

    if (resp_parser_.state() == http::HttpParser::State::Complete) {
        finish_upstream_response();
        return;
    }

    state_ = State::StreamingUpstreamBody;
    arm_timer(txn_snap_->clusters[cluster_idx_].cfg.body_timeout);
}

void ClientConn::handle_upstream_body_chunk(std::span<const std::byte> data) {
    if (data.empty()) return;

    if (buffering_for_cache_) {
        const size_t max_obj = static_cast<size_t>(txn_snap_->cfg->cache.max_object_bytes);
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
            // Chunked body grew past max_object_bytes mid-stream -> early fan-out & stream!
            switch_buffered_to_passthrough();
        }
    }

    if (orphaned_) {
        // Orphaned uncacheable stream has no waiters left -> abort immediately.
        teardown_upstream(false);
        destroy_self();
        return;
    }

    if (stream_chunked_to_client_) {
        const std::string framed = http::format_chunk(data);
        (void)client_write_buf_.append(framed);
    } else {
        (void)client_write_buf_.append(data);
    }

    flush_to_client();
    update_upstream_interest();
}

void ClientConn::switch_buffered_to_passthrough() {
    buffering_for_cache_ = false;
    if (reserved_inflight_bytes_ > 0) {
        worker_.cache_mgr().release_inflight_bytes(reserved_inflight_bytes_);
        reserved_inflight_bytes_ = 0;
    }
    worker_.cache_mgr().l1().put_hit_for_miss(primary_key_, 30, worker_.reactor().now_mono_ns());
    release_singleflight_pass_if_leader();

    if (orphaned_) {
        cache_body_buf_.clear();
        return;
    }

    const auto& cfg = *txn_snap_->cfg;
    const auto& req = req_parser_.head();
    const auto& resp = resp_parser_.head();
    const std::string_view resp_base = resp_parser_.head_buf();

    stream_chunked_to_client_ = (req.minor_version == 1);
    if (!stream_chunked_to_client_) keep_alive_client_ = false;

    std::string hdrs;
    hdrs.reserve(512);
    const std::string_view reason =
        resp.reason.empty() ? http::default_reason_phrase(resp.status_code)
                            : resp.reason.view(resp_base);
    hdrs += std::format("HTTP/1.{} {} {}\r\n", req.minor_version == 0 ? 0 : 1,
                        resp.status_code, reason);
    for (const auto& h : resp.headers) {
        const std::string_view name = h.name.view(resp_base);
        if (http::is_fixed_hop_by_hop(name) || ascii_iequals(name, "Content-Length")) continue;
        hdrs += name;
        hdrs += ": ";
        hdrs += h.value.view(resp_base);
        hdrs += "\r\n";
    }
    if (cfg.cache.cache_status_header) {
        hdrs += std::format("Cache-Status: {}; fwd=miss\r\n", cfg.server.via_pseudonym);
    }
    if (stream_chunked_to_client_) {
        hdrs += "Transfer-Encoding: chunked\r\n";
    }
    hdrs += keep_alive_client_ ? "Connection: keep-alive\r\n\r\n" : "Connection: close\r\n\r\n";

    (void)client_write_buf_.append(hdrs);
    client_headers_sent_ = true;

    if (!cache_body_buf_.empty()) {
        if (stream_chunked_to_client_) {
            (void)client_write_buf_.append(http::format_chunk(cache_body_buf_));
        } else {
            (void)client_write_buf_.append(cache_body_buf_);
        }
        cache_body_buf_.clear();
    }
}

void ClientConn::finish_upstream_response() {
    const auto& cfg = *txn_snap_->cfg;
    const auto& req = req_parser_.head();
    const std::string_view req_base = req_parser_.head_buf();
    const auto& resp = resp_parser_.head();
    const std::string_view resp_base = resp_parser_.head_buf();

    const bool recycle = resp.keep_alive && resp.framing != http::BodyFraming::CloseDelimited &&
                         upstream_req_body_done_ && upstream_read_buf_.empty() &&
                         !worker_.is_draining();
    const bool is_5xx = (resp.status_code >= 500 && resp.status_code <= 599);
    const MonotonicNs resp_mono = worker_.reactor().now_mono_ns();
    const int64_t resp_wall = worker_.reactor().now_wall_epoch_s();

    // Update balancer stats BEFORE releasing upstream
    if (upstream_started_in_balancer_) {
        const double rtt_us =
            static_cast<double>(std::max<MonotonicNs>(1, resp_mono - upstream_start_mono_ns_)) / 1000.0;
        worker_.balancer().on_request_done(
            backend_endpoint_key_, is_5xx, rtt_us, txn_snap_->clusters[cluster_idx_].cfg, resp_mono);
        upstream_started_in_balancer_ = false;
    }
    teardown_upstream(recycle);

    if (buffering_for_cache_) {
        buffering_for_cache_ = false;
        const auto decision = cache::evaluate_storability(
            req, req_base, resp, resp_base, cache_body_buf_.size(), /*complete=*/true,
            req_start_mono_ns_, resp_mono, resp_wall, cfg.cache);

        auto stored_resp = cache::build_stored_response(
            resp, resp_base, cache_body_buf_, decision, resp_mono, resp_wall);

        cache_body_buf_.clear();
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
        destroy_self();
        return;
    }

    if (stream_chunked_to_client_) {
        (void)client_write_buf_.append(http::kFinalChunk);
    }
    state_ = State::FlushingClient;
    arm_timer(cfg.limits.client_write_timeout);
    flush_to_client();
}

void ClientConn::handle_upstream_io_error(bool during_connect) {
    const MonotonicNs now_ns = worker_.reactor().now_mono_ns();
    if (upstream_started_in_balancer_) {
        const double rtt_us =
            static_cast<double>(std::max<MonotonicNs>(1, now_ns - upstream_start_mono_ns_)) / 1000.0;
        worker_.balancer().on_request_done(
            backend_endpoint_key_, /*failure=*/true, rtt_us,
            txn_snap_->clusters[cluster_idx_].cfg, now_ns);
        upstream_started_in_balancer_ = false;
    }
    teardown_upstream(/*recycle_to_pool=*/false);

    // Safe single retry:
    //  1) Stale reused keep-alive socket before any response byte on idempotent methods (or pre-write).
    //  2) Connect failure when cluster has > 1 backend (transparent failover!).
    const bool can_retry_stale =
        upstream_reused_ && !upstream_retried_ && !upstream_resp_bytes_received_ &&
        (http::is_idempotent_method(req_parser_.head().method) || !upstream_req_bytes_written_);
    const bool can_failover =
        during_connect && !upstream_retried_ && !client_headers_sent_ &&
        txn_snap_->clusters[cluster_idx_].backends.size() > 1 &&
        (http::is_idempotent_method(req_parser_.head().method) || !upstream_req_bytes_written_);

    if (can_retry_stale || can_failover) {
        upstream_retried_ = true;
        start_upstream_fetch(/*is_retry=*/true);
        return;
    }

    WorkerStats::inc(worker_.stats().upstream_errors);
    if (reserved_inflight_bytes_ > 0) {
        worker_.cache_mgr().release_inflight_bytes(reserved_inflight_bytes_);
        reserved_inflight_bytes_ = 0;
    }
    release_singleflight_error_if_leader();

    if (orphaned_ || client_headers_sent_) {
        // Already sent response headers -> close client socket so client detects truncation!
        destroy_self();
        return;
    }

    send_local_error(502, "Bad Gateway\n", false);
}

void ClientConn::teardown_upstream(bool recycle_to_pool) {
    if (upstream_started_in_balancer_) {
        const MonotonicNs now_ns = worker_.reactor().now_mono_ns();
        const double rtt_us =
            static_cast<double>(std::max<MonotonicNs>(1, now_ns - upstream_start_mono_ns_)) / 1000.0;
        worker_.balancer().on_request_done(
            backend_endpoint_key_, /*failure=*/false, rtt_us,
            txn_snap_->clusters[cluster_idx_].cfg, now_ns);
        upstream_started_in_balancer_ = false;
    }

    worker_.reactor().remove_fd(upstream_tok_);
    if (recycle_to_pool && upstream_io_.fd() >= 0 && txn_snap_) {
        const auto& ucfg = txn_snap_->clusters[cluster_idx_].cfg;
        worker_.pool().release(backend_endpoint_key_, upstream_io_.release_fd(),
                               ucfg.pool_max_idle_per_worker, ucfg.pool_idle_timeout);
    } else {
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

        while (prefix_off_ < dynamic_prefix_.size() || storage_off_ < storage_end_) {
            std::array<struct iovec, 2> iovs{};
            size_t count = 0;
            if (prefix_off_ < dynamic_prefix_.size()) {
                iovs[count].iov_base = const_cast<char*>(dynamic_prefix_.data() + prefix_off_);
                iovs[count].iov_len = dynamic_prefix_.size() - prefix_off_;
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
                if (prefix_off_ < dynamic_prefix_.size()) {
                    const size_t p_take = std::min(rem, dynamic_prefix_.size() - prefix_off_);
                    prefix_off_ += p_take;
                    rem -= p_take;
                }
                if (rem > 0 && storage_off_ < storage_end_) {
                    const size_t s_take = std::min(rem, storage_end_ - storage_off_);
                    storage_off_ += s_take;
                }
                if (io.bytes == 0) break;
            } else if (io.status == net::IoStatus::WouldBlock) {
                break;
            } else {
                destroy_self();
                return;
            }
        }

        if (prefix_off_ == dynamic_prefix_.size() && storage_off_ == storage_end_) {
            cached_handle_ = std::monostate{};
            dynamic_prefix_.clear();
            finish_transaction();
            return;
        }
        update_client_interest();
        return;
    }

    // Path B: Buffered stream / local error writev
    while (!client_write_buf_.empty()) {
        const auto span = client_write_buf_.readable();
        struct iovec iov{};
        iov.iov_base = const_cast<std::byte*>(span.data());
        iov.iov_len = span.size();

        const auto io = client_io_.writev(std::span<const struct iovec>{&iov, 1});
        if (io.status == net::IoStatus::Ok) {
            client_write_buf_.consume(io.bytes);
            if (io.bytes < span.size()) break;
        } else if (io.status == net::IoStatus::WouldBlock) {
            break;
        } else {
            close_client_side_or_orphan();
            return;
        }
    }

    if (state_ == State::StreamingUpstreamBody && client_write_buf_.size() <= kLowWater) {
        update_upstream_interest();
    }

    if (state_ == State::FlushingClient && client_write_buf_.empty()) {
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
    arm_timer(cfg.limits.client_idle_timeout);
    update_client_interest();

    // If pipelined bytes for the next request are already buffered, process on next tick.
    if (!client_read_buf_.empty()) {
        const uint64_t cid = conn_id_;
        Worker* wptr = &worker_;
        worker_.reactor().defer([wptr, cid]() {
            (void)wptr;
            (void)cid;
        });
        read_from_client();
    }
}

void ClientConn::reset_transaction_state() {
    const auto& cfg = *worker_.snapshot()->cfg;
    req_parser_.set_limits(make_parser_limits(cfg));
    req_parser_.reset(http::HttpParser::Mode::Request);
    txn_snap_.reset();
    stale_entry_.reset();
    head_revalidating_get_ = false;
    bypass_coalesce_ = false;
    was_coalesced_waiter_ = false;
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
    cache_body_buf_.clear();
    if (reserved_inflight_bytes_ > 0) {
        worker_.cache_mgr().release_inflight_bytes(reserved_inflight_bytes_);
        reserved_inflight_bytes_ = 0;
    }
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
    // If we are a Singleflight leader with active waiters, detach client and keep fetching
    // upstream up to orphan_fetch_timeout so waiters don't waste an upstream RTT!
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
            cached_handle_ = std::monostate{};
            arm_timer(txn_snap_->cfg->cache.orphan_fetch_timeout);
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
    if (reserved_inflight_bytes_ > 0) {
        worker_.cache_mgr().release_inflight_bytes(reserved_inflight_bytes_);
        reserved_inflight_bytes_ = 0;
    }
    teardown_upstream(false);
    worker_.reactor().remove_fd(client_tok_);
    client_io_.close();
    worker_.close_connection(conn_id_);
}

} // namespace httpccache::proxy
