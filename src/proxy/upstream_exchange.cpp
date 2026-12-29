#include "proxy/client_conn.hpp"

#include "http/date.hpp"
#include "http/serializer.hpp"
#include "net/socket.hpp"
#include "proxy/client_conn_internal.hpp"
#include "proxy/worker.hpp"
#include "util/logger.hpp"
#include "util/string_util.hpp"

#include <algorithm>
#include <charconv>
#ifdef HTTPCCACHE_ENABLE_H2
#include <nghttp2/nghttp2.h>
#endif
#include <sys/epoll.h>
#include <sys/uio.h>

namespace httpccache::proxy {

using namespace detail;

void ClientConn::update_upstream_interest() {
    if (!up_ || state_ == State::Closed) return;
    if (state_ == State::Tunneling) {
        update_tunnel_interests();
        return;
    }

    const bool backpressured = is_client_backpressured();

    // V161-MED-03: If EPOLLERR arrived while client was backpressured, upstream FD was detached
    // to prevent EPOLLERR spinning; re-attach once client drains below kLowWater!
    if (up_->upstream_err_deferred) {
        if (!backpressured) {
            up_->upstream_err_deferred = false;
            if (up_->upstream_io && up_->upstream_io->fd() >= 0) {
                auto tok = worker_.reactor().add_fd(
                    up_->upstream_io->fd(), EPOLLIN | EPOLLRDHUP,
                    [this](uint32_t ev) { on_upstream_event(ev); });
                if (!tok) {
                    handle_upstream_io_error(false);
                    return;
                }
                up_->upstream_tok = *tok;
            }
        }
    }

    // SEC-14 + SEC2-MED-07: Switch between ClientWrite and UpstreamBody timeouts on backpressure,
    // clamped by stream_deadline_ns so high/low-water oscillation cannot extend lifetimes forever.
    if (state_ == State::StreamingUpstreamBody && !orphaned_) {
        const auto& snap = active_snap();
        const MonotonicNs now_ns = worker_.reactor().cached_mono_ns();
        auto clamped_dl = [&](std::chrono::milliseconds dur) noexcept -> MonotonicNs {
            const MonotonicNs cand = sat_add_ms(now_ns, dur);
            return (up_->stream_deadline_ns > 0) ? std::min(cand, up_->stream_deadline_ns) : cand;
        };
        if (backpressured && timer_kind_ != TimerKind::ClientWrite) {
            arm_timer_deadline(TimerKind::ClientWrite,
                               clamped_dl(snap.cfg->limits.client_write_timeout));
        } else if (!backpressured && timer_kind_ == TimerKind::ClientWrite) {
            arm_timer_deadline(TimerKind::UpstreamBody,
                               clamped_dl(snap.clusters[cluster_idx_].cfg.body_timeout));
        }
    }

    if (!up_->upstream_tok.valid()) return;

    if (state_ == State::ConnectingUpstream) {
        worker_.reactor().mod_fd(up_->upstream_tok, EPOLLOUT | EPOLLERR | EPOLLHUP);
        return;
    }

    if (state_ == State::UpstreamTlsHandshake) {
        const uint32_t mask = up_->handshake_want_write
                                  ? (EPOLLOUT | EPOLLERR | EPOLLHUP)
                                  : (EPOLLIN | EPOLLRDHUP | EPOLLERR | EPOLLHUP);
        worker_.reactor().mod_fd(up_->upstream_tok, mask);
        return;
    }

    uint32_t mask = 0;
    if (!up_->upstream_write_buf.empty()) {
        mask |= up_->want_read_for_write ? EPOLLIN : EPOLLOUT;
    }
    // SEC2-HIGH-02: Disarm BOTH EPOLLIN and EPOLLRDHUP while client_backpressured so level-triggered
    // EPOLLRDHUP never bypasses backpressure and overflows client_write_buf_ / pending_body_buf_!
    if (!backpressured &&
        (state_ == State::StreamingToUpstream || state_ == State::ReadingUpstreamHeaders ||
         state_ == State::StreamingUpstreamBody)) {
        mask |= up_->want_write_for_read ? EPOLLOUT : (EPOLLIN | EPOLLRDHUP);
    }

    worker_.reactor().mod_fd(up_->upstream_tok, mask);

    // V200-HIGH-01 + v3.0.1 (#205 #1): Level-triggered epoll never wakes for userspace OpenSSL
    // SSL_pending() bytes, but NEVER schedule a deferred read after WantRead/WouldBlock.
    if (!backpressured && !up_->want_write_for_read && !up_->upstream_hit_want_read &&
        up_->upstream_io && up_->upstream_io->has_pending_read_bytes() &&
        (state_ == State::StreamingToUpstream || state_ == State::ReadingUpstreamHeaders ||
         state_ == State::StreamingUpstreamBody)) {
        schedule_deferred_upstream_read();
    }
}

void ClientConn::pump_request_body_to_upstream() {
    if (!up_ || state_ != State::StreamingToUpstream || up_->upstream_req_body_done ||
        client_read_buf_.empty()) {
        return;
    }
    const auto& cfg = *active_snap().cfg;
    const size_t avail_write = up_->upstream_write_buf.remaining_capacity();
    if (avail_write < 64) {
        return;
    }
    const size_t max_in = std::min(client_read_buf_.size(), avail_write - 48);
    const auto slice = client_read_buf_.readable().subspan(0, max_in);
    const uint64_t max_req_body = cfg.limits.max_request_body_bytes;
    const uint64_t shield_cap = shield_max_content_length_;
    const bool chunked = (req_parser_.head().framing == http::BodyFraming::Chunked);

    const auto res = req_parser_.consume_body(
        slice,
        [this, max_req_body, shield_cap, chunked](std::span<const std::byte> chunk) -> bool {
            up_->req_body_bytes_consumed = true;
            up_->req_body_bytes_received += chunk.size();
            if (shield_cap > 0 && up_->req_body_bytes_received > shield_cap &&
                shield_cap <= max_req_body) {
                up_->req_body_shield_blocked = true;
                return false;
            }
            if (up_->req_body_bytes_received > max_req_body) {
                up_->req_body_too_large = true;
                return false;
            }
            if (chunked) {
                return append_chunk_to_iobuf(up_->upstream_write_buf, chunk);
            }
            return up_->upstream_write_buf.append(chunk);
        });
    client_read_buf_.consume(res.consumed);

    if (up_->req_body_shield_blocked) {
        const uint16_t st = shield_max_content_length_status_;
        if (st == 429u) {
            WorkerStats::inc(worker_.stats().shield_rate_limited);
            shield_rate_limited_ = true;
        } else {
            WorkerStats::inc(worker_.stats().shield_rule_blocked);
        }
        try {
            log_info("shield",
                     "action=block stage=rule_body peer={} rule={} rule_id={} status={} bytes={}",
                     peer_ip_, shield_max_content_length_rule_name_,
                     shield_max_content_length_rule_id_, st, up_->req_body_bytes_received);
        } catch (...) {
        }
        teardown_upstream(false);
        release_singleflight_pass_if_leader();
        send_shield_block(st, st == 429u ? 1u : 0u, false);
        return;
    }
    if (up_->req_body_too_large) {
        WorkerStats::inc(worker_.stats().client_errors);
        teardown_upstream(false);
        release_singleflight_pass_if_leader();
        send_local_error(413, "Content Too Large\n", false);
        return;
    }
    if (res.status == http::HttpParser::StepStatus::Error) {
        WorkerStats::inc(worker_.stats().client_errors);
        teardown_upstream(false);
        release_singleflight_pass_if_leader();
        send_local_error(static_cast<uint16_t>(res.error), "Bad Request\n", false);
        return;
    }
    if (res.status == http::HttpParser::StepStatus::BodyComplete) {
        if (chunked) {
            if (!up_->upstream_write_buf.append(http::kFinalChunk)) {
                teardown_upstream(false);
                release_singleflight_error_if_leader();
                destroy_self();
                return;
            }
        }
        up_->upstream_req_body_done = true;
        arm_timer(TimerKind::UpstreamHeader,
                  active_snap().clusters[cluster_idx_].cfg.header_timeout);
    } else if (res.consumed > 0) {
        refresh_idle_progress_timer(TimerKind::ClientBody, cfg.limits.client_body_timeout);
    }
}

void ClientConn::start_upstream_fetch(bool is_retry) {
    consume_pending_head_materialized();
    pin_snapshot();
    if (req_cache_mode_ == cache::RequestCacheMode::RangeLookup) {
        req_cache_mode_ = cache::RequestCacheMode::Bypass;
    }
    auto& up = ensure_up();
    const auto& snap = active_snap();
    const auto& cfg = *snap.cfg;
    const auto& cluster = snap.clusters[cluster_idx_];
    const MonotonicNs now_ns = worker_.reactor().cached_mono_ns();

    up.upstream_start_mono_ns = now_ns;
    up.upstream_headers_mono_ns = 0;
    up.stream_deadline_ns = 0;
    up.interim_1xx_count = 0;
    up.epollerr_zero_reads = 0;
    up.upstream_req_bytes_written = false;
    up.upstream_resp_bytes_received = false;
    up.upstream_req_body_done = is_req_body_complete();
    up.upstream_no_recycle = ws_upgrade_requested_;
    up.upstream_err_deferred = false;
    up.want_read_for_write = false;
    up.want_write_for_read = false;
    up.handshake_want_write = false;
    up.upstream_hit_want_read = false;
    up.upstream_read_deferred = false;
    up.tunnel_upstream_eof = false;
    up.tunnel_upstream_hup = false;
    up.tunnel_upstream_shutdown_wr = false;
    up.req_body_shield_blocked = false;
    up.is_h2_upstream = false;
    up.h2_resp_end_stream = false;
    up.h2_resp_body_bytes = 0;
    up.h2_unconsumed_resp_bytes = 0;
    up.h2_pending_req_body_len = 0;
    if (!is_retry && !up.h2_fallback_http1) {
        up.tried_count = 0;
    }
    up.upstream_write_buf.clear();
    up.upstream_read_buf.clear();
    free_cache_body_buf();
    free_pending_body_buf();
    up.buffering_for_cache = false;
    up.stream_chunked_to_client = false;
    up.client_headers_sent = false;
    up.pending_final_chunk = false;
    up.prelim_decision_valid = false;

    const auto& req = req_head();
    const std::string_view req_base = req_head_buf();

    if (route_strip_prefix_) {
        up.upstream_target_uri =
            upstream::RouteTable::apply_strip_prefix(target_.target_uri, route_matched_prefix_);
    } else {
        up.upstream_target_uri.assign(target_.target_uri);
    }

    up.resp_parser.set_limits(make_parser_limits(cfg));
    up.resp_parser.reset(http::HttpParser::Mode::Response, req.method == http::Method::Head);
    if (ws_upgrade_requested_) {
        up.resp_parser.set_allow_101(true);
    }

    http::UpstreamRequestOptions uopts;
    uopts.method = req.method_raw.view(req_base);
    uopts.target_uri = up.upstream_target_uri;
    uopts.normalized_host = target_.normalized_authority;
    uopts.peer_ip = peer_ip_;
    uopts.scheme = target_.scheme;
    uopts.peer_is_trusted = target_.peer_is_trusted;
    uopts.via_pseudonym = cfg.server.via_pseudonym;
    uopts.keep_alive = !ws_upgrade_requested_;
    uopts.forward_websocket_upgrade = ws_upgrade_requested_;
    // SEC3-HIGH-02 + SEC4-LOW-01: Strip Expect: 100-continue on bodyless requests (including
    // explicit Content-Length: 0 where upstream_req_body_done is already true).
    const bool has_initial_body =
        !client_read_buf_.empty() || (structured_req_ && structured_req_->has_initial_body_bytes);
    uopts.strip_expect =
        req.expect_100_continue && (up.upstream_req_body_done || has_initial_body);
    // SEC2-MED-01 + SEC3-MED-02: Strip client conditionals on cacheable misses/revalidations
    // (evaluated locally in serve_cached_hit or passthrough), but NOT on HitForMiss bypasses.
    const bool is_hit_for_miss = (up.bypass_coalesce && !up.stale_entry);
    uopts.strip_client_conditionals =
        (up.stale_entry != nullptr ||
         (route_cache_enabled_ && req_cache_mode_ == cache::RequestCacheMode::Cacheable &&
          !is_hit_for_miss));
    up.stripped_client_conditionals = uopts.strip_client_conditionals;

    if (up.stale_entry) {
        if (!up.stale_entry->etag.empty()) uopts.if_none_match = up.stale_entry->etag;
        if (!up.stale_entry->last_modified.empty()) {
            uopts.if_modified_since = up.stale_entry->last_modified;
        }
    }

#ifdef HTTPCCACHE_ENABLE_H2
    const bool req_is_bodyless =
        (req.framing == http::BodyFraming::None) ||
        (req.framing == http::BodyFraming::ContentLength && req.content_length == 0);
    const bool req_has_small_buffered_body =
        !structured_req_ && req.framing == http::BodyFraming::ContentLength &&
        req.content_length > 0 && req.content_length <= 64 * 1024 &&
        req.content_length <= cfg.limits.max_request_body_bytes &&
        client_read_buf_.size() >= req.content_length;
    const bool eligible_for_h2_upstream =
        cluster.cfg.http2 && cluster.cfg.tls && !ws_upgrade_requested_ && !up.h2_fallback_http1 &&
        (req_is_bodyless || req_has_small_buffered_body);
#else
    const bool eligible_for_h2_upstream = false;
#endif

    // PERF2-08: Zero-alloc upstream request serialization into reusable scratch.
    if (!eligible_for_h2_upstream) {
        http::serialize_upstream_request_head_into(up.upstream_req_scratch, req, req_base, uopts);
        if (!up.upstream_write_buf.append(up.upstream_req_scratch)) {
            release_singleflight_abort_if_leader();
            send_local_error(431, "Request Header Fields Too Large\n", false);
            return;
        }

        // GAP-HIGH-02: If a 0-byte chunked request already completed (e.g., before stale-socket retry),
        // append the terminating "0\r\n\r\n" chunk so the retried upstream request is properly framed.
        if (req.framing == http::BodyFraming::Chunked && up.upstream_req_body_done) {
            if (!up.upstream_write_buf.append(http::kFinalChunk)) {
                release_singleflight_abort_if_leader();
                send_local_error(431, "Request Header Fields Too Large\n", false);
                return;
            }
        }

        // SEC2-HIGH-05: Validate & drain initial buffered request body BEFORE balancer().pick()
        // so early 400/413/431 returns can NEVER leak WorkerBalancer::half_open_in_flight!
        if (!structured_req_ && !up.upstream_req_body_done && !client_read_buf_.empty()) {
            const size_t avail_write = up.upstream_write_buf.remaining_capacity();
            if (avail_write >= 64) {
                const size_t max_in = std::min(client_read_buf_.size(), avail_write - 48);
                const auto slice = client_read_buf_.readable().subspan(0, max_in);
                const uint64_t max_req_body = cfg.limits.max_request_body_bytes;
                const uint64_t shield_cap = shield_max_content_length_;
                const bool chunked = (req.framing == http::BodyFraming::Chunked);
                const auto br = req_parser_.consume_body(
                    slice,
                    [this, max_req_body, shield_cap, chunked](std::span<const std::byte> chunk) -> bool {
                        up_->req_body_bytes_consumed = true;
                        up_->req_body_bytes_received += chunk.size();
                        if (shield_cap > 0 && up_->req_body_bytes_received > shield_cap &&
                            shield_cap <= max_req_body) {
                            up_->req_body_shield_blocked = true;
                            return false;
                        }
                        if (up_->req_body_bytes_received > max_req_body) {
                            up_->req_body_too_large = true;
                            return false;
                        }
                        if (chunked) {
                            return append_chunk_to_iobuf(up_->upstream_write_buf, chunk);
                        }
                        return up_->upstream_write_buf.append(chunk);
                    });
                client_read_buf_.consume(br.consumed);
                if (up.req_body_shield_blocked) {
                    const uint16_t st = shield_max_content_length_status_;
                    if (st == 429u) {
                        WorkerStats::inc(worker_.stats().shield_rate_limited);
                        shield_rate_limited_ = true;
                    } else {
                        WorkerStats::inc(worker_.stats().shield_rule_blocked);
                    }
                    try {
                        log_info("shield",
                                 "action=block stage=rule_body peer={} rule={} rule_id={} status={} bytes={}",
                                 peer_ip_, shield_max_content_length_rule_name_,
                                 shield_max_content_length_rule_id_, st, up.req_body_bytes_received);
                    } catch (...) {
                    }
                    release_singleflight_pass_if_leader();
                    send_shield_block(st, st == 429u ? 1u : 0u, false);
                    return;
                }
                if (up.req_body_too_large) {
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
                    if (chunked) {
                        if (!up.upstream_write_buf.append(http::kFinalChunk)) {
                            release_singleflight_error_if_leader();
                            destroy_self();
                            return;
                        }
                    }
                    up.upstream_req_body_done = true;
                }
            }
        }
    }

    // SEC2-HIGH-05 + V166-MED-02: Pre-reserve backend_endpoint_key BEFORE pick().
    size_t max_ep_len = 0;
    for (const auto& b : cluster.backends) {
        max_ep_len = std::max(max_ep_len, b.endpoint_key.size());
    }
    up.backend_endpoint_key.reserve(max_ep_len);

    sa_family_t prefer_family = AF_UNSPEC;
    if (is_retry && up.retry_prefer_alt_family && cluster.cfg.happy_eyeballs &&
        up.failed_addr_family != 0 && cluster.backends.size() > 1) {
        if (up.failed_addr_family == AF_INET6) {
            prefer_family = AF_INET;
        } else if (up.failed_addr_family == AF_INET) {
            prefer_family = AF_INET6;
        }
    }
    up.retry_prefer_alt_family = false;
    up.failed_addr_family = 0;

    const std::span<const size_t> tried_span{
        up.tried_backends.data(), is_retry ? static_cast<size_t>(up.tried_count) : 0u};
    bool claimed_half_open = false;
    const size_t bidx = worker_.balancer().pick(
        cluster, now_ns, tried_span, snap.generation, &claimed_half_open, prefer_family);
    const auto& backend = cluster.backends[bidx];
    up.backend_idx = bidx;
    up.backend_id = backend.backend_id;
    up.backend_shared_health = backend.health.get();
    up.backend_endpoint_key = backend.endpoint_key;
    up.is_half_open_probe = claimed_half_open;
    if (!is_retry && bg_reval_id_ == 0 && !up.h2_fallback_http1) {
        worker_.balancer().record_request(cluster, now_ns);
    }
    try {
        worker_.balancer().on_request_start(up.backend_id, up.backend_endpoint_key, snap.generation);
    } catch (...) {
        if (claimed_half_open) {
            worker_.balancer().on_request_cancelled(
                up.backend_id, up.backend_endpoint_key, snap.generation,
                /*was_half_open_probe=*/true, up.backend_shared_health);
            up.is_half_open_probe = false;
            up.backend_shared_health = nullptr;
        }
        throw;
    }
    up.upstream_started_in_balancer = true;

#ifdef HTTPCCACHE_ENABLE_H2
    if (eligible_for_h2_upstream) {
        if (try_start_h2_upstream_fetch(cluster, backend, uopts)) {
            return;
        }
        // Fallback if TLS context was absent: re-run HTTP/1.1 path cleanly.
        if (up.upstream_started_in_balancer) {
            worker_.balancer().on_request_cancelled(
                up.backend_id, up.backend_endpoint_key, snap.generation, up.is_half_open_probe,
                up.backend_shared_health);
            up.upstream_started_in_balancer = false;
            up.is_half_open_probe = false;
            up.backend_shared_health = nullptr;
        }
        up.h2_fallback_http1 = true;
        start_upstream_fetch(is_retry);
        return;
    }
#endif

    // PERF2-06 + PERF3-M4 + SEC3-MED-04: Dense backend_id pool acquire + capture purge_epoch.
    // Never reuse pooled sockets for opt-in WebSocket upgrades (fresh connect only!).
    upstream::UpstreamPool::PooledConn pooled =
        (is_retry || ws_upgrade_requested_)
            ? upstream::UpstreamPool::PooledConn{}
            : worker_.pool().acquire_by_id(up.backend_id, up.backend_endpoint_key);
    if (pooled.valid()) {
        worker_.sync_idle_pool_gauge();
    }
    up.pool_purge_epoch =
        pooled.valid() ? pooled.purge_epoch
                       : worker_.pool().current_purge_epoch(up.backend_id, up.backend_endpoint_key);
    bool connected_now = false;
    if (pooled.valid()) {
        up.upstream_reused = true;
        connected_now = true;
        up.upstream_io = std::move(pooled.transport);
        constexpr uint32_t kReusedMask = EPOLLIN | EPOLLRDHUP;
        if (pooled.tok.valid()) {
            up.upstream_tok = pooled.tok;
            if (!worker_.reactor().rebind_cb(
                    up.upstream_tok, kReusedMask, [this](uint32_t ev) { on_upstream_event(ev); })) {
                handle_upstream_io_error(/*during_connect=*/true);
                return;
            }
        } else {
            auto tok = worker_.reactor().add_fd(
                up.upstream_io->fd(), kReusedMask, [this](uint32_t ev) { on_upstream_event(ev); });
            if (!tok) {
                handle_upstream_io_error(/*during_connect=*/true);
                return;
            }
            up.upstream_tok = *tok;
        }
    } else {
        up.upstream_reused = false;
        auto conn_res = net::connect_nonblocking(backend.resolved, connected_now);
        if (!conn_res) {
            handle_upstream_io_error(/*during_connect=*/true);
            return;
        }
        up.upstream_io =
            worker_.create_upstream_transport(std::move(*conn_res), cluster.cfg, backend);
        if (!up.upstream_io || up.upstream_io->fd() < 0) {
            handle_upstream_io_error(/*during_connect=*/true);
            return;
        }
        const uint32_t init_ev = connected_now ? (EPOLLIN | EPOLLRDHUP)
                                               : (EPOLLOUT | EPOLLERR | EPOLLHUP);
        auto tok = worker_.reactor().add_fd(
            up.upstream_io->fd(), init_ev, [this](uint32_t ev) { on_upstream_event(ev); });
        if (!tok) {
            handle_upstream_io_error(/*during_connect=*/true);
            return;
        }
        up.upstream_tok = *tok;
    }

    if (connected_now) {
        if (!up.upstream_io->handshake_done()) {
            state_ = State::UpstreamTlsHandshake;
            arm_timer(TimerKind::UpstreamConnect, cluster.cfg.connect_timeout);
            advance_upstream_handshake();
        } else {
            state_ = State::StreamingToUpstream;
            if (!up.upstream_req_body_done) {
                arm_timer(TimerKind::ClientBody, cfg.limits.client_body_timeout);
            } else {
                arm_timer(TimerKind::UpstreamHeader, cluster.cfg.header_timeout);
            }
            send_to_upstream();
        }
    } else {
        state_ = State::ConnectingUpstream;
        arm_timer(TimerKind::UpstreamConnect, cluster.cfg.connect_timeout);
        update_client_interest();
    }
    if (debug_log_enabled() && state_ != State::Closed && up_) [[unlikely]] {
        log_debug("upstream",
                  "worker={} event=fetch upstream={} backend={} reused={} retry={} uri={}",
                  worker_.id(), cluster.cfg.name, up_->backend_endpoint_key,
                  up_->upstream_reused ? 1 : 0, is_retry ? 1 : 0,
                  format_safe_log_uri(up_->upstream_target_uri));
    }
}

void ClientConn::advance_upstream_handshake() {
    if (state_ != State::UpstreamTlsHandshake || !up_ || !up_->upstream_io) {
        return;
    }

    const auto io = up_->upstream_io->handshake();
    if (io.status == net::IoStatus::Ok && up_->upstream_io->handshake_done()) {
        up_->handshake_want_write = false;
        state_ = State::StreamingToUpstream;
        const auto& snap = active_snap();
        if (!up_->upstream_req_body_done) {
            arm_timer(TimerKind::ClientBody, snap.cfg->limits.client_body_timeout);
        } else {
            arm_timer(TimerKind::UpstreamHeader, snap.clusters[cluster_idx_].cfg.header_timeout);
        }
        send_to_upstream();
        return;
    }

    if (io.status == net::IoStatus::WantWrite) {
        up_->handshake_want_write = true;
        update_upstream_interest();
        return;
    }
    if (io.status == net::IoStatus::WantRead || io.status == net::IoStatus::WouldBlock) {
        up_->handshake_want_write = false;
        update_upstream_interest();
        return;
    }

    WorkerStats::inc(worker_.stats().tls_handshake_errors);
    handle_upstream_io_error(/*during_connect=*/true);
}

void ClientConn::on_upstream_event(uint32_t events) noexcept {
    try {
        on_upstream_event_impl(events);
    } catch (const std::exception& ex) {
        try {
            log_error("conn", "worker={} conn={} upstream_event_exception={}", worker_.id(), conn_id_,
                      ex.what());
        } catch (...) {
        }
        destroy_self();
    } catch (...) {
        destroy_self();
    }
}

void ClientConn::on_upstream_event_impl(uint32_t events) {
    if (state_ == State::Closed || !up_ || !up_->upstream_tok.valid() || !up_->upstream_io) return;
    if (state_ == State::Tunneling) {
        on_tunnel_upstream_event(events);
        return;
    }
    // GAP-HIGH-03: Capture active upstream token so a stale-socket retry inside send_to_upstream()
    // never lets old FD events (EPOLLIN|EPOLLHUP) bleed into the freshly dialed retry socket.
    const uint64_t orig_tok_packed = up_->upstream_tok.pack();

    if (state_ == State::ConnectingUpstream) {
        if ((events & (EPOLLERR | EPOLLHUP)) != 0u ||
            net::check_connect_error(up_->upstream_io->fd()) != 0) {
            handle_upstream_io_error(/*during_connect=*/true);
            return;
        }
        if (!up_->upstream_io->handshake_done()) {
            state_ = State::UpstreamTlsHandshake;
            advance_upstream_handshake();
            return;
        }
        state_ = State::StreamingToUpstream;
        const auto& snap = active_snap();
        if (!up_->upstream_req_body_done) {
            arm_timer(TimerKind::ClientBody, snap.cfg->limits.client_body_timeout);
        } else {
            arm_timer(TimerKind::UpstreamHeader, snap.clusters[cluster_idx_].cfg.header_timeout);
        }
        send_to_upstream();
        return;
    }

    if (state_ == State::UpstreamTlsHandshake) {
        if ((events & (EPOLLERR | EPOLLHUP)) != 0u) {
            WorkerStats::inc(worker_.stats().tls_handshake_errors);
            handle_upstream_io_error(/*during_connect=*/true);
            return;
        }
        advance_upstream_handshake();
        return;
    }

    if ((events & EPOLLERR) != 0u) {
        // V161-MED-02: Never recycle an upstream FD that observed EPOLLERR.
        up_->upstream_no_recycle = true;

        if ((state_ == State::StreamingToUpstream || state_ == State::ReadingUpstreamHeaders ||
             state_ == State::StreamingUpstreamBody) &&
            is_client_backpressured()) {
            worker_.reactor().remove_fd(up_->upstream_tok);
            up_->upstream_err_deferred = true;
            update_upstream_interest();
            update_client_interest();
            return;
        }

        if ((state_ == State::StreamingToUpstream || state_ == State::ReadingUpstreamHeaders ||
             state_ == State::StreamingUpstreamBody) &&
            !is_client_backpressured()) {
            if (state_ == State::StreamingToUpstream) {
                up_->upstream_write_buf.clear();
            }
            const auto ro = read_from_upstream();
            if (state_ == State::Closed || !up_ || up_->upstream_tok.pack() != orig_tok_packed) {
                return;
            }
            if (ro.bytes > 0) {
                up_->epollerr_zero_reads = 0;
                if (state_ == State::StreamingToUpstream) {
                    if (!up_->upstream_req_body_done) {
                        keep_alive_client_ = false;
                    }
                    state_ = State::ReadingUpstreamHeaders;
                    arm_timer(TimerKind::UpstreamHeader,
                              active_snap().clusters[cluster_idx_].cfg.header_timeout);
                }
                if ((state_ == State::ReadingUpstreamHeaders ||
                     state_ == State::StreamingUpstreamBody) &&
                    is_client_backpressured()) {
                    worker_.reactor().remove_fd(up_->upstream_tok);
                    up_->upstream_err_deferred = true;
                }
                update_upstream_interest();
                update_client_interest();
                return;
            }
            if (ro.hit_would_block && ++up_->epollerr_zero_reads <= 2) {
                if (state_ == State::StreamingToUpstream) {
                    state_ = State::ReadingUpstreamHeaders;
                    arm_timer(TimerKind::UpstreamHeader,
                              active_snap().clusters[cluster_idx_].cfg.header_timeout);
                }
                update_upstream_interest();
                update_client_interest();
                return;
            }
        }
        handle_upstream_io_error(false);
        return;
    }

    // V163-HIGH-01 + V200-HIGH-10: Detach EPOLLHUP while backpressured (including
    // StreamingToUpstream) to prevent 100% CPU spin.
    if ((events & EPOLLHUP) != 0u) {
        up_->upstream_no_recycle = true;
        if ((state_ == State::StreamingToUpstream || state_ == State::ReadingUpstreamHeaders ||
             state_ == State::StreamingUpstreamBody) &&
            is_client_backpressured()) {
            worker_.reactor().remove_fd(up_->upstream_tok);
            up_->upstream_err_deferred = true;
            update_upstream_interest();
            update_client_interest();
            return;
        }
    }

    // Wave B TLS cross-interest on upstream transport: satisfy pending WantRead/WantWrite first.
    if (up_->want_read_for_write && (events & (EPOLLIN | EPOLLRDHUP | EPOLLHUP | EPOLLERR)) != 0u) {
        up_->want_read_for_write = false;
        send_to_upstream();
        if (state_ == State::Closed || !up_ || up_->upstream_tok.pack() != orig_tok_packed) return;
    }
    if (up_->want_write_for_read && (events & EPOLLOUT) != 0u && !is_client_backpressured()) {
        up_->want_write_for_read = false;
        read_from_upstream();
        if (state_ == State::Closed || !up_ || up_->upstream_tok.pack() != orig_tok_packed) return;
    }

    if ((events & EPOLLOUT) != 0u && !up_->want_write_for_read &&
        (!up_->upstream_write_buf.empty() ||
         (state_ == State::StreamingToUpstream && !up_->upstream_req_body_done &&
          !client_read_buf_.empty()))) {
        send_to_upstream();
        if (state_ == State::Closed || !up_ || up_->upstream_tok.pack() != orig_tok_packed) return;
    }

    // SEC2-HIGH-02: Never read from upstream while client_backpressured is active!
    if ((events & (EPOLLIN | EPOLLRDHUP | EPOLLHUP)) != 0u && !up_->want_read_for_write &&
        !is_client_backpressured()) {
        up_->upstream_hit_want_read = false;
        read_from_upstream();
        if (state_ == State::Closed || !up_ || up_->upstream_tok.pack() != orig_tok_packed) return;
    }

    update_upstream_interest();
    update_client_interest();
}

void ClientConn::send_to_upstream() {
    if (!up_ || !up_->upstream_io) return;

    // SEC2-HIGH-04: Loop draining upstream_write_buf AND pumping any buffered client_read_buf_
    // body bytes so >128 KiB uploads never deadlock waiting on client EPOLLIN!
    while (true) {
        while (!up_->upstream_write_buf.empty()) {
            const auto span = up_->upstream_write_buf.readable();
            struct iovec iov{};
            iov.iov_base = const_cast<std::byte*>(span.data());
            iov.iov_len = span.size();

            const auto io = up_->upstream_io->writev(std::span<const struct iovec>{&iov, 1});
            if (io.status == net::IoStatus::Ok) {
                up_->want_read_for_write = false;
                if (io.bytes > 0) {
                    up_->upstream_req_bytes_written = true;
                    if (timer_kind_ == TimerKind::ClientBody) {
                        refresh_idle_progress_timer(TimerKind::ClientBody,
                                                    active_snap().cfg->limits.client_body_timeout);
                    }
                }
                up_->upstream_write_buf.consume(io.bytes);
                if (io.bytes < span.size()) break;
            } else if (io.status == net::IoStatus::WouldBlock ||
                       io.status == net::IoStatus::WantWrite) {
                up_->want_read_for_write = false;
                break;
            } else if (io.status == net::IoStatus::WantRead) {
                up_->want_read_for_write = true;
                break;
            } else {
                // RFC 9112 §9.6 + CONF-MED-02 + V161-MED-01 + V164-MED-02: Drain early response on EPIPE/ECONNRESET.
                if ((io.err == EPIPE || io.err == ECONNRESET) &&
                    state_ == State::StreamingToUpstream && !is_client_backpressured()) {
                    const uint64_t tok_before = up_->upstream_tok.pack();
                    up_->upstream_write_buf.clear();
                    up_->upstream_no_recycle = true;
                    const auto ro = read_from_upstream();
                    if (state_ == State::Closed || !up_ ||
                        up_->upstream_tok.pack() != tok_before) {
                        return;
                    }
                    if (ro.bytes > 0) {
                        up_->epollerr_zero_reads = 0;
                        if (state_ == State::StreamingToUpstream) {
                            if (!up_->upstream_req_body_done) {
                                keep_alive_client_ = false;
                            }
                            state_ = State::ReadingUpstreamHeaders;
                            arm_timer(TimerKind::UpstreamHeader,
                                      active_snap().clusters[cluster_idx_].cfg.header_timeout);
                        }
                        if ((state_ == State::ReadingUpstreamHeaders ||
                             state_ == State::StreamingUpstreamBody) &&
                            is_client_backpressured()) {
                            worker_.reactor().remove_fd(up_->upstream_tok);
                            up_->upstream_err_deferred = true;
                        }
                        update_upstream_interest();
                        update_client_interest();
                        return;
                    }
                    if (ro.hit_would_block && ++up_->epollerr_zero_reads <= 2) {
                        if (state_ == State::StreamingToUpstream) {
                            state_ = State::ReadingUpstreamHeaders;
                            arm_timer(TimerKind::UpstreamHeader,
                                      active_snap().clusters[cluster_idx_].cfg.header_timeout);
                        }
                        update_upstream_interest();
                        update_client_interest();
                        return;
                    }
                }
                handle_upstream_io_error(false);
                return;
            }
        }

        if (state_ == State::StreamingToUpstream && !up_->upstream_req_body_done &&
            !structured_req_ && !client_read_buf_.empty() &&
            up_->upstream_write_buf.remaining_capacity() >= 64) {
            const size_t before_r = client_read_buf_.size();
            const size_t before_w = up_->upstream_write_buf.size();
            pump_request_body_to_upstream();
            if (state_ != State::StreamingToUpstream || !up_ || !up_->upstream_tok.valid() ||
                orphaned_) {
                return;
            }
            if (client_read_buf_.size() != before_r || up_->upstream_write_buf.size() != before_w) {
                continue;
            }
        }
        break;
    }

    if (up_->upstream_write_buf.empty() && up_->upstream_req_body_done &&
        state_ == State::StreamingToUpstream) {
        state_ = State::ReadingUpstreamHeaders;
    }
    // SEC3-HIGH-03: If client sent EOF mid-upload and we just finished draining client_read_buf_,
    // tear down immediately instead of pinning upstream/balancer slots until client_body_timeout.
    if (client_eof_ && state_ == State::StreamingToUpstream && !up_->upstream_req_body_done &&
        !structured_req_ && client_read_buf_.empty()) {
        close_client_side_or_orphan();
        return;
    }
    update_upstream_interest();
    update_client_interest();
}

ClientConn::UpstreamReadOutcome ClientConn::read_from_upstream() {
    if (!up_ || !up_->upstream_io) return {};
    bool upstream_eof = false;
    bool upstream_read_err = false;
    bool hit_would_block = false;

    const size_t max_read_this_tick =
        (!up_->buffering_for_cache && state_ == State::StreamingUpstreamBody)
            ? std::min<size_t>(16 * 1024, up_->upstream_read_buf.remaining_capacity())
            : up_->upstream_read_buf.remaining_capacity();
    size_t read_total = 0;

    while (read_total < max_read_this_tick && up_->upstream_read_buf.remaining_capacity() > 0) {
        const size_t step = (read_total == 0 && up_->upstream_read_buf.empty() &&
                             state_ != State::StreamingUpstreamBody)
                                ? size_t{4096}
                                : size_t{16 * 1024};
        const size_t want = std::min<size_t>(step, max_read_this_tick - read_total);
        auto dst = up_->upstream_read_buf.prepare_write(want);
        if (dst.empty()) break;

        const auto io = up_->upstream_io->read(dst);
        if (io.status == net::IoStatus::Ok) {
            up_->want_write_for_read = false;
            up_->upstream_hit_want_read = false;
            up_->upstream_resp_bytes_received = true;
            up_->upstream_read_buf.commit(io.bytes);
            read_total += io.bytes;
            if (io.bytes < dst.size() && !up_->upstream_io->has_pending_read_bytes()) break;
        } else if (io.status == net::IoStatus::WouldBlock ||
                   io.status == net::IoStatus::WantRead) {
            up_->want_write_for_read = false;
            up_->upstream_hit_want_read = true;
            hit_would_block = true;
            break;
        } else if (io.status == net::IoStatus::WantWrite) {
            up_->want_write_for_read = true;
            hit_would_block = true;
            break;
        } else if (io.status == net::IoStatus::Eof) {
            up_->want_write_for_read = false;
            up_->upstream_hit_want_read = false;
            upstream_eof = true;
            up_->upstream_no_recycle = true; // V161-MED-02: Never recycle EOF'd FD
            break;
        } else {
            up_->want_write_for_read = false;
            upstream_read_err = true;
            up_->upstream_no_recycle = true;
            break;
        }
    }

    const UpstreamReadOutcome outcome{.bytes = read_total, .hit_would_block = hit_would_block};
    if (read_total > 0 && timer_kind_ == TimerKind::UpstreamBody) {
        refresh_idle_progress_timer(TimerKind::UpstreamBody,
                                    active_snap().clusters[cluster_idx_].cfg.body_timeout);
    }

    // SEC2-MED-04: Continue parsing coalesced 1xx + final response in BOTH StreamingToUpstream
    // and ReadingUpstreamHeaders states!
    while ((state_ == State::StreamingToUpstream || state_ == State::ReadingUpstreamHeaders) &&
           up_ && !up_->upstream_read_buf.empty()) {
        const auto res = up_->resp_parser.consume_head(up_->upstream_read_buf.readable());
        up_->upstream_read_buf.consume(res.consumed);
        if (res.status == http::HttpParser::StepStatus::Error) {
            handle_upstream_io_error(false);
            return outcome;
        }
        if (res.status == http::HttpParser::StepStatus::HeadComplete) {
            handle_upstream_headers();
            if (state_ == State::Closed || state_ == State::Tunneling || !up_ ||
                !up_->upstream_tok.valid()) {
                return outcome;
            }
            if (state_ != State::ReadingUpstreamHeaders && state_ != State::StreamingToUpstream) {
                break;
            }
        } else {
            break;
        }
    }

    if (state_ == State::Tunneling) {
        return outcome;
    }

    if (state_ == State::StreamingUpstreamBody && up_) {
        if (!up_->upstream_read_buf.empty()) {
            const auto res = up_->resp_parser.consume_body(
                up_->upstream_read_buf.readable(),
                [this](std::span<const std::byte> chunk) -> bool {
                    handle_upstream_body_chunk(chunk);
                    // SEC4-HIGH-01: Abort body consumption immediately if switch_buffered_to_passthrough()
                    // transitioned to FlushingClient (304/412) or tore down upstream!
                    return state_ == State::StreamingUpstreamBody && up_ != nullptr &&
                           up_->upstream_tok.valid();
                });
            if (state_ != State::StreamingUpstreamBody || !up_ || !up_->upstream_tok.valid()) {
                return outcome;
            }
            up_->upstream_read_buf.consume(res.consumed);
            if (res.status == http::HttpParser::StepStatus::Error) {
                handle_upstream_io_error(false);
                return outcome;
            }
            if (res.status == http::HttpParser::StepStatus::BodyComplete) {
                finish_upstream_response();
                return outcome;
            }
        }

        if (upstream_read_err) {
            handle_upstream_io_error(false);
            return outcome;
        }
        if (upstream_eof) {
            if (up_->resp_parser.head().framing == http::BodyFraming::CloseDelimited) {
                (void)up_->resp_parser.finish_close_delimited();
                finish_upstream_response();
                return outcome;
            }
            handle_upstream_io_error(false);
            return outcome;
        }
    } else if (upstream_read_err || upstream_eof) {
        handle_upstream_io_error(false);
        return outcome;
    }

    if (!orphaned_ && sink_ == nullptr &&
        (!client_write_buf_.empty() || (up_ && !up_->pending_body_buf.empty()))) {
        flush_to_client();
    }
    return outcome;
}

void ClientConn::handle_upstream_io_error(bool during_connect, bool is_timeout) {
    if (state_ == State::Closed || !up_) return;
    auto& up = *up_;

    const auto& snap = active_snap();
    const auto& cluster = snap.clusters[cluster_idx_];
    const MonotonicNs now_ns = worker_.reactor().cached_mono_ns();
    if (up.upstream_started_in_balancer) {
        const double rtt_us =
            static_cast<double>(std::max<MonotonicNs>(1, now_ns - up.upstream_start_mono_ns)) /
            1000.0;
        worker_.balancer().on_request_done(
            up.backend_id, up.backend_endpoint_key, /*failure=*/true, rtt_us,
            cluster.cfg, now_ns, snap.generation, up.is_half_open_probe,
            up.backend_shared_health);
        up.upstream_started_in_balancer = false;
        up.is_half_open_probe = false;
        up.backend_shared_health = nullptr;
    }
    teardown_upstream(/*recycle_to_pool=*/false);

    const auto& req = req_head();
    const bool body_safe_to_retry = !up.req_body_bytes_consumed;
    const bool can_retry_stale =
        !is_timeout && up.upstream_reused && !up.upstream_retried &&
        !up.upstream_resp_bytes_received && body_safe_to_retry &&
        (http::is_idempotent_method(req.method) || !up.upstream_req_bytes_written);
    const bool can_failover =
        bg_reval_id_ == 0 && during_connect && up.retries < cluster.cfg.max_retries &&
        !up.client_headers_sent && body_safe_to_retry && cluster.backends.size() > 1 &&
        (http::is_idempotent_method(req.method) || !up.upstream_req_bytes_written);

    if (can_retry_stale || can_failover) {
        if (debug_log_enabled()) [[unlikely]] {
            log_debug("upstream",
                      "worker={} event=retry backend={} during_connect={} stale_reused={}",
                      worker_.id(), up.backend_endpoint_key, during_connect ? 1 : 0,
                      up.upstream_reused ? 1 : 0);
        }
        if (can_retry_stale) {
            up.upstream_retried = true;
        }
        if (can_failover) {
            ++up.retries;
            up.upstream_retried = true;
            if (cluster.cfg.happy_eyeballs && up.backend_idx &&
                *up.backend_idx < cluster.backends.size()) {
                up.failed_addr_family =
                    cluster.backends[*up.backend_idx].resolved.addr.ss_family;
                up.retry_prefer_alt_family = true;
            }
        }
        if (up.backend_idx) {
            up.record_tried_backend(*up.backend_idx);
        }
        start_upstream_fetch(/*is_retry=*/true);
        return;
    }

    if (debug_log_enabled()) [[unlikely]] {
        log_debug("upstream", "worker={} event=error backend={} during_connect={} timeout={}",
                  worker_.id(), up.backend_endpoint_key, during_connect ? 1 : 0,
                  is_timeout ? 1 : 0);
    }
    WorkerStats::inc(worker_.stats().upstream_errors);
    if (is_timeout) {
        WorkerStats::inc(worker_.stats().upstream_timeouts);
    }
    const bool headers_sent = up.client_headers_sent;
    free_cache_body_buf();
    free_pending_body_buf();
    if (up.reserved_inflight_bytes > 0) {
        worker_.cache_mgr().release_inflight_bytes(up.reserved_inflight_bytes);
        up.reserved_inflight_bytes = 0;
    }

    // RFC 5861 §4 stale-if-error on upstream transport error or timeout before client headers sent.
    if (!orphaned_ && !headers_sent && up.stale_entry != nullptr) {
        const int64_t age = up.stale_entry->current_age_s(now_ns);
        if (cache::evaluate_stale_if_error(
                *up.stale_entry, req, req_head_buf(), age,
                snap.cfg->cache)) {
            WorkerStats::inc(worker_.stats().stale_if_error_hits);
            release_singleflight_stale_if_error_if_leader(up.stale_entry);
            auto stale = std::move(up.stale_entry);
            serve_cached_hit(std::move(stale), /*is_l2_hit=*/false, /*collapsed_waiter=*/false,
                             "stale", std::nullopt, /*stored_flag=*/false, age,
                             /*precomputed_ttl_s=*/0, "stale-if-error");
            return;
        }
    }

    if (is_timeout) {
        release_singleflight_timeout_if_leader();
    } else {
        release_singleflight_error_if_leader();
    }

    if (orphaned_ || headers_sent) {
        destroy_self();
        return;
    }

    if (is_timeout) {
        send_local_error(504, "Gateway Timeout\n", false);
    } else {
        send_local_error(502, "Bad Gateway\n", false);
    }
}

void ClientConn::teardown_upstream(bool recycle_to_pool) {
    if (!up_) return;
    auto& up = *up_;

#ifdef HTTPCCACHE_ENABLE_H2
    if (up.h2_stream_handle != 0) {
        const uint64_t hid = up.h2_stream_handle;
        up.h2_stream_handle = 0;
        worker_.h2_upstream_pool().cancel_stream(hid);
    }
    up.is_h2_upstream = false;
    up.h2_resp_end_stream = false;
    up.h2_resp_body_bytes = 0;
    up.h2_unconsumed_resp_bytes = 0;
    up.h2_pending_req_body_len = 0;
#endif

    if (up.upstream_started_in_balancer) {
        const auto& snap = active_snap();
        worker_.balancer().on_request_cancelled(
            up.backend_id, up.backend_endpoint_key, snap.generation, up.is_half_open_probe,
            up.backend_shared_health);
        up.upstream_started_in_balancer = false;
        up.is_half_open_probe = false;
        up.backend_shared_health = nullptr;
    }

    up.want_read_for_write = false;
    up.want_write_for_read = false;
    up.handshake_want_write = false;
    up.upstream_hit_want_read = false;
    up.upstream_read_deferred = false;
    up.tunnel_upstream_hup = false;

    bool can_recycle = recycle_to_pool && up.upstream_io && up.upstream_io->fd() >= 0 &&
                       up.upstream_io->handshake_done() && txn_snap_ != nullptr;
    if (can_recycle) {
        const bool snap_current = (txn_snap_->generation == worker_.snapshot()->generation);
        const bool backend_healthy =
            up.backend_idx && *up.backend_idx < txn_snap_->clusters[cluster_idx_].backends.size() &&
            txn_snap_->clusters[cluster_idx_].backends[*up.backend_idx].health->active_healthy.load(
                std::memory_order_acquire);
        can_recycle = snap_current && backend_healthy;
    }

    if (can_recycle) {
        const auto& ucfg = txn_snap_->clusters[cluster_idx_].cfg;
        net::FdToken tok = up.upstream_tok;
        up.upstream_tok = net::FdToken{};
        worker_.pool().release_transport_by_id(
            up.backend_id, up.backend_endpoint_key, std::move(up.upstream_io), tok,
            ucfg.pool_max_idle_per_worker, ucfg.pool_idle_timeout, up.pool_purge_epoch);
        worker_.ensure_sweep_timer_armed();
    } else {
        up.upstream_err_deferred = false;
        worker_.reactor().remove_fd(up.upstream_tok);
        if (up.upstream_io) {
            up.upstream_io->close();
            up.upstream_io.reset();
        }
        up.upstream_write_buf.clear();
    }
}

#ifdef HTTPCCACHE_ENABLE_H2
namespace {

bool is_h2_client_conditional(std::string_view name) noexcept {
    return ascii_iequals(name, "If-None-Match") || ascii_iequals(name, "If-Modified-Since") ||
           ascii_iequals(name, "If-Match") || ascii_iequals(name, "If-Unmodified-Since") ||
           ascii_iequals(name, "If-Range");
}

bool is_in_nominated(const std::vector<std::string>& nominated, std::string_view name) noexcept {
    for (const auto& s : nominated) {
        if (ascii_iequals(s, name)) return true;
    }
    return false;
}

} // namespace

bool ClientConn::try_start_h2_upstream_fetch(const upstream::ClusterInfo& cluster,
                                             const upstream::BackendInfo& backend,
                                             const http::UpstreamRequestOptions& uopts) {
    auto& up = *up_;
    const auto tls_ctx = backend.h2_tls_ctx ? backend.h2_tls_ctx : cluster.h2_tls_ctx;
    if (!tls_ctx) {
        return false;
    }
    const std::string_view sni =
        !cluster.cfg.tls_sni.empty() ? std::string_view(cluster.cfg.tls_sni)
                                     : std::string_view(backend.endpoint.host);
    // v3.0.1 (#205 #14): Skip H2 directly to HTTP/1.1 when ALPN fallback is negatively cached.
    if (worker_.h2_upstream_pool().is_alpn_negatively_cached(backend.endpoint_key, tls_ctx, sni)) {
        return false;
    }

    const auto& req = req_head();
    const std::string_view req_base = req_head_buf();
    const auto nominated = http::collect_connection_nominated(req, req_base);

    std::vector<std::pair<std::string_view, std::string_view>> hdr_views;
    hdr_views.reserve(req.headers.size() + 6);

    std::string existing_xff;
    std::string existing_via;
    for (const auto& h : req.headers) {
        const std::string_view name = h.name.view(req_base);
        const std::string_view value = h.value.view(req_base);

        if (ascii_iequals(name, "X-Forwarded-For")) {
            if (uopts.peer_is_trusted && !value.empty()) {
                if (!existing_xff.empty()) existing_xff.append(", ");
                existing_xff.append(value);
            }
            continue;
        }
        if (ascii_iequals(name, "Via")) {
            if (!value.empty()) {
                if (!existing_via.empty()) existing_via.append(", ");
                existing_via.append(value);
            }
            continue;
        }
        if (ascii_istarts_with(name, "Sec-WebSocket-") || ascii_iequals(name, "Host") ||
            ascii_iequals(name, "Content-Length") || ascii_iequals(name, "X-Forwarded-Proto") ||
            http::is_proxy_rewritten_header(name, uopts.peer_is_trusted) ||
            (!nominated.empty() && is_in_nominated(nominated, name))) {
            continue;
        }
        if (uopts.strip_client_conditionals && is_h2_client_conditional(name)) {
            continue;
        }
        if (uopts.strip_expect && ascii_iequals(name, "Expect")) {
            continue;
        }
        hdr_views.emplace_back(name, value);
    }

    if (uopts.if_none_match && !uopts.if_none_match->empty()) {
        hdr_views.emplace_back("if-none-match", *uopts.if_none_match);
    }
    if (uopts.if_modified_since && !uopts.if_modified_since->empty()) {
        hdr_views.emplace_back("if-modified-since", *uopts.if_modified_since);
    }

    std::string xff_val;
    if (!uopts.peer_ip.empty()) {
        if (!existing_xff.empty()) {
            xff_val.append(existing_xff);
            xff_val.append(", ");
        }
        xff_val.append(uopts.peer_ip);
        hdr_views.emplace_back("x-forwarded-for", xff_val);
    }
    if (!uopts.scheme.empty()) {
        hdr_views.emplace_back("x-forwarded-proto", uopts.scheme);
    }

    std::string via_val;
    if (!existing_via.empty()) {
        via_val.append(existing_via);
        via_val.append(", ");
    }
    via_val.append(req.minor_version == 0 ? "1.0 " : "1.1 ");
    via_val.append(uopts.via_pseudonym);
    hdr_views.emplace_back("via", via_val);

    std::span<const std::byte> body_span{};
    char cl_buf[24];
    if (!structured_req_ && req.framing == http::BodyFraming::ContentLength &&
        req.content_length > 0 && client_read_buf_.size() >= req.content_length) {
        const size_t body_len = static_cast<size_t>(req.content_length);
        body_span = client_read_buf_.readable().subspan(0, body_len);
        up.h2_pending_req_body_len = body_len;
        const auto [ptr, ec] = std::to_chars(cl_buf, cl_buf + sizeof(cl_buf), body_len);
        if (ec == std::errc{}) {
            hdr_views.emplace_back("content-length",
                                   std::string_view(cl_buf, static_cast<size_t>(ptr - cl_buf)));
        }
    }

    upstream::H2UpstreamRequest h2_req;
    h2_req.method = uopts.method;
    h2_req.scheme = "https";
    h2_req.authority = uopts.normalized_host;
    h2_req.path = uopts.target_uri;
    h2_req.headers = hdr_views;
    h2_req.body = body_span;
    h2_req.has_body = !body_span.empty();
    h2_req.manual_flow_control = true;

    upstream::H2UpstreamCallbacks cbs;
    cbs.on_headers = [this](uint16_t status,
                            std::vector<std::pair<std::string, std::string>> headers,
                            bool end_stream) {
        on_h2_upstream_headers(status, headers, end_stream);
    };
    cbs.on_data = [this](std::span<const std::byte> data, bool end_stream) {
        on_h2_upstream_data(data, end_stream);
    };
    cbs.on_reset = [this](uint32_t error_code) {
        const bool before_request_sent = (error_code == NGHTTP2_REFUSED_STREAM);
        if (up_ != nullptr) {
            up_->upstream_req_bytes_written = !before_request_sent;
        }
        on_h2_upstream_error(/*during_connect=*/before_request_sent);
    };
    cbs.on_error_detail = [this](Error /*err*/, bool before_request_sent) {
        if (up_ != nullptr) {
            up_->upstream_req_bytes_written = !before_request_sent;
        }
        on_h2_upstream_error(/*during_connect=*/before_request_sent);
    };
    cbs.on_fallback_http1 = [this]() {
        on_h2_upstream_fallback_http1();
    };

    const uint64_t hid = worker_.h2_upstream_pool().start_stream(
        backend.endpoint_key, backend.resolved, sni, tls_ctx, h2_req, std::move(cbs),
        cluster.cfg.connect_timeout.count());
    if (hid == 0) {
        handle_upstream_io_error(/*during_connect=*/true);
        return true;
    }

    up.h2_stream_handle = hid;
    up.is_h2_upstream = true;
    up.h2_resp_end_stream = false;
    up.h2_resp_body_bytes = 0;
    state_ = State::ReadingUpstreamHeaders;
    arm_timer(TimerKind::UpstreamHeader, cluster.cfg.header_timeout);
    worker_.ensure_sweep_timer_armed();
    update_client_interest();
    if (debug_log_enabled() && state_ != State::Closed && up_) [[unlikely]] {
        log_debug("upstream",
                  "worker={} event=fetch_h2 upstream={} backend={} uri={}",
                  worker_.id(), cluster.cfg.name, up_->backend_endpoint_key,
                  format_safe_log_uri(up_->upstream_target_uri));
    }
    return true;
}

void ClientConn::on_h2_upstream_headers(
    uint16_t status,
    std::span<const std::pair<std::string, std::string>> headers,
    bool end_stream) {
    try {
        if (state_ == State::Closed || !up_ || !up_->is_h2_upstream) {
            return;
        }
        auto& up = *up_;
        up.upstream_resp_bytes_received = true;
        up.h2_resp_end_stream = end_stream;
        if (end_stream) {
            up.h2_stream_handle = 0;
        }
        if (up.h2_pending_req_body_len > 0) {
            const size_t n = std::min(up.h2_pending_req_body_len, client_read_buf_.size());
            if (n > 0) {
                const auto br = req_parser_.consume_body(
                    client_read_buf_.readable().subspan(0, n),
                    [](std::span<const std::byte>) { return true; });
                client_read_buf_.consume(br.consumed);
            }
            up.req_body_bytes_consumed = true;
            up.upstream_req_body_done = true;
            up.h2_pending_req_body_len = 0;
        }

        // Synthesize a clean HTTP/1.1 response head into resp_parser so 100% of cacheability,
        // 304 merge, invalidation, conditionals, retry_on_5xx, and response delivery are shared.
        std::string synth;
        synth.reserve(256 + headers.size() * 48);
        synth.append("HTTP/1.1 ");
        char sc_buf[16];
        if (const auto [ptr, ec] = std::to_chars(sc_buf, sc_buf + sizeof(sc_buf), status);
            ec == std::errc{}) {
            synth.append(sc_buf, static_cast<size_t>(ptr - sc_buf));
        }
        synth.push_back(' ');
        synth.append(http::default_reason_phrase(status));
        synth.append("\r\n");

        bool has_cl = false;
        for (const auto& [name, val] : headers) {
            if (http::is_fixed_hop_by_hop(name)) {
                continue;
            }
            if (ascii_iequals(name, "content-length")) {
                has_cl = true;
            }
            synth.append(name);
            synth.append(": ");
            synth.append(val);
            synth.append("\r\n");
        }
        const bool intrinsically_bodyless =
            (req_head().method == http::Method::Head || status == 204 || status == 304 ||
             (status >= 100 && status <= 199));
        if (!has_cl && !intrinsically_bodyless) {
            if (end_stream) {
                synth.append("Content-Length: 0\r\n");
            } else {
                // Mark as non-CloseDelimited so cache buffering works cleanly on H2 responses
                // without explicit Content-Length (actual body arrives via on_h2_upstream_data).
                synth.append("Transfer-Encoding: chunked\r\n");
            }
        }
        synth.append("\r\n");

        const auto res = up.resp_parser.consume_head(
            std::as_bytes(std::span<const char>(synth.data(), synth.size())));
        if (res.status != http::HttpParser::StepStatus::HeadComplete) {
            handle_upstream_io_error(/*during_connect=*/false);
            return;
        }
        if (end_stream && up.resp_parser.state() != http::HttpParser::State::Complete) {
            // Declared Content-Length > 0 with empty END_STREAM HEADERS on non-HEAD response.
            handle_upstream_io_error(/*during_connect=*/false);
            return;
        }

        handle_upstream_headers();
        if (state_ != State::Closed && !orphaned_ && sink_ == nullptr &&
            (!client_write_buf_.empty() || (up_ && !up_->pending_body_buf.empty()))) {
            flush_to_client();
        }
    } catch (const std::exception& ex) {
        try {
            log_error("conn", "worker={} conn={} h2_up_headers_exception={}", worker_.id(),
                      conn_id_, ex.what());
        } catch (...) {
        }
        destroy_self();
    } catch (...) {
        destroy_self();
    }
}

void ClientConn::on_h2_upstream_data(std::span<const std::byte> data, bool end_stream) {
    try {
        if (state_ == State::Closed || !up_ || !up_->is_h2_upstream) {
            return;
        }
        if (end_stream) {
            up_->h2_resp_end_stream = true;
            up_->h2_stream_handle = 0;
            up_->h2_unconsumed_resp_bytes = 0;
        }
        if (!data.empty()) {
            const auto& resp = up_->resp_parser.head();
            if (req_head().method == http::Method::Head || resp.status_code == 204 ||
                resp.status_code == 304) {
                handle_upstream_io_error(/*during_connect=*/false);
                return;
            }
            if (resp.has_content_length &&
                up_->h2_resp_body_bytes + data.size() > resp.content_length) {
                handle_upstream_io_error(/*during_connect=*/false);
                return;
            }
            up_->h2_resp_body_bytes += data.size();
            if (!end_stream && up_->h2_stream_handle != 0) {
                up_->h2_unconsumed_resp_bytes += data.size();
            }
            if (timer_kind_ == TimerKind::UpstreamBody) {
                refresh_idle_progress_timer(TimerKind::UpstreamBody,
                                            active_snap().clusters[cluster_idx_].cfg.body_timeout);
            }
            if (state_ == State::StreamingUpstreamBody) {
                handle_upstream_body_chunk(data);
            }
            if (state_ == State::Closed || !up_ || !up_->is_h2_upstream) {
                return;
            }
        }
        if (end_stream) {
            const auto& resp = up_->resp_parser.head();
            if (resp.has_content_length && req_head().method != http::Method::Head &&
                up_->h2_resp_body_bytes != resp.content_length) {
                handle_upstream_io_error(/*during_connect=*/false);
                return;
            }
            if (state_ == State::StreamingUpstreamBody) {
                finish_upstream_response();
            }
            return;
        }
        if (!orphaned_ && sink_ == nullptr &&
            (!client_write_buf_.empty() || (up_ && !up_->pending_body_buf.empty()))) {
            flush_to_client();
        }
    } catch (const std::exception& ex) {
        try {
            log_error("conn", "worker={} conn={} h2_up_data_exception={}", worker_.id(),
                      conn_id_, ex.what());
        } catch (...) {
        }
        destroy_self();
    } catch (...) {
        destroy_self();
    }
}

void ClientConn::on_h2_upstream_fallback_http1() {
    try {
        if (state_ == State::Closed || !up_ || !up_->is_h2_upstream) {
            return;
        }
        auto& up = *up_;
        up.h2_stream_handle = 0;
        up.is_h2_upstream = false;
        up.h2_fallback_http1 = true;
        if (up.upstream_started_in_balancer) {
            const auto& snap = active_snap();
            worker_.balancer().on_request_cancelled(
                up.backend_id, up.backend_endpoint_key, snap.generation, up.is_half_open_probe,
                up.backend_shared_health);
            up.upstream_started_in_balancer = false;
            up.is_half_open_probe = false;
            up.backend_shared_health = nullptr;
        }
        start_upstream_fetch(/*is_retry=*/false);
    } catch (const std::exception& ex) {
        try {
            log_error("conn", "worker={} conn={} h2_up_fallback_exception={}", worker_.id(),
                      conn_id_, ex.what());
        } catch (...) {
        }
        destroy_self();
    } catch (...) {
        destroy_self();
    }
}

void ClientConn::on_h2_upstream_error(bool during_connect) {
    try {
        if (state_ == State::Closed || !up_ || !up_->is_h2_upstream) {
            return;
        }
        up_->h2_stream_handle = 0;
        handle_upstream_io_error(during_connect);
    } catch (const std::exception& ex) {
        try {
            log_error("conn", "worker={} conn={} h2_up_error_exception={}", worker_.id(),
                      conn_id_, ex.what());
        } catch (...) {
        }
        destroy_self();
    } catch (...) {
        destroy_self();
    }
}
#endif // HTTPCCACHE_ENABLE_H2

} // namespace httpccache::proxy
