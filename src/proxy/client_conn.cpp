#include "proxy/client_conn.hpp"

#include "http/cache_control.hpp"
#include "http/serializer.hpp"
#include "proxy/client_conn_internal.hpp"
#include "proxy/worker.hpp"
#include "util/logger.hpp"
#include "util/string_util.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <cstring>
#include <sys/epoll.h>
#include <sys/uio.h>

namespace httpccache::proxy {

using namespace detail;

ClientConn::ClientConn(Worker& worker,
                       uint64_t conn_id,
                       UniqueFd client_fd,
                       std::string peer_ip,
                       shield::ClientNetKey client_net_key)
    : worker_(worker),
      conn_id_(conn_id),
      peer_ip_(std::move(peer_ip)),
      client_net_key_(client_net_key.valid()
                          ? client_net_key
                          : shield::make_client_net_key(
                                peer_ip_, worker.snapshot()->shield.ipv6_prefix_len())),
      plain_client_io_(std::move(client_fd)),
      is_plain_tcp_(true) {}

ClientConn::ClientConn(Worker& worker,
                       uint64_t conn_id,
                       std::unique_ptr<net::Transport> transport,
                       std::string peer_ip,
                       shield::ClientNetKey client_net_key)
    : worker_(worker),
      conn_id_(conn_id),
      peer_ip_(std::move(peer_ip)),
      client_net_key_(client_net_key.valid()
                          ? client_net_key
                          : shield::make_client_net_key(
                                peer_ip_, worker.snapshot()->shield.ipv6_prefix_len())),
      custom_client_io_(std::move(transport)),
      is_plain_tcp_(false) {}

ClientConn::~ClientConn() {
    // V166-HIGH-02: Isolate potentially-allocating singleflight cleanup so ~ClientConn() can
    // never call std::terminate() on OOM; always release inflight bytes, upstream, snapshot, & FD.
    orphan_deadline_ns_ = 0;
    cancel_timer();
    worker_.wheel_unlink(timer_node_);
    if (up_) {
        if (up_->is_flight_waiter) {
            up_->is_flight_waiter = false;
            try {
                worker_.cache_mgr().coalesce().cancel_waiter(
                    up_->flight_key, up_->flight_id, up_->waiter_id, up_->flight_hash);
            } catch (...) {
            }
        }
        if (up_->is_flight_leader) {
            up_->is_flight_leader = false;
            try {
                worker_.cache_mgr().coalesce().leader_abort(
                    up_->flight_key, up_->flight_id, up_->flight_leader_gen, up_->flight_hash);
            } catch (...) {
            }
        }
        if (up_->reserved_inflight_bytes > 0) {
            worker_.cache_mgr().release_inflight_bytes(up_->reserved_inflight_bytes);
            up_->reserved_inflight_bytes = 0;
        }
        teardown_upstream(/*recycle_to_pool=*/false);
        release_up();
    }
    unpin_snapshot();
    worker_.reactor().remove_fd(client_tok_);
    close_client_io();
}

const RuntimeSnapshot& ClientConn::active_snap() const noexcept {
    return txn_snap_ ? *txn_snap_ : *worker_.snapshot();
}

void ClientConn::pin_snapshot() noexcept {
    if (!txn_snap_) {
        txn_snap_ = worker_.pin_current_snapshot();
    }
}

void ClientConn::unpin_snapshot() noexcept {
    if (txn_snap_) {
        worker_.unpin_snapshot(txn_snap_);
        txn_snap_ = nullptr;
    }
}

void ClientConn::consume_pending_head_materialized() {
    if (pending_head_consume_ > 0) {
        req_parser_.materialize_head_buf();
        client_read_buf_.consume(pending_head_consume_);
        pending_head_consume_ = 0;
    }
}

UpstreamTxn& ClientConn::ensure_up() {
    if (!up_) {
        up_ = worker_.acquire_upstream_txn();
    }
    return *up_;
}

void ClientConn::release_up() noexcept {
    if (up_) {
        up_->reset_for_reuse();
        worker_.release_upstream_txn(std::move(up_));
    }
}

void ClientConn::refresh_peer_trusted_if_needed(const RuntimeSnapshot& snap) noexcept {
    if (trusted_snap_gen_ == snap.generation) [[likely]] {
        return;
    }
    trusted_snap_gen_ = snap.generation;
    peer_is_trusted_ = false;
    for (const auto& c : snap.cfg->server.trusted_proxies) {
        if (c.matches_ip(peer_ip_)) {
            peer_is_trusted_ = true;
            break;
        }
    }
}

bool ClientConn::is_client_backpressured() const noexcept {
    if (orphaned_ || !up_ || up_->buffering_for_cache) {
        return false;
    }
    return !up_->pending_body_buf.empty() || client_write_buf_.size() >= kHighWater;
}

void ClientConn::free_cache_body_buf() noexcept {
    if (up_) {
        if (up_->cache_body_buf.capacity() <= 32 * 1024) {
            up_->cache_body_buf.clear();
        } else {
            std::vector<std::byte>{}.swap(up_->cache_body_buf);
        }
    }
}

void ClientConn::free_pending_body_buf() noexcept {
    if (!up_) return;
    std::vector<std::byte>{}.swap(up_->pending_body_buf);
    up_->pending_body_off = 0;
    // SEC2-HIGH-03: Release reserved_inflight_bytes only after pending_body_buf is drained/freed!
    if (!up_->buffering_for_cache && up_->reserved_inflight_bytes > 0) {
        worker_.cache_mgr().release_inflight_bytes(up_->reserved_inflight_bytes);
        up_->reserved_inflight_bytes = 0;
    }
}

VoidResult ClientConn::start() {
    if (!is_plain_tcp_ && !custom_client_io_) {
        return std::unexpected(Error::make(ErrorCode::InvalidArgument, "null client transport"));
    }
    const auto& snap = *worker_.snapshot();
    const auto& cfg = *snap.cfg;
    const bool virtual_stream = is_virtual_stream();
    auto req_lim = make_parser_limits(cfg);
    if (virtual_stream) {
        // #63 MED-04: Http2ClientSession already enforces exact cfg.limits on H2 headers;
        // grant small headroom for proxy-synthesized HTTP/1.1 bridge headers (Host/Connection/TE).
        req_lim.max_headers_count += 8;
        req_lim.max_header_bytes += 4096;
    }
    req_parser_.set_limits(req_lim);
    limits_snap_gen_ = snap.generation;
    refresh_peer_trusted_if_needed(snap);
    req_parser_.reset(http::HttpParser::Mode::Request);

    const bool need_handshake = !is_plain_tcp_ && !virtual_stream && !custom_client_io_->handshake_done();
    state_ = need_handshake ? State::TlsHandshake : State::ReadingReqHeaders;
    header_timer_armed_ = !need_handshake;
    arm_timer(TimerKind::ClientHeader, cfg.limits.client_header_timeout);

    if (virtual_stream) {
        return {};
    }

    auto tok = worker_.reactor().add_fd(
        client_io().fd(), EPOLLIN | EPOLLRDHUP,
        [this](uint32_t ev) { on_client_event(ev); });
    if (!tok) return std::unexpected(tok.error());
    client_tok_ = *tok;

    if (need_handshake) {
        const auto hs = advance_client_handshake();
        if (hs == HandshakeOutcome::HandedOffAlpn) {
            return {};
        }
        if (hs == HandshakeOutcome::Failed || state_ == State::Closed) {
            return std::unexpected(Error::make(ErrorCode::IoError, "client handshake failed"));
        }
    } else if (client_has_pending_read_bytes()) {
        const uint64_t cid = conn_id_;
        Worker* wptr = &worker_;
        worker_.reactor().defer([wptr, cid]() { wptr->resume_pipelined(cid); });
    }
    return {};
}

bool ClientConn::is_idle() const noexcept {
    return state_ == State::ReadingReqHeaders && pending_head_consume_ == 0 &&
           req_parser_.head_buf().empty() && client_read_buf_.empty() &&
           client_write_buf_.empty() && !client_has_pending_read_bytes() &&
           (!up_ || up_->pending_body_buf.empty()) &&
           std::holds_alternative<std::monostate>(cached_handle_);
}

void ClientConn::force_abort_now() noexcept {
    state_ = State::Closed;
    orphan_deadline_ns_ = 0;
    timer_kind_ = TimerKind::None;
    deadline_ns_ = 0;
    last_progress_refresh_ns_ = 0;
    worker_.wheel_unlink(timer_node_);
    if (up_) {
        if (up_->is_flight_waiter) {
            up_->is_flight_waiter = false;
            try {
                worker_.cache_mgr().coalesce().cancel_waiter(
                    up_->flight_key, up_->flight_id, up_->waiter_id, up_->flight_hash);
            } catch (...) {
            }
        }
        if (up_->is_flight_leader) {
            up_->is_flight_leader = false;
            try {
                worker_.cache_mgr().coalesce().finish_error(
                    up_->flight_key, up_->flight_id, up_->flight_leader_gen, up_->flight_hash);
            } catch (...) {
            }
        }
        if (up_->reserved_inflight_bytes > 0) {
            worker_.cache_mgr().release_inflight_bytes(up_->reserved_inflight_bytes);
            up_->reserved_inflight_bytes = 0;
        }
        teardown_upstream(false);
        release_up();
    }
    unpin_snapshot();
    worker_.reactor().remove_fd(client_tok_);
    close_client_io();
}

void ClientConn::arm_timer(TimerKind kind, std::chrono::milliseconds delay) noexcept {
    const MonotonicNs now_ns = worker_.reactor().cached_mono_ns();
    last_progress_refresh_ns_ = now_ns;
    const MonotonicNs target_dl = now_ns + delay.count() * 1'000'000LL;
    arm_timer_deadline(kind, target_dl);
}

void ClientConn::arm_timer_deadline(TimerKind kind, MonotonicNs target_dl) noexcept {
    // SEC2-MED-06: While detached as an orphan leader, never extend or overwrite orphan_deadline_ns_!
    if (orphaned_ && orphan_deadline_ns_ > 0) {
        timer_kind_ = TimerKind::OrphanFetch;
        deadline_ns_ = std::min(target_dl, orphan_deadline_ns_);
        worker_.wheel_arm_or_update(timer_node_, conn_id_, deadline_ns_);
        return;
    }
    timer_kind_ = kind;
    deadline_ns_ = target_dl;
    worker_.wheel_arm_or_update(timer_node_, conn_id_, deadline_ns_);
}

void ClientConn::refresh_idle_progress_timer(TimerKind expected_kind,
                                             std::chrono::milliseconds timeout) noexcept {
    if (timer_kind_ != expected_kind || orphaned_ || state_ == State::Closed) {
        return;
    }
    const MonotonicNs now_ns = worker_.reactor().cached_mono_ns();
    constexpr MonotonicNs kRefreshThrottleNs = 250'000'000LL; // 250ms throttle -> 0 syscalls
    if (last_progress_refresh_ns_ > 0 && (now_ns - last_progress_refresh_ns_) < kRefreshThrottleNs) {
        return;
    }
    last_progress_refresh_ns_ = now_ns;
    MonotonicNs target_dl = now_ns + timeout.count() * 1'000'000LL;
    if (up_ && up_->stream_deadline_ns > 0) {
        target_dl = std::min(target_dl, up_->stream_deadline_ns);
    }
    arm_timer_deadline(expected_kind, target_dl);
}

void ClientConn::cancel_timer() noexcept {
    // SEC2-MED-06: Preserve orphan deadline across async state transitions while orphaned.
    if (orphaned_ && orphan_deadline_ns_ > 0) {
        timer_kind_ = TimerKind::OrphanFetch;
        deadline_ns_ = orphan_deadline_ns_;
        worker_.wheel_arm_or_update(timer_node_, conn_id_, deadline_ns_);
        return;
    }
    timer_kind_ = TimerKind::None;
    deadline_ns_ = 0;
    last_progress_refresh_ns_ = 0;
    worker_.wheel_unlink(timer_node_);
}

void ClientConn::abort_client_stall(uint16_t status_if_unsent) {
    // SEC-14: client upload/read stall must NOT penalize a healthy upstream backend!
    const bool headers_sent = up_ && up_->client_headers_sent;
    if (up_ && up_->reserved_inflight_bytes > 0) {
        worker_.cache_mgr().release_inflight_bytes(up_->reserved_inflight_bytes);
        up_->reserved_inflight_bytes = 0;
    }
    free_cache_body_buf();
    free_pending_body_buf();
    release_singleflight_pass_if_leader();
    teardown_upstream(/*recycle_to_pool=*/false);
    WorkerStats::inc(worker_.stats().client_errors);

    if (orphaned_ || headers_sent || status_if_unsent == 0) {
        destroy_self();
        return;
    }
    send_local_error(status_if_unsent,
                     std::string(http::default_reason_phrase(status_if_unsent)) + "\n", false);
}

void ClientConn::on_timeout() noexcept {
    try {
        on_timeout_impl();
    } catch (const std::exception& ex) {
        try {
            log_error("conn", "worker={} conn={} timeout_exception={}", worker_.id(), conn_id_,
                      ex.what());
        } catch (...) {
        }
        destroy_self();
    } catch (...) {
        destroy_self();
    }
}

void ClientConn::on_timeout_impl() {
    if (state_ == State::Closed) return;
    const TimerKind kind = timer_kind_;
    timer_kind_ = TimerKind::None;
    deadline_ns_ = 0;
    last_progress_refresh_ns_ = 0;
    worker_.wheel_unlink(timer_node_);

    if (orphaned_ || kind == TimerKind::OrphanFetch) {
        orphan_deadline_ns_ = 0;
        if (up_ && up_->is_flight_leader) {
            worker_.cache_mgr().coalesce().leader_abort(
                up_->flight_key, up_->flight_id, up_->flight_leader_gen, up_->flight_hash);
            up_->is_flight_leader = false;
        }
        destroy_self();
        return;
    }

    switch (kind) {
        case TimerKind::DiskRead:
            // SEC2-MED-05: L2 disk read stalled -> fall back to upstream (keeping flight intact!).
            if (state_ == State::WaitingDiskRead) {
                WorkerStats::inc(worker_.stats().l2_read_sheds);
                start_upstream_fetch(/*is_retry=*/false);
                return;
            }
            destroy_self();
            return;
        case TimerKind::CoalesceWait:
            if (up_ && up_->is_flight_waiter) {
                worker_.cache_mgr().coalesce().cancel_waiter(
                    up_->flight_key, up_->flight_id, up_->waiter_id, up_->flight_hash);
                up_->is_flight_waiter = false;
            }
            if (try_serve_waiter_stale_if_error(nullptr, /*collapsed_waiter=*/true)) {
                return;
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
            handle_upstream_io_error(/*during_connect=*/true, /*is_timeout=*/true);
            return;
        case TimerKind::UpstreamHeader:
        case TimerKind::UpstreamBody:
            handle_upstream_io_error(/*during_connect=*/false, /*is_timeout=*/true);
            return;
        case TimerKind::Idle:
        case TimerKind::ClientHeader:
        case TimerKind::OrphanFetch:
        case TimerKind::None:
            if (state_ == State::TlsHandshake) {
                WorkerStats::inc(worker_.stats().tls_handshake_errors);
            }
            destroy_self();
            return;
    }
}

ClientConn::HandshakeOutcome ClientConn::advance_client_handshake() {
    if (state_ != State::TlsHandshake || is_plain_tcp_ || !custom_client_io_) {
        return HandshakeOutcome::Failed;
    }

    const auto io = custom_client_io_->handshake();
    if (io.status == net::IoStatus::Ok && custom_client_io_->handshake_done()) {
        client_handshake_want_write_ = false;
        const std::string_view alpn = custom_client_io_->alpn_protocol();
        if (!alpn.empty() && alpn != "http/1.1" && worker_.has_alpn_handoff_handler()) {
            worker_.reactor().remove_fd(client_tok_);
            auto handed = std::move(custom_client_io_);
            std::string peer = std::move(peer_ip_);
            const bool handed_off = worker_.handoff_alpn_transport(
                alpn, std::move(handed), std::move(peer), conn_id_, client_net_key_);
            // Old ClientConn no longer owns the transport; reap itself cleanly.
            destroy_self();
            return handed_off ? HandshakeOutcome::HandedOffAlpn : HandshakeOutcome::Failed;
        }
        state_ = State::ReadingReqHeaders;
        header_timer_armed_ = true;
        arm_timer(TimerKind::ClientHeader, active_snap().cfg->limits.client_header_timeout);
        update_client_interest();
        if (custom_client_io_->has_pending_read_bytes()) {
            const uint64_t cid = conn_id_;
            Worker* wptr = &worker_;
            worker_.reactor().defer([wptr, cid]() { wptr->resume_pipelined(cid); });
        }
        return HandshakeOutcome::CompletedHttp1;
    }

    if (io.status == net::IoStatus::WantWrite) {
        client_handshake_want_write_ = true;
        update_client_interest();
        return HandshakeOutcome::InProgress;
    }
    if (io.status == net::IoStatus::WantRead || io.status == net::IoStatus::WouldBlock) {
        client_handshake_want_write_ = false;
        update_client_interest();
        return HandshakeOutcome::InProgress;
    }

    WorkerStats::inc(worker_.stats().tls_handshake_errors);
    WorkerStats::inc(worker_.stats().client_errors);
    destroy_self();
    return HandshakeOutcome::Failed;
}

void ClientConn::schedule_deferred_client_read() noexcept {
    if (client_read_deferred_ || state_ == State::Closed || orphaned_) {
        return;
    }
    client_read_deferred_ = true;
    const uint64_t cid = conn_id_;
    Worker* wptr = &worker_;
    try {
        worker_.reactor().defer([wptr, cid]() { wptr->resume_pipelined(cid); });
    } catch (...) {
        client_read_deferred_ = false;
    }
}

void ClientConn::schedule_deferred_upstream_read() noexcept {
    if (!up_ || up_->upstream_read_deferred || state_ == State::Closed || !up_->upstream_io ||
        !up_->upstream_tok.valid() || is_client_backpressured() || up_->want_write_for_read ||
        !up_->upstream_io->has_pending_read_bytes()) {
        return;
    }
    up_->upstream_read_deferred = true;
    const uint64_t cid = conn_id_;
    Worker* wptr = &worker_;
    try {
        worker_.reactor().defer([wptr, cid]() { wptr->resume_pipelined(cid); });
    } catch (...) {
        up_->upstream_read_deferred = false;
    }
}

void ClientConn::update_client_interest() noexcept {
    client_interest_updated_ = true;
    if (orphaned_ || state_ == State::Closed) return;
    if (is_virtual_stream()) {
        if (state_ == State::StreamingToUpstream && up_ && !up_->upstream_req_body_done &&
            up_->upstream_write_buf.size() < kHighWater && client_read_buf_.remaining_capacity() > 0 &&
            client_has_pending_read_bytes()) {
            schedule_deferred_client_read();
        }
        return;
    }
    if (!client_tok_.valid()) return;

    if (state_ == State::TlsHandshake) {
        const uint32_t mask =
            client_handshake_want_write_ ? (EPOLLOUT | EPOLLRDHUP) : (EPOLLIN | EPOLLRDHUP);
        worker_.reactor().mod_fd(client_tok_, mask);
        return;
    }

    uint32_t mask = 0;
    const bool has_pending_write =
        !client_write_buf_.empty() || (up_ && !up_->pending_body_buf.empty()) ||
        !std::holds_alternative<std::monostate>(cached_handle_);
    if (has_pending_write) {
        mask |= client_want_read_for_write_ ? EPOLLIN : EPOLLOUT;
    }

    // PERF3-H4: Keep EPOLLIN armed while client_read_buf_ is empty across async wait/flush states
    // so L2 hits, misses, and POST bypasses avoid 2x epoll_ctl(MOD) syscalls per request!
    // If pipelined bytes arrive early, client_read_buf_ becomes non-empty and EPOLLIN disarms cleanly.
    const bool want_read =
        ((state_ == State::ReadingReqHeaders || client_read_buf_.empty()) &&
         client_read_buf_.remaining_capacity() > 0) ||
        (state_ == State::StreamingToUpstream && up_ && !up_->upstream_req_body_done &&
         up_->upstream_write_buf.size() < kHighWater && client_read_buf_.remaining_capacity() > 0);
    if (want_read && !client_eof_) {
        mask |= client_want_write_for_read_ ? EPOLLOUT : EPOLLIN;
    }
    // SEC2-HIGH-01 + SEC3-HIGH-03 + V200-HIGH-10: Arm EPOLLRDHUP only when !client_eof_,
    // !client_want_write_for_read_ (avoids TLS WantWrite+FIN 100% CPU spin), and read buffer
    // has space (or in ReadingReqHeaders).
    if (!client_eof_ && !client_want_write_for_read_ &&
        (client_read_buf_.remaining_capacity() > 0 || state_ == State::ReadingReqHeaders)) {
        mask |= EPOLLRDHUP;
    }

    worker_.reactor().mod_fd(client_tok_, mask);

    // V200-HIGH-01: Level-triggered epoll never wakes for userspace OpenSSL SSL_pending() bytes.
    // When a TLS client upload (>64 KiB) or header read drains buffer space while plaintext
    // remains buffered inside OpenSSL, schedule a coalesced deferred read continuation.
    if (!is_plain_tcp_ && !client_eof_ && !client_want_write_for_read_ &&
        client_read_buf_.remaining_capacity() > 0 && client_has_pending_read_bytes() &&
        (state_ == State::ReadingReqHeaders ||
         (state_ == State::StreamingToUpstream && up_ && !up_->upstream_req_body_done &&
          up_->upstream_write_buf.size() < kHighWater))) {
        schedule_deferred_client_read();
    }
}

void ClientConn::on_client_event(uint32_t events) noexcept {
    try {
        on_client_event_impl(events);
    } catch (const std::exception& ex) {
        try {
            log_error("conn", "worker={} conn={} client_event_exception={}", worker_.id(), conn_id_,
                      ex.what());
        } catch (...) {
        }
        destroy_self();
    } catch (...) {
        destroy_self();
    }
}

void ClientConn::on_client_event_impl(uint32_t events) {
    if (state_ == State::Closed || orphaned_) return;
    client_interest_updated_ = false;

    // SEC2-HIGH-01: Immediate teardown/orphan on socket error or full hangup (EPOLLHUP).
    if ((events & (EPOLLERR | EPOLLHUP)) != 0u) {
        if (state_ == State::TlsHandshake) {
            WorkerStats::inc(worker_.stats().tls_handshake_errors);
        }
        close_client_side_or_orphan();
        return;
    }

    if (state_ == State::TlsHandshake) {
        if ((events & EPOLLRDHUP) != 0u && (events & (EPOLLIN | EPOLLOUT)) == 0u) {
            WorkerStats::inc(worker_.stats().tls_handshake_errors);
            destroy_self();
            return;
        }
        (void)advance_client_handshake();
        return;
    }

    // Wave B TLS cross-interest: satisfy pending SSL_write WantRead or SSL_read WantWrite first!
    if (client_want_read_for_write_ && (events & (EPOLLIN | EPOLLRDHUP)) != 0u) {
        client_want_read_for_write_ = false;
        flush_to_client();
        if (state_ == State::Closed || orphaned_) return;
    }
    if (client_want_write_for_read_ && (events & EPOLLOUT) != 0u) {
        client_want_write_for_read_ = false;
        read_from_client();
        if (state_ == State::Closed || orphaned_) return;
    }

    if ((events & (EPOLLIN | EPOLLRDHUP)) != 0u && !client_want_read_for_write_ &&
        !client_want_write_for_read_) {
        if ((events & EPOLLRDHUP) != 0u && client_read_buf_.remaining_capacity() == 0) {
            // SEC3-HIGH-03: Never set client_eof_ = true from EPOLLRDHUP alone while read_buf is
            // full — unread request-body bytes may still sit in the kernel recv queue on a valid
            // half-closed (SHUT_WR) >64 KiB upload! Pump upstream or disarm EPOLLRDHUP to avoid spin.
            if (state_ == State::StreamingToUpstream && up_ && !up_->upstream_req_body_done) {
                pump_request_body_to_upstream();
                // GAP-HIGH-01: pump_request_body_to_upstream() may transition to FlushingClient
                // on 413/400 or tear down upstream; never call send_to_upstream() unless still live!
                if (state_ != State::StreamingToUpstream || !up_ || !up_->upstream_tok.valid() ||
                    orphaned_) {
                    return;
                }
                send_to_upstream();
                if (state_ == State::Closed || orphaned_) return;
                if (state_ == State::StreamingToUpstream &&
                    client_read_buf_.remaining_capacity() > 0) {
                    read_from_client();
                    if (state_ == State::Closed || orphaned_) return;
                }
            } else if (state_ == State::ReadingReqHeaders) {
                close_client_side_or_orphan();
                return;
            } else {
                update_client_interest();
            }
        } else {
            read_from_client();
            if (state_ == State::Closed || orphaned_) return;
        }
    }

    if ((events & EPOLLOUT) != 0u && !client_want_write_for_read_) {
        flush_to_client();
        if (state_ == State::Closed || orphaned_) return;
    }

    if (client_eof_ && state_ == State::ReadingReqHeaders && client_read_buf_.empty()) {
        destroy_self();
        return;
    }

    // PERF2-13: Avoid redundant second update_client_interest() after synchronous finish_transaction().
    if (!client_interest_updated_) {
        update_client_interest();
    }
}

void ClientConn::on_pipelined_resume() noexcept {
    try {
        on_pipelined_resume_impl();
    } catch (const std::exception& ex) {
        try {
            log_error("conn", "worker={} conn={} pipelined_exception={}", worker_.id(), conn_id_,
                      ex.what());
        } catch (...) {
        }
        destroy_self();
    } catch (...) {
        destroy_self();
    }
}

void ClientConn::on_pipelined_resume_impl() {
    client_read_deferred_ = false;
    if (state_ == State::Closed) return;

    // V200-HIGH-01: Resume deferred TLS upstream reads when SSL_pending() bytes remain buffered
    // after a per-tick/buffer cap or after client backpressure cleared.
    if (up_ && up_->upstream_read_deferred) {
        up_->upstream_read_deferred = false;
        if (up_->upstream_io && up_->upstream_tok.valid() && !is_client_backpressured() &&
            !up_->want_write_for_read && up_->upstream_io->has_pending_read_bytes() &&
            (state_ == State::StreamingToUpstream || state_ == State::ReadingUpstreamHeaders ||
             state_ == State::StreamingUpstreamBody)) {
            (void)read_from_upstream();
            if (state_ == State::Closed) return;
            if (up_) {
                update_upstream_interest();
                if (state_ == State::Closed) return;
            }
            if (!orphaned_) {
                update_client_interest();
            }
        }
    }

    if (state_ == State::Closed || orphaned_) return;
    const bool can_resume_client_upload =
        !is_plain_tcp_ && state_ == State::StreamingToUpstream && up_ &&
        !up_->upstream_req_body_done && up_->upstream_write_buf.size() < kHighWater;
    if ((state_ == State::ReadingReqHeaders || can_resume_client_upload) &&
        (!client_read_buf_.empty() || client_has_pending_read_bytes())) {
        client_interest_updated_ = false;
        read_from_client();
        if (state_ != State::Closed && !orphaned_ && !client_interest_updated_) {
            update_client_interest();
        }
    }
}

void ClientConn::drive_virtual_read() noexcept {
    try {
        if (state_ == State::Closed || orphaned_) return;
        client_interest_updated_ = false;
        read_from_client();
        if (state_ == State::Closed || orphaned_) return;
        if (client_eof_ && state_ == State::ReadingReqHeaders && client_read_buf_.empty()) {
            destroy_self();
            return;
        }
        if (!client_interest_updated_) {
            update_client_interest();
        }
    } catch (const std::exception& ex) {
        try {
            log_error("conn", "worker={} conn={} virtual_read_exception={}", worker_.id(),
                      conn_id_, ex.what());
        } catch (...) {
        }
        destroy_self();
    } catch (...) {
        destroy_self();
    }
}

void ClientConn::drive_virtual_write() noexcept {
    try {
        if (state_ == State::Closed || orphaned_) return;
        client_interest_updated_ = false;
        flush_to_client();
        if (state_ != State::Closed && !orphaned_ && !client_interest_updated_) {
            update_client_interest();
        }
    } catch (const std::exception& ex) {
        try {
            log_error("conn", "worker={} conn={} virtual_write_exception={}", worker_.id(),
                      conn_id_, ex.what());
        } catch (...) {
        }
        destroy_self();
    } catch (...) {
        destroy_self();
    }
}

void ClientConn::abort_virtual_client() noexcept {
    try {
        if (state_ == State::Closed || orphaned_) return;
        close_client_side_or_orphan();
    } catch (...) {
        destroy_self();
    }
}

void ClientConn::read_from_client() {
    while (!client_eof_ && client_read_buf_.remaining_capacity() > 0) {
        // PERF3-L1: Start client_read_buf_ at 4 KiB for typical GET headers; scale to 16 KiB
        // automatically if reading bodies or when a 4 KiB read fills completely.
        const size_t chunk_cap =
            (state_ == State::ReadingReqHeaders && client_read_buf_.empty()) ? 4096u : (16u * 1024u);
        auto dst = client_read_buf_.prepare_write(
            std::min<size_t>(chunk_cap, client_read_buf_.remaining_capacity()));
        if (dst.empty()) break;
        const auto io = client_read(dst);
        if (io.status == net::IoStatus::Ok) {
            client_want_write_for_read_ = false;
            client_read_buf_.commit(io.bytes);
            if (io.bytes < dst.size() && !client_has_pending_read_bytes()) break;
        } else if (io.status == net::IoStatus::WouldBlock ||
                   io.status == net::IoStatus::WantRead) {
            client_want_write_for_read_ = false;
            break;
        } else if (io.status == net::IoStatus::WantWrite) {
            client_want_write_for_read_ = true;
            break;
        } else if (io.status == net::IoStatus::Eof) {
            client_want_write_for_read_ = false;
            client_eof_ = true;
            break;
        } else {
            close_client_side_or_orphan();
            return;
        }
    }

    if (state_ == State::ReadingReqHeaders && !client_read_buf_.empty()) {
        // PERF3-H3: Zero-copy parse directly over client_read_buf_ + keep-alive Host memoization.
        const auto res = req_parser_.consume_head_zero_copy(client_read_buf_.readable(), &host_memo_);
        if (res.status == http::HttpParser::StepStatus::Error) {
            client_read_buf_.consume(res.consumed);
            WorkerStats::inc(worker_.stats().client_errors);
            send_local_error(
                static_cast<uint16_t>(res.error),
                std::string(http::default_reason_phrase(static_cast<uint16_t>(res.error))) + "\n",
                /*keep_alive=*/false);
            return;
        }
        if (res.status == http::HttpParser::StepStatus::HeadComplete) {
            pending_head_consume_ = res.consumed;
            handle_parsed_request();
            if (state_ != State::Closed && !orphaned_ && pending_head_consume_ > 0) {
                consume_pending_head_materialized();
            }
            return;
        }
        client_read_buf_.consume(res.consumed);
        if (client_eof_) {
            destroy_self();
            return;
        }
        if (!header_timer_armed_) {
            header_timer_armed_ = true;
            arm_timer(TimerKind::ClientHeader, worker_.snapshot()->cfg->limits.client_header_timeout);
        }
    } else if (state_ == State::StreamingToUpstream && up_ && !up_->upstream_req_body_done) {
        if (!client_read_buf_.empty()) {
            pump_request_body_to_upstream();
            // GAP-HIGH-01: Abort if 413/400 transitioned state_ out of StreamingToUpstream.
            if (state_ != State::StreamingToUpstream || !up_ || !up_->upstream_tok.valid() ||
                orphaned_) {
                return;
            }
            send_to_upstream();
            if (state_ == State::Closed || orphaned_) return;
        }
        if (client_eof_ && state_ == State::StreamingToUpstream && up_ &&
            !up_->upstream_req_body_done && client_read_buf_.empty()) {
            close_client_side_or_orphan();
        }
    }
    // SEC2-LOW-03: If client sent a complete request and half-closed (shutdown(SHUT_WR)),
    // keep delivering the response instead of aborting on client_eof_!
}

void ClientConn::ensure_req_id_generated() noexcept {
    if (req_id_len_ > 0) return;
    static constexpr char kHex[] = "0123456789abcdef";
    const uint64_t v = worker_.next_request_id_u64();
    for (int i = 0; i < 16; ++i) {
        req_id_buf_[static_cast<size_t>(i)] = kHex[(v >> ((15 - i) * 4)) & 0xFU];
    }
    req_id_len_ = 16;
}

void ClientConn::extract_or_generate_trace_ids(const http::ParsedHead& req,
                                               std::string_view req_base,
                                               bool generate_if_absent) noexcept {
    req_id_len_ = 0;
    traceparent_len_ = 0;
    client_sent_req_id_ = false;

    auto is_safe_req_id_char = [](unsigned char c) noexcept {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
               c == '-' || c == '_' || c == '.' || c == ':' || c == '/';
    };
    auto is_safe_traceparent_char = [](unsigned char c) noexcept {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') ||
               c == '-';
    };

    if (req.has_flag(http::kHdrRequestId | http::kHdrTraceparent)) {
        for (const auto& h : req.headers) {
            if (!client_sent_req_id_ && h.name.len == 12 &&
                ascii_iequals(h.name.view(req_base), "X-Request-Id")) {
                const std::string_view val = trim_ows(h.value.view(req_base));
                if (!val.empty()) {
                    const size_t lim = std::min<size_t>(val.size(), req_id_buf_.size());
                    bool ok = true;
                    for (size_t i = 0; i < lim; ++i) {
                        if (!is_safe_req_id_char(static_cast<unsigned char>(val[i]))) {
                            ok = false;
                            break;
                        }
                    }
                    if (ok) {
                        std::memcpy(req_id_buf_.data(), val.data(), lim);
                        req_id_len_ = static_cast<uint8_t>(lim);
                        client_sent_req_id_ = true;
                    }
                }
            } else if (traceparent_len_ == 0 && h.name.len == 11 &&
                       ascii_iequals(h.name.view(req_base), "traceparent")) {
                const std::string_view val = trim_ows(h.value.view(req_base));
                if (!val.empty() && val.size() <= traceparent_buf_.size()) {
                    bool ok = true;
                    for (char c : val) {
                        if (!is_safe_traceparent_char(static_cast<unsigned char>(c))) {
                            ok = false;
                            break;
                        }
                    }
                    if (ok) {
                        std::memcpy(traceparent_buf_.data(), val.data(), val.size());
                        traceparent_len_ = static_cast<uint8_t>(val.size());
                    }
                }
            }
        }
    }

    if (!client_sent_req_id_ && generate_if_absent) {
        ensure_req_id_generated();
    }
}

void ClientConn::handle_parsed_request() {
    const auto& snap = active_snap();
    const auto& cfg = *snap.cfg;
    refresh_peer_trusted_if_needed(snap);
    req_start_mono_ns_ = worker_.reactor().cached_mono_ns();
    has_route_ = false;
    route_idx_ = 0;
    resp_status_ = 0;
    resp_is_cache_hit_ = false;
    txn_metrics_recorded_ = false;
    shield_rate_limited_ = false;
    resp_bytes_sent_ = 0;
    access_cache_label_ = "none";
    WorkerStats::inc(worker_.stats().requests_total);

    const auto& req = req_parser_.head();
    const std::string_view req_base = req_parser_.head_buf();
    const bool need_gen_req_id = cfg.server.access_log || cfg.server.emit_request_id_header;
    if (req.has_flag(http::kHdrRequestId | http::kHdrTraceparent) || need_gen_req_id)
        [[unlikely]] {
        extract_or_generate_trace_ids(req, req_base, need_gen_req_id);
    }

    // GAP-MED-05: Preserve buffered pipelined requests even when client half-closed (SHUT_WR),
    // only counting trailing bytes as pipelined when the current request has no body.
    const bool has_pipelined_after_head =
        (req_parser_.state() == http::HttpParser::State::Complete) &&
        (client_read_buf_.size() > pending_head_consume_ || client_has_pending_read_bytes());
    keep_alive_client_ = req.keep_alive && !force_close_after_txn_ && !worker_.is_draining() &&
                         (!client_eof_ || has_pipelined_after_head) &&
                         (requests_served_ + 1 < cfg.limits.max_requests_per_connection);

    if (req.has_content_length && req.content_length > cfg.limits.max_request_body_bytes) {
        WorkerStats::inc(worker_.stats().client_errors);
        send_local_error(413, "Content Too Large\n", false);
        return;
    }

    if (http::check_via_loop(req, req_base, cfg.server.via_pseudonym, cfg.server.max_via_hops)) {
        WorkerStats::inc(worker_.stats().client_errors);
        send_local_error(508, "Loop Detected\n", false);
        return;
    }

    // PERF2-12 + SEC2-LOW-02: Pass pre-computed peer_is_trusted_ and pre-normalized allowed_hosts.
    const cache::TargetNormHints norm_hints{
        .peer_is_trusted = peer_is_trusted_,
        .prenormalized_allowed_http =
            snap.allowed_hosts_http.empty() ? nullptr : &snap.allowed_hosts_http,
        .prenormalized_allowed_https =
            snap.allowed_hosts_https.empty() ? nullptr : &snap.allowed_hosts_https,
        .collapse_dot_segments = !cfg.cache.reject_dot_segments,
    };
    const config::ServerConfig& norm_server_cfg =
        client_io().is_tls() ? snap.tls_server_cfg : cfg.server;
    if (auto norm = cache::normalize_request_target_into(
            target_, req, req_base, peer_ip_, norm_server_cfg, norm_hints);
        !norm) {
        WorkerStats::inc(worker_.stats().client_errors);
        const uint16_t code = (norm.error().code == ErrorCode::LimitExceeded) ? 421 : 400;
        send_local_error(code, std::string(http::default_reason_phrase(code)) + "\n", false);
        return;
    }

    // Route lookup (Host + longest segment-boundary prefix)
    // SEC3-HIGH-01: Always strip query string unconditionally (handles canonicalized empty-query
    // URIs like //admin? and /%61dmin? whose canonical path shrank!).
    std::string_view norm_path(target_.target_uri);
    if (const size_t qpos = norm_path.find('?'); qpos != std::string_view::npos) {
        norm_path = norm_path.substr(0, qpos);
    }
    const auto route = snap.routes.match(target_.normalized_authority, norm_path);
    if (!route) {
        const bool can_keep_alive =
            keep_alive_client_ && (req_parser_.state() == http::HttpParser::State::Complete);
        send_local_error(404, "No Route\n", can_keep_alive);
        return;
    }

    cluster_idx_ = route->cluster_idx;
    has_route_ = true;
    route_cache_enabled_ = cfg.cache.enabled && route->cache_enabled;
    route_strip_prefix_ = route->strip_prefix;
    // GAP-LOW-09: Defer prefix use off L0/L1 hit path (zero UpstreamTxn touch on hits).
    route_matched_prefix_ = route_strip_prefix_ ? route->matched_prefix : std::string_view{};
    route_ttl_.default_ttl_s = ms_to_seconds_opt(route->default_ttl);
    route_ttl_.min_ttl_s = ms_to_seconds_opt(route->min_ttl);
    route_ttl_.max_ttl_s = ms_to_seconds_opt(route->max_ttl);
    route_idx_ = route->route_idx;
    route_ttl_.allow_ttl_synthesis_with_cookie = route->allow_ttl_synthesis_with_cookie;
    route_query_policy_ = route->query_key_policy;
    route_max_stream_duration_ms_ = route->max_stream_duration_ms;

    if (snap.shield.enabled()) [[unlikely]] {
        if (client_net_key_.family == AF_INET6 &&
            client_net_key_.prefix_len != snap.shield.ipv6_prefix_len()) [[unlikely]] {
            client_net_key_ =
                shield::make_client_net_key(peer_ip_, snap.shield.ipv6_prefix_len());
        }
        const bool allowlisted = snap.shield.is_allowlisted(client_net_key_);
        const bool can_keep_alive =
            keep_alive_client_ && (req_parser_.state() == http::HttpParser::State::Complete);

        if (!allowlisted) {
            if (snap.shield.has_request_rate_limit()) {
                const auto rl = worker_.rate_limiter().consume_request(
                    client_net_key_, req_start_mono_ns_);
                if (rl.is_blocked()) {
                    WorkerStats::inc(worker_.stats().shield_rate_limited);
                    shield_rate_limited_ = true;
                    try {
                        log_info("shield",
                                 "action=rate_limit stage=request peer={} rule={} status={} "
                                 "retry_after={}",
                                 peer_ip_, rl.rule_name, rl.status, rl.retry_after_s);
                    } catch (...) {
                    }
                    send_shield_block(rl.status, rl.retry_after_s, can_keep_alive);
                    return;
                }
                if (rl.is_shadow()) {
                    WorkerStats::inc(worker_.stats().shield_shadow_matches);
                    try {
                        log_info("shield", "action=shadow stage=request peer={} rule={}",
                                 peer_ip_, rl.rule_name);
                    } catch (...) {
                    }
                }
            }

            if (snap.shield.has_4xx_rate_limit()) {
                const auto rl4 = worker_.rate_limiter().check_4xx_throttle(
                    client_net_key_, req_start_mono_ns_);
                if (rl4.is_blocked()) {
                    WorkerStats::inc(worker_.stats().shield_rate_limited);
                    shield_rate_limited_ = true;
                    try {
                        log_info("shield",
                                 "action=rate_limit stage=4xx_throttle peer={} rule={} status={} "
                                 "retry_after={}",
                                 peer_ip_, rl4.rule_name, rl4.status, rl4.retry_after_s);
                    } catch (...) {
                    }
                    send_shield_block(rl4.status, rl4.retry_after_s, can_keep_alive);
                    return;
                }
                if (rl4.is_shadow()) {
                    WorkerStats::inc(worker_.stats().shield_shadow_matches);
                    try {
                        log_info("shield", "action=shadow stage=4xx_throttle peer={} rule={}",
                                 peer_ip_, rl4.rule_name);
                    } catch (...) {
                    }
                }
            }
        }

        if (snap.shield.has_request_checks()) {
            const std::string_view method_sv =
                (req.method == http::Method::Other) ? req.method_raw.view(req_base)
                                                    : http::to_string(req.method);
            std::string_view query_sv{};
            if (const size_t qpos = target_.target_uri.find('?');
                qpos != std::string_view::npos) {
                query_sv = std::string_view(target_.target_uri).substr(qpos + 1);
            }
            const auto v = snap.shield.check_request(
                client_net_key_, method_sv, norm_path, query_sv, req, req_base);
            if (v.is_blocked()) {
                if (v.action == shield::Action::RateLimit || v.status == 429u) {
                    WorkerStats::inc(worker_.stats().shield_rate_limited);
                    shield_rate_limited_ = true;
                } else {
                    WorkerStats::inc(worker_.stats().shield_rule_blocked);
                }
                try {
                    log_info("shield",
                             "action=block stage=rule peer={} rule={} rule_id={} status={} "
                             "method={} path={}",
                             peer_ip_, v.rule_name, v.rule_id, v.status, method_sv,
                             format_safe_log_uri(norm_path));
                } catch (...) {
                }
                const uint32_t retry_s =
                    (v.status == 429u) ? std::max<uint32_t>(1u, v.retry_after_s) : 0u;
                send_shield_block(v.status, retry_s, can_keep_alive);
                return;
            }
            if (v.is_shadow()) {
                WorkerStats::inc(worker_.stats().shield_shadow_matches);
                try {
                    log_info("shield",
                             "action=shadow stage=rule peer={} rule={} rule_id={} method={} path={}",
                             peer_ip_, v.rule_name, v.rule_id, method_sv,
                             format_safe_log_uri(norm_path));
                } catch (...) {
                }
            }
        }
    }

    req_cache_mode_ = route_cache_enabled_
                          ? cache::classify_request_cache_mode(req, req_base)
                          : cache::RequestCacheMode::Bypass;

    if (req_cache_mode_ == cache::RequestCacheMode::Bypass) {
        // GAP-LOW-15 + CONF-HIGH-01 + V161-MED-04: RFC 9111 §5.2.1.7 — any cacheable method
        // (GET/HEAD) with Cache-Control: only-if-cached on a cache-enabled route that bypasses
        // cache (Range, If-Range, no-store, or request body) cannot be satisfied from cache
        // without contacting origin -> return 504 locally, closing keep-alive if body is unread.
        if (route_cache_enabled_ && cfg.cache.respect_client_cache_control &&
            http::is_cacheable_method(req.method) && req.has_flag(http::kHdrCacheControl)) {
            const auto req_cc = http::parse_cache_control(req.all_headers(req_base, "Cache-Control"));
            if (req_cc.only_if_cached) {
                const std::string cs = cfg.cache.cache_status_header
                                           ? http::format_cache_status({
                                                 .proxy_name = cfg.server.via_pseudonym,
                                                 .detail = "only-if-cached",
                                             })
                                           : std::string{};
                const bool can_keep_alive =
                    keep_alive_client_ &&
                    (req_parser_.state() == http::HttpParser::State::Complete);
                send_local_error(504, "Gateway Timeout\n", can_keep_alive, cs);
                return;
            }
        }
        pin_snapshot();
        WorkerStats::inc(worker_.stats().bypasses);
        start_upstream_fetch(/*is_retry=*/false);
        return;
    }

    if (req.method == http::Method::Head && !route_query_policy_.is_identity()) {
        cache::normalize_target_uri_query_into(
            norm_uri_scratch_, target_.target_uri, route_query_policy_);
        cache::build_primary_key_into(
            primary_key_, http::Method::Head, target_.scheme, target_.normalized_authority,
            norm_uri_scratch_);
        cache::build_primary_key_into(
            get_key_, http::Method::Get, target_.scheme, target_.normalized_authority,
            norm_uri_scratch_);
    } else {
        cache::build_primary_key_into(
            primary_key_, req.method, target_.scheme, target_.normalized_authority,
            target_.target_uri, route_query_policy_);
        if (req.method == http::Method::Head) {
            cache::build_primary_key_into(
                get_key_, http::Method::Get, target_.scheme, target_.normalized_authority,
                target_.target_uri);
        }
    }

    try_serve_from_l0_or_l1();
}

void ClientConn::send_shield_block(uint16_t status, uint32_t retry_after_s, bool keep_alive) {
    consume_pending_head_materialized();
    if (orphaned_) {
        destroy_self();
        return;
    }
    const auto& cfg = *active_snap().cfg;
    const bool head_only = (req_parser_.head().method == http::Method::Head);
    const std::string_view reason =
        (status == 429u) ? std::string_view("Too Many Requests")
                         : http::default_reason_phrase(status);
    std::string_view body = "Forbidden\n";
    if (status == 429u) {
        body = "Too Many Requests\n";
    } else if (status == 405u) {
        body = "Method Not Allowed\n";
    } else if (status != 403u) {
        body = reason;
    }

    resp_status_ = status;
    resp_is_cache_hit_ = false;
    access_cache_label_ = "shield";
    resp_bytes_sent_ = head_only ? 0u : body.size();
    if ((cfg.server.access_log || cfg.server.emit_request_id_header) && req_id_len_ == 0) {
        ensure_req_id_generated();
    }
    keep_alive_client_ = keep_alive;

    std::string raw;
    raw.reserve(256 + (head_only ? 0u : body.size()));
    raw.append("HTTP/1.1 ");
    char num_buf[24];
    if (const auto [p, ec] = std::to_chars(num_buf, num_buf + sizeof(num_buf), status);
        ec == std::errc{}) {
        raw.append(num_buf, static_cast<size_t>(p - num_buf));
    }
    raw.push_back(' ');
    raw.append(reason);
    raw.append("\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: ");
    if (const auto [p, ec] = std::to_chars(num_buf, num_buf + sizeof(num_buf), body.size());
        ec == std::errc{}) {
        raw.append(num_buf, static_cast<size_t>(p - num_buf));
    }
    raw.append("\r\n");
    if (status == 429u && retry_after_s > 0u) {
        raw.append("Retry-After: ");
        if (const auto [p, ec] =
                std::to_chars(num_buf, num_buf + sizeof(num_buf), retry_after_s);
            ec == std::errc{}) {
            raw.append(num_buf, static_cast<size_t>(p - num_buf));
        }
        raw.append("\r\n");
    }
    raw.append(keep_alive ? "Connection: keep-alive\r\n\r\n" : "Connection: close\r\n\r\n");
    if (!head_only) {
        raw.append(body);
    }
    insert_observability_headers_before_body(
        raw, cfg.cache.cache_status_header, "MISS",
        client_sent_req_id_ || cfg.server.emit_request_id_header);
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

void ClientConn::emit_access_log(uint64_t dur_us) const {
    const auto& snap = active_snap();
    if (!snap.cfg->server.access_log || resp_status_ == 0 || !log_enabled(LogLevel::Info)) {
        return;
    }
    const std::string_view method_sv = http::to_string(req_parser_.head().method);
    const std::string_view path_raw =
        target_.target_uri.empty() ? std::string_view("-") : std::string_view(target_.target_uri);
    const std::string_view route_sv =
        (has_route_ && route_idx_ < snap.route_names.size())
            ? std::string_view(snap.route_names[route_idx_])
            : std::string_view("-");
    const std::string_view upstream_sv =
        (has_route_ && cluster_idx_ < snap.clusters.size())
            ? std::string_view(snap.clusters[cluster_idx_].cfg.name)
            : std::string_view("-");
    const std::string_view rid = req_id_len_ > 0 ? req_id_view() : std::string_view("-");
    const std::string_view peer_sv = peer_ip_.empty() ? std::string_view("-") : std::string_view(peer_ip_);

    try {
        if (traceparent_len_ > 0) {
            log_info("access",
                     "req_id={} traceparent={} method={} path={} status={} cache={} dur_us={} "
                     "bytes={} peer_ip={} route={} upstream={}",
                     rid, traceparent_view(), method_sv, format_safe_log_uri(path_raw),
                     resp_status_, access_cache_label_, dur_us, resp_bytes_sent_, peer_sv,
                     format_logfmt_value(route_sv), format_logfmt_value(upstream_sv));
        } else {
            log_info("access",
                     "req_id={} method={} path={} status={} cache={} dur_us={} bytes={} "
                     "peer_ip={} route={} upstream={}",
                     rid, method_sv, format_safe_log_uri(path_raw), resp_status_,
                     access_cache_label_, dur_us, resp_bytes_sent_, peer_sv,
                     format_logfmt_value(route_sv), format_logfmt_value(upstream_sv));
        }
    } catch (...) {
    }
}

void ClientConn::record_txn_latency() noexcept {
    if (txn_metrics_recorded_) {
        return;
    }
    if (req_start_mono_ns_ > 0 || resp_status_ != 0) {
        txn_metrics_recorded_ = true;
        uint64_t dur_us = 0;
        MonotonicNs now_ns = 0;
        if (req_start_mono_ns_ > 0) {
            now_ns = worker_.reactor().cached_mono_ns();
            if (now_ns > req_start_mono_ns_) {
                dur_us = static_cast<uint64_t>(now_ns - req_start_mono_ns_) / 1000ULL;
            }
            worker_.stats().record_latency_us(dur_us, resp_is_cache_hit_);
        }
        if (resp_status_ != 0) {
            worker_.stats().record_status(resp_status_);
            if (has_route_) {
                worker_.stats().record_route_request(route_idx_, resp_is_cache_hit_, resp_status_);
                worker_.stats().record_upstream_request(cluster_idx_, resp_is_cache_hit_,
                                                        resp_status_);
            }
            const auto& snap = active_snap();
            if (snap.shield.has_4xx_rate_limit() && resp_status_ >= 400 && resp_status_ < 500 &&
                !shield_rate_limited_ && !snap.shield.is_allowlisted(client_net_key_))
                [[unlikely]] {
                if (now_ns == 0) {
                    now_ns = worker_.reactor().cached_mono_ns();
                }
                worker_.rate_limiter().record_4xx(client_net_key_, now_ns);
            }
            if (snap.cfg->server.access_log) [[unlikely]] {
                emit_access_log(dur_us);
            }
        }
        req_start_mono_ns_ = 0;
    }
}

void ClientConn::finish_transaction() {
    if (orphaned_) {
        destroy_self();
        return;
    }
    record_txn_latency();
    ++requests_served_;
    const auto& cfg = *worker_.snapshot()->cfg;

    // GAP-MED-05: Keep connection alive across buffered pipelined requests even after client SHUT_WR.
    const bool has_buffered_pipelined =
        (client_read_buf_.size() > pending_head_consume_) || client_has_pending_read_bytes();
    if (!keep_alive_client_ || force_close_after_txn_ || worker_.is_draining() ||
        (client_eof_ && !has_buffered_pipelined) ||
        requests_served_ >= cfg.limits.max_requests_per_connection) {
        destroy_self();
        return;
    }

    reset_transaction_state();
    state_ = State::ReadingReqHeaders;
    // Arm Idle directly without prior wheel_unlink so keep-alive L0 hits stay O(1) zero-mutation.
    arm_timer(TimerKind::Idle, cfg.limits.client_idle_timeout);
    update_client_interest();

    if (!client_read_buf_.empty() || client_has_pending_read_bytes()) {
        const uint64_t cid = conn_id_;
        Worker* wptr = &worker_;
        worker_.reactor().defer([wptr, cid]() { wptr->resume_pipelined(cid); });
    }
}

void ClientConn::reset_transaction_state() {
    const auto& snap = *worker_.snapshot();
    if (limits_snap_gen_ != snap.generation) [[unlikely]] {
        auto req_lim = make_parser_limits(*snap.cfg);
        if (is_virtual_stream()) {
            req_lim.max_headers_count += 8;
            req_lim.max_header_bytes += 4096;
        }
        req_parser_.set_limits(req_lim);
        limits_snap_gen_ = snap.generation;
    }
    // PERF3-H3: Consume zero-copy parsed request bytes directly (0 head_buf_ copies on L0 hits!).
    if (pending_head_consume_ > 0) {
        client_read_buf_.consume(pending_head_consume_);
        pending_head_consume_ = 0;
    }
    req_parser_.reset(http::HttpParser::Mode::Request);
    unpin_snapshot();
    header_timer_armed_ = false;
    route_strip_prefix_ = false;
    route_matched_prefix_ = {};
    route_ttl_ = {};
    route_query_policy_ = {};
    route_max_stream_duration_ms_ = 0;
    using_inline_l0_wire_ = false;
    inline_wire_ptr_ = nullptr;
    inline_prefix_len_ = 0;
    client_want_read_for_write_ = false;

    // SEC2-MED-10: Clear prior request metadata so failed keep-alive req #2 never logs req #1!
    req_start_mono_ns_ = 0;
    has_route_ = false;
    route_idx_ = 0;
    resp_status_ = 0;
    resp_is_cache_hit_ = false;
    txn_metrics_recorded_ = false;
    client_sent_req_id_ = false;
    shield_rate_limited_ = false;
    req_id_len_ = 0;
    traceparent_len_ = 0;
    resp_bytes_sent_ = 0;
    access_cache_label_ = "none";
    target_.scheme.clear();
    target_.normalized_authority.clear();
    target_.target_uri.clear();

    // PERF2-02: Zero upstream/miss cleanup work on 100% of L0/L1 hits (up_ == nullptr!).
    if (up_) [[unlikely]] {
        if (up_->reserved_inflight_bytes > 0) {
            worker_.cache_mgr().release_inflight_bytes(up_->reserved_inflight_bytes);
            up_->reserved_inflight_bytes = 0;
        }
        release_up();
    }

    client_read_buf_.shrink_if_over(32 * 1024);
    // PERF5-M3: Release passthrough write buffer capacity back to 0 when idle (>4 KiB).
    client_write_buf_.shrink_if_over(4096);
}

void ClientConn::close_client_side_or_orphan() {
    if (up_ && up_->is_flight_leader && !orphaned_ &&
        (state_ == State::WaitingDiskRead || state_ == State::ConnectingUpstream ||
         state_ == State::UpstreamTlsHandshake || state_ == State::StreamingToUpstream ||
         state_ == State::ReadingUpstreamHeaders ||
         (state_ == State::StreamingUpstreamBody && up_->buffering_for_cache))) {
        if (worker_.cache_mgr().coalesce().detach_leader(
                up_->flight_key, up_->flight_id, up_->flight_leader_gen, up_->flight_hash)) {
            orphaned_ = true;
            worker_.reactor().remove_fd(client_tok_);
            close_client_io();
            client_read_buf_.clear();
            client_write_buf_.clear();
            free_pending_body_buf();
            using_inline_l0_wire_ = false;
            inline_wire_ptr_ = nullptr;
            inline_prefix_len_ = 0;
            active_prefix_view_ = {};
            cached_handle_ = std::monostate{};
            // SEC2-MED-06: Pin strict sticky orphan_deadline_ns_ across async state transitions!
            orphan_deadline_ns_ =
                worker_.reactor().cached_mono_ns() +
                active_snap().cfg->cache.orphan_fetch_timeout.count() * 1'000'000LL;
            timer_kind_ = TimerKind::OrphanFetch;
            deadline_ns_ = orphan_deadline_ns_;
            worker_.wheel_arm_or_update(timer_node_, conn_id_, deadline_ns_);
            update_upstream_interest();
            return;
        }
        up_->is_flight_leader = false;
    }

    destroy_self();
}

void ClientConn::destroy_self() noexcept {
    if (state_ == State::Closed) return;
    if (!orphaned_) {
        record_txn_latency();
    }
    state_ = State::Closed;
    orphan_deadline_ns_ = 0;
    timer_kind_ = TimerKind::None;
    deadline_ns_ = 0;
    last_progress_refresh_ns_ = 0;
    worker_.wheel_unlink(timer_node_);
    if (up_) {
        if (up_->is_flight_waiter) {
            up_->is_flight_waiter = false;
            try {
                worker_.cache_mgr().coalesce().cancel_waiter(
                    up_->flight_key, up_->flight_id, up_->waiter_id, up_->flight_hash);
            } catch (...) {
            }
        }
        if (up_->is_flight_leader) {
            up_->is_flight_leader = false;
            try {
                worker_.cache_mgr().coalesce().leader_abort(
                    up_->flight_key, up_->flight_id, up_->flight_leader_gen, up_->flight_hash);
            } catch (...) {
            }
        }
        free_cache_body_buf();
        free_pending_body_buf();
        if (up_->reserved_inflight_bytes > 0) {
            worker_.cache_mgr().release_inflight_bytes(up_->reserved_inflight_bytes);
            up_->reserved_inflight_bytes = 0;
        }
        teardown_upstream(/*recycle_to_pool=*/false);
        release_up();
    }
    unpin_snapshot();
    pending_head_consume_ = 0;
    using_inline_l0_wire_ = false;
    inline_wire_ptr_ = nullptr;
    cached_handle_ = std::monostate{};
    worker_.reactor().remove_fd(client_tok_);
    close_client_io();
    worker_.close_connection(conn_id_);
}

} // namespace httpccache::proxy
