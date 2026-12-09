#include "proxy/client_conn.hpp"

#include "http/cache_control.hpp"
#include "http/date.hpp"
#include "http/serializer.hpp"
#include "net/socket.hpp"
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
                                  const cache::VaryRule& vary,
                                  std::optional<uint64_t> expected_epoch = std::nullopt) {
    if (!mgr.l1().invalidate_variant(key, vary, expected_epoch)) {
        return;
    }
    if (auto* l2 = mgr.l2()) {
        l2->invalidate_variant_before_seq(key, vary, UINT64_MAX, /*record_overwrite_fence=*/false);
    }
}

// PERF2-08: Zero-allocation chunk append into IoBuffer.
bool append_chunk_to_iobuf(IoBuffer& dst, std::span<const std::byte> data) {
    if (data.empty()) return true;
    char hdr[24];
    const size_t hlen = http::format_chunk_header_into(hdr, data.size());
    if (hlen == 0 || dst.remaining_capacity() < hlen + data.size() + 2) {
        return false;
    }
    return dst.append(std::string_view(hdr, hlen)) && dst.append(data) &&
           dst.append(std::string_view("\r\n", 2));
}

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

bool is_proxy_internal_response_header(std::string_view name) noexcept {
    switch (name.size()) {
        case 13: return ascii_iequals(name, "Surrogate-Key");
        case 17: return ascii_iequals(name, "CDN-Cache-Control") ||
                        ascii_iequals(name, "Surrogate-Control");
        default: return false;
    }
}

std::optional<int64_t> ms_to_seconds_opt(std::optional<std::chrono::milliseconds> ms) noexcept {
    if (!ms.has_value()) return std::nullopt;
    return ms->count() / 1000LL;
}

} // namespace

ClientConn::ClientConn(Worker& worker, uint64_t conn_id, UniqueFd client_fd, std::string peer_ip)
    : worker_(worker),
      conn_id_(conn_id),
      peer_ip_(std::move(peer_ip)),
      client_io_(std::move(client_fd)) {}

ClientConn::~ClientConn() {
    // V166-HIGH-02: Isolate potentially-allocating singleflight cleanup so ~ClientConn() can
    // never call std::terminate() on OOM; always release inflight bytes, upstream, snapshot, & FD.
    cancel_timer();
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
    client_io_.close();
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
    const auto& snap = *worker_.snapshot();
    const auto& cfg = *snap.cfg;
    req_parser_.set_limits(make_parser_limits(cfg));
    limits_snap_gen_ = snap.generation;
    refresh_peer_trusted_if_needed(snap);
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
    return state_ == State::ReadingReqHeaders && pending_head_consume_ == 0 &&
           req_parser_.head_buf().empty() && client_read_buf_.empty() &&
           client_write_buf_.empty() && (!up_ || up_->pending_body_buf.empty()) &&
           std::holds_alternative<std::monostate>(cached_handle_);
}

void ClientConn::force_abort_now() noexcept {
    state_ = State::Closed;
    orphan_deadline_ns_ = 0;
    timer_kind_ = TimerKind::None;
    deadline_ns_ = 0;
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
    client_io_.close();
}

void ClientConn::arm_timer(TimerKind kind, std::chrono::milliseconds delay) noexcept {
    const MonotonicNs target_dl =
        worker_.reactor().cached_mono_ns() + delay.count() * 1'000'000LL;
    arm_timer_deadline(kind, target_dl);
}

void ClientConn::arm_timer_deadline(TimerKind kind, MonotonicNs target_dl) noexcept {
    // SEC2-MED-06: While detached as an orphan leader, never extend or overwrite orphan_deadline_ns_!
    if (orphaned_ && orphan_deadline_ns_ > 0) {
        timer_kind_ = TimerKind::OrphanFetch;
        deadline_ns_ = std::min(target_dl, orphan_deadline_ns_);
        return;
    }
    timer_kind_ = kind;
    deadline_ns_ = target_dl;
}

void ClientConn::cancel_timer() noexcept {
    // SEC2-MED-06: Preserve orphan deadline across async state transitions while orphaned.
    if (orphaned_ && orphan_deadline_ns_ > 0) {
        timer_kind_ = TimerKind::OrphanFetch;
        deadline_ns_ = orphan_deadline_ns_;
        return;
    }
    timer_kind_ = TimerKind::None;
    deadline_ns_ = 0;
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
            destroy_self();
            return;
    }
}

void ClientConn::update_client_interest() noexcept {
    client_interest_updated_ = true;
    if (orphaned_ || !client_tok_.valid() || state_ == State::Closed) return;

    uint32_t mask = 0;
    const bool has_pending_write =
        !client_write_buf_.empty() || (up_ && !up_->pending_body_buf.empty()) ||
        !std::holds_alternative<std::monostate>(cached_handle_);
    if (has_pending_write) {
        mask |= EPOLLOUT;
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
        mask |= EPOLLIN;
    }
    // SEC2-HIGH-01 + SEC3-HIGH-03: Arm EPOLLRDHUP only when !client_eof_ and read buffer has space
    // (or in ReadingReqHeaders) so full read_buf + FIN never spins AND unread kernel bytes aren't skipped.
    if (!client_eof_ && (client_read_buf_.remaining_capacity() > 0 ||
                         state_ == State::ReadingReqHeaders)) {
        mask |= EPOLLRDHUP;
    }

    worker_.reactor().mod_fd(client_tok_, mask);
}

void ClientConn::update_upstream_interest() {
    if (!up_ || state_ == State::Closed) return;

    const bool backpressured = is_client_backpressured();

    // V161-MED-03: If EPOLLERR arrived while client was backpressured, upstream FD was detached
    // to prevent EPOLLERR spinning; re-attach once client drains below kLowWater!
    if (up_->upstream_err_deferred) {
        if (!backpressured) {
            up_->upstream_err_deferred = false;
            if (up_->upstream_io.fd() >= 0) {
                auto tok = worker_.reactor().add_fd(
                    up_->upstream_io.fd(), EPOLLIN | EPOLLRDHUP,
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
            const MonotonicNs cand = now_ns + dur.count() * 1'000'000LL;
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

    uint32_t mask = 0;
    if (!up_->upstream_write_buf.empty()) {
        mask |= EPOLLOUT;
    }
    // SEC2-HIGH-02: Disarm BOTH EPOLLIN and EPOLLRDHUP while client_backpressured so level-triggered
    // EPOLLRDHUP never bypasses backpressure and overflows client_write_buf_ / pending_body_buf_!
    if (!backpressured &&
        (state_ == State::StreamingToUpstream || state_ == State::ReadingUpstreamHeaders ||
         state_ == State::StreamingUpstreamBody)) {
        mask |= EPOLLIN | EPOLLRDHUP;
    }

    worker_.reactor().mod_fd(up_->upstream_tok, mask);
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
        close_client_side_or_orphan();
        return;
    }

    if ((events & (EPOLLIN | EPOLLRDHUP)) != 0u) {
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

    if ((events & EPOLLOUT) != 0u) {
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
    if (state_ == State::Closed || orphaned_) return;
    if (state_ == State::ReadingReqHeaders && !client_read_buf_.empty()) {
        client_interest_updated_ = false;
        read_from_client();
        if (state_ != State::Closed && !orphaned_ && !client_interest_updated_) {
            update_client_interest();
        }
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
    const bool chunked = (req_parser_.head().framing == http::BodyFraming::Chunked);

    const auto res = req_parser_.consume_body(
        slice,
        [this, max_req_body, chunked](std::span<const std::byte> chunk) -> bool {
            up_->req_body_bytes_consumed = true;
            up_->req_body_bytes_received += chunk.size();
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

void ClientConn::handle_parsed_request() {
    const auto& snap = active_snap();
    const auto& cfg = *snap.cfg;
    refresh_peer_trusted_if_needed(snap);
    req_start_mono_ns_ = worker_.reactor().cached_mono_ns();
    WorkerStats::inc(worker_.stats().requests_total);

    const auto& req = req_parser_.head();
    const std::string_view req_base = req_parser_.head_buf();

    // GAP-MED-05: Preserve buffered pipelined requests even when client half-closed (SHUT_WR),
    // only counting trailing bytes as pipelined when the current request has no body.
    const bool has_pipelined_after_head =
        (req_parser_.state() == http::HttpParser::State::Complete) &&
        (client_read_buf_.size() > pending_head_consume_);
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
    if (auto norm = cache::normalize_request_target_into(
            target_, req, req_base, peer_ip_, cfg.server, norm_hints);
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
    route_cache_enabled_ = cfg.cache.enabled && route->cache_enabled;
    route_strip_prefix_ = route->strip_prefix;
    // GAP-LOW-09: Defer prefix use off L0/L1 hit path (zero UpstreamTxn touch on hits).
    route_matched_prefix_ = route_strip_prefix_ ? route->matched_prefix : std::string_view{};
    route_ttl_.default_ttl_s = ms_to_seconds_opt(route->default_ttl);
    route_ttl_.min_ttl_s = ms_to_seconds_opt(route->min_ttl);
    route_ttl_.max_ttl_s = ms_to_seconds_opt(route->max_ttl);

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

    cache::build_primary_key_into(
        primary_key_, req.method, target_.scheme, target_.normalized_authority, target_.target_uri);
    if (req.method == http::Method::Head) {
        cache::build_primary_key_into(
            get_key_, http::Method::Get, target_.scheme, target_.normalized_authority,
            target_.target_uri);
    }

    try_serve_from_l0_or_l1();
}

void ClientConn::try_serve_from_l0_or_l1() {
    const auto& snap = active_snap();
    const auto& cfg = *snap.cfg;
    const auto& req = req_parser_.head();
    const std::string_view req_base = req_parser_.head_buf();
    // CONF-MED-04: Always sample current reactor timestamp so RetryLookup re-entry after
    // singleflight wait never evaluates freshness/Age against stale req_start_mono_ns_.
    const MonotonicNs now_ns = worker_.reactor().cached_mono_ns();

    // 1. Thread-local lock-free L0 hot cache (0 locks, 0 atomic writes, 0 heap allocs!).
    // PERF2-10: Check L0 BEFORE reading start_inval_epoch_ (avoids duplicate InvalEpochTable load)
    // and reuse cached per-second age/ttl when now_ns is inside [sec_start_ns, sec_end_ns) (0 idiv!).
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
                WorkerStats::inc(worker_.stats().l0_hits);
                // PERF3-M2: Direct inline L0 fast path (skips std::variant, 10-field extraction,
                // and flush_to_client() indirection on synchronous hits).
                if (keep_alive_client_ && req.minor_version == 1 && client_write_buf_.empty() &&
                    !debug_log_enabled() &&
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
    // PERF-V1612: For GET requests, defer start_inval_epoch_ load past L1 lookup (avoids redundant
    // cross-core inval_epochs_ atomic load on every L1 hit; Revalidate sets it from res.observed_epoch).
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

        if (action == cache::ReuseAction::ServeFresh) {
            WorkerStats::inc(worker_.stats().l1_hits);
            // PERF4-H2: Require a 2nd local hit on THIS worker before cloning into private L0,
            // preventing Zipf tail keys from being cloned 6x across all workers.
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

    // Complete L1 miss (including HitForMiss, V161-MED-04): check client only-if-cached before
    // touching L2 or origin per RFC 9111 §5.2.1.7.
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
    const auto& req = req_parser_.head();
    const std::string_view req_base = req_parser_.head_buf();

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
                primary_key_, req_parser_.head(), req_parser_.head_buf(), now_wall, target)) {
            state_ = State::WaitingDiskRead;
            // SEC2-MED-05: Use dedicated DiskRead timer so timeout falls back to upstream cleanly.
            arm_timer(TimerKind::DiskRead, active_snap().cfg->cache.singleflight_wait_timeout);
            update_client_interest();
            return;
        }
        up.l2_read_id = 0;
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

    if (result.hit && result.response) {
        const auto& cfg = *active_snap().cfg;
        const auto& req = req_parser_.head();
        const std::string_view req_base = req_parser_.head_buf();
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

            if (reuse == cache::ReuseAction::ServeFresh) {
                // PERF5-H3: Only promote an L2 hit back into L1 on its 2nd hit on this worker
                // (prevents cold L2 scans from polluting L1 Small); always serve & wake waiters!
                const bool promote_to_l1 = worker_.should_promote_l2(primary_key_.hash);
                bool valid_to_serve = true;
                if (promote_to_l1) {
                    const int64_t now_wall = worker_.reactor().cached_wall_epoch_s();
                    if (!worker_.cache_mgr().store(primary_key_, result.response,
                                                   start_inval_epoch_, &worker_.stats(), now_ns,
                                                   now_wall)) {
                        // GAP-LOW-08: Re-read epoch if a concurrent invalidation raced store().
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
            } else if (reuse == cache::ReuseAction::ServeStaleWhileRevalidate && !orphaned_) {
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
            } else if (reuse == cache::ReuseAction::Revalidate) {
                up_->stale_entry = std::move(result.response);
                start_upstream_fetch(/*is_retry=*/false);
                return;
            }
        } else {
            start_inval_epoch_ = cur_epoch;
        }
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
        const auto& req = req_parser_.head();
        const std::string_view req_base = req_parser_.head_buf();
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
        // V161-MED-05: Refresh epoch & drop invalidated stale_entry if a concurrent invalidation
        // occurred while this waiter was queued in singleflight.
        const uint64_t cur_primary_ep =
            (req_parser_.head().method == http::Method::Head)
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
        if (req_parser_.head().method == http::Method::Head) {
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
        if (req_parser_.head().method == http::Method::Head) {
            worker_.cache_mgr().l1().mark_head_entries_seen();
            start_inval_epoch_ = worker_.cache_mgr().l1().current_epoch_seq_cst(primary_key_.hash);
        } else {
            start_inval_epoch_ = worker_.cache_mgr().l1().current_epoch(primary_key_.hash);
        }
        up_->bypass_coalesce = true;
        start_upstream_fetch(/*is_retry=*/false);
        return;
    }

    send_local_error(502, "Bad Gateway\n", keep_alive_client_);
}

void ClientConn::serve_l0_fast_hit(cache::LocalResponsePtr l0_hit,
                                   int64_t age_s,
                                   int64_t ttl_s) {
    const auto& snap = active_snap();
    const auto& cfg = *snap.cfg;
    const bool is_head = (req_parser_.head().method == http::Method::Head);
    const MonotonicNs now_ns = worker_.reactor().cached_mono_ns();
    const auto& lr = *l0_hit;

    bool valid_inline = lr.cached_prefix_len > 0 &&
                        now_ns >= lr.cached_prefix_sec_start_ns &&
                        now_ns < lr.cached_prefix_sec_end_ns &&
                        lr.cached_prefix_cfg_gen == snap.generation;

    if (!valid_inline) [[unlikely]] {
        build_via_header_into(via_scratch_, lr.upstream_via, cfg.server.via_pseudonym);
        cs_scratch_.clear();
        if (cfg.cache.cache_status_header) {
            http::format_cache_status_into(cs_scratch_, http::CacheStatusInfo{
                .proxy_name = cfg.server.via_pseudonym,
                .hit = true,
                .ttl_s = ttl_s,
            });
        }
        http::format_dynamic_response_prefix_into(dynamic_prefix_, http::DynamicPrefixOptions{
            .status_code = lr.status_code,
            .reason = lr.reason_phrase,
            .age_s = age_s,
            .via_value = via_scratch_,
            .cache_status_value = cs_scratch_,
            .keep_alive = true,
            .client_minor_version = 1,
        });
        // PERF3-H1 + SEC4-INFO-01: Single-threaded detach invariant — any suspended connection
        // already detached mid-prefix bytes into dynamic_prefix_ before yielding to epoll, so
        // mutating lr's inline prefix headroom here is always safe even while refcount > 2.
        if (lr.write_inline_prefix(dynamic_prefix_)) {
            const int64_t resident_s =
                now_ns > lr.response_mono_ns ? ((now_ns - lr.response_mono_ns) / 1'000'000'000LL)
                                             : 0;
            lr.cached_prefix_sec_start_ns = lr.response_mono_ns + resident_s * 1'000'000'000LL;
            lr.cached_prefix_sec_end_ns = lr.cached_prefix_sec_start_ns + 1'000'000'000LL;
            lr.cached_prefix_cfg_gen = snap.generation;
            lr.cached_prefix_age_s = age_s;
            lr.cached_prefix_ttl_s = ttl_s;
            valid_inline = true;
        }
    }

    if (valid_inline) [[likely]] {
        const auto wire = lr.inline_wire_span(is_head);
        struct iovec iov{};
        iov.iov_base = const_cast<std::byte*>(wire.data());
        iov.iov_len = wire.size();
        auto io = client_io_.writev(std::span<const struct iovec>{&iov, 1});
        size_t sent = (io.status == net::IoStatus::Ok) ? io.bytes : 0u;
        // PERF-V1612: Single short-write retry on large (32-64 KiB) L0 inline hits before
        // paying State::FlushingClient + epoll_ctl(MOD), matching flush_to_client() Path A0.
        if (io.status == net::IoStatus::Ok && sent > 0 && sent < wire.size()) {
            iov.iov_base = const_cast<std::byte*>(wire.data() + sent);
            iov.iov_len = wire.size() - sent;
            io = client_io_.writev(std::span<const struct iovec>{&iov, 1});
            if (io.status == net::IoStatus::Ok) {
                sent += io.bytes;
            }
        }
        if (io.status == net::IoStatus::Ok && sent == wire.size()) [[likely]] {
            // 100% synchronous hit: zero std::variant, zero cached_handle_, zero flush!
            finish_transaction();
            return;
        }
        if (io.status == net::IoStatus::Error) {
            destroy_self();
            return;
        }
        const uint16_t plen = lr.cached_prefix_len;
        const size_t body_limit = is_head ? lr.static_hdr_len : (lr.static_hdr_len + lr.body_len);
        if (sent < plen) {
            // Detach remaining prefix bytes into per-connection dynamic_prefix_ so headroom stays free.
            dynamic_prefix_.assign(reinterpret_cast<const char*>(wire.data() + sent), plen - sent);
            active_prefix_view_ = dynamic_prefix_;
            prefix_off_ = 0;
            storage_off_ = 0;
            storage_end_ = body_limit;
            using_inline_l0_wire_ = false;
            inline_wire_ptr_ = nullptr;
            inline_prefix_len_ = 0;
        } else {
            // sent >= plen: remaining bytes live strictly inside immutable [kInlinePrefixHeadroom..end).
            using_inline_l0_wire_ = true;
            inline_wire_ptr_ = wire.data();
            inline_prefix_len_ = plen;
            prefix_off_ = 0;
            storage_off_ = sent;
            storage_end_ = wire.size();
        }
        cached_handle_ = std::move(l0_hit);
        state_ = State::FlushingClient;
        arm_timer(TimerKind::ClientWrite, cfg.limits.client_write_timeout);
        update_client_interest();
        return;
    }

    // Fallback when prefix > 256B: per-connection dynamic_prefix_ + Path A1
    const size_t body_limit = is_head ? lr.static_hdr_len : (lr.static_hdr_len + lr.body_len);
    cached_handle_ = std::move(l0_hit);
    active_prefix_view_ = dynamic_prefix_;
    prefix_off_ = 0;
    storage_off_ = 0;
    storage_end_ = body_limit;
    using_inline_l0_wire_ = false;
    inline_wire_ptr_ = nullptr;
    inline_prefix_len_ = 0;
    state_ = State::FlushingClient;
    flush_to_client();
    if (state_ == State::FlushingClient) {
        arm_timer(TimerKind::ClientWrite, cfg.limits.client_write_timeout);
    }
}

void ClientConn::serve_cached_hit(CachedPayloadHandle handle,
                                  bool is_l2_hit,
                                  bool collapsed_waiter,
                                  std::string_view fwd_reason,
                                  std::optional<uint16_t> fwd_status,
                                  bool stored_flag,
                                  std::optional<int64_t> precomputed_age_s,
                                  std::optional<int64_t> precomputed_ttl_s,
                                  std::string_view detail_override) {
    const auto& snap = active_snap();
    const auto& cfg = *snap.cfg;
    const auto& req = req_parser_.head();
    const std::string_view req_base = req_parser_.head_buf();
    const MonotonicNs now_ns = worker_.reactor().cached_mono_ns();

    uint16_t status_code = 200;
    std::string_view reason;
    std::string_view etag;
    std::optional<int64_t> lm_s;
    std::string_view upstream_via;
    std::span<const std::byte> stored_hdrs_wire;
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
                stored_hdrs_wire = ptr->static_headers_only();
                if (precomputed_age_s && precomputed_ttl_s) {
                    age_s = *precomputed_age_s;
                    ttl_s = *precomputed_ttl_s;
                } else {
                    age_s = ptr->current_age_s(now_ns);
                    ttl_s = ptr->freshness_lifetime_s > age_s
                                ? (ptr->freshness_lifetime_s - age_s)
                                : 0;
                }
                sh_len = ptr->static_hdr_len;
                body_len = ptr->body_len;
            }
        },
        handle);

    const auto cond = cache::evaluate_client_conditionals(req, req_base, status_code, etag, lm_s);
    if (debug_log_enabled()) [[unlikely]] {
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
        const auto& clusters = snap.clusters;
        const std::string_view up_name =
            (cluster_idx_ < clusters.size()) ? std::string_view(clusters[cluster_idx_].cfg.name)
                                             : std::string_view("-");
        const std::string_view ep =
            (up_ && !up_->backend_endpoint_key.empty())
                ? std::string_view(up_->backend_endpoint_key)
                : std::string_view("-");
        const int64_t dur_us =
            std::max<int64_t>(0, (now_ns - req_start_mono_ns_) / 1000LL);
        log_debug("access",
                  "worker={} peer={} method={} host={} uri={} status={} cache={} upstream={} "
                  "backend={} age_s={} ttl_s={} dur_us={}",
                  worker_.id(), peer_ip_, http::to_string(req.method),
                  format_logfmt_value(target_.normalized_authority),
                  format_safe_log_uri(target_.target_uri), eff_status, tier,
                  up_name, ep, age_s, ttl_s, dur_us);
    }

    const std::string_view eff_detail =
        detail_override.empty() ? (is_l2_hit ? std::string_view("l2-hit") : std::string_view{})
                                : detail_override;

    if (cond != cache::ClientConditionalAction::ServeFull) {
        cs_scratch_.clear();
        if (cfg.cache.cache_status_header) {
            http::format_cache_status_into(cs_scratch_, http::CacheStatusInfo{
                .proxy_name = cfg.server.via_pseudonym,
                .hit = fwd_reason.empty(),
                .ttl_s = fwd_reason.empty() ? std::optional<int64_t>(ttl_s) : std::nullopt,
                .fwd = fwd_reason,
                .fwd_status = fwd_status,
                .stored = stored_flag,
                .collapsed = collapsed_waiter,
                .detail = eff_detail,
            });
        }
        if (cond == cache::ClientConditionalAction::Return412) {
            send_local_error(412, "Precondition Failed\n", keep_alive_client_, cs_scratch_);
            return;
        }
        build_via_header_into(via_scratch_, upstream_via, cfg.server.via_pseudonym);
        const std::string raw304 = cache::format_cached_304_response(
            stored_hdrs_wire, age_s, via_scratch_, cs_scratch_, keep_alive_client_,
            req.minor_version);
        // SEC3-HIGH-02: Preserve any buffered interim 100 Continue bytes by appending rather than clearing!
        if (!client_write_buf_.append(raw304)) {
            destroy_self();
            return;
        }
        state_ = State::FlushingClient;
        flush_to_client();
        if (state_ == State::FlushingClient) {
            arm_timer(TimerKind::ClientWrite, cfg.limits.client_write_timeout);
        }
        return;
    }

    const bool is_head = (req.method == http::Method::Head);
    const bool pure_hit = fwd_reason.empty();
    using_inline_l0_wire_ = false;
    inline_wire_ptr_ = nullptr;
    inline_prefix_len_ = 0;

    // PERF2-01 + SEC2-CRIT-01 + PERF2-10: Inline 256B prefix headroom in LocalResponse::storage!
    // Enables a SINGLE contiguous ::send() for BOTH 1 KiB (no memcpy) and 64 KiB (no sendmsg),
    // with 0 divisions and 0 string compares while inside [sec_start_ns, sec_end_ns).
    // Strictly memory-safe: headroom is only mutated when lr.refcount <= 2 (no other in-flight conn!).
    if (auto* l0_ptr = std::get_if<cache::LocalResponsePtr>(&handle);
        l0_ptr && *l0_ptr && pure_hit && keep_alive_client_ && req.minor_version == 1 && !is_l2_hit &&
        detail_override.empty()) {
        const auto& lr = **l0_ptr;
        const bool valid_inline =
            lr.cached_prefix_len > 0 &&
            now_ns >= lr.cached_prefix_sec_start_ns &&
            now_ns < lr.cached_prefix_sec_end_ns &&
            lr.cached_prefix_cfg_gen == snap.generation;

        if (valid_inline) [[likely]] {
            cached_handle_ = std::move(handle);
            const auto& clr = *std::get<cache::LocalResponsePtr>(cached_handle_);
            const auto wire = clr.inline_wire_span(is_head);
            using_inline_l0_wire_ = true;
            inline_wire_ptr_ = wire.data();
            inline_prefix_len_ = clr.cached_prefix_len;
            prefix_off_ = 0;
            storage_off_ = 0;
            storage_end_ = wire.size();
        } else {
            build_via_header_into(via_scratch_, upstream_via, cfg.server.via_pseudonym);
            cs_scratch_.clear();
            if (cfg.cache.cache_status_header) {
                http::format_cache_status_into(cs_scratch_, http::CacheStatusInfo{
                    .proxy_name = cfg.server.via_pseudonym,
                    .hit = true,
                    .ttl_s = ttl_s,
                });
            }
            http::format_dynamic_response_prefix_into(dynamic_prefix_, http::DynamicPrefixOptions{
                .status_code = status_code,
                .reason = reason,
                .age_s = age_s,
                .via_value = via_scratch_,
                .cache_status_value = cs_scratch_,
                .keep_alive = true,
                .client_minor_version = 1,
            });

            // PERF3-H1 + SEC4-INFO-01: Single-threaded detach invariant guarantees no suspended
            // connection holds a live pointer into lr's inline prefix headroom on re-entry.
            if (lr.write_inline_prefix(dynamic_prefix_)) {
                const int64_t resident_s =
                    now_ns > lr.response_mono_ns ? ((now_ns - lr.response_mono_ns) / 1'000'000'000LL)
                                                 : 0;
                lr.cached_prefix_sec_start_ns = lr.response_mono_ns + resident_s * 1'000'000'000LL;
                lr.cached_prefix_sec_end_ns = lr.cached_prefix_sec_start_ns + 1'000'000'000LL;
                lr.cached_prefix_cfg_gen = snap.generation;
                lr.cached_prefix_age_s = age_s;
                lr.cached_prefix_ttl_s = ttl_s;

                cached_handle_ = std::move(handle);
                const auto& clr = *std::get<cache::LocalResponsePtr>(cached_handle_);
                const auto wire = clr.inline_wire_span(is_head);
                using_inline_l0_wire_ = true;
                inline_wire_ptr_ = wire.data();
                inline_prefix_len_ = clr.cached_prefix_len;
                prefix_off_ = 0;
                storage_off_ = 0;
                storage_end_ = wire.size();
            } else {
                // Fallback to per-connection dynamic_prefix_ (100% isolated from lr!).
                cached_handle_ = std::move(handle);
                active_prefix_view_ = dynamic_prefix_;
                prefix_off_ = 0;
                storage_off_ = 0;
                storage_end_ = is_head ? sh_len : (sh_len + body_len);
            }
        }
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
                .detail = eff_detail,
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
        prefix_off_ = 0;
        storage_off_ = 0;
        storage_end_ = is_head ? sh_len : (sh_len + body_len);
    }

    state_ = State::FlushingClient;
    flush_to_client();
    if (state_ == State::FlushingClient) {
        // SEC2-CRIT-01 defense-in-depth: if suspended mid-prefix on inline L0 headroom, detach
        // remaining prefix bytes into per-connection dynamic_prefix_ so nothing ever aliases headroom.
        if (using_inline_l0_wire_ && storage_off_ < inline_prefix_len_) {
            const size_t rem_p = inline_prefix_len_ - storage_off_;
            dynamic_prefix_.assign(
                reinterpret_cast<const char*>(inline_wire_ptr_ + storage_off_), rem_p);
            active_prefix_view_ = dynamic_prefix_;
            prefix_off_ = 0;
            storage_off_ = 0;
            storage_end_ = is_head ? sh_len : (sh_len + body_len);
            using_inline_l0_wire_ = false;
            inline_wire_ptr_ = nullptr;
            inline_prefix_len_ = 0;
        }
        arm_timer(TimerKind::ClientWrite, cfg.limits.client_write_timeout);
    }
}

void ClientConn::send_local_error(uint16_t status,
                                  std::string_view body,
                                  bool keep_alive,
                                  std::string_view cache_status) {
    consume_pending_head_materialized();
    if (orphaned_) {
        destroy_self();
        return;
    }
    if (debug_log_enabled()) [[unlikely]] {
        const MonotonicNs now_ns = worker_.reactor().cached_mono_ns();
        const int64_t dur_us = req_start_mono_ns_ > 0
                                   ? std::max<int64_t>(0, (now_ns - req_start_mono_ns_) / 1000LL)
                                   : 0;
        const std::string_view host_sv =
            target_.normalized_authority.empty() ? std::string_view("-")
                                                 : std::string_view(target_.normalized_authority);
        log_debug("access",
                  "worker={} peer={} method={} host={} uri={} status={} cache=local_error dur_us={}",
                  worker_.id(), peer_ip_, http::to_string(req_parser_.head().method),
                  format_logfmt_value(host_sv), format_safe_log_uri(target_.target_uri),
                  status, dur_us);
    }
    keep_alive_client_ = keep_alive;
    // SEC4-HIGH-02: Omit local error body bytes on HEAD responses per RFC 9112 §6.3 Rule 1.
    const bool head_only = (req_parser_.head().method == http::Method::Head);
    const std::string raw =
        http::format_local_response(status, body, keep_alive, cache_status, head_only);
    // SEC3-HIGH-02: Never discard buffered partial 100 Continue bytes; append cleanly or close.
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
    consume_pending_head_materialized();
    pin_snapshot();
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
    up.upstream_req_body_done = (req_parser_.state() == http::HttpParser::State::Complete);
    up.upstream_no_recycle = false;
    up.upstream_err_deferred = false;
    up.upstream_write_buf.clear();
    up.upstream_read_buf.clear();
    free_cache_body_buf();
    free_pending_body_buf();
    up.buffering_for_cache = false;
    up.stream_chunked_to_client = false;
    up.client_headers_sent = false;
    up.pending_final_chunk = false;
    up.prelim_decision_valid = false;

    const auto& req = req_parser_.head();
    const std::string_view req_base = req_parser_.head_buf();

    if (route_strip_prefix_) {
        up.upstream_target_uri =
            upstream::RouteTable::apply_strip_prefix(target_.target_uri, route_matched_prefix_);
    } else {
        up.upstream_target_uri.assign(target_.target_uri);
    }

    up.resp_parser.set_limits(make_parser_limits(cfg));
    up.resp_parser.reset(http::HttpParser::Mode::Response, req.method == http::Method::Head);

    http::UpstreamRequestOptions uopts;
    uopts.method = req.method_raw.view(req_base);
    uopts.target_uri = up.upstream_target_uri;
    uopts.normalized_host = target_.normalized_authority;
    uopts.peer_ip = peer_ip_;
    uopts.scheme = target_.scheme;
    uopts.peer_is_trusted = target_.peer_is_trusted;
    uopts.via_pseudonym = cfg.server.via_pseudonym;
    uopts.keep_alive = true;
    // SEC3-HIGH-02 + SEC4-LOW-01: Strip Expect: 100-continue on bodyless requests (including
    // explicit Content-Length: 0 where upstream_req_body_done is already true).
    uopts.strip_expect = req.expect_100_continue &&
                         (up.upstream_req_body_done || !client_read_buf_.empty());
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

    // PERF2-08: Zero-alloc upstream request serialization into reusable scratch.
    http::serialize_upstream_request_head_into(up.upstream_req_scratch, req, req_base, uopts);
    if (!up.upstream_write_buf.append(up.upstream_req_scratch)) {
        // GAP-LOW-07: Abort leader (promoting a waiter) instead of 502-ing waiters on 431.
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
    if (!up.upstream_req_body_done && !client_read_buf_.empty()) {
        const size_t avail_write = up.upstream_write_buf.remaining_capacity();
        if (avail_write >= 64) {
            const size_t max_in = std::min(client_read_buf_.size(), avail_write - 48);
            const auto slice = client_read_buf_.readable().subspan(0, max_in);
            const uint64_t max_req_body = cfg.limits.max_request_body_bytes;
            const bool chunked = (req.framing == http::BodyFraming::Chunked);
            const auto br = req_parser_.consume_body(
                slice,
                [this, max_req_body, chunked](std::span<const std::byte> chunk) -> bool {
                    up_->req_body_bytes_consumed = true;
                    up_->req_body_bytes_received += chunk.size();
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

    // SEC2-HIGH-05 + V166-MED-02: Pre-reserve backend_endpoint_key BEFORE pick() so std::bad_alloc
    // can never occur between claiming a half-open probe in pick() and setting
    // upstream_started_in_balancer = true!
    size_t max_ep_len = 0;
    for (const auto& b : cluster.backends) {
        max_ep_len = std::max(max_ep_len, b.endpoint_key.size());
    }
    up.backend_endpoint_key.reserve(max_ep_len);

    const std::optional<size_t> exclude = is_retry ? up.backend_idx : std::nullopt;
    bool claimed_half_open = false;
    const size_t bidx =
        worker_.balancer().pick(cluster, now_ns, exclude, snap.generation, &claimed_half_open);
    const auto& backend = cluster.backends[bidx];
    up.backend_idx = bidx;
    up.backend_id = backend.backend_id;
    up.backend_endpoint_key = backend.endpoint_key;
    up.is_half_open_probe = claimed_half_open;
    worker_.balancer().on_request_start(up.backend_id, up.backend_endpoint_key, snap.generation);
    up.upstream_started_in_balancer = true;

    // PERF2-06 + PERF3-M4 + SEC3-MED-04: Dense backend_id pool acquire + capture purge_epoch.
    upstream::UpstreamPool::PooledConn pooled =
        is_retry ? upstream::UpstreamPool::PooledConn{}
                 : worker_.pool().acquire_by_id(up.backend_id, up.backend_endpoint_key);
    if (pooled.fd.valid()) {
        worker_.sync_idle_pool_gauge();
    }
    up.pool_purge_epoch =
        pooled.fd.valid() ? pooled.purge_epoch
                          : worker_.pool().current_purge_epoch(up.backend_id, up.backend_endpoint_key);
    bool connected_now = false;
    if (pooled.fd.valid()) {
        up.upstream_reused = true;
        connected_now = true;
        up.upstream_io = net::PlainTcpTransport(std::move(pooled.fd));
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
                up.upstream_io.fd(), kReusedMask, [this](uint32_t ev) { on_upstream_event(ev); });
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
        up.upstream_io = net::PlainTcpTransport(std::move(*conn_res));
        const uint32_t init_ev = connected_now ? (EPOLLIN | EPOLLRDHUP)
                                               : (EPOLLOUT | EPOLLERR | EPOLLHUP);
        auto tok = worker_.reactor().add_fd(
            up.upstream_io.fd(), init_ev, [this](uint32_t ev) { on_upstream_event(ev); });
        if (!tok) {
            handle_upstream_io_error(/*during_connect=*/true);
            return;
        }
        up.upstream_tok = *tok;
    }

    if (connected_now) {
        state_ = State::StreamingToUpstream;
        if (!up.upstream_req_body_done) {
            arm_timer(TimerKind::ClientBody, cfg.limits.client_body_timeout);
        } else {
            arm_timer(TimerKind::UpstreamHeader, cluster.cfg.header_timeout);
        }
        send_to_upstream();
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
    if (state_ == State::Closed || !up_ || !up_->upstream_tok.valid()) return;
    // GAP-HIGH-03: Capture active upstream token so a stale-socket retry inside send_to_upstream()
    // never lets old FD events (EPOLLIN|EPOLLHUP) bleed into the freshly dialed retry socket.
    const uint64_t orig_tok_packed = up_->upstream_tok.pack();

    if (state_ == State::ConnectingUpstream) {
        if ((events & (EPOLLERR | EPOLLHUP)) != 0u ||
            net::check_connect_error(up_->upstream_io.fd()) != 0) {
            handle_upstream_io_error(/*during_connect=*/true);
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

    if ((events & EPOLLERR) != 0u) {
        // V161-MED-02: Never recycle an upstream FD that observed EPOLLERR.
        up_->upstream_no_recycle = true;

        // V161-MED-03 + V163-MED-01: Linux delivers EPOLLERR even when mask==0 during client
        // backpressure. Detach upstream FD temporarily while backpressured and invoke
        // update_upstream_interest() so TimerKind::ClientWrite is always armed cleanly.
        if ((state_ == State::ReadingUpstreamHeaders || state_ == State::StreamingUpstreamBody) &&
            is_client_backpressured()) {
            worker_.reactor().remove_fd(up_->upstream_tok);
            up_->upstream_err_deferred = true;
            update_upstream_interest();
            update_client_interest();
            return;
        }

        // RFC 9112 §9.6 + CONF-MED-02/03 + V161-HIGH-03 + V161-MED-01 + V162-MED-01: Drain
        // readable response bytes before failing with 502 (even when EPOLLIN was masked out by
        // mask==0 during backpressure hysteresis or same-batch epoll_wait delivery), without
        // spinning on 0-byte reads or leaving partial early responses stuck in StreamingToUpstream.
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
                // V165-LOW-07: upstream_write_buf was cleared; transition out of StreamingToUpstream
                // so TimerKind::UpstreamHeader (not ClientBody 408) governs the pending early reply.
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

    // V163-HIGH-01: Like EPOLLERR, EPOLLHUP is unmaskable even at mask==0 (e.g. after writev()
    // returned ECONNRESET and cleared sk->sk_err in Linux tcp_sendmsg_locked). Detach while
    // backpressured to prevent a 100% CPU spin until client_write_timeout.
    if ((events & EPOLLHUP) != 0u) {
        up_->upstream_no_recycle = true;
        if ((state_ == State::ReadingUpstreamHeaders || state_ == State::StreamingUpstreamBody) &&
            is_client_backpressured()) {
            worker_.reactor().remove_fd(up_->upstream_tok);
            up_->upstream_err_deferred = true;
            update_upstream_interest();
            update_client_interest();
            return;
        }
    }

    if ((events & EPOLLOUT) != 0u &&
        (!up_->upstream_write_buf.empty() ||
         (state_ == State::StreamingToUpstream && !up_->upstream_req_body_done &&
          !client_read_buf_.empty()))) {
        send_to_upstream();
        if (state_ == State::Closed || !up_ || up_->upstream_tok.pack() != orig_tok_packed) return;
    }

    // SEC2-HIGH-02: Never read from upstream while client_backpressured is active!
    if ((events & (EPOLLIN | EPOLLRDHUP | EPOLLHUP)) != 0u && !is_client_backpressured()) {
        read_from_upstream();
        if (state_ == State::Closed || !up_ || up_->upstream_tok.pack() != orig_tok_packed) return;
    }

    update_upstream_interest();
    update_client_interest();
}

void ClientConn::send_to_upstream() {
    if (!up_) return;

    // SEC2-HIGH-04: Loop draining upstream_write_buf AND pumping any buffered client_read_buf_
    // body bytes so >128 KiB uploads never deadlock waiting on client EPOLLIN!
    while (true) {
        while (!up_->upstream_write_buf.empty()) {
            const auto span = up_->upstream_write_buf.readable();
            struct iovec iov{};
            iov.iov_base = const_cast<std::byte*>(span.data());
            iov.iov_len = span.size();

            const auto io = up_->upstream_io.writev(std::span<const struct iovec>{&iov, 1});
            if (io.status == net::IoStatus::Ok) {
                if (io.bytes > 0) up_->upstream_req_bytes_written = true;
                up_->upstream_write_buf.consume(io.bytes);
                if (io.bytes < span.size()) break;
            } else if (io.status == net::IoStatus::WouldBlock) {
                break;
            } else {
                // RFC 9112 §9.6 + CONF-MED-02 + V161-MED-01 + V164-MED-02: On EPIPE/ECONNRESET
                // during request upload, drain any early origin response (e.g. 401/403/413,
                // including after 100 Continue or split-segment early headers) already queued in
                // the kernel recv buffer before failing with 502 (without clobbering
                // keep_alive_client_ before stale pooled-socket retry).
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
                        // V165-LOW-07: upstream_write_buf was cleared; switch to
                        // ReadingUpstreamHeaders + TimerKind::UpstreamHeader so we do not stall
                        // in StreamingToUpstream under ClientBody 408.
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
            !client_read_buf_.empty() && up_->upstream_write_buf.remaining_capacity() >= 64) {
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
        client_read_buf_.empty()) {
        close_client_side_or_orphan();
        return;
    }
    update_upstream_interest();
    update_client_interest();
}

ClientConn::UpstreamReadOutcome ClientConn::read_from_upstream() {
    if (!up_) return {};
    bool upstream_eof = false;
    bool upstream_read_err = false;
    bool hit_would_block = false;

    const size_t max_read_this_tick =
        (!up_->buffering_for_cache && state_ == State::StreamingUpstreamBody)
            ? std::min<size_t>(16 * 1024, up_->upstream_read_buf.remaining_capacity())
            : up_->upstream_read_buf.remaining_capacity();
    size_t read_total = 0;

    while (read_total < max_read_this_tick && up_->upstream_read_buf.remaining_capacity() > 0) {
        // PERF4-H2: Start upstream_read_buf at 4 KiB on first read (matches client_read_buf_)
        // so small responses do not allocate 16 KiB per pooled UpstreamTxn; grow to 16 KiB on
        // subsequent reads if more data is immediately available.
        const size_t step = (read_total == 0 && up_->upstream_read_buf.empty() &&
                             state_ != State::StreamingUpstreamBody)
                                ? size_t{4096}
                                : size_t{16 * 1024};
        const size_t want = std::min<size_t>(step, max_read_this_tick - read_total);
        auto dst = up_->upstream_read_buf.prepare_write(want);
        if (dst.empty()) break;

        const auto io = up_->upstream_io.read(dst);
        if (io.status == net::IoStatus::Ok) {
            up_->upstream_resp_bytes_received = true;
            up_->upstream_read_buf.commit(io.bytes);
            read_total += io.bytes;
            if (io.bytes < dst.size()) break;
        } else if (io.status == net::IoStatus::WouldBlock) {
            hit_would_block = true;
            break;
        } else if (io.status == net::IoStatus::Eof) {
            upstream_eof = true;
            up_->upstream_no_recycle = true; // V161-MED-02: Never recycle EOF'd FD
            break;
        } else {
            // CONF-MED-03 + V161-MED-02: Preserve already-buffered bytes (e.g. >=4096B early
            // response followed by TCP RST) and mark FD non-recyclable before reporting error.
            upstream_read_err = true;
            up_->upstream_no_recycle = true;
            break;
        }
    }

    const UpstreamReadOutcome outcome{.bytes = read_total, .hit_would_block = hit_would_block};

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
            if (state_ == State::Closed || !up_ || !up_->upstream_tok.valid()) return outcome;
            if (state_ != State::ReadingUpstreamHeaders && state_ != State::StreamingToUpstream) {
                break;
            }
        } else {
            break;
        }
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

    if (!orphaned_ && (!client_write_buf_.empty() || (up_ && !up_->pending_body_buf.empty()))) {
        flush_to_client();
    }
    return outcome;
}

bool ClientConn::try_handle_passthrough_client_conditionals() {
    // SEC3-MED-02: If we stripped client conditionals on a cacheable miss/revalidation and the
    // upstream response turned out uncacheable (passthrough), evaluate client conditionals locally
    // before sending headers so If-Match -> 412 and If-None-Match -> 304 are never silently dropped!
    if (!up_ || orphaned_ || !up_->stripped_client_conditionals) {
        return false;
    }
    const auto& resp = up_->resp_parser.head();
    if (resp.status_code != 200) {
        return false;
    }
    const auto& req = req_parser_.head();
    const std::string_view req_base = req_parser_.head_buf();
    const std::string_view resp_base = up_->resp_parser.head_buf();

    const std::string_view etag = resp.find_header(resp_base, "ETag").value_or("");
    std::optional<int64_t> lm_s;
    if (const auto lm_hdr = resp.find_header(resp_base, "Last-Modified")) {
        lm_s = http::parse_http_date(*lm_hdr);
    }
    const auto cond = cache::evaluate_client_conditionals(req, req_base, 200, etag, lm_s);
    if (cond == cache::ClientConditionalAction::ServeFull) {
        return false;
    }

    const auto& snap = active_snap();
    const auto& cfg = *snap.cfg;
    const bool body_done = (up_->resp_parser.state() == http::HttpParser::State::Complete);
    const bool recycle = body_done && resp.keep_alive &&
                         resp.framing != http::BodyFraming::CloseDelimited &&
                         up_->upstream_req_body_done && !up_->upstream_no_recycle &&
                         up_->upstream_write_buf.empty() && up_->upstream_read_buf.empty() &&
                         !worker_.is_draining();
    // GAP-LOW-06: Record normal 200 OK upstream completion BEFORE teardown_upstream().
    if (up_->upstream_started_in_balancer) {
        const MonotonicNs now_ns = worker_.reactor().cached_mono_ns();
        const double rtt_us =
            static_cast<double>(std::max<MonotonicNs>(1, now_ns - up_->upstream_start_mono_ns)) /
            1000.0;
        worker_.balancer().on_request_done(
            up_->backend_id, up_->backend_endpoint_key, /*failure=*/false, rtt_us,
            snap.clusters[cluster_idx_].cfg, now_ns, snap.generation);
        up_->upstream_started_in_balancer = false;
    }
    free_cache_body_buf();
    if (up_->reserved_inflight_bytes > 0) {
        worker_.cache_mgr().release_inflight_bytes(up_->reserved_inflight_bytes);
        up_->reserved_inflight_bytes = 0;
    }

    if (cond == cache::ClientConditionalAction::Return412) {
        teardown_upstream(recycle);
        send_local_error(412, "Precondition Failed\n", keep_alive_client_);
        return true;
    }

    // Return 304 Not Modified with RFC 9110 §15.4.5 headers from upstream response.
    std::vector<http::OwnedHeader> hdrs_304;
    std::string upstream_via;
    for (const auto& h : resp.headers) {
        const std::string_view n = h.name.view(resp_base);
        const std::string_view v = h.value.view(resp_base);
        if (ascii_iequals(n, "Via")) {
            if (!upstream_via.empty()) upstream_via.append(", ");
            upstream_via.append(v);
        } else if (cache::LocalResponse::is_304_relevant_header(n)) {
            hdrs_304.push_back(http::OwnedHeader{.name = std::string(n), .value = std::string(v)});
        }
    }
    build_via_header_into(via_scratch_, upstream_via, cfg.server.via_pseudonym);
    cs_scratch_.clear();
    if (cfg.cache.cache_status_header) {
        http::format_cache_status_into(cs_scratch_, http::CacheStatusInfo{
            .proxy_name = cfg.server.via_pseudonym,
            .hit = false,
            .fwd = up_->stale_entry ? "stale" : "miss",
            .fwd_status = 200,
        });
    }
    const std::string raw304 = cache::format_cached_304_response(
        hdrs_304, /*age_s=*/0, via_scratch_, cs_scratch_, keep_alive_client_, req.minor_version);
    teardown_upstream(recycle);
    if (!client_write_buf_.append(raw304)) {
        destroy_self();
        return true;
    }
    state_ = State::FlushingClient;
    flush_to_client();
    if (state_ == State::FlushingClient) {
        arm_timer(TimerKind::ClientWrite, cfg.limits.client_write_timeout);
    }
    return true;
}

bool ClientConn::append_passthrough_response_headers(std::string_view fwd_reason,
                                                     bool include_content_length) {
    auto& up = *up_;
    const auto& cfg = *active_snap().cfg;
    const auto& req = req_parser_.head();
    const auto& resp = up.resp_parser.head();
    const std::string_view resp_base = up.resp_parser.head_buf();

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

    // PERF2-08: Zero std::format allocations in passthrough response headers.
    auto& hdrs = up.passthrough_hdr_scratch;
    hdrs.clear();
    if (hdrs.capacity() < 512) hdrs.reserve(512);
    const std::string_view reason =
        resp.reason.empty() ? http::default_reason_phrase(resp.status_code)
                            : resp.reason.view(resp_base);
    hdrs.append(req.minor_version == 0 ? "HTTP/1.0 " : "HTTP/1.1 ");
    char num_buf[24];
    if (const auto [p, ec] = std::to_chars(num_buf, num_buf + sizeof(num_buf), resp.status_code);
        ec == std::errc{}) {
        hdrs.append(num_buf, static_cast<size_t>(p - num_buf));
    }
    hdrs.push_back(' ');
    hdrs.append(reason);
    hdrs.append("\r\n");

    std::string up_via;
    for (const auto& h : resp.headers) {
        const std::string_view name = h.name.view(resp_base);
        const std::string_view val = h.value.view(resp_base);
        if (http::is_fixed_hop_by_hop(name) || (!nominated.empty() && is_nom(name)) ||
            is_proxy_internal_response_header(name) ||
            ascii_iequals(name, "Content-Length")) {
            continue;
        }
        if (ascii_iequals(name, "Via")) {
            if (!up_via.empty()) up_via.append(", ");
            up_via.append(val);
            continue;
        }
        hdrs.append(name);
        hdrs.append(": ");
        hdrs.append(val);
        hdrs.append("\r\n");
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
        hdrs.append("Content-Length: ");
        if (const auto [p, ec] =
                std::to_chars(num_buf, num_buf + sizeof(num_buf), resp.content_length);
            ec == std::errc{}) {
            hdrs.append(num_buf, static_cast<size_t>(p - num_buf));
        }
        hdrs.append("\r\n");
    } else if (up.stream_chunked_to_client) {
        hdrs.append("Transfer-Encoding: chunked\r\n");
    }
    hdrs.append(keep_alive_client_ ? "Connection: keep-alive\r\n\r\n" : "Connection: close\r\n\r\n");

    if (!client_write_buf_.append(hdrs)) {
        return false;
    }
    up.client_headers_sent = true;
    return true;
}

void ClientConn::handle_upstream_headers() {
    auto& up = *up_;
    const auto& snap = active_snap();
    const auto& cfg = *snap.cfg;
    const auto& req = req_parser_.head();
    const std::string_view req_base = req_parser_.head_buf();
    const auto& resp = up.resp_parser.head();
    const std::string_view resp_base = up.resp_parser.head_buf();

    // Relay 1xx interim responses (SEC-17, SEC-20, SEC2-MED-04: cap at 8 consecutive 1xx).
    if (resp.status_code >= 100 && resp.status_code <= 199) {
        if (++up.interim_1xx_count > 8) {
            handle_upstream_io_error(false);
            return;
        }
        if (resp.status_code == 100 && req.minor_version >= 1 && !orphaned_) {
            if (!client_write_buf_.append("HTTP/1.1 100 Continue\r\n\r\n")) {
                teardown_upstream(false);
                destroy_self();
                return;
            }
            flush_to_client();
            if (state_ == State::Closed || !up_) return;
        }
        up.resp_parser.reset(http::HttpParser::Mode::Response, req.method == http::Method::Head);
        if (up.upstream_req_body_done && up.upstream_write_buf.empty()) {
            state_ = State::ReadingUpstreamHeaders;
        }
        return;
    }

    // SEC-01 + GAP-MED-06: Force Connection: close on client, stop flushing unsent request bytes,
    // and forbid recycling upstream socket if upstream replied before client body finished!
    if (!up.upstream_req_body_done || !up.upstream_write_buf.empty()) {
        keep_alive_client_ = false;
        up.upstream_write_buf.clear();
        up.upstream_no_recycle = true;
    }

    // RFC 9111 §4.4: unsafe method returning 2xx/3xx invalidates target + Location/Content-Location.
    if (!http::is_safe_method(req.method) && resp.status_code >= 200 && resp.status_code <= 399) {
        const bool include_head = worker_.cache_mgr().l1().has_seen_head_entries();
        size_t invalidated_count = 0;
        // PERF4-M4 + PERF-V1612: O(1) bitmask fast path when Location and Content-Location are absent.
        if (!resp.has_flag(http::kHdrLocation | http::kHdrContentLocation)) [[likely]] {
            cache::build_primary_key_into(primary_key_, http::Method::Get, target_.scheme,
                                          target_.normalized_authority, target_.target_uri);
            worker_.cache_mgr().invalidate_keys(
                std::span<const cache::PrimaryKey>{&primary_key_, 1}, &worker_.stats());
            invalidated_count = 1;
            if (include_head) {
                cache::build_primary_key_into(get_key_, http::Method::Head, target_.scheme,
                                              target_.normalized_authority, target_.target_uri);
                worker_.cache_mgr().invalidate_keys(
                    std::span<const cache::PrimaryKey>{&get_key_, 1}, &worker_.stats());
                invalidated_count = 2;
            }
        } else {
            const std::string_view stripped_pfx =
                route_strip_prefix_ ? route_matched_prefix_ : std::string_view{};
            const auto keys = cache::collect_invalidation_keys(
                req.method, resp.status_code, target_, resp, resp_base, include_head, stripped_pfx);
            worker_.cache_mgr().invalidate_keys(keys, &worker_.stats());
            invalidated_count = keys.size();
        }
        if (debug_log_enabled()) [[unlikely]] {
            log_debug("cache",
                      "worker={} event=invalidate method={} status={} host={} uri={} keys={}",
                      worker_.id(), http::to_string(req.method), resp.status_code,
                      format_logfmt_value(target_.normalized_authority),
                      format_safe_log_uri(target_.target_uri), invalidated_count);
        }
    }

    // Handle 304 Not Modified on conditional revalidation
    if (up.stale_entry && resp.status_code == 304) {
        const MonotonicNs resp_mono = worker_.reactor().cached_mono_ns();
        const int64_t resp_wall = worker_.reactor().cached_wall_epoch_s();
        const MonotonicNs up_req_mono =
            up.upstream_start_mono_ns > 0 ? up.upstream_start_mono_ns : req_start_mono_ns_;
        auto merged = cache::merge_304_response(
            *up.stale_entry, req, req_base, resp, resp_base,
            up_req_mono, resp_mono, resp_wall, cfg.cache, target_.peer_is_trusted, route_ttl_);

        const cache::PrimaryKey& store_key = up.head_revalidating_get ? get_key_ : primary_key_;
        const uint64_t reval_epoch =
            up.head_revalidating_get ? up.get_inval_epoch : start_inval_epoch_;
        bool stored_ok = false;
        if (merged.etag_mismatch || merged.should_evict || !merged.updated) {
            invalidate_l1_and_l2_variant(
                worker_.cache_mgr(), store_key, up.stale_entry->vary, reval_epoch);
            release_singleflight_pass_if_leader();
        } else {
            WorkerStats::inc(worker_.stats().revalidations_304);
            // V1611-MED-01: Never overwrite reval_epoch before store_detailed() — both L1
            // put_detailed() and L2 invalidate_variant_before_seq() evict changed-Vary variants
            // atomically while enforcing the original reval_epoch against concurrent POST/PUT/DELETE.
            const cache::StoreStatus store_st = worker_.cache_mgr().store_detailed(
                store_key, merged.updated, reval_epoch, &worker_.stats(), resp_mono, resp_wall);
            stored_ok = (store_st == cache::StoreStatus::Stored);
            if (stored_ok) {
                release_singleflight_cached_if_leader(merged.updated);
            } else if (store_st == cache::StoreStatus::EpochMismatch) {
                // PERF5-H1: Epoch raced with concurrent invalidation -> retry lookup instead of herd.
                release_singleflight_retry_if_leader();
            } else {
                // V1611-MED-02: Evict superseded stale entry atomically on StoreStatus::Rejected
                // (symmetric to V1610-MED-02 in finish_upstream_response()).
                invalidate_l1_and_l2_variant(
                    worker_.cache_mgr(), store_key, up.stale_entry->vary, reval_epoch);
                release_singleflight_pass_if_leader();
            }
        }

        // GAP-LOW-06: Record 304 completion in balancer BEFORE teardown_upstream().
        if (up.upstream_started_in_balancer) {
            const double rtt_us =
                static_cast<double>(std::max<MonotonicNs>(1, resp_mono - up.upstream_start_mono_ns)) /
                1000.0;
            worker_.balancer().on_request_done(
                up.backend_id, up.backend_endpoint_key, /*failure=*/false, rtt_us,
                snap.clusters[cluster_idx_].cfg, resp_mono, snap.generation);
            up.upstream_started_in_balancer = false;
        }
        // SEC2-CRIT-02 + GAP-MED-06: Require clean request framing before recycling socket to pool!
        const bool recycle = resp.keep_alive && up.upstream_req_body_done &&
                             !up.upstream_no_recycle && up.upstream_write_buf.empty() &&
                             up.upstream_read_buf.empty() && !worker_.is_draining();
        teardown_upstream(recycle);

        if (orphaned_) {
            destroy_self();
            return;
        }
        if (merged.updated) {
            serve_cached_hit(std::move(merged.updated), false, false, "stale", 304, stored_ok);
        } else {
            send_local_error(502, "Bad Gateway\n", false);
        }
        return;
    }

    // RFC 5861 §4 stale-if-error on upstream 500/502/503/504 before any client headers are sent.
    const bool is_sie_status = (resp.status_code == 500 || resp.status_code == 502 ||
                                resp.status_code == 503 || resp.status_code == 504);
    if (is_sie_status && !orphaned_ && !up.client_headers_sent && up.stale_entry != nullptr) {
        const MonotonicNs now_mono = worker_.reactor().cached_mono_ns();
        const int64_t age = up.stale_entry->current_age_s(now_mono);
        if (cache::evaluate_stale_if_error(*up.stale_entry, req, req_base, age, cfg.cache)) {
            WorkerStats::inc(worker_.stats().stale_if_error_hits);
            if (up.upstream_started_in_balancer) {
                const double rtt_us =
                    static_cast<double>(
                        std::max<MonotonicNs>(1, now_mono - up.upstream_start_mono_ns)) /
                    1000.0;
                worker_.balancer().on_request_done(
                    up.backend_id, up.backend_endpoint_key, /*failure=*/true, rtt_us,
                    snap.clusters[cluster_idx_].cfg, now_mono, snap.generation);
                up.upstream_started_in_balancer = false;
            }
            const bool body_done = (up.resp_parser.state() == http::HttpParser::State::Complete);
            const bool recycle = body_done && resp.keep_alive &&
                                 resp.framing != http::BodyFraming::CloseDelimited &&
                                 up.upstream_req_body_done && !up.upstream_no_recycle &&
                                 up.upstream_write_buf.empty() && up.upstream_read_buf.empty() &&
                                 !worker_.is_draining();
            const uint16_t err_status = resp.status_code;
            release_singleflight_pass_if_leader();
            teardown_upstream(recycle);
            auto stale = std::move(up.stale_entry);
            serve_cached_hit(std::move(stale), /*is_l2_hit=*/false, /*collapsed_waiter=*/false,
                             "stale", err_status, /*stored_flag=*/false, age,
                             /*precomputed_ttl_s=*/0, "stale-if-error");
            return;
        }
    }

    const bool resp_already_complete =
        (up.resp_parser.state() == http::HttpParser::State::Complete);
    const size_t declared_len = resp.has_content_length ? static_cast<size_t>(resp.content_length) : 0;
    // GAP-MED-07: Complete bodyless responses (e.g. HEAD on a 500 MiB file) have 0 buffered body
    // bytes — never reject/reserve declared Content-Length or mark HitForMiss!
    const size_t body_len_for_policy = resp_already_complete ? 0u : declared_len;
    const MonotonicNs now_mono = worker_.reactor().cached_mono_ns();
    up.upstream_headers_mono_ns = now_mono;
    // PERF3-M4: Skip wall-clock read & evaluate_storability() completely on Bypass / cache-off routes!
    const bool may_store_route =
        route_cache_enabled_ && req_cache_mode_ != cache::RequestCacheMode::Bypass;
    if (may_store_route) {
        const int64_t now_wall = worker_.reactor().cached_wall_epoch_s();
        const MonotonicNs up_req_mono =
            up.upstream_start_mono_ns > 0 ? up.upstream_start_mono_ns : req_start_mono_ns_;
        up.prelim_decision = cache::evaluate_storability(
            req, req_base, resp, resp_base, body_len_for_policy, /*complete=*/true,
            up_req_mono, now_mono, now_wall, cfg.cache, target_.peer_is_trusted, route_ttl_);
        up.prelim_decision_valid = resp_already_complete || resp.has_content_length;
    } else {
        up.prelim_decision = cache::StoreDecision{};
        up.prelim_decision_valid = false;
    }

    // SEC3-MED-01 + V1611-LOW-01/LOW-02: Invalidate the superseded stale GET variant on ANY
    // non-304 HEAD-on-GET response (<500 OR cacheable 5xx when cache_5xx=true), epoch-guarded
    // and variant-scoped so sibling Vary entries and concurrent fresh GET refreshes stay intact!
    if (up.head_revalidating_get && up.stale_entry && resp.status_code != 304 &&
        (resp.status_code < 500 || up.prelim_decision.should_store)) {
        invalidate_l1_and_l2_variant(
            worker_.cache_mgr(), get_key_, up.stale_entry->vary, up.get_inval_epoch);
    }

    const bool can_buffer =
        may_store_route && up.prelim_decision.should_store &&
        resp.framing != http::BodyFraming::CloseDelimited &&
        (resp_already_complete || !resp.has_content_length ||
         resp.content_length <= cfg.cache.max_object_bytes);

    if (can_buffer) {
        const size_t reserve_sz =
            resp_already_complete ? 0u : (resp.has_content_length ? declared_len : 16 * 1024);
        if (reserve_sz == 0 || worker_.cache_mgr().try_reserve_inflight_bytes(reserve_sz)) {
            up.reserved_inflight_bytes = reserve_sz;
            up.buffering_for_cache = true;
            if (!resp_already_complete && resp.has_content_length && declared_len > 0) {
                up.cache_body_buf.reserve(declared_len);
            }
        }
    }

    if (!up.buffering_for_cache) {
        if (up.stale_entry) {
            invalidate_l1_and_l2_variant(
                worker_.cache_mgr(),
                up.head_revalidating_get ? get_key_ : primary_key_,
                up.stale_entry->vary);
        }
        if (up.prelim_decision.should_mark_hit_for_miss &&
            req_cache_mode_ == cache::RequestCacheMode::Cacheable) {
            worker_.cache_mgr().l1().put_hit_for_miss(primary_key_, 30, now_mono);
        }
        release_singleflight_pass_if_leader();

        if (orphaned_) {
            // GAP-LOW-06: Report upstream 5xx status before tearing down orphaned uncacheable fetch.
            if (up.upstream_started_in_balancer) {
                const bool is_5xx = (resp.status_code >= 500 && resp.status_code <= 599);
                const double rtt_us =
                    static_cast<double>(
                        std::max<MonotonicNs>(1, now_mono - up.upstream_start_mono_ns)) /
                    1000.0;
                worker_.balancer().on_request_done(
                    up.backend_id, up.backend_endpoint_key, is_5xx, rtt_us,
                    snap.clusters[cluster_idx_].cfg, now_mono, snap.generation);
                up.upstream_started_in_balancer = false;
            }
            teardown_upstream(false);
            destroy_self();
            return;
        }

        // SEC3-MED-02: Evaluate stripped client conditionals locally on uncacheable 200 passthrough!
        if (try_handle_passthrough_client_conditionals()) {
            return;
        }

        const std::string_view fwd =
            (req_cache_mode_ == cache::RequestCacheMode::Bypass)
                ? "bypass"
                : (up.stale_entry ? "stale" : "miss");

        const bool is_bodyless = (up.resp_parser.state() == http::HttpParser::State::Complete &&
                                  !resp.has_content_length);
        up.stream_chunked_to_client =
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

    if (up.resp_parser.state() == http::HttpParser::State::Complete) {
        finish_upstream_response();
        return;
    }

    state_ = State::StreamingUpstreamBody;
    // SEC2-MED-07: Bound total response streaming duration across backpressure cycles.
    const auto body_to = snap.clusters[cluster_idx_].cfg.body_timeout;
    const auto write_to = cfg.limits.client_write_timeout;
    up.stream_deadline_ns =
        now_mono + (body_to.count() + write_to.count()) * 1'000'000LL;
    arm_timer(TimerKind::UpstreamBody, body_to);
}

void ClientConn::handle_upstream_body_chunk(std::span<const std::byte> data) {
    if (data.empty() || !up_) return;
    auto& up = *up_;

    if (up.buffering_for_cache) {
        const size_t max_obj = static_cast<size_t>(active_snap().cfg->cache.max_object_bytes);
        const size_t new_len = up.cache_body_buf.size() + data.size();
        if (new_len <= max_obj) {
            if (new_len > up.reserved_inflight_bytes) {
                const size_t delta = new_len - up.reserved_inflight_bytes;
                if (worker_.cache_mgr().try_reserve_inflight_bytes(delta)) {
                    up.reserved_inflight_bytes += delta;
                } else {
                    switch_buffered_to_passthrough(/*oversized=*/false);
                }
            }
            if (up_ && up_->buffering_for_cache) {
                up_->cache_body_buf.insert(up_->cache_body_buf.end(), data.begin(), data.end());
                return;
            }
        } else {
            switch_buffered_to_passthrough(/*oversized=*/true);
        }
    }

    // SEC4-HIGH-01: Bail out if switch_buffered_to_passthrough() already responded (304/412 ->
    // FlushingClient) or tore down upstream, so raw 200 body bytes are never appended after 304/412!
    if (state_ != State::StreamingUpstreamBody || !up_ || !up_->upstream_tok.valid()) return;

    if (orphaned_) {
        teardown_upstream(false);
        destroy_self();
        return;
    }

    // SEC2-MED-03: Route overflow chunks into pending_body_buf whenever client_write_buf_ lacks
    // headroom (e.g. right after switch_buffered_to_passthrough()) instead of dropping connection!
    const size_t needed = up_->stream_chunked_to_client ? (data.size() + 26) : data.size();
    if (!up_->pending_body_buf.empty() || client_write_buf_.remaining_capacity() < needed) {
        up_->pending_body_buf.insert(up_->pending_body_buf.end(), data.begin(), data.end());
        drain_pending_body_into_write_buf();
    } else if (up_->stream_chunked_to_client) {
        if (!append_chunk_to_iobuf(client_write_buf_, data)) {
            up_->pending_body_buf.insert(up_->pending_body_buf.end(), data.begin(), data.end());
            drain_pending_body_into_write_buf();
        }
    } else {
        if (!client_write_buf_.append(data)) {
            up_->pending_body_buf.insert(up_->pending_body_buf.end(), data.begin(), data.end());
            drain_pending_body_into_write_buf();
        }
    }

    flush_to_client();
    if (state_ != State::Closed && up_) {
        update_upstream_interest();
    }
}

void ClientConn::switch_buffered_to_passthrough(bool oversized) {
    auto& up = *up_;
    up.buffering_for_cache = false;

    // SEC2-MED-02 / MED-04: Evict stale entry if revalidation response exceeded max_object_bytes.
    if (up.stale_entry) {
        invalidate_l1_and_l2_variant(
            worker_.cache_mgr(),
            up.head_revalidating_get ? get_key_ : primary_key_,
            up.stale_entry->vary);
    }
    // GAP-MED-08: Only mark HitForMiss when object genuinely exceeded max_object_bytes (not on
    // transient global max_inflight_fetch_bytes saturation!).
    if (oversized && req_cache_mode_ == cache::RequestCacheMode::Cacheable) {
        worker_.cache_mgr().l1().put_hit_for_miss(
            primary_key_, 30, worker_.reactor().cached_mono_ns());
    }
    release_singleflight_pass_if_leader();

    if (orphaned_) {
        free_cache_body_buf();
        if (up.reserved_inflight_bytes > 0) {
            worker_.cache_mgr().release_inflight_bytes(up.reserved_inflight_bytes);
            up.reserved_inflight_bytes = 0;
        }
        return;
    }

    // SEC3-MED-02: Evaluate stripped client conditionals before switching oversized response to stream!
    if (try_handle_passthrough_client_conditionals()) {
        return;
    }

    const auto& req = req_parser_.head();
    up.stream_chunked_to_client = (req.minor_version == 1);
    if (!up.stream_chunked_to_client) keep_alive_client_ = false;

    if (!append_passthrough_response_headers(up.stale_entry ? "stale" : "miss",
                                             /*include_content_length=*/false)) {
        free_cache_body_buf();
        if (up.reserved_inflight_bytes > 0) {
            worker_.cache_mgr().release_inflight_bytes(up.reserved_inflight_bytes);
            up.reserved_inflight_bytes = 0;
        }
        teardown_upstream(false);
        destroy_self();
        return;
    }

    // SEC2-HIGH-03: Retain reserved_inflight_bytes while buffered bytes live in pending_body_buf!
    if (!up.cache_body_buf.empty()) {
        up.pending_body_buf = std::move(up.cache_body_buf);
        up.pending_body_off = 0;
        free_cache_body_buf();
        drain_pending_body_into_write_buf();
    } else if (up.reserved_inflight_bytes > 0) {
        worker_.cache_mgr().release_inflight_bytes(up.reserved_inflight_bytes);
        up.reserved_inflight_bytes = 0;
    }
}

void ClientConn::drain_pending_body_into_write_buf() {
    if (!up_) return;
    auto& up = *up_;

    while (up.pending_body_off < up.pending_body_buf.size()) {
        const size_t avail = client_write_buf_.remaining_capacity();
        if (avail < 64) break;
        const size_t rem = up.pending_body_buf.size() - up.pending_body_off;
        const size_t chunk_cap = up.stream_chunked_to_client ? (avail - 32) : avail;
        const size_t take = std::min<size_t>({rem, chunk_cap, 32 * 1024});
        const std::span<const std::byte> slice{up.pending_body_buf.data() + up.pending_body_off,
                                               take};
        bool ok = false;
        if (up.stream_chunked_to_client) {
            ok = append_chunk_to_iobuf(client_write_buf_, slice);
        } else {
            ok = client_write_buf_.append(slice);
        }
        if (!ok) break;
        up.pending_body_off += take;
    }

    if (up.pending_body_off >= up.pending_body_buf.size() && !up.pending_body_buf.empty()) {
        free_pending_body_buf();
    }

    if (up.pending_body_buf.empty() && up.pending_final_chunk) {
        if (client_write_buf_.append(http::kFinalChunk)) {
            up.pending_final_chunk = false;
        }
    }
}

void ClientConn::finish_upstream_response() {
    auto& up = *up_;
    const auto& snap = active_snap();
    const auto& cfg = *snap.cfg;
    const auto& req = req_parser_.head();
    const std::string_view req_base = req_parser_.head_buf();
    const auto& resp = up.resp_parser.head();
    const std::string_view resp_base = up.resp_parser.head_buf();

    // SEC2-CRIT-02 + GAP-MED-06: Require clean request framing before recycling upstream socket!
    const bool recycle = resp.keep_alive && resp.framing != http::BodyFraming::CloseDelimited &&
                         up.upstream_req_body_done && !up.upstream_no_recycle &&
                         up.upstream_write_buf.empty() && up.upstream_read_buf.empty() &&
                         !worker_.is_draining();
    const bool is_5xx = (resp.status_code >= 500 && resp.status_code <= 599);
    const MonotonicNs resp_mono = worker_.reactor().cached_mono_ns();
    const int64_t resp_wall = worker_.reactor().cached_wall_epoch_s();

    if (up.upstream_started_in_balancer) {
        const double rtt_us =
            static_cast<double>(std::max<MonotonicNs>(1, resp_mono - up.upstream_start_mono_ns)) /
            1000.0;
        worker_.balancer().on_request_done(
            up.backend_id, up.backend_endpoint_key, is_5xx, rtt_us,
            snap.clusters[cluster_idx_].cfg, resp_mono, snap.generation);
        up.upstream_started_in_balancer = false;
    }
    teardown_upstream(recycle);

    if (up.buffering_for_cache) {
        up.buffering_for_cache = false;
        // SEC2-LOW-03 + GAP-MED-07: Anchor StoredResponse to upstream_headers_mono_ns when reusing
        // prelim_decision_ (including complete HEAD responses with 0 buffered body bytes).
        const bool fast_reuse =
            up.prelim_decision_valid &&
            (req.method == http::Method::Head ||
             (resp.has_content_length && up.cache_body_buf.size() == resp.content_length)) &&
            (resp_mono - up.upstream_headers_mono_ns) < 1'000'000'000LL;
        const MonotonicNs up_req_mono =
            up.upstream_start_mono_ns > 0 ? up.upstream_start_mono_ns : req_start_mono_ns_;
        const cache::StoreDecision decision =
            fast_reuse
                ? up.prelim_decision
                : cache::evaluate_storability(req, req_base, resp, resp_base,
                                              up.cache_body_buf.size(), /*complete=*/true,
                                              up_req_mono, resp_mono, resp_wall, cfg.cache,
                                              target_.peer_is_trusted, route_ttl_);
        const MonotonicNs store_mono = fast_reuse ? up.upstream_headers_mono_ns : resp_mono;

        auto stored_resp = cache::build_stored_response(
            resp, resp_base, up.cache_body_buf, decision, store_mono, resp_wall,
            req.method == http::Method::Head);

        free_cache_body_buf();
        if (up.reserved_inflight_bytes > 0) {
            worker_.cache_mgr().release_inflight_bytes(up.reserved_inflight_bytes);
            up.reserved_inflight_bytes = 0;
        }

        cache::StoreStatus store_st = cache::StoreStatus::Rejected;
        if (decision.should_store) {
            store_st = worker_.cache_mgr().store_detailed(
                primary_key_, stored_resp, start_inval_epoch_, &worker_.stats(), resp_mono,
                resp_wall);
        }
        // V1610-MED-02 + V1611-LOW-03: If a buffered non-304 revalidation response fails final
        // storability or L1 budget/size checks (StoreStatus::Rejected), atomically evict the
        // superseded stale variant under shard.mu_ using expected_epoch.
        if (up.stale_entry && store_st == cache::StoreStatus::Rejected) {
            const cache::PrimaryKey& stale_key =
                up.head_revalidating_get ? get_key_ : primary_key_;
            const uint64_t expected_ep =
                up.head_revalidating_get ? up.get_inval_epoch : start_inval_epoch_;
            invalidate_l1_and_l2_variant(
                worker_.cache_mgr(), stale_key, up.stale_entry->vary, expected_ep);
        }
        const bool stored = (store_st == cache::StoreStatus::Stored);

        if (stored) {
            release_singleflight_cached_if_leader(stored_resp);
        } else if (store_st == cache::StoreStatus::EpochMismatch) {
            // PERF5-H1: Response was cacheable, but store() failed due to a concurrent invalidation
            // epoch bump — tell waiters to re-lookup/re-coalesce instead of stampeding origin!
            release_singleflight_retry_if_leader();
        } else {
            release_singleflight_pass_if_leader();
        }

        if (orphaned_) {
            destroy_self();
            return;
        }

        const std::string_view fwd = up.stale_entry ? "stale" : "miss";
        serve_cached_hit(std::move(stored_resp), false, false, fwd, resp.status_code, stored);
        return;
    }

    if (orphaned_) {
        free_pending_body_buf();
        destroy_self();
        return;
    }

    if (debug_log_enabled()) [[unlikely]] {
        const std::string_view cache_label =
            (req_cache_mode_ == cache::RequestCacheMode::Bypass) ? "bypass" : "miss";
        const int64_t dur_us =
            std::max<int64_t>(0, (resp_mono - req_start_mono_ns_) / 1000LL);
        log_debug("access",
                  "worker={} peer={} method={} host={} uri={} status={} cache={} upstream={} "
                  "backend={} dur_us={}",
                  worker_.id(), peer_ip_, http::to_string(req.method),
                  format_logfmt_value(target_.normalized_authority),
                  format_safe_log_uri(target_.target_uri), resp.status_code,
                  cache_label, snap.clusters[cluster_idx_].cfg.name,
                  up.backend_endpoint_key, dur_us);
    }

    if (up.stream_chunked_to_client) {
        if (!up.pending_body_buf.empty() || !client_write_buf_.append(http::kFinalChunk)) {
            up.pending_final_chunk = true;
        }
    }
    state_ = State::FlushingClient;
    flush_to_client();
    if (state_ == State::FlushingClient) {
        arm_timer(TimerKind::ClientWrite, cfg.limits.client_write_timeout);
    }
}

void ClientConn::handle_upstream_io_error(bool during_connect, bool is_timeout) {
    if (state_ == State::Closed || !up_) return;
    auto& up = *up_;

    const auto& snap = active_snap();
    const MonotonicNs now_ns = worker_.reactor().cached_mono_ns();
    if (up.upstream_started_in_balancer) {
        const double rtt_us =
            static_cast<double>(std::max<MonotonicNs>(1, now_ns - up.upstream_start_mono_ns)) /
            1000.0;
        worker_.balancer().on_request_done(
            up.backend_id, up.backend_endpoint_key, /*failure=*/true, rtt_us,
            snap.clusters[cluster_idx_].cfg, now_ns, snap.generation);
        up.upstream_started_in_balancer = false;
    }
    teardown_upstream(/*recycle_to_pool=*/false);

    const bool body_safe_to_retry = !up.req_body_bytes_consumed;
    const bool can_retry_stale =
        !is_timeout && up.upstream_reused && !up.upstream_retried &&
        !up.upstream_resp_bytes_received && body_safe_to_retry &&
        (http::is_idempotent_method(req_parser_.head().method) || !up.upstream_req_bytes_written);
    const bool can_failover =
        during_connect && !up.upstream_retried && !up.client_headers_sent && body_safe_to_retry &&
        snap.clusters[cluster_idx_].backends.size() > 1 &&
        (http::is_idempotent_method(req_parser_.head().method) || !up.upstream_req_bytes_written);

    if (can_retry_stale || can_failover) {
        if (debug_log_enabled()) [[unlikely]] {
            log_debug("upstream",
                      "worker={} event=retry backend={} during_connect={} stale_reused={}",
                      worker_.id(), up.backend_endpoint_key, during_connect ? 1 : 0,
                      up.upstream_reused ? 1 : 0);
        }
        up.upstream_retried = true;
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
                *up.stale_entry, req_parser_.head(), req_parser_.head_buf(), age,
                snap.cfg->cache)) {
            WorkerStats::inc(worker_.stats().stale_if_error_hits);
            release_singleflight_pass_if_leader();
            auto stale = std::move(up.stale_entry);
            serve_cached_hit(std::move(stale), /*is_l2_hit=*/false, /*collapsed_waiter=*/false,
                             "stale", std::nullopt, /*stored_flag=*/false, age,
                             /*precomputed_ttl_s=*/0, "stale-if-error");
            return;
        }
    }

    release_singleflight_error_if_leader();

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

    if (up.upstream_started_in_balancer) {
        // GAP-LOW-06: Aborted/cancelled transactions only release inflight (and half_open_in_flight
        // strictly if THIS request claimed the probe) without clearing consec_failures/ejected_until_ns.
        const auto& snap = active_snap();
        worker_.balancer().on_request_cancelled(
            up.backend_id, up.backend_endpoint_key, snap.generation, up.is_half_open_probe);
        up.upstream_started_in_balancer = false;
        up.is_half_open_probe = false;
    }

    bool can_recycle = recycle_to_pool && up.upstream_io.fd() >= 0 && txn_snap_ != nullptr;
    if (can_recycle) {
        // SEC3-MED-04: Never recycle sockets from an outdated snapshot (DNS IP change/removal)
        // or a backend that transitioned to unhealthy while checked out!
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
        worker_.pool().release_by_id(up.backend_id, up.backend_endpoint_key,
                                     up.upstream_io.release_fd(), tok,
                                     ucfg.pool_max_idle_per_worker, ucfg.pool_idle_timeout,
                                     up.pool_purge_epoch);
        worker_.ensure_sweep_timer_armed();
    } else {
        up.upstream_err_deferred = false;
        worker_.reactor().remove_fd(up.upstream_tok);
        up.upstream_io.close();
        up.upstream_write_buf.clear();
    }
}

void ClientConn::flush_to_client() {
    if (orphaned_ || state_ == State::Closed) return;

    // SEC3-HIGH-02: If any interim bytes (e.g. 100 Continue) sit in client_write_buf_, drain them
    // completely BEFORE entering Path A0/A1 so cached/304 responses never interleave mid-line!
    const bool has_cached_payload =
        using_inline_l0_wire_ || !std::holds_alternative<std::monostate>(cached_handle_);
    if (has_cached_payload && !client_write_buf_.empty()) [[unlikely]] {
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
                destroy_self();
                return;
            }
        }
        if (!client_write_buf_.empty()) {
            update_client_interest();
            return;
        }
    }

    // Path A0 (PERF2-01 + PERF5-M1): Single contiguous ::send() for L0 inline-headroom hits.
    if (using_inline_l0_wire_) [[likely]] {
        constexpr size_t kMaxTickWriteBytes = 512 * 1024;
        size_t written_this_tick = 0;
        bool retried_short = false;

        while (storage_off_ < storage_end_) {
            const size_t req_len = storage_end_ - storage_off_;
            struct iovec iov{};
            iov.iov_base = const_cast<std::byte*>(inline_wire_ptr_ + storage_off_);
            iov.iov_len = req_len;

            const auto io = client_io_.writev(std::span<const struct iovec>{&iov, 1});
            if (io.status == net::IoStatus::Ok) {
                storage_off_ += io.bytes;
                written_this_tick += io.bytes;
                if (written_this_tick >= kMaxTickWriteBytes) {
                    break;
                }
                if (io.bytes < req_len) {
                    if (!retried_short && req_len >= 32 * 1024 && io.bytes > 0) {
                        retried_short = true;
                        continue;
                    }
                    break;
                }
            } else if (io.status == net::IoStatus::WouldBlock) {
                break;
            } else {
                destroy_self();
                return;
            }
        }

        if (storage_off_ == storage_end_) [[likely]] {
            using_inline_l0_wire_ = false;
            inline_wire_ptr_ = nullptr;
            inline_prefix_len_ = 0;
            cached_handle_ = std::monostate{};
            finish_transaction();
            return;
        }
        update_client_interest();
        return;
    }

    // Path A1: 2-iovec writev for L1 / dynamic-prefix cached responses
    if (!std::holds_alternative<std::monostate>(cached_handle_)) {
        const std::byte* storage_base = nullptr;
        std::visit(
            [&](const auto& ptr) {
                using T = std::decay_t<decltype(ptr)>;
                if constexpr (std::is_same_v<T, cache::LocalResponsePtr>) {
                    storage_base = ptr->static_headers_and_body().data();
                } else if constexpr (std::is_same_v<T, std::shared_ptr<const cache::StoredResponse>>) {
                    storage_base = ptr->storage.get();
                }
            },
            cached_handle_);

        constexpr size_t kMaxTickWriteBytes = 512 * 1024;
        size_t written_this_tick = 0;
        bool retried_short = false;

        while (prefix_off_ < active_prefix_view_.size() || storage_off_ < storage_end_) {
            std::array<struct iovec, 2> iovs{};
            size_t count = 0;
            size_t req_len = 0;
            if (prefix_off_ < active_prefix_view_.size()) {
                const size_t n = active_prefix_view_.size() - prefix_off_;
                iovs[count].iov_base = const_cast<char*>(active_prefix_view_.data() + prefix_off_);
                iovs[count].iov_len = n;
                req_len += n;
                ++count;
            }
            if (storage_off_ < storage_end_) {
                const size_t n = storage_end_ - storage_off_;
                iovs[count].iov_base = const_cast<std::byte*>(storage_base + storage_off_);
                iovs[count].iov_len = n;
                req_len += n;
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
                if (written_this_tick >= kMaxTickWriteBytes) {
                    break;
                }
                if (io.bytes < req_len) {
                    if (!retried_short && req_len >= 32 * 1024 && io.bytes > 0) {
                        retried_short = true;
                        continue;
                    }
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
    if (up_) {
        drain_pending_body_into_write_buf();
    }

    constexpr size_t kMaxTickWriteBytesB = 512 * 1024;
    size_t written_this_tick_b = 0;
    while (!client_write_buf_.empty()) {
        const auto span = client_write_buf_.readable();
        struct iovec iov{};
        iov.iov_base = const_cast<std::byte*>(span.data());
        iov.iov_len = span.size();

        const auto io = client_io_.writev(std::span<const struct iovec>{&iov, 1});
        if (io.status == net::IoStatus::Ok) {
            client_write_buf_.consume(io.bytes);
            written_this_tick_b += io.bytes;
            if (up_ && (!up_->pending_body_buf.empty() || up_->pending_final_chunk)) {
                drain_pending_body_into_write_buf();
            }
            if (io.bytes < span.size() || written_this_tick_b >= kMaxTickWriteBytesB) break;
        } else if (io.status == net::IoStatus::WouldBlock) {
            break;
        } else {
            close_client_side_or_orphan();
            return;
        }
    }

    if ((state_ == State::StreamingUpstreamBody || state_ == State::ReadingUpstreamHeaders) &&
        up_ && up_->pending_body_buf.empty() && client_write_buf_.size() <= kLowWater) {
        update_upstream_interest();
        if (state_ == State::Closed) return;
    }

    if (state_ == State::FlushingClient && client_write_buf_.empty() &&
        (!up_ || (up_->pending_body_buf.empty() && !up_->pending_final_chunk))) {
        finish_transaction();
        return;
    }

    update_client_interest();
}

void ClientConn::record_txn_latency() noexcept {
    if (req_start_mono_ns_ > 0) {
        const MonotonicNs now_ns = worker_.reactor().cached_mono_ns();
        const uint64_t dur_us =
            now_ns > req_start_mono_ns_
                ? static_cast<uint64_t>((now_ns - req_start_mono_ns_) / 1000LL)
                : 0ULL;
        worker_.stats().record_latency_us(dur_us);
        req_start_mono_ns_ = 0;
    }
}

void ClientConn::finish_transaction() {
    cancel_timer();
    if (orphaned_) {
        destroy_self();
        return;
    }
    record_txn_latency();
    ++requests_served_;
    const auto& cfg = *worker_.snapshot()->cfg;

    // GAP-MED-05: Keep connection alive across buffered pipelined requests even after client SHUT_WR.
    const bool has_buffered_pipelined = (client_read_buf_.size() > pending_head_consume_);
    if (!keep_alive_client_ || force_close_after_txn_ || worker_.is_draining() ||
        (client_eof_ && !has_buffered_pipelined) ||
        requests_served_ >= cfg.limits.max_requests_per_connection) {
        destroy_self();
        return;
    }

    reset_transaction_state();
    state_ = State::ReadingReqHeaders;
    arm_timer(TimerKind::Idle, cfg.limits.client_idle_timeout);
    update_client_interest();

    if (!client_read_buf_.empty()) {
        const uint64_t cid = conn_id_;
        Worker* wptr = &worker_;
        worker_.reactor().defer([wptr, cid]() { wptr->resume_pipelined(cid); });
    }
}

void ClientConn::reset_transaction_state() {
    const auto& snap = *worker_.snapshot();
    if (limits_snap_gen_ != snap.generation) [[unlikely]] {
        req_parser_.set_limits(make_parser_limits(*snap.cfg));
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
    using_inline_l0_wire_ = false;
    inline_wire_ptr_ = nullptr;
    inline_prefix_len_ = 0;

    // SEC2-MED-10: Clear prior request metadata so failed keep-alive req #2 never logs req #1!
    req_start_mono_ns_ = 0;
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

void ClientConn::release_singleflight_cached_if_leader(
    std::shared_ptr<const cache::StoredResponse> resp) {
    if (up_ && up_->is_flight_leader) {
        up_->is_flight_leader = false;
        (void)worker_.cache_mgr().coalesce().finish_cached(
            up_->flight_key, up_->flight_id, std::move(resp), up_->flight_leader_gen,
            up_->flight_hash);
    }
}

void ClientConn::close_client_side_or_orphan() {
    if (up_ && up_->is_flight_leader && !orphaned_ &&
        (state_ == State::WaitingDiskRead || state_ == State::ConnectingUpstream ||
         state_ == State::StreamingToUpstream || state_ == State::ReadingUpstreamHeaders ||
         (state_ == State::StreamingUpstreamBody && up_->buffering_for_cache))) {
        if (worker_.cache_mgr().coalesce().detach_leader(
                up_->flight_key, up_->flight_id, up_->flight_leader_gen, up_->flight_hash)) {
            orphaned_ = true;
            worker_.reactor().remove_fd(client_tok_);
            client_io_.close();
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
    client_io_.close();
    worker_.close_connection(conn_id_);
}

void ClientConn::launch_swr_revalidation(
    const cache::PrimaryKey& lookup_key,
    bool is_head_on_get,
    uint64_t observed_epoch,
    std::span<const std::string> known_vary_names,
    const std::shared_ptr<const cache::StoredResponse>& stale_entry) {
    if (!stale_entry || worker_.is_draining() ||
        req_cache_mode_ == cache::RequestCacheMode::NoCoalesce) {
        return;
    }
    try {
        const auto& req = req_parser_.head();
        const std::string_view req_base = req_parser_.head_buf();
        if (req_base.empty()) return;

        BackgroundRevalParams rp;
        rp.cluster_idx = cluster_idx_;
        rp.primary_key = primary_key_;
        rp.get_key = get_key_;
        rp.head_revalidating_get = is_head_on_get;
        rp.start_inval_epoch = is_head_on_get
                                   ? worker_.cache_mgr().l1().current_epoch(primary_key_.hash)
                                   : observed_epoch;
        rp.get_inval_epoch = is_head_on_get ? observed_epoch : 0;
        const bool unvaried = known_vary_names.empty() && stale_entry->vary.vary_sig_hash == 0;
        if (unvaried) {
            rp.flight_key = lookup_key.raw;
            rp.flight_hash = lookup_key.hash;
        } else {
            rp.flight_key = cache::make_flight_key(
                lookup_key, known_vary_names, req, req_base, stale_entry->vary.vary_sig_hash);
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
        rp.raw_req_head.assign(req_base.data(), req_base.size());
        worker_.start_background_reval(std::move(rp));
    } catch (...) {
        // Never fail client if background SWR cannot start.
    }
}

// -----------------------------------------------------------------------------
// BackgroundReval — RFC 5861 stale-while-revalidate singleflight background refresh
// -----------------------------------------------------------------------------

BackgroundReval::BackgroundReval(Worker& worker,
                                 uint64_t reval_id,
                                 BackgroundRevalParams params,
                                 uint64_t flight_id,
                                 uint64_t flight_leader_gen)
    : worker_(worker),
      reval_id_(reval_id),
      params_(std::move(params)),
      snap_(worker.pin_current_snapshot()),
      flight_id_(flight_id),
      flight_leader_gen_(flight_leader_gen),
      is_flight_leader_(true) {}

BackgroundReval::~BackgroundReval() {
    deadline_ns_ = 0;
    state_ = State::Done;
    if (is_flight_leader_) {
        is_flight_leader_ = false;
        try {
            worker_.cache_mgr().coalesce().leader_abort(
                params_.flight_key, flight_id_, flight_leader_gen_, params_.flight_hash);
        } catch (...) {
        }
    }
    if (reserved_inflight_bytes_ > 0) {
        worker_.cache_mgr().release_inflight_bytes(reserved_inflight_bytes_);
        reserved_inflight_bytes_ = 0;
    }
    teardown_upstream(/*recycle_to_pool=*/false);
    if (snap_) {
        worker_.unpin_snapshot(snap_);
        snap_ = nullptr;
    }
}

void BackgroundReval::start() {
    try {
        if (!snap_ || params_.cluster_idx >= snap_->clusters.size() ||
            snap_->clusters[params_.cluster_idx].backends.empty()) {
            close_self();
            return;
        }
        const auto& cfg = *snap_->cfg;
        req_parser_.set_limits(make_parser_limits(cfg));
        req_parser_.reset(http::HttpParser::Mode::Request);
        const auto pr = req_parser_.consume_head(std::as_bytes(
            std::span<const char>{params_.raw_req_head.data(), params_.raw_req_head.size()}));
        if (pr.status != http::HttpParser::StepStatus::HeadComplete) {
            close_self();
            return;
        }
        begin_fetch(/*is_retry=*/false);
    } catch (...) {
        fail(/*is_timeout=*/false);
    }
}

void BackgroundReval::begin_fetch(bool is_retry) {
    const auto& cfg = *snap_->cfg;
    const auto& cluster = snap_->clusters[params_.cluster_idx];
    const auto& req = req_parser_.head();
    const std::string_view req_base = req_parser_.head_buf();
    const MonotonicNs now_ns = worker_.reactor().cached_mono_ns();

    start_mono_ns_ = now_ns;
    headers_mono_ns_ = 0;
    interim_1xx_count_ = 0;
    resp_bytes_received_ = false;
    upstream_no_recycle_ = false;
    prelim_decision_valid_ = false;
    write_buf_.clear();
    read_buf_.clear();
    body_buf_.clear();
    if (reserved_inflight_bytes_ > 0) {
        worker_.cache_mgr().release_inflight_bytes(reserved_inflight_bytes_);
        reserved_inflight_bytes_ = 0;
    }

    resp_parser_.set_limits(make_parser_limits(cfg));
    resp_parser_.reset(http::HttpParser::Mode::Response, req.method == http::Method::Head);

    http::UpstreamRequestOptions uopts;
    uopts.method = req.method_raw.view(req_base);
    uopts.target_uri = params_.upstream_target_uri;
    uopts.normalized_host = params_.normalized_host;
    uopts.peer_ip = params_.peer_ip;
    uopts.scheme = params_.scheme;
    uopts.peer_is_trusted = params_.peer_is_trusted;
    uopts.via_pseudonym = cfg.server.via_pseudonym;
    uopts.keep_alive = true;
    uopts.strip_client_conditionals = true;
    uopts.strip_expect = true;
    if (params_.stale_entry) {
        if (!params_.stale_entry->etag.empty()) {
            uopts.if_none_match = params_.stale_entry->etag;
        }
        if (!params_.stale_entry->last_modified.empty()) {
            uopts.if_modified_since = params_.stale_entry->last_modified;
        }
    }

    http::serialize_upstream_request_head_into(req_scratch_, req, req_base, uopts);
    if (!write_buf_.append(req_scratch_)) {
        close_self();
        return;
    }

    size_t max_ep_len = 0;
    for (const auto& b : cluster.backends) {
        max_ep_len = std::max(max_ep_len, b.endpoint_key.size());
    }
    backend_endpoint_key_.reserve(max_ep_len);

    const std::optional<size_t> exclude = is_retry ? std::optional<size_t>(backend_idx_) : std::nullopt;
    bool claimed_half_open = false;
    backend_idx_ = worker_.balancer().pick(
        cluster, now_ns, exclude, snap_->generation, &claimed_half_open);
    const auto& backend = cluster.backends[backend_idx_];
    backend_id_ = backend.backend_id;
    backend_endpoint_key_ = backend.endpoint_key;
    is_half_open_probe_ = claimed_half_open;
    worker_.balancer().on_request_start(backend_id_, backend_endpoint_key_, snap_->generation);
    upstream_started_in_balancer_ = true;

    upstream::UpstreamPool::PooledConn pooled =
        is_retry ? upstream::UpstreamPool::PooledConn{}
                 : worker_.pool().acquire_by_id(backend_id_, backend_endpoint_key_);
    if (pooled.fd.valid()) {
        worker_.sync_idle_pool_gauge();
    }
    pool_purge_epoch_ =
        pooled.fd.valid() ? pooled.purge_epoch
                          : worker_.pool().current_purge_epoch(backend_id_, backend_endpoint_key_);

    bool connected_now = false;
    if (pooled.fd.valid()) {
        upstream_reused_ = true;
        connected_now = true;
        upstream_io_ = net::PlainTcpTransport(std::move(pooled.fd));
        constexpr uint32_t kMask = EPOLLIN | EPOLLRDHUP;
        if (pooled.tok.valid()) {
            upstream_tok_ = pooled.tok;
            if (!worker_.reactor().rebind_cb(
                    upstream_tok_, kMask, [this](uint32_t ev) { on_event(ev); })) {
                fail(/*is_timeout=*/false);
                return;
            }
        } else {
            auto tok = worker_.reactor().add_fd(
                upstream_io_.fd(), kMask, [this](uint32_t ev) { on_event(ev); });
            if (!tok) {
                fail(/*is_timeout=*/false);
                return;
            }
            upstream_tok_ = *tok;
        }
    } else {
        upstream_reused_ = false;
        auto conn_res = net::connect_nonblocking(backend.resolved, connected_now);
        if (!conn_res) {
            fail(/*is_timeout=*/false);
            return;
        }
        upstream_io_ = net::PlainTcpTransport(std::move(*conn_res));
        const uint32_t init_ev =
            connected_now ? (EPOLLIN | EPOLLRDHUP) : (EPOLLOUT | EPOLLERR | EPOLLHUP);
        auto tok = worker_.reactor().add_fd(
            upstream_io_.fd(), init_ev, [this](uint32_t ev) { on_event(ev); });
        if (!tok) {
            fail(/*is_timeout=*/false);
            return;
        }
        upstream_tok_ = *tok;
    }

    if (connected_now) {
        state_ = State::Sending;
        deadline_ns_ = now_ns + cluster.cfg.header_timeout.count() * 1'000'000LL;
        send_request();
    } else {
        state_ = State::Connecting;
        deadline_ns_ = now_ns + cluster.cfg.connect_timeout.count() * 1'000'000LL;
    }
}

void BackgroundReval::on_timeout() noexcept {
    if (state_ == State::Done) return;
    try {
        fail(/*is_timeout=*/true);
    } catch (...) {
        close_self();
    }
}

void BackgroundReval::on_event(uint32_t events) noexcept {
    try {
        on_event_impl(events);
    } catch (...) {
        close_self();
    }
}

void BackgroundReval::on_event_impl(uint32_t events) {
    if (state_ == State::Done || !upstream_tok_.valid()) return;
    const uint64_t orig_tok = upstream_tok_.pack();

    if (state_ == State::Connecting) {
        if ((events & (EPOLLERR | EPOLLHUP)) != 0u ||
            net::check_connect_error(upstream_io_.fd()) != 0) {
            fail(/*is_timeout=*/false);
            return;
        }
        state_ = State::Sending;
        const auto& cluster = snap_->clusters[params_.cluster_idx];
        deadline_ns_ =
            worker_.reactor().cached_mono_ns() + cluster.cfg.header_timeout.count() * 1'000'000LL;
        send_request();
        return;
    }

    if ((events & EPOLLOUT) != 0u && !write_buf_.empty()) {
        send_request();
        if (state_ == State::Done || upstream_tok_.pack() != orig_tok) return;
    }

    if ((events & (EPOLLIN | EPOLLRDHUP | EPOLLHUP | EPOLLERR)) != 0u) {
        if ((events & (EPOLLERR | EPOLLHUP)) != 0u) {
            upstream_no_recycle_ = true;
        }
        read_response();
        if (state_ == State::Done || upstream_tok_.pack() != orig_tok) return;
    }

    update_interest();
}

void BackgroundReval::send_request() {
    while (!write_buf_.empty()) {
        const auto span = write_buf_.readable();
        struct iovec iov{};
        iov.iov_base = const_cast<std::byte*>(span.data());
        iov.iov_len = span.size();
        const auto io = upstream_io_.writev(std::span<const struct iovec>{&iov, 1});
        if (io.status == net::IoStatus::Ok) {
            write_buf_.consume(io.bytes);
            if (io.bytes < span.size()) break;
        } else if (io.status == net::IoStatus::WouldBlock) {
            break;
        } else {
            fail(/*is_timeout=*/false);
            return;
        }
    }
    if (write_buf_.empty() && state_ == State::Sending) {
        state_ = State::ReadingHeaders;
    }
    update_interest();
}

void BackgroundReval::read_response() {
    bool upstream_eof = false;
    bool upstream_err = false;
    while (read_buf_.remaining_capacity() > 0) {
        auto dst = read_buf_.prepare_write(
            std::min<size_t>(16 * 1024, read_buf_.remaining_capacity()));
        if (dst.empty()) break;
        const auto io = upstream_io_.read(dst);
        if (io.status == net::IoStatus::Ok) {
            resp_bytes_received_ = true;
            read_buf_.commit(io.bytes);
            if (io.bytes < dst.size()) break;
        } else if (io.status == net::IoStatus::WouldBlock) {
            break;
        } else if (io.status == net::IoStatus::Eof) {
            upstream_eof = true;
            upstream_no_recycle_ = true;
            break;
        } else {
            upstream_err = true;
            upstream_no_recycle_ = true;
            break;
        }
    }

    while ((state_ == State::Sending || state_ == State::ReadingHeaders) && !read_buf_.empty()) {
        const auto res = resp_parser_.consume_head(read_buf_.readable());
        read_buf_.consume(res.consumed);
        if (res.status == http::HttpParser::StepStatus::Error) {
            fail(/*is_timeout=*/false);
            return;
        }
        if (res.status == http::HttpParser::StepStatus::HeadComplete) {
            handle_headers();
            if (state_ == State::Done) return;
            if (state_ != State::ReadingHeaders && state_ != State::Sending) break;
        } else {
            break;
        }
    }

    if (state_ == State::ReadingBody) {
        if (!read_buf_.empty()) {
            const size_t max_obj = static_cast<size_t>(snap_->cfg->cache.max_object_bytes);
            bool aborted_budget = false;
            const auto res = resp_parser_.consume_body(
                read_buf_.readable(),
                [this, max_obj, &aborted_budget](std::span<const std::byte> chunk) -> bool {
                    const size_t new_len = body_buf_.size() + chunk.size();
                    if (new_len > max_obj) {
                        aborted_budget = true;
                        return false;
                    }
                    if (new_len > reserved_inflight_bytes_) {
                        const size_t delta = new_len - reserved_inflight_bytes_;
                        if (!worker_.cache_mgr().try_reserve_inflight_bytes(delta)) {
                            aborted_budget = true;
                            return false;
                        }
                        reserved_inflight_bytes_ += delta;
                    }
                    body_buf_.insert(body_buf_.end(), chunk.begin(), chunk.end());
                    return true;
                });
            read_buf_.consume(res.consumed);
            if (aborted_budget) {
                if (is_flight_leader_) {
                    is_flight_leader_ = false;
                    (void)worker_.cache_mgr().coalesce().finish_pass(
                        params_.flight_key, flight_id_, flight_leader_gen_, params_.flight_hash);
                }
                close_self();
                return;
            }
            if (res.status == http::HttpParser::StepStatus::Error) {
                fail(/*is_timeout=*/false);
                return;
            }
            if (res.status == http::HttpParser::StepStatus::BodyComplete) {
                handle_complete();
                return;
            }
        }
        if (upstream_err || upstream_eof) {
            fail(/*is_timeout=*/false);
            return;
        }
    } else if (upstream_err || upstream_eof) {
        fail(/*is_timeout=*/false);
        return;
    }
}

void BackgroundReval::handle_headers() {
    const auto& cfg = *snap_->cfg;
    const auto& req = req_parser_.head();
    const std::string_view req_base = req_parser_.head_buf();
    const auto& resp = resp_parser_.head();
    const std::string_view resp_base = resp_parser_.head_buf();

    if (resp.status_code >= 100 && resp.status_code <= 199) {
        if (++interim_1xx_count_ > 8) {
            fail(/*is_timeout=*/false);
            return;
        }
        resp_parser_.reset(http::HttpParser::Mode::Response, req.method == http::Method::Head);
        return;
    }

    const MonotonicNs now_mono = worker_.reactor().cached_mono_ns();
    const int64_t now_wall = worker_.reactor().cached_wall_epoch_s();

    // 304 Not Modified conditional refresh
    if (params_.stale_entry && resp.status_code == 304) {
        auto merged = cache::merge_304_response(
            *params_.stale_entry, req, req_base, resp, resp_base,
            start_mono_ns_, now_mono, now_wall, cfg.cache, params_.peer_is_trusted,
            params_.route_ttl);
        const cache::PrimaryKey& store_key =
            params_.head_revalidating_get ? params_.get_key : params_.primary_key;
        const uint64_t reval_epoch =
            params_.head_revalidating_get ? params_.get_inval_epoch : params_.start_inval_epoch;

        if (merged.etag_mismatch || merged.should_evict || !merged.updated) {
            invalidate_l1_and_l2_variant(
                worker_.cache_mgr(), store_key, params_.stale_entry->vary, reval_epoch);
            if (is_flight_leader_) {
                is_flight_leader_ = false;
                (void)worker_.cache_mgr().coalesce().finish_pass(
                    params_.flight_key, flight_id_, flight_leader_gen_, params_.flight_hash);
            }
        } else {
            WorkerStats::inc(worker_.stats().revalidations_304);
            const cache::StoreStatus st = worker_.cache_mgr().store_detailed(
                store_key, merged.updated, reval_epoch, &worker_.stats(), now_mono, now_wall);
            if (is_flight_leader_) {
                is_flight_leader_ = false;
                if (st == cache::StoreStatus::Stored) {
                    (void)worker_.cache_mgr().coalesce().finish_cached(
                        params_.flight_key, flight_id_, std::move(merged.updated),
                        flight_leader_gen_, params_.flight_hash);
                } else if (st == cache::StoreStatus::EpochMismatch) {
                    (void)worker_.cache_mgr().coalesce().finish_retry_lookup(
                        params_.flight_key, flight_id_, flight_leader_gen_, params_.flight_hash);
                } else {
                    invalidate_l1_and_l2_variant(
                        worker_.cache_mgr(), store_key, params_.stale_entry->vary, reval_epoch);
                    (void)worker_.cache_mgr().coalesce().finish_pass(
                        params_.flight_key, flight_id_, flight_leader_gen_, params_.flight_hash);
                }
            }
        }

        if (upstream_started_in_balancer_) {
            const double rtt_us =
                static_cast<double>(std::max<MonotonicNs>(1, now_mono - start_mono_ns_)) / 1000.0;
            worker_.balancer().on_request_done(
                backend_id_, backend_endpoint_key_, /*failure=*/false, rtt_us,
                snap_->clusters[params_.cluster_idx].cfg, now_mono, snap_->generation);
            upstream_started_in_balancer_ = false;
        }
        const bool recycle = resp.keep_alive && !upstream_no_recycle_ && write_buf_.empty() &&
                             read_buf_.empty() && !worker_.is_draining();
        teardown_upstream(recycle);
        close_self();
        return;
    }

    const bool resp_complete = (resp_parser_.state() == http::HttpParser::State::Complete);
    const size_t declared_len =
        resp.has_content_length ? static_cast<size_t>(resp.content_length) : 0;
    const size_t body_len_for_policy = resp_complete ? 0u : declared_len;
    headers_mono_ns_ = now_mono;
    prelim_decision_ = cache::evaluate_storability(
        req, req_base, resp, resp_base, body_len_for_policy, /*complete=*/true,
        start_mono_ns_, now_mono, now_wall, cfg.cache, params_.peer_is_trusted, params_.route_ttl);
    prelim_decision_valid_ = resp_complete || resp.has_content_length;

    const bool can_buffer =
        prelim_decision_.should_store && resp.framing != http::BodyFraming::CloseDelimited &&
        (resp_complete || !resp.has_content_length ||
         resp.content_length <= cfg.cache.max_object_bytes);

    if (!can_buffer) {
        const bool is_5xx = (resp.status_code >= 500 && resp.status_code <= 599);
        if (params_.stale_entry && !is_5xx) {
            const cache::PrimaryKey& stale_key =
                params_.head_revalidating_get ? params_.get_key : params_.primary_key;
            const uint64_t expected_ep =
                params_.head_revalidating_get ? params_.get_inval_epoch : params_.start_inval_epoch;
            invalidate_l1_and_l2_variant(
                worker_.cache_mgr(), stale_key, params_.stale_entry->vary, expected_ep);
        }
        if (prelim_decision_.should_mark_hit_for_miss) {
            worker_.cache_mgr().l1().put_hit_for_miss(params_.primary_key, 30, now_mono);
        }
        if (upstream_started_in_balancer_) {
            const double rtt_us =
                static_cast<double>(std::max<MonotonicNs>(1, now_mono - start_mono_ns_)) / 1000.0;
            worker_.balancer().on_request_done(
                backend_id_, backend_endpoint_key_, is_5xx, rtt_us,
                snap_->clusters[params_.cluster_idx].cfg, now_mono, snap_->generation);
            upstream_started_in_balancer_ = false;
        }
        if (is_flight_leader_) {
            is_flight_leader_ = false;
            (void)worker_.cache_mgr().coalesce().finish_pass(
                params_.flight_key, flight_id_, flight_leader_gen_, params_.flight_hash);
        }
        const bool recycle = resp_complete && resp.keep_alive && !upstream_no_recycle_ &&
                             resp.framing != http::BodyFraming::CloseDelimited &&
                             write_buf_.empty() && read_buf_.empty() && !worker_.is_draining();
        teardown_upstream(recycle);
        close_self();
        return;
    }

    const size_t reserve_sz =
        resp_complete ? 0u : (resp.has_content_length ? declared_len : 16 * 1024);
    if (reserve_sz > 0) {
        if (!worker_.cache_mgr().try_reserve_inflight_bytes(reserve_sz)) {
            if (is_flight_leader_) {
                is_flight_leader_ = false;
                (void)worker_.cache_mgr().coalesce().finish_pass(
                    params_.flight_key, flight_id_, flight_leader_gen_, params_.flight_hash);
            }
            close_self();
            return;
        }
        reserved_inflight_bytes_ = reserve_sz;
        if (resp.has_content_length && declared_len > 0) {
            body_buf_.reserve(declared_len);
        }
    }

    if (resp_complete) {
        handle_complete();
        return;
    }

    state_ = State::ReadingBody;
    deadline_ns_ = now_mono + snap_->clusters[params_.cluster_idx].cfg.body_timeout.count() * 1'000'000LL;
}

void BackgroundReval::handle_complete() {
    const auto& cfg = *snap_->cfg;
    const auto& req = req_parser_.head();
    const std::string_view req_base = req_parser_.head_buf();
    const auto& resp = resp_parser_.head();
    const std::string_view resp_base = resp_parser_.head_buf();

    const bool recycle = resp.keep_alive && resp.framing != http::BodyFraming::CloseDelimited &&
                         !upstream_no_recycle_ && write_buf_.empty() && read_buf_.empty() &&
                         !worker_.is_draining();
    const bool is_5xx = (resp.status_code >= 500 && resp.status_code <= 599);
    const MonotonicNs resp_mono = worker_.reactor().cached_mono_ns();
    const int64_t resp_wall = worker_.reactor().cached_wall_epoch_s();

    if (upstream_started_in_balancer_) {
        const double rtt_us =
            static_cast<double>(std::max<MonotonicNs>(1, resp_mono - start_mono_ns_)) / 1000.0;
        worker_.balancer().on_request_done(
            backend_id_, backend_endpoint_key_, is_5xx, rtt_us,
            snap_->clusters[params_.cluster_idx].cfg, resp_mono, snap_->generation);
        upstream_started_in_balancer_ = false;
    }
    teardown_upstream(recycle);

    const bool fast_reuse =
        prelim_decision_valid_ &&
        (req.method == http::Method::Head ||
         (resp.has_content_length && body_buf_.size() == resp.content_length)) &&
        (resp_mono - headers_mono_ns_) < 1'000'000'000LL;
    const cache::StoreDecision decision =
        fast_reuse
            ? prelim_decision_
            : cache::evaluate_storability(req, req_base, resp, resp_base, body_buf_.size(),
                                          /*complete=*/true, start_mono_ns_, resp_mono, resp_wall,
                                          cfg.cache, params_.peer_is_trusted, params_.route_ttl);
    const MonotonicNs store_mono = fast_reuse ? headers_mono_ns_ : resp_mono;

    auto stored_resp = cache::build_stored_response(
        resp, resp_base, body_buf_, decision, store_mono, resp_wall,
        req.method == http::Method::Head);

    std::vector<std::byte>{}.swap(body_buf_);
    if (reserved_inflight_bytes_ > 0) {
        worker_.cache_mgr().release_inflight_bytes(reserved_inflight_bytes_);
        reserved_inflight_bytes_ = 0;
    }

    if (params_.head_revalidating_get && params_.stale_entry &&
        (resp.status_code < 500 || decision.should_store)) {
        invalidate_l1_and_l2_variant(
            worker_.cache_mgr(), params_.get_key, params_.stale_entry->vary,
            params_.get_inval_epoch);
    }

    cache::StoreStatus store_st = cache::StoreStatus::Rejected;
    if (decision.should_store) {
        store_st = worker_.cache_mgr().store_detailed(
            params_.primary_key, stored_resp, params_.start_inval_epoch, &worker_.stats(),
            resp_mono, resp_wall);
    }

    if (is_flight_leader_) {
        is_flight_leader_ = false;
        if (store_st == cache::StoreStatus::Stored) {
            (void)worker_.cache_mgr().coalesce().finish_cached(
                params_.flight_key, flight_id_, std::move(stored_resp), flight_leader_gen_,
                params_.flight_hash);
        } else if (store_st == cache::StoreStatus::EpochMismatch) {
            (void)worker_.cache_mgr().coalesce().finish_retry_lookup(
                params_.flight_key, flight_id_, flight_leader_gen_, params_.flight_hash);
        } else {
            (void)worker_.cache_mgr().coalesce().finish_pass(
                params_.flight_key, flight_id_, flight_leader_gen_, params_.flight_hash);
        }
    }

    close_self();
}

void BackgroundReval::fail(bool is_timeout) {
    if (state_ == State::Done) return;
    const MonotonicNs now_ns = worker_.reactor().cached_mono_ns();
    if (upstream_started_in_balancer_) {
        const double rtt_us =
            static_cast<double>(std::max<MonotonicNs>(1, now_ns - start_mono_ns_)) / 1000.0;
        worker_.balancer().on_request_done(
            backend_id_, backend_endpoint_key_, /*failure=*/true, rtt_us,
            snap_->clusters[params_.cluster_idx].cfg, now_ns, snap_->generation);
        upstream_started_in_balancer_ = false;
    }
    teardown_upstream(/*recycle_to_pool=*/false);

    if (!is_timeout && upstream_reused_ && !upstream_retried_ && !resp_bytes_received_) {
        upstream_retried_ = true;
        begin_fetch(/*is_retry=*/true);
        return;
    }

    WorkerStats::inc(worker_.stats().upstream_errors);
    if (is_timeout) {
        WorkerStats::inc(worker_.stats().upstream_timeouts);
    }
    if (is_flight_leader_) {
        is_flight_leader_ = false;
        (void)worker_.cache_mgr().coalesce().finish_error(
            params_.flight_key, flight_id_, flight_leader_gen_, params_.flight_hash);
    }
    close_self();
}

void BackgroundReval::teardown_upstream(bool recycle_to_pool) noexcept {
    if (upstream_started_in_balancer_ && snap_) {
        worker_.balancer().on_request_cancelled(
            backend_id_, backend_endpoint_key_, snap_->generation, is_half_open_probe_);
        upstream_started_in_balancer_ = false;
        is_half_open_probe_ = false;
    }

    bool can_recycle = recycle_to_pool && upstream_io_.fd() >= 0 && snap_ != nullptr;
    if (can_recycle) {
        const bool snap_current = (snap_->generation == worker_.snapshot()->generation);
        const bool backend_healthy =
            backend_idx_ < snap_->clusters[params_.cluster_idx].backends.size() &&
            snap_->clusters[params_.cluster_idx].backends[backend_idx_].health->active_healthy.load(
                std::memory_order_acquire);
        can_recycle = snap_current && backend_healthy;
    }

    if (can_recycle) {
        try {
            const auto& ucfg = snap_->clusters[params_.cluster_idx].cfg;
            net::FdToken tok = upstream_tok_;
            upstream_tok_ = net::FdToken{};
            worker_.pool().release_by_id(backend_id_, backend_endpoint_key_,
                                         upstream_io_.release_fd(), tok,
                                         ucfg.pool_max_idle_per_worker, ucfg.pool_idle_timeout,
                                         pool_purge_epoch_);
            worker_.ensure_sweep_timer_armed();
            return;
        } catch (...) {
        }
    }
    worker_.reactor().remove_fd(upstream_tok_);
    upstream_io_.close();
    write_buf_.clear();
}

void BackgroundReval::update_interest() {
    if (state_ == State::Done || !upstream_tok_.valid()) return;
    if (state_ == State::Connecting) {
        worker_.reactor().mod_fd(upstream_tok_, EPOLLOUT | EPOLLERR | EPOLLHUP);
        return;
    }
    uint32_t mask = EPOLLIN | EPOLLRDHUP;
    if (!write_buf_.empty()) {
        mask |= EPOLLOUT;
    }
    worker_.reactor().mod_fd(upstream_tok_, mask);
}

void BackgroundReval::close_self() noexcept {
    if (state_ == State::Done) return;
    state_ = State::Done;
    deadline_ns_ = 0;
    if (is_flight_leader_) {
        is_flight_leader_ = false;
        try {
            worker_.cache_mgr().coalesce().leader_abort(
                params_.flight_key, flight_id_, flight_leader_gen_, params_.flight_hash);
        } catch (...) {
        }
    }
    if (reserved_inflight_bytes_ > 0) {
        worker_.cache_mgr().release_inflight_bytes(reserved_inflight_bytes_);
        reserved_inflight_bytes_ = 0;
    }
    teardown_upstream(/*recycle_to_pool=*/false);
    worker_.close_bg_reval(reval_id_);
}

} // namespace httpccache::proxy
