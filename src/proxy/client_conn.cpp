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

namespace {

bool is_valid_h2_uri_char(char c) noexcept {
    const auto u = static_cast<unsigned char>(c);
    return u >= 0x21 && u <= 0x7E && c != '#' && c != '\\';
}

bool validate_h2_percent_escapes(std::string_view sv) noexcept {
    for (size_t i = 0; i < sv.size(); ++i) {
        if (sv[i] == '%') {
            if (i + 2 >= sv.size() || !hex_value(sv[i + 1]) || !hex_value(sv[i + 2])) {
                return false;
            }
            i += 2;
        }
    }
    return true;
}

enum class H2PathHazard : uint8_t {
    None = 0,
    Unconditional,
    PlainDot,
};

H2PathHazard inspect_h2_path_hazards(std::string_view path) noexcept {
    bool saw_plain_dot = false;
    size_t pos = 0;
    while (pos < path.size()) {
        if (path[pos] == '/') {
            ++pos;
            continue;
        }
        const size_t next = path.find('/', pos);
        const std::string_view seg =
            (next == std::string_view::npos) ? path.substr(pos) : path.substr(pos, next - pos);
        size_t dot_count = 0;
        bool all_dots = true;
        bool in_matrix = false;
        for (size_t i = 0; i < seg.size(); ++i) {
            unsigned char ch = static_cast<unsigned char>(seg[i]);
            if (ch == '%' && i + 2 < seg.size()) {
                const auto hi = hex_value(seg[i + 1]);
                const auto lo = hex_value(seg[i + 2]);
                if (hi && lo) {
                    ch = static_cast<unsigned char>((*hi << 4) | *lo);
                    i += 2;
                    if (ch == 0x00 || ch == '/' || ch == '\\') {
                        return H2PathHazard::Unconditional;
                    }
                }
            }
            if (!in_matrix) {
                if (ch == ';') {
                    in_matrix = true;
                    continue;
                }
                if (ch == '.') {
                    ++dot_count;
                } else {
                    all_dots = false;
                }
            }
        }
        if (all_dots && (dot_count == 1 || dot_count == 2)) {
            if (in_matrix) {
                return H2PathHazard::Unconditional;
            }
            saw_plain_dot = true;
        }
        if (next == std::string_view::npos) break;
        pos = next + 1;
    }
    return saw_plain_dot ? H2PathHazard::PlainDot : H2PathHazard::None;
}

uint32_t header_flag_for_name(std::string_view name) noexcept {
    switch (name.size()) {
        case 3:
            if (ascii_iequals(name, "Via")) return http::kHdrVia;
            break;
        case 5:
            if (ascii_iequals(name, "Range")) return http::kHdrRange;
            break;
        case 6:
            if (ascii_iequals(name, "Pragma")) return http::kHdrPragma;
            if (ascii_iequals(name, "Cookie")) return http::kHdrCookie;
            if (ascii_iequals(name, "Expect")) return http::kHdrExpect;
            break;
        case 7:
            if (ascii_iequals(name, "Upgrade")) return http::kHdrUpgrade;
            break;
        case 8:
            if (ascii_iequals(name, "If-Range")) return http::kHdrIfRange;
            if (ascii_iequals(name, "If-Match")) return http::kHdrIfMatch;
            if (ascii_iequals(name, "Location")) return http::kHdrLocation;
            break;
        case 10:
            if (ascii_iequals(name, "Connection")) return http::kHdrConnection;
            break;
        case 11:
            if (ascii_iequals(name, "traceparent")) return http::kHdrTraceparent;
            break;
        case 12:
            if (ascii_iequals(name, "X-Request-Id")) return http::kHdrRequestId;
            break;
        case 13:
            if (ascii_iequals(name, "Cache-Control")) return http::kHdrCacheControl;
            if (ascii_iequals(name, "Authorization")) return http::kHdrAuthorization;
            if (ascii_iequals(name, "If-None-Match")) return http::kHdrIfNoneMatch;
            break;
        case 16:
            if (ascii_iequals(name, "Content-Location")) return http::kHdrContentLocation;
            break;
        case 17:
            if (ascii_iequals(name, "If-Modified-Since")) return http::kHdrIfModifiedSince;
            break;
        case 19:
            if (ascii_iequals(name, "If-Unmodified-Since")) return http::kHdrIfUnmodifiedSince;
            break;
        default:
            break;
    }
    return http::kHdrNone;
}

} // namespace

ClientConn::ClientConn(Worker& worker,
                       uint64_t conn_id,
                       UniqueFd client_fd,
                       std::string peer_ip,
                       shield::ClientNetKey client_net_key,
                       shield::ClientIpAddr client_ip_addr)
    : worker_(worker),
      conn_id_(conn_id),
      peer_ip_(std::move(peer_ip)),
      client_ip_addr_(client_ip_addr.valid() ? client_ip_addr
                                             : shield::make_client_ip_addr(peer_ip_)),
      plain_client_io_(std::move(client_fd)),
      is_plain_tcp_(true) {
    client_net_key_ = client_net_key.valid()
                          ? client_net_key
                          : client_ip_addr_.mask_for_rate_limit(
                                worker.snapshot()->shield.ipv6_prefix_len());
}

ClientConn::ClientConn(Worker& worker,
                       uint64_t conn_id,
                       std::unique_ptr<net::Transport> transport,
                       std::string peer_ip,
                       shield::ClientNetKey client_net_key,
                       shield::ClientIpAddr client_ip_addr)
    : worker_(worker),
      conn_id_(conn_id),
      peer_ip_(std::move(peer_ip)),
      client_ip_addr_(client_ip_addr.valid() ? client_ip_addr
                                             : shield::make_client_ip_addr(peer_ip_)),
      custom_client_io_(std::move(transport)),
      is_plain_tcp_(false) {
    client_net_key_ = client_net_key.valid()
                          ? client_net_key
                          : client_ip_addr_.mask_for_rate_limit(
                                worker.snapshot()->shield.ipv6_prefix_len());
}

ClientConn::ClientConn(Worker& worker,
                       uint64_t conn_id,
                       ClientSink* sink,
                       std::string peer_ip,
                       shield::ClientNetKey client_net_key,
                       shield::ClientIpAddr client_ip_addr)
    : worker_(worker),
      conn_id_(conn_id),
      peer_ip_(std::move(peer_ip)),
      client_ip_addr_(client_ip_addr.valid() ? client_ip_addr
                                             : shield::make_client_ip_addr(peer_ip_)),
      sink_(sink),
      is_plain_tcp_(false) {
    client_net_key_ = client_net_key.valid()
                          ? client_net_key
                          : client_ip_addr_.mask_for_rate_limit(
                                worker.snapshot()->shield.ipv6_prefix_len());
}

ClientConn::~ClientConn() {
    // V166-HIGH-02: Isolate potentially-allocating singleflight cleanup so ~ClientConn() can
    // never call std::terminate() on OOM; always release inflight bytes, upstream, snapshot, & FD.
    orphan_deadline_ns_ = 0;
    cancel_timer();
    if (bg_reval_id_ == 0) {
        worker_.wheel_unlink(timer_node_);
    }
    if (sink_) {
        sink_->detach_backend();
        sink_ = nullptr;
    }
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
    if (sink_) {
        return !up_->pending_body_buf.empty() || sink_->is_stream_backpressured();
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
    if (sink_ != nullptr) {
        limits_snap_gen_ = snap.generation;
        refresh_peer_trusted_if_needed(snap);
        state_ = State::ReadingReqHeaders;
        header_timer_armed_ = true;
        arm_timer(TimerKind::ClientHeader, cfg.limits.client_header_timeout);
        return {};
    }
    if (!is_plain_tcp_ && !custom_client_io_) {
        return std::unexpected(Error::make(ErrorCode::InvalidArgument, "null client transport"));
    }
    req_parser_.set_limits(make_parser_limits(cfg));
    limits_snap_gen_ = snap.generation;
    refresh_peer_trusted_if_needed(snap);
    req_parser_.reset(http::HttpParser::Mode::Request);

    const bool need_handshake = !is_plain_tcp_ && !custom_client_io_->handshake_done();
    state_ = need_handshake ? State::TlsHandshake : State::ReadingReqHeaders;
    header_timer_armed_ = !need_handshake;
    arm_timer(TimerKind::ClientHeader, cfg.limits.client_header_timeout);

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
    if (sink_ != nullptr || bg_reval_id_ != 0) {
        return state_ == State::Closed;
    }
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
    if (bg_reval_id_ == 0) {
        worker_.wheel_unlink(timer_node_);
    }
    if (sink_) {
        sink_->abort_stream();
        sink_ = nullptr;
    }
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
    const MonotonicNs target_dl = sat_add_ms(now_ns, delay);
    arm_timer_deadline(kind, target_dl);
}

void ClientConn::arm_timer_deadline(TimerKind kind, MonotonicNs target_dl) noexcept {
    if (bg_reval_id_ != 0) {
        timer_kind_ = kind;
        deadline_ns_ = target_dl;
        return;
    }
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
    if (timer_kind_ != expected_kind || (orphaned_ && bg_reval_id_ == 0) ||
        state_ == State::Closed) {
        return;
    }
    const MonotonicNs now_ns = worker_.reactor().cached_mono_ns();
    constexpr MonotonicNs kRefreshThrottleNs = 250'000'000LL; // 250ms throttle -> 0 syscalls
    if (last_progress_refresh_ns_ > 0 && (now_ns - last_progress_refresh_ns_) < kRefreshThrottleNs) {
        return;
    }
    last_progress_refresh_ns_ = now_ns;
    MonotonicNs target_dl = sat_add_ms(now_ns, timeout);
    if (up_ && up_->stream_deadline_ns > 0) {
        target_dl = std::min(target_dl, up_->stream_deadline_ns);
    }
    arm_timer_deadline(expected_kind, target_dl);
}

void ClientConn::cancel_timer() noexcept {
    if (bg_reval_id_ != 0) {
        timer_kind_ = TimerKind::None;
        deadline_ns_ = 0;
        last_progress_refresh_ns_ = 0;
        return;
    }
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
    if (bg_reval_id_ == 0) {
        worker_.wheel_unlink(timer_node_);
    }

    if ((orphaned_ && bg_reval_id_ == 0) || kind == TimerKind::OrphanFetch) {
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
            // SEC2-MED-05 + v3.0.1 (#204 #8): L2 disk read stalled -> honor only-if-cached (504)
            // before falling back to upstream (keeping flight intact!).
            if (state_ == State::WaitingDiskRead) {
                WorkerStats::inc(worker_.stats().l2_read_sheds);
                const auto& cfg = *active_snap().cfg;
                const auto& req = req_head();
                const std::string_view req_base = req_head_buf();
                if (cfg.cache.respect_client_cache_control &&
                    req.has_flag(http::kHdrCacheControl)) {
                    const auto req_cc =
                        http::parse_cache_control(req.all_headers(req_base, "Cache-Control"));
                    if (req_cc.only_if_cached) {
                        release_singleflight_pass_if_leader();
                        if (orphaned_) {
                            destroy_self();
                            return;
                        }
                        const std::string cs =
                            cfg.cache.cache_status_header
                                ? http::format_cache_status({
                                      .proxy_name = cfg.server.via_pseudonym,
                                      .detail = "only-if-cached",
                                  })
                                : std::string{};
                        send_local_error(504, "Gateway Timeout\n", keep_alive_client_, cs);
                        return;
                    }
                }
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
                const MonotonicNs now_ns = worker_.reactor().cached_mono_ns();
                if (up_ && up_->stream_deadline_ns > 0 && now_ns >= up_->stream_deadline_ns) {
                    // v3.0.2 (#226 #5): Route max_stream_duration_ms expired while client was
                    // backpressured — treat identically to TimerKind::UpstreamBody deadline cap
                    // rather than reporting a client stall via abort_client_stall(0).
                    teardown_upstream(/*recycle_to_pool=*/false);
                    release_singleflight_pass_if_leader();
                    destroy_self();
                    return;
                }
                abort_client_stall(0);
            } else {
                destroy_self();
            }
            return;
        case TimerKind::UpstreamConnect:
            handle_upstream_io_error(/*during_connect=*/true, /*is_timeout=*/true);
            return;
        case TimerKind::UpstreamHeader:
            handle_upstream_io_error(/*during_connect=*/false, /*is_timeout=*/true);
            return;
        case TimerKind::UpstreamBody: {
            const MonotonicNs now_ns = worker_.reactor().cached_mono_ns();
            if (up_ && up_->stream_deadline_ns > 0 && now_ns >= up_->stream_deadline_ns) {
                // v3.0.1 (#204 #6): Intentional route max_stream_duration_ms cap; cancel balancer
                // without failure penalty so healthy backends are never passively ejected.
                teardown_upstream(/*recycle_to_pool=*/false);
                release_singleflight_pass_if_leader();
                destroy_self();
                return;
            }
            handle_upstream_io_error(/*during_connect=*/false, /*is_timeout=*/true);
            return;
        }
        case TimerKind::TunnelIdle:
            destroy_self();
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
                alpn, std::move(handed), std::move(peer), conn_id_, client_net_key_,
                client_ip_addr_);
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
    Worker* wptr = &worker_;
    try {
        if (bg_reval_id_ != 0) {
            const uint64_t rid = bg_reval_id_;
            worker_.reactor().defer([wptr, rid]() { wptr->resume_bg_reval(rid); });
        } else {
            const uint64_t cid = conn_id_;
            worker_.reactor().defer([wptr, cid]() { wptr->resume_pipelined(cid); });
        }
    } catch (...) {
        up_->upstream_read_deferred = false;
    }
}

void ClientConn::schedule_deferred_tunnel_drain() noexcept {
    if (state_ != State::Tunneling || !up_ || !up_->tunnel_upstream_hup ||
        up_->tunnel_upstream_eof || up_->upstream_read_deferred || up_->want_write_for_read ||
        !up_->upstream_io) {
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
    if (state_ == State::Tunneling) {
        update_tunnel_interests();
        return;
    }
    if (sink_ != nullptr) {
        if (state_ == State::StreamingToUpstream && up_ && !up_->upstream_req_body_done &&
            up_->upstream_write_buf.size() < kHighWater) {
            sink_->request_more_body();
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

    // V200-HIGH-01 + v3.0.1 (#205 #1): Level-triggered epoll never wakes for userspace OpenSSL
    // SSL_pending() bytes, but NEVER schedule a deferred read after WantRead/WouldBlock.
    if (!is_plain_tcp_ && !client_eof_ && !client_want_write_for_read_ && !client_hit_want_read_ &&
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

    if (state_ == State::Tunneling) {
        on_tunnel_client_event(events);
        return;
    }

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
        client_hit_want_read_ = false;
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

    if (state_ == State::Tunneling) {
        if (up_) {
            up_->upstream_read_deferred = false;
        }
        pump_tunnel();
        return;
    }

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

    if (state_ == State::Closed || orphaned_ || sink_ != nullptr) return;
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

void ClientConn::start_h2_request(const ClientRequestMeta& meta,
                                  std::span<const ResponseHeaderField> headers,
                                  bool has_body,
                                  bool end_stream,
                                  std::optional<uint64_t> content_length,
                                  bool has_initial_body_bytes,
                                  uint64_t initial_body_bytes) {
    if (state_ == State::Closed || orphaned_ || sink_ == nullptr) return;
    const auto& snap = active_snap();
    const auto& cfg = *snap.cfg;

    // Enforce exact HTTP/1.1 URI length, character, percent-escape, and path-hazard limits.
    if (meta.target_uri.size() > cfg.limits.max_request_line_bytes) {
        WorkerStats::inc(worker_.stats().client_errors);
        send_local_error(414, "URI Too Long\n", false);
        return;
    }
    if (meta.target_uri.empty()) {
        WorkerStats::inc(worker_.stats().client_errors);
        send_local_error(400, "Bad Request\n", false);
        return;
    }

    bool has_pct = false;
    bool has_dot = false;
    bool has_double_slash = false;
    size_t first_q = std::string_view::npos;
    char prev = '\0';
    for (size_t i = 0; i < meta.target_uri.size(); ++i) {
        const char c = meta.target_uri[i];
        if (!is_valid_h2_uri_char(c)) {
            WorkerStats::inc(worker_.stats().client_errors);
            send_local_error(400, "Bad Request\n", false);
            return;
        }
        if (c == '%') {
            has_pct = true;
        } else if (c == '.') {
            has_dot = true;
        } else if (c == '/' && prev == '/') {
            has_double_slash = true;
        } else if (c == '?' && first_q == std::string_view::npos) {
            first_q = i;
        }
        prev = c;
    }
    if (has_pct && !validate_h2_percent_escapes(meta.target_uri)) {
        WorkerStats::inc(worker_.stats().client_errors);
        send_local_error(400, "Bad Request\n", false);
        return;
    }

    const http::Method parsed_method = http::parse_method(meta.method_raw);
    const bool is_asterisk = (meta.target_uri == "*");
    if (is_asterisk) {
        if (parsed_method != http::Method::Options) {
            WorkerStats::inc(worker_.stats().client_errors);
            send_local_error(400, "Bad Request\n", false);
            return;
        }
    } else if (meta.target_uri.front() != '/') {
        WorkerStats::inc(worker_.stats().client_errors);
        send_local_error(400, "Bad Request\n", false);
        return;
    } else if (has_dot || has_pct) {
        const std::string_view raw_path = (first_q == std::string_view::npos)
                                              ? meta.target_uri
                                              : meta.target_uri.substr(0, first_q);
        const H2PathHazard hz = inspect_h2_path_hazards(raw_path);
        if (hz == H2PathHazard::Unconditional ||
            (hz == H2PathHazard::PlainDot && cfg.cache.reject_dot_segments)) {
            WorkerStats::inc(worker_.stats().client_errors);
            send_local_error(400, "Bad Request\n", false);
            return;
        }
    }

    if (!structured_req_) {
        structured_req_ = std::make_unique<StructuredRequest>();
    }
    auto& sr = *structured_req_;
    sr.head.reset_for_reuse();
    sr.buf.clear();

    size_t reserve_sz = meta.method_raw.size() + meta.target_uri.size() + meta.authority.size() + 16;
    for (const auto& h : headers) {
        reserve_sz += h.name.size() + h.value.size();
    }
    sr.buf.reserve(reserve_sz);

    auto pack_slice = [&](std::string_view sv) -> http::Slice {
        const uint32_t off = static_cast<uint32_t>(sr.buf.size());
        sr.buf.append(sv);
        return http::Slice{off, static_cast<uint32_t>(sv.size())};
    };

    sr.head.method = parsed_method;
    sr.head.method_raw = pack_slice(meta.method_raw);
    sr.head.raw_target = pack_slice(meta.target_uri);
    sr.head.target_has_pct = has_pct;
    sr.head.target_has_dot = has_dot;
    sr.head.target_has_double_slash = has_double_slash;
    if (is_asterisk) {
        sr.head.target_form = http::TargetForm::Asterisk;
        sr.head.path = sr.head.raw_target;
    } else {
        sr.head.target_form = http::TargetForm::Origin;
        if (first_q == std::string_view::npos) {
            sr.head.path = sr.head.raw_target;
        } else {
            sr.head.path = http::Slice{sr.head.raw_target.off, static_cast<uint32_t>(first_q)};
            sr.head.query = http::Slice{
                static_cast<uint32_t>(sr.head.raw_target.off + first_q + 1),
                static_cast<uint32_t>(meta.target_uri.size() - first_q - 1)};
        }
    }
    sr.head.host = pack_slice(meta.authority);
    sr.head.minor_version = 1;
    sr.head.keep_alive = false;

    sr.head.headers.reserve(headers.size() + (sr.head.host.empty() ? 0u : 1u));
    // v3.0.2 (#229 #2): Synthesize "host" into sr.head.headers so Shield Host rules and
    // Vary: Host cache keys match HTTP/1.1 identically.
    if (!sr.head.host.empty()) {
        const http::Slice ns = pack_slice("host");
        sr.head.headers.push_back(http::HeaderField{.name = ns, .value = sr.head.host});
    }
    for (const auto& h : headers) {
        const std::string_view val = trim_ows(h.value);
        const uint32_t flag = header_flag_for_name(h.name);
        sr.head.header_flags |= flag;
        if (flag == http::kHdrExpect) {
            if (ascii_iequals(val, "100-continue")) {
                sr.head.expect_100_continue = true;
            } else {
                WorkerStats::inc(worker_.stats().client_errors);
                send_local_error(417, "Expectation Failed\n", false);
                return;
            }
        }
        const http::Slice ns = pack_slice(h.name);
        const http::Slice vs = pack_slice(val);
        sr.head.headers.push_back(http::HeaderField{.name = ns, .value = vs});
    }
    sr.head.flags_populated = true;

    if (content_length.has_value()) {
        sr.head.has_content_length = true;
        sr.head.content_length = *content_length;
        sr.head.framing = http::BodyFraming::ContentLength;
        sr.body_done = end_stream || (*content_length == 0);
    } else if (has_body && !end_stream) {
        sr.head.framing = http::BodyFraming::Chunked;
        sr.body_done = false;
    } else {
        if (end_stream && (parsed_method == http::Method::Post ||
                           parsed_method == http::Method::Put ||
                           parsed_method == http::Method::Patch)) {
            sr.head.has_content_length = true;
            sr.head.content_length = 0;
            sr.head.framing = http::BodyFraming::ContentLength;
        } else {
            sr.head.framing = http::BodyFraming::None;
        }
        sr.body_done = true;
    }

    sr.is_tls = meta.is_tls && (meta.scheme != "http");
    sr.has_initial_body_bytes = has_initial_body_bytes;
    sr.initial_body_bytes = initial_body_bytes;

    handle_parsed_request();
}

void ClientConn::reject_h2_body_limit_exceeded(uint64_t body_bytes) {
    if (state_ == State::Closed || orphaned_ || sink_response_done_) {
        return;
    }
    const uint64_t max_req_body = active_snap().cfg->limits.max_request_body_bytes;
    if (shield_max_content_length_ > 0 && shield_max_content_length_ <= max_req_body &&
        body_bytes > shield_max_content_length_) {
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
                     shield_max_content_length_rule_id_, st, body_bytes);
        } catch (...) {
        }
        teardown_upstream(false);
        release_singleflight_pass_if_leader();
        send_shield_block(st, st == 429u ? 1u : 0u, false);
        return;
    }
    WorkerStats::inc(worker_.stats().client_errors);
    teardown_upstream(false);
    release_singleflight_pass_if_leader();
    send_local_error(413, "Content Too Large\n", false);
}

size_t ClientConn::feed_h2_request_body(std::span<const std::byte> data, bool end_stream) {
    if (state_ == State::Closed || orphaned_ || !up_ || up_->upstream_req_body_done) {
        return 0;
    }
    if (state_ != State::ConnectingUpstream && state_ != State::UpstreamTlsHandshake &&
        state_ != State::StreamingToUpstream) {
        return 0;
    }

    const auto& cfg = *active_snap().cfg;
    const auto& req = req_head();
    const bool chunked = (req.framing == http::BodyFraming::Chunked);
    const uint64_t max_req_body = cfg.limits.max_request_body_bytes;

    size_t consumed = 0;
    if (!data.empty()) {
        const size_t avail = up_->upstream_write_buf.remaining_capacity();
        const size_t overhead = chunked ? 48u : 0u;
        if (avail > overhead) {
            const size_t take = std::min(data.size(), avail - overhead);
            if (req.has_content_length &&
                (take > req.content_length ||
                 up_->req_body_bytes_received > req.content_length - take)) {
                WorkerStats::inc(worker_.stats().client_errors);
                teardown_upstream(false);
                release_singleflight_pass_if_leader();
                send_local_error(400, "Bad Request\n", false);
                return 0;
            }
            if (shield_max_content_length_ > 0 && shield_max_content_length_ <= max_req_body &&
                (take > shield_max_content_length_ ||
                 up_->req_body_bytes_received > shield_max_content_length_ - take)) {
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
                             shield_max_content_length_rule_id_, st,
                             up_->req_body_bytes_received + take);
                } catch (...) {
                }
                teardown_upstream(false);
                release_singleflight_pass_if_leader();
                send_shield_block(st, st == 429u ? 1u : 0u, false);
                return 0;
            }
            if (take > max_req_body || up_->req_body_bytes_received > max_req_body - take) {
                WorkerStats::inc(worker_.stats().client_errors);
                teardown_upstream(false);
                release_singleflight_pass_if_leader();
                send_local_error(413, "Content Too Large\n", false);
                return 0;
            }
            const bool ok = chunked
                                ? append_chunk_to_iobuf(up_->upstream_write_buf, data.first(take))
                                : up_->upstream_write_buf.append(data.first(take));
            if (ok) {
                up_->req_body_bytes_consumed = true;
                up_->req_body_bytes_received += take;
                consumed = take;
            }
        }
    }

    if (end_stream && consumed == data.size()) {
        if (req.has_content_length && up_->req_body_bytes_received != req.content_length) {
            close_client_side_or_orphan();
            return consumed;
        }
        bool can_finish = true;
        if (chunked) {
            if (!up_->upstream_write_buf.append(http::kFinalChunk)) {
                can_finish = false;
            }
        }
        if (can_finish) {
            up_->upstream_req_body_done = true;
            if (structured_req_) {
                structured_req_->body_done = true;
            }
            if (state_ == State::StreamingToUpstream) {
                arm_timer(TimerKind::UpstreamHeader,
                          active_snap().clusters[cluster_idx_].cfg.header_timeout);
                send_to_upstream();
            }
            return consumed;
        }
    }

    if (consumed > 0 && state_ == State::StreamingToUpstream) {
        refresh_idle_progress_timer(TimerKind::ClientBody, cfg.limits.client_body_timeout);
        send_to_upstream();
    }
    return consumed;
}

void ClientConn::on_sink_writable() noexcept {
    try {
        if (state_ == State::Closed || orphaned_ || sink_ == nullptr) return;
        if (up_ && !up_->pending_body_buf.empty()) {
            drain_pending_body_to_sink();
            if (state_ == State::Closed || orphaned_) return;
            if (state_ == State::FlushingClient && up_ && up_->pending_body_buf.empty()) {
                sink_->finish_response();
                sink_response_done_ = true;
                finish_transaction();
                return;
            }
        }
        if (up_ && up_->is_h2_upstream && up_->h2_stream_handle != 0 &&
            up_->h2_unconsumed_resp_bytes > 0 && up_->pending_body_buf.empty() &&
            !sink_->is_stream_backpressured()) {
            consume_h2_upstream_data(up_->h2_unconsumed_resp_bytes);
        }
        if ((state_ == State::StreamingUpstreamBody || state_ == State::ReadingUpstreamHeaders) &&
            up_ && !is_client_backpressured()) {
            update_upstream_interest();
        }
    } catch (const std::exception& ex) {
        try {
            log_error("conn", "worker={} conn={} sink_writable_exception={}", worker_.id(),
                      conn_id_, ex.what());
        } catch (...) {
        }
        destroy_self();
    } catch (...) {
        destroy_self();
    }
}

void ClientConn::on_sink_closed() noexcept {
    try {
        sink_ = nullptr;
        if (state_ == State::Closed || orphaned_) return;
        close_client_side_or_orphan();
    } catch (...) {
        destroy_self();
    }
}

void ClientConn::start_background_reval(uint64_t bg_reval_id,
                                        BackgroundRevalParams params,
                                        uint64_t flight_id,
                                        uint64_t flight_leader_gen) {
    bg_reval_id_ = bg_reval_id;
    orphaned_ = true;
    orphan_deadline_ns_ = 0;

    // v3.0.1 (#205 #8): RAII singleflight leader abort guard prevents permanent flight leak if
    // any allocation below throws before up.is_flight_leader = true.
    struct FlightLeaderGuard {
        Worker& worker;
        std::string& key;
        uint64_t hash;
        uint64_t fid;
        uint64_t fgen;
        bool armed{true};
        ~FlightLeaderGuard() noexcept {
            if (armed && fid != 0 && !key.empty()) {
                try {
                    worker.cache_mgr().coalesce().leader_abort(key, fid, fgen, hash);
                } catch (...) {
                }
            }
        }
    } flight_guard{worker_, params.flight_key, params.flight_hash, flight_id, flight_leader_gen,
                   true};

    pin_snapshot();
    const auto& snap = active_snap();

    // v3.0.1 (#205 #7): Look up upstream cluster by name across reloads rather than stale index.
    std::optional<size_t> resolved_cluster_idx;
    if (!params.cluster_name.empty()) {
        for (size_t i = 0; i < snap.clusters.size(); ++i) {
            if (snap.clusters[i].name == params.cluster_name) {
                resolved_cluster_idx = i;
                break;
            }
        }
    } else if (params.cluster_idx < snap.clusters.size()) {
        resolved_cluster_idx = params.cluster_idx;
    }

    if (!resolved_cluster_idx || snap.clusters[*resolved_cluster_idx].backends.empty()) {
        destroy_self();
        return;
    }

    structured_req_ = std::make_unique<StructuredRequest>();
    structured_req_->head = std::move(params.req_head);
    structured_req_->buf = std::move(params.req_head_buf);
    structured_req_->body_done = true;
    structured_req_->is_tls = (params.scheme == "https");

    cluster_idx_ = *resolved_cluster_idx;
    has_route_ = true;
    route_cache_enabled_ = true;
    route_strip_prefix_ = false;
    route_ttl_ = params.route_ttl;
    req_cache_mode_ = cache::RequestCacheMode::Cacheable;
    primary_key_ = std::move(params.primary_key);
    get_key_ = std::move(params.get_key);
    start_inval_epoch_ = params.start_inval_epoch;

    target_.scheme = std::move(params.scheme);
    target_.normalized_authority = std::move(params.normalized_host);
    target_.target_uri = std::move(params.upstream_target_uri);
    target_.peer_is_trusted = params.peer_is_trusted;
    peer_ip_ = std::move(params.peer_ip);
    peer_is_trusted_ = target_.peer_is_trusted;

    auto& up = ensure_up();
    up.stale_entry = std::move(params.stale_entry);
    up.head_revalidating_get = params.head_revalidating_get;
    up.get_inval_epoch = params.get_inval_epoch;
    up.flight_key = std::move(params.flight_key);
    up.flight_hash = params.flight_hash;
    up.flight_id = flight_id;
    up.flight_leader_gen = flight_leader_gen;
    up.is_flight_leader = true;
    flight_guard.armed = false;

    start_upstream_fetch(/*is_retry=*/false);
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
            client_hit_want_read_ = false;
            client_read_buf_.commit(io.bytes);
            if (io.bytes < dst.size() && !client_has_pending_read_bytes()) break;
        } else if (io.status == net::IoStatus::WouldBlock ||
                   io.status == net::IoStatus::WantRead) {
            client_want_write_for_read_ = false;
            client_hit_want_read_ = true;
            break;
        } else if (io.status == net::IoStatus::WantWrite) {
            client_want_write_for_read_ = true;
            break;
        } else if (io.status == net::IoStatus::Eof) {
            client_want_write_for_read_ = false;
            client_hit_want_read_ = false;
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
    shield_max_content_length_ = 0;
    shield_max_content_length_status_ = 403;
    shield_max_content_length_rule_id_ = 0;
    shield_max_content_length_rule_name_ = {};
    resp_bytes_sent_ = 0;
    access_cache_label_ = "none";
    WorkerStats::inc(worker_.stats().requests_total);

    const auto& req = req_head();
    const std::string_view req_base = req_head_buf();
    const bool need_gen_req_id = cfg.server.access_log || cfg.server.emit_request_id_header;
    if (req.has_flag(http::kHdrRequestId | http::kHdrTraceparent) || need_gen_req_id)
        [[unlikely]] {
        extract_or_generate_trace_ids(req, req_base, need_gen_req_id);
    }

    // GAP-MED-05: Preserve buffered pipelined requests even when client half-closed (SHUT_WR),
    // only counting trailing bytes as pipelined when the current request has no body.
    const bool req_body_done = is_req_body_complete();
    const bool has_pipelined_after_head =
        !sink_ && req_body_done &&
        (client_read_buf_.size() > pending_head_consume_ || client_has_pending_read_bytes());
    keep_alive_client_ = !sink_ && req.keep_alive && !force_close_after_txn_ && !worker_.is_draining() &&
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
        client_is_tls() ? snap.tls_server_cfg : cfg.server;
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

    // v3.0.1 (#203 #1, #3, #4, #13): Run L7 Shield BEFORE 404 No Route, evaluate ACL/rules
    // against unmasked ClientIpAddr, skip duplicate allowlist scan in check_request(), and
    // capture streaming max_content_length for lengthless chunked / H2 request bodies.
    if (snap.shield.enabled()) [[unlikely]] {
        if (client_ip_addr_.family == AF_INET6 &&
            client_net_key_.prefix_len != snap.shield.ipv6_prefix_len()) [[unlikely]] {
            client_net_key_ =
                client_ip_addr_.mask_for_rate_limit(snap.shield.ipv6_prefix_len());
        }
        const bool allowlisted = snap.shield.is_allowlisted(client_ip_addr_);
        const bool can_keep_alive = keep_alive_client_ && req_body_done;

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
                    client_ip_addr_, method_sv, norm_path, query_sv, req, req_base);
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
                if (v.enforced_max_content_length > 0) {
                    shield_max_content_length_ = v.enforced_max_content_length;
                    shield_max_content_length_status_ = v.enforced_max_content_length_status;
                    shield_max_content_length_rule_id_ = v.enforced_max_content_length_rule_id;
                    shield_max_content_length_rule_name_ = v.enforced_max_content_length_rule_name;
                }
            }
        }
    }

    // v3.0.2 (#226 #5): When a lengthless H2 request arrives with an oversized initial DATA frame
    // in the same read as HEADERS, enforce tighter Shield max_content_length before global 413.
    if (structured_req_ && structured_req_->initial_body_bytes > 0) {
        const uint64_t init_bytes = structured_req_->initial_body_bytes;
        const uint64_t max_req_body = cfg.limits.max_request_body_bytes;
        if ((shield_max_content_length_ > 0 && shield_max_content_length_ <= max_req_body &&
             init_bytes > shield_max_content_length_) ||
            init_bytes > max_req_body) {
            reject_h2_body_limit_exceeded(init_bytes);
            return;
        }
    }

    const auto route = snap.routes.match(target_.normalized_authority, norm_path);
    if (!route) {
        const bool can_keep_alive = keep_alive_client_ && req_body_done;
        send_local_error(404, "No Route\n", can_keep_alive);
        return;
    }

    cluster_idx_ = route->cluster_idx;
    has_route_ = true;
    route_cache_enabled_ = cfg.cache.enabled && route->cache_enabled;
    route_strip_prefix_ = route->strip_prefix;
    route_allow_websocket_ = route->allow_websocket;
    ws_upgrade_requested_ = false;
    // GAP-LOW-09: Defer prefix use off L0/L1 hit path (zero UpstreamTxn touch on hits).
    route_matched_prefix_ = route_strip_prefix_ ? route->matched_prefix : std::string_view{};
    route_ttl_.default_ttl_s = ms_to_seconds_opt(route->default_ttl);
    route_ttl_.min_ttl_s = ms_to_seconds_opt(route->min_ttl);
    route_ttl_.max_ttl_s = ms_to_seconds_opt(route->max_ttl);
    route_idx_ = route->route_idx;
    route_ttl_.allow_ttl_synthesis_with_cookie = route->allow_ttl_synthesis_with_cookie;
    route_query_policy_ = route->query_key_policy;
    route_max_stream_duration_ms_ = route->max_stream_duration_ms;

    // Opt-in RFC 6455 WebSocket 101 upgrade tunneling (HTTP/1.1 only, bypasses cache & pool).
    if (route_allow_websocket_ && sink_ == nullptr &&
        http::is_valid_websocket_upgrade_request(req, req_base)) [[unlikely]] {
        ws_upgrade_requested_ = true;
        req_cache_mode_ = cache::RequestCacheMode::Bypass;
        keep_alive_client_ = false;
        pin_snapshot();
        WorkerStats::inc(worker_.stats().bypasses);
        start_upstream_fetch(/*is_retry=*/false);
        return;
    }

    req_cache_mode_ =
        route_cache_enabled_
            ? cache::classify_request_cache_mode(req, req_base, cfg.cache.serve_range_from_cache)
            : cache::RequestCacheMode::Bypass;

    if (req_cache_mode_ == cache::RequestCacheMode::Bypass) {
        // GAP-LOW-15 + CONF-HIGH-01 + V161-MED-04: RFC 9111 §5.2.1.7 — any cacheable method
        // (GET/HEAD) with Cache-Control: only-if-cached on a cache-enabled route that bypasses
        // cache (Range when disabled, If-Range, no-store, or request body) cannot be satisfied
        // from cache without contacting origin -> return 504 locally, closing keep-alive if body is unread.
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
                const bool can_keep_alive = keep_alive_client_ && req_body_done;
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
    const bool head_only = (req_head().method == http::Method::Head);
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

    if (sink_ != nullptr) {
        std::array<ResponseHeaderField, 3> extra{};
        size_t extra_n = 0;
        char retry_buf[24];
        if (status == 429u && retry_after_s > 0u) {
            if (const auto [p, ec] =
                    std::to_chars(retry_buf, retry_buf + sizeof(retry_buf), retry_after_s);
                ec == std::errc{}) {
                extra[extra_n++] = ResponseHeaderField{
                    "Retry-After",
                    std::string_view(retry_buf, static_cast<size_t>(p - retry_buf))};
            }
        }
        std::string st_val;
        if (cfg.cache.cache_status_header) {
            format_server_timing_into(st_val, "MISS");
            extra[extra_n++] = ResponseHeaderField{"Server-Timing", st_val};
        }
        if ((client_sent_req_id_ || cfg.server.emit_request_id_header) && req_id_len_ > 0) {
            extra[extra_n++] = ResponseHeaderField{"X-Request-Id", req_id_view()};
        }
        sink_->send_local_error(status, body, false, {},
                                std::span<const ResponseHeaderField>{extra.data(), extra_n});
        sink_response_done_ = true;
        finish_transaction();
        return;
    }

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
    const std::string_view method_sv = http::to_string(req_head().method);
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
                !shield_rate_limited_ && !snap.shield.is_allowlisted(client_ip_addr_))
                [[unlikely]] {
                if (client_ip_addr_.family == AF_INET6 &&
                    client_net_key_.prefix_len != snap.shield.ipv6_prefix_len()) {
                    client_net_key_ =
                        client_ip_addr_.mask_for_rate_limit(snap.shield.ipv6_prefix_len());
                }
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
    route_allow_websocket_ = false;
    ws_upgrade_requested_ = false;
    sink_response_done_ = false;
    structured_req_.reset();
    route_matched_prefix_ = {};
    route_ttl_ = {};
    route_query_policy_ = {};
    route_max_stream_duration_ms_ = 0;
    shield_max_content_length_ = 0;
    shield_max_content_length_status_ = 403;
    shield_max_content_length_rule_id_ = 0;
    shield_max_content_length_rule_name_ = {};
    using_inline_l0_wire_ = false;
    inline_wire_ptr_ = nullptr;
    inline_prefix_len_ = 0;
    client_want_read_for_write_ = false;
    client_hit_want_read_ = false;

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
            if (sink_) {
                sink_->detach_backend();
                sink_ = nullptr;
            }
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
    if (bg_reval_id_ == 0) {
        worker_.wheel_unlink(timer_node_);
    }
    if (sink_) {
        if (sink_response_done_) {
            sink_->detach_backend();
        } else {
            sink_->abort_stream();
        }
        sink_ = nullptr;
    }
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
    if (bg_reval_id_ != 0) {
        worker_.close_bg_reval(bg_reval_id_);
    } else {
        worker_.close_connection(conn_id_);
    }
}

// ============================================================================
// Opt-in RFC 6455 WebSocket 101 Bidirectional Byte Tunnel
// ============================================================================

std::chrono::milliseconds ClientConn::tunnel_idle_timeout() const noexcept {
    const auto& snap = active_snap();
    return std::max(snap.cfg->limits.client_write_timeout,
                    snap.clusters[cluster_idx_].cfg.body_timeout);
}

void ClientConn::enter_websocket_tunnel() {
    if (!up_ || orphaned_ || state_ == State::Closed) {
        destroy_self();
        return;
    }
    const MonotonicNs now_ns = worker_.reactor().cached_mono_ns();

    state_ = State::Tunneling;
    keep_alive_client_ = false;
    up_->upstream_no_recycle = true;
    up_->upstream_write_buf.clear();
    up_->tunnel_upstream_eof = false;
    up_->tunnel_upstream_hup = false;
    up_->tunnel_upstream_shutdown_wr = false;

    const auto idle_to = tunnel_idle_timeout();
    if (route_max_stream_duration_ms_ > 0) {
        up_->stream_deadline_ns = sat_add_ms_u64(now_ns, route_max_stream_duration_ms_);
        const MonotonicNs cand = sat_add_ms(now_ns, idle_to);
        last_progress_refresh_ns_ = now_ns;
        arm_timer_deadline(TimerKind::TunnelIdle, std::min(cand, up_->stream_deadline_ns));
    } else {
        up_->stream_deadline_ns = 0;
        arm_timer(TimerKind::TunnelIdle, idle_to);
    }

    pump_tunnel();
}

void ClientConn::on_tunnel_client_event(uint32_t events) {
    if (state_ != State::Tunneling || !up_) return;
    if ((events & (EPOLLERR | EPOLLHUP)) != 0u) {
        destroy_self();
        return;
    }
    if ((events & (EPOLLIN | EPOLLRDHUP)) != 0u) {
        client_hit_want_read_ = false;
    }
    if (client_want_read_for_write_ && (events & (EPOLLIN | EPOLLRDHUP)) != 0u) {
        client_want_read_for_write_ = false;
    }
    if (client_want_write_for_read_ && (events & EPOLLOUT) != 0u) {
        client_want_write_for_read_ = false;
    }
    pump_tunnel();
}

void ClientConn::on_tunnel_upstream_event(uint32_t events) {
    if (state_ != State::Tunneling || !up_) return;
    if ((events & EPOLLERR) != 0u) {
        destroy_self();
        return;
    }
    if ((events & (EPOLLIN | EPOLLRDHUP | EPOLLHUP)) != 0u) {
        up_->upstream_hit_want_read = false;
    }
    // v3.0.1 (#204 #2) + v3.0.2 (#226 #2): Do NOT set tunnel_upstream_eof before draining unread
    // tail bytes, and clear want_write_for_read on EPOLLHUP so Step 3 drains or observes EOF.
    if ((events & EPOLLHUP) != 0u) {
        up_->tunnel_upstream_hup = true;
        up_->want_write_for_read = false;
    }
    if (up_->want_read_for_write && (events & (EPOLLIN | EPOLLRDHUP | EPOLLHUP)) != 0u) {
        up_->want_read_for_write = false;
    }
    if (up_->want_write_for_read && (events & EPOLLOUT) != 0u) {
        up_->want_write_for_read = false;
    }
    pump_tunnel();
}

void ClientConn::pump_tunnel() {
    if (state_ != State::Tunneling || !up_ || !up_->upstream_io) return;

    constexpr size_t kMaxTickBytes = 256 * 1024;
    size_t progress_bytes = 0;

    // 1. Read from client -> client_read_buf_ (backpressured at kHighWater).
    size_t c2u_read = 0;
    while (!client_eof_ && !client_want_write_for_read_ &&
           client_read_buf_.remaining_capacity() > 0 && c2u_read < kMaxTickBytes) {
        auto dst = client_read_buf_.prepare_write(
            std::min<size_t>({16 * 1024, client_read_buf_.remaining_capacity(),
                              kMaxTickBytes - c2u_read}));
        if (dst.empty()) break;
        const auto io = client_read(dst);
        if (io.status == net::IoStatus::Ok) {
            client_want_write_for_read_ = false;
            client_hit_want_read_ = false;
            client_read_buf_.commit(io.bytes);
            c2u_read += io.bytes;
            progress_bytes += io.bytes;
            if (io.bytes < dst.size() && !client_has_pending_read_bytes()) break;
        } else if (io.status == net::IoStatus::WouldBlock ||
                   io.status == net::IoStatus::WantRead) {
            client_want_write_for_read_ = false;
            client_hit_want_read_ = true;
            break;
        } else if (io.status == net::IoStatus::WantWrite) {
            client_want_write_for_read_ = true;
            break;
        } else if (io.status == net::IoStatus::Eof) {
            client_want_write_for_read_ = false;
            client_hit_want_read_ = false;
            client_eof_ = true;
            break;
        } else {
            destroy_self();
            return;
        }
    }

    // 2. Write client_read_buf_ -> upstream (skip once upstream hung up).
    size_t c2u_written = 0;
    while (!client_read_buf_.empty() && !up_->want_read_for_write && !up_->tunnel_upstream_hup &&
           c2u_written < kMaxTickBytes) {
        const auto span = client_read_buf_.readable();
        struct iovec iov{};
        iov.iov_base = const_cast<std::byte*>(span.data());
        iov.iov_len = span.size();
        const auto io = up_->upstream_io->writev(std::span<const struct iovec>{&iov, 1});
        if (io.status == net::IoStatus::Ok) {
            up_->want_read_for_write = false;
            client_read_buf_.consume(io.bytes);
            c2u_written += io.bytes;
            progress_bytes += io.bytes;
            if (io.bytes < span.size()) break;
        } else if (io.status == net::IoStatus::WouldBlock ||
                   io.status == net::IoStatus::WantWrite) {
            up_->want_read_for_write = false;
            break;
        } else if (io.status == net::IoStatus::WantRead) {
            up_->want_read_for_write = true;
            break;
        } else {
            destroy_self();
            return;
        }
    }

    if (client_eof_ && client_read_buf_.empty() && !up_->tunnel_upstream_shutdown_wr &&
        !up_->tunnel_upstream_hup) {
        up_->tunnel_upstream_shutdown_wr = true;
        up_->upstream_io->shutdown_write();
    }

    // 3. Read from upstream -> up_->upstream_read_buf (backpressured at kHighWater).
    // Always drain unread tail bytes BEFORE honoring EPOLLHUP EOF.
    size_t u2c_read = 0;
    while (!up_->tunnel_upstream_eof && !up_->want_write_for_read &&
           up_->upstream_read_buf.remaining_capacity() > 0 && u2c_read < kMaxTickBytes) {
        auto dst = up_->upstream_read_buf.prepare_write(
            std::min<size_t>({16 * 1024, up_->upstream_read_buf.remaining_capacity(),
                              kMaxTickBytes - u2c_read}));
        if (dst.empty()) break;
        const auto io = up_->upstream_io->read(dst);
        if (io.status == net::IoStatus::Ok) {
            up_->want_write_for_read = false;
            up_->upstream_hit_want_read = false;
            up_->upstream_read_buf.commit(io.bytes);
            u2c_read += io.bytes;
            progress_bytes += io.bytes;
            if (io.bytes < dst.size() && !up_->upstream_io->has_pending_read_bytes()) break;
        } else if (io.status == net::IoStatus::WouldBlock ||
                   io.status == net::IoStatus::WantRead) {
            up_->want_write_for_read = false;
            up_->upstream_hit_want_read = true;
            if (up_->tunnel_upstream_hup) {
                // EPOLLHUP already observed and kernel returned EAGAIN: EOF confirmed.
                up_->tunnel_upstream_eof = true;
            }
            break;
        } else if (io.status == net::IoStatus::WantWrite) {
            up_->want_write_for_read = true;
            break;
        } else if (io.status == net::IoStatus::Eof) {
            up_->want_write_for_read = false;
            up_->upstream_hit_want_read = false;
            up_->tunnel_upstream_eof = true;
            break;
        } else {
            destroy_self();
            return;
        }
    }

    // 4. Write client_write_buf_ (101 response head) then up_->upstream_read_buf -> client.
    size_t u2c_written = 0;
    auto write_buf_to_client = [&](IoBuffer& src) -> bool {
        while (!src.empty() && !client_want_read_for_write_ && u2c_written < kMaxTickBytes) {
            const auto span = src.readable();
            struct iovec iov{};
            iov.iov_base = const_cast<std::byte*>(span.data());
            iov.iov_len = span.size();
            const auto io = client_writev(std::span<const struct iovec>{&iov, 1});
            if (io.status == net::IoStatus::Ok) {
                client_want_read_for_write_ = false;
                src.consume(io.bytes);
                u2c_written += io.bytes;
                progress_bytes += io.bytes;
                resp_bytes_sent_ += io.bytes;
                if (io.bytes < span.size()) break;
            } else if (io.status == net::IoStatus::WouldBlock ||
                       io.status == net::IoStatus::WantWrite) {
                client_want_read_for_write_ = false;
                break;
            } else if (io.status == net::IoStatus::WantRead) {
                client_want_read_for_write_ = true;
                break;
            } else {
                destroy_self();
                return false;
            }
        }
        return true;
    };

    if (!client_write_buf_.empty()) {
        if (!write_buf_to_client(client_write_buf_)) return;
    }
    if (client_write_buf_.empty() && !up_->upstream_read_buf.empty()) {
        if (!write_buf_to_client(up_->upstream_read_buf)) return;
    }

    if (progress_bytes > 0) {
        refresh_idle_progress_timer(TimerKind::TunnelIdle, tunnel_idle_timeout());
    }

    // Clean close once upstream EOF drained completely to client.
    if (up_->tunnel_upstream_eof && client_write_buf_.empty() && up_->upstream_read_buf.empty()) {
        destroy_self();
        return;
    }

    // v3.0.1 (#204 #2): Detach hung-up upstream FD immediately so Linux epoll never spins on
    // unconditional EPOLLHUP delivery while client drains backpressured buffers.
    if (up_->tunnel_upstream_hup && up_->upstream_tok.valid()) {
        worker_.reactor().remove_fd(up_->upstream_tok);
    }

    update_tunnel_interests();

    // If upstream FD was detached on EPOLLHUP while upstream_read_buf was full, and Step 4 just
    // freed buffer space, schedule a deferred drain to read any remaining unread tail bytes.
    if (up_->tunnel_upstream_hup && !up_->tunnel_upstream_eof &&
        up_->upstream_read_buf.remaining_capacity() > 0) {
        schedule_deferred_tunnel_drain();
    }
}

void ClientConn::update_tunnel_interests() noexcept {
    if (state_ != State::Tunneling || !up_) return;
    client_interest_updated_ = true;

    if (client_tok_.valid()) {
        uint32_t cmask = 0;
        if (!client_write_buf_.empty() || !up_->upstream_read_buf.empty()) {
            cmask |= client_want_read_for_write_ ? EPOLLIN : EPOLLOUT;
        }
        if (!client_eof_ && client_read_buf_.remaining_capacity() > 0) {
            cmask |= client_want_write_for_read_ ? EPOLLOUT : (EPOLLIN | EPOLLRDHUP);
        }
        worker_.reactor().mod_fd(client_tok_, cmask);
        if (!is_plain_tcp_ && !client_eof_ && !client_want_write_for_read_ &&
            !client_hit_want_read_ && client_read_buf_.remaining_capacity() > 0 &&
            client_has_pending_read_bytes()) {
            schedule_deferred_client_read();
        }
    }

    if (up_->upstream_tok.valid()) {
        if (up_->tunnel_upstream_hup) {
            worker_.reactor().remove_fd(up_->upstream_tok);
            return;
        }
        uint32_t umask = 0;
        if (!client_read_buf_.empty()) {
            umask |= up_->want_read_for_write ? EPOLLIN : EPOLLOUT;
        }
        if (!up_->tunnel_upstream_eof && up_->upstream_read_buf.remaining_capacity() > 0) {
            umask |= up_->want_write_for_read ? EPOLLOUT : (EPOLLIN | EPOLLRDHUP);
        }
        if (umask == 0 && up_->tunnel_upstream_eof) {
            worker_.reactor().remove_fd(up_->upstream_tok);
            return;
        }
        worker_.reactor().mod_fd(up_->upstream_tok, umask);
        if (!up_->tunnel_upstream_eof && !up_->want_write_for_read &&
            !up_->upstream_hit_want_read && up_->upstream_read_buf.remaining_capacity() > 0 &&
            up_->upstream_io && up_->upstream_io->has_pending_read_bytes()) {
            schedule_deferred_upstream_read();
        }
    }
}

} // namespace httpccache::proxy
