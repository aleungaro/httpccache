#include "proxy/client_conn.hpp"

#include "http/serializer.hpp"
#include "net/socket.hpp"
#include "proxy/client_conn_internal.hpp"
#include "proxy/worker.hpp"

#include <algorithm>
#include <sys/epoll.h>
#include <sys/uio.h>

namespace httpccache::proxy {

using namespace detail;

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
    epollerr_zero_reads_ = 0;
    resp_bytes_received_ = false;
    upstream_no_recycle_ = false;
    prelim_decision_valid_ = false;
    want_read_for_write_ = false;
    want_write_for_read_ = false;
    handshake_want_write_ = false;
    read_deferred_ = false;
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

    const std::optional<size_t> exclude =
        is_retry ? std::optional<size_t>(backend_idx_) : std::nullopt;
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
    if (pooled.valid()) {
        worker_.sync_idle_pool_gauge();
    }
    pool_purge_epoch_ =
        pooled.valid() ? pooled.purge_epoch
                       : worker_.pool().current_purge_epoch(backend_id_, backend_endpoint_key_);

    bool connected_now = false;
    if (pooled.valid()) {
        upstream_reused_ = true;
        connected_now = true;
        upstream_io_ = std::move(pooled.transport);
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
                upstream_io_->fd(), kMask, [this](uint32_t ev) { on_event(ev); });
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
        upstream_io_ =
            worker_.create_upstream_transport(std::move(*conn_res), cluster.cfg, backend);
        if (!upstream_io_ || upstream_io_->fd() < 0) {
            fail(/*is_timeout=*/false);
            return;
        }
        const uint32_t init_ev =
            connected_now ? (EPOLLIN | EPOLLRDHUP) : (EPOLLOUT | EPOLLERR | EPOLLHUP);
        auto tok = worker_.reactor().add_fd(
            upstream_io_->fd(), init_ev, [this](uint32_t ev) { on_event(ev); });
        if (!tok) {
            fail(/*is_timeout=*/false);
            return;
        }
        upstream_tok_ = *tok;
    }

    if (connected_now) {
        if (!upstream_io_->handshake_done()) {
            state_ = State::TlsHandshake;
            deadline_ns_ = now_ns + cluster.cfg.connect_timeout.count() * 1'000'000LL;
            advance_handshake();
        } else {
            state_ = State::Sending;
            deadline_ns_ = now_ns + cluster.cfg.header_timeout.count() * 1'000'000LL;
            send_request();
        }
    } else {
        state_ = State::Connecting;
        deadline_ns_ = now_ns + cluster.cfg.connect_timeout.count() * 1'000'000LL;
    }
}

void BackgroundReval::advance_handshake() {
    if (state_ != State::TlsHandshake || !upstream_io_) return;

    const auto io = upstream_io_->handshake();
    if (io.status == net::IoStatus::Ok && upstream_io_->handshake_done()) {
        handshake_want_write_ = false;
        state_ = State::Sending;
        const auto& cluster = snap_->clusters[params_.cluster_idx];
        deadline_ns_ =
            worker_.reactor().cached_mono_ns() + cluster.cfg.header_timeout.count() * 1'000'000LL;
        send_request();
        return;
    }
    if (io.status == net::IoStatus::WantWrite) {
        handshake_want_write_ = true;
        update_interest();
        return;
    }
    if (io.status == net::IoStatus::WantRead || io.status == net::IoStatus::WouldBlock) {
        handshake_want_write_ = false;
        update_interest();
        return;
    }
    fail(/*is_timeout=*/false);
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
    if (state_ == State::Done || !upstream_tok_.valid() || !upstream_io_) return;
    const uint64_t orig_tok = upstream_tok_.pack();

    if (state_ == State::Connecting) {
        if ((events & (EPOLLERR | EPOLLHUP)) != 0u ||
            net::check_connect_error(upstream_io_->fd()) != 0) {
            fail(/*is_timeout=*/false);
            return;
        }
        if (!upstream_io_->handshake_done()) {
            state_ = State::TlsHandshake;
            advance_handshake();
            return;
        }
        state_ = State::Sending;
        const auto& cluster = snap_->clusters[params_.cluster_idx];
        deadline_ns_ =
            worker_.reactor().cached_mono_ns() + cluster.cfg.header_timeout.count() * 1'000'000LL;
        send_request();
        return;
    }

    if (state_ == State::TlsHandshake) {
        if ((events & (EPOLLERR | EPOLLHUP)) != 0u) {
            fail(/*is_timeout=*/false);
            return;
        }
        advance_handshake();
        return;
    }

    if (want_read_for_write_ && (events & (EPOLLIN | EPOLLRDHUP | EPOLLHUP | EPOLLERR)) != 0u) {
        want_read_for_write_ = false;
        send_request();
        if (state_ == State::Done || upstream_tok_.pack() != orig_tok) return;
    }
    if (want_write_for_read_ && (events & EPOLLOUT) != 0u) {
        want_write_for_read_ = false;
        (void)read_response();
        if (state_ == State::Done || upstream_tok_.pack() != orig_tok) return;
    }

    if ((events & EPOLLOUT) != 0u && !want_write_for_read_ && !write_buf_.empty()) {
        send_request();
        if (state_ == State::Done || upstream_tok_.pack() != orig_tok) return;
    }

    if ((events & (EPOLLIN | EPOLLRDHUP | EPOLLHUP | EPOLLERR)) != 0u && !want_read_for_write_) {
        const bool has_err_or_hup = (events & (EPOLLERR | EPOLLHUP)) != 0u;
        if (has_err_or_hup) {
            upstream_no_recycle_ = true;
        }
        const auto ro = read_response();
        if (state_ == State::Done || upstream_tok_.pack() != orig_tok) return;
        if (has_err_or_hup) {
            if (ro.bytes > 0) {
                epollerr_zero_reads_ = 0;
            } else if (!ro.hit_would_block || ++epollerr_zero_reads_ > 2) {
                fail(/*is_timeout=*/false);
                return;
            }
        }
    }

    update_interest();
}

void BackgroundReval::schedule_deferred_read() noexcept {
    if (read_deferred_ || state_ == State::Done || !upstream_io_ || !upstream_tok_.valid() ||
        want_write_for_read_ || !upstream_io_->has_pending_read_bytes()) {
        return;
    }
    read_deferred_ = true;
    const uint64_t rid = reval_id_;
    Worker* wptr = &worker_;
    try {
        worker_.reactor().defer([wptr, rid]() { wptr->resume_bg_reval(rid); });
    } catch (...) {
        read_deferred_ = false;
    }
}

void BackgroundReval::on_deferred_read() noexcept {
    read_deferred_ = false;
    if (state_ == State::Done || !upstream_io_ || !upstream_tok_.valid() || want_write_for_read_) {
        return;
    }
    try {
        if (upstream_io_->has_pending_read_bytes()) {
            (void)read_response();
            if (state_ != State::Done) {
                update_interest();
            }
        }
    } catch (...) {
        close_self();
    }
}

void BackgroundReval::send_request() {
    if (!upstream_io_) return;
    while (!write_buf_.empty()) {
        const auto span = write_buf_.readable();
        struct iovec iov{};
        iov.iov_base = const_cast<std::byte*>(span.data());
        iov.iov_len = span.size();
        const auto io = upstream_io_->writev(std::span<const struct iovec>{&iov, 1});
        if (io.status == net::IoStatus::Ok) {
            want_read_for_write_ = false;
            write_buf_.consume(io.bytes);
            if (io.bytes < span.size()) break;
        } else if (io.status == net::IoStatus::WouldBlock ||
                   io.status == net::IoStatus::WantWrite) {
            want_read_for_write_ = false;
            break;
        } else if (io.status == net::IoStatus::WantRead) {
            want_read_for_write_ = true;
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

BackgroundReval::ReadOutcome BackgroundReval::read_response() {
    if (!upstream_io_) return {};
    constexpr size_t kMaxTickRead = 256 * 1024;
    size_t total_read = 0;
    bool hit_would_block = false;

    while (state_ != State::Done && upstream_io_ && total_read < kMaxTickRead) {
        bool upstream_eof = false;
        bool upstream_err = false;
        size_t iter_read = 0;

        while (read_buf_.remaining_capacity() > 0 && total_read < kMaxTickRead) {
            auto dst = read_buf_.prepare_write(
                std::min<size_t>({16 * 1024, read_buf_.remaining_capacity(),
                                  kMaxTickRead - total_read}));
            if (dst.empty()) break;
            const auto io = upstream_io_->read(dst);
            if (io.status == net::IoStatus::Ok) {
                want_write_for_read_ = false;
                resp_bytes_received_ = true;
                read_buf_.commit(io.bytes);
                iter_read += io.bytes;
                total_read += io.bytes;
                if (io.bytes < dst.size() && !upstream_io_->has_pending_read_bytes()) break;
            } else if (io.status == net::IoStatus::WouldBlock ||
                       io.status == net::IoStatus::WantRead) {
                want_write_for_read_ = false;
                hit_would_block = true;
                break;
            } else if (io.status == net::IoStatus::WantWrite) {
                want_write_for_read_ = true;
                hit_would_block = true;
                break;
            } else if (io.status == net::IoStatus::Eof) {
                want_write_for_read_ = false;
                upstream_eof = true;
                upstream_no_recycle_ = true;
                break;
            } else {
                want_write_for_read_ = false;
                upstream_err = true;
                upstream_no_recycle_ = true;
                break;
            }
        }

        while ((state_ == State::Sending || state_ == State::ReadingHeaders) &&
               !read_buf_.empty()) {
            const auto res = resp_parser_.consume_head(read_buf_.readable());
            read_buf_.consume(res.consumed);
            if (res.status == http::HttpParser::StepStatus::Error) {
                fail(/*is_timeout=*/false);
                return {.bytes = total_read, .hit_would_block = hit_would_block};
            }
            if (res.status == http::HttpParser::StepStatus::HeadComplete) {
                handle_headers();
                if (state_ == State::Done) {
                    return {.bytes = total_read, .hit_would_block = hit_would_block};
                }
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
                            params_.flight_key, flight_id_, flight_leader_gen_,
                            params_.flight_hash);
                    }
                    close_self();
                    return {.bytes = total_read, .hit_would_block = hit_would_block};
                }
                if (res.status == http::HttpParser::StepStatus::Error) {
                    fail(/*is_timeout=*/false);
                    return {.bytes = total_read, .hit_would_block = hit_would_block};
                }
                if (res.status == http::HttpParser::StepStatus::BodyComplete) {
                    handle_complete();
                    return {.bytes = total_read, .hit_would_block = hit_would_block};
                }
            }
            if (upstream_err || upstream_eof) {
                fail(/*is_timeout=*/false);
                return {.bytes = total_read, .hit_would_block = hit_would_block};
            }
        } else if (upstream_err || upstream_eof) {
            fail(/*is_timeout=*/false);
            return {.bytes = total_read, .hit_would_block = hit_would_block};
        }

        if (hit_would_block || iter_read == 0 || !upstream_io_ ||
            !upstream_io_->has_pending_read_bytes()) {
            break;
        }
    }

    return {.bytes = total_read, .hit_would_block = hit_would_block};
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
            *params_.stale_entry, req, req_base, resp, resp_base, start_mono_ns_, now_mono,
            now_wall, cfg.cache, params_.peer_is_trusted, params_.route_ttl);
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
        req, req_base, resp, resp_base, body_len_for_policy, /*complete=*/true, start_mono_ns_,
        now_mono, now_wall, cfg.cache, params_.peer_is_trusted, params_.route_ttl);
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
    deadline_ns_ =
        now_mono + snap_->clusters[params_.cluster_idx].cfg.body_timeout.count() * 1'000'000LL;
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
        // V200-CRIT-03 defense-in-depth: Never deliver a bodyless HEAD StoredResponse onto a GET
        // singleflight key (even if a caller ever mis-keyed flight_key).
        const bool head_on_get_flight =
            (req.method == http::Method::Head && params_.flight_key.starts_with("GET"));
        if (store_st == cache::StoreStatus::Stored && !head_on_get_flight) {
            (void)worker_.cache_mgr().coalesce().finish_cached(
                params_.flight_key, flight_id_, std::move(stored_resp), flight_leader_gen_,
                params_.flight_hash);
        } else if (store_st == cache::StoreStatus::EpochMismatch || head_on_get_flight) {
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
        if (is_timeout) {
            (void)worker_.cache_mgr().coalesce().finish_timeout(
                params_.flight_key, flight_id_, flight_leader_gen_, params_.flight_hash);
        } else {
            (void)worker_.cache_mgr().coalesce().finish_error(
                params_.flight_key, flight_id_, flight_leader_gen_, params_.flight_hash);
        }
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

    want_read_for_write_ = false;
    want_write_for_read_ = false;
    handshake_want_write_ = false;
    read_deferred_ = false;

    bool can_recycle = recycle_to_pool && upstream_io_ && upstream_io_->fd() >= 0 &&
                       upstream_io_->handshake_done() && snap_ != nullptr;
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
            worker_.pool().release_transport_by_id(
                backend_id_, backend_endpoint_key_, std::move(upstream_io_), tok,
                ucfg.pool_max_idle_per_worker, ucfg.pool_idle_timeout, pool_purge_epoch_);
            worker_.ensure_sweep_timer_armed();
            return;
        } catch (...) {
        }
    }
    worker_.reactor().remove_fd(upstream_tok_);
    if (upstream_io_) {
        upstream_io_->close();
        upstream_io_.reset();
    }
    write_buf_.clear();
}

void BackgroundReval::update_interest() {
    if (state_ == State::Done || !upstream_tok_.valid()) return;
    if (state_ == State::Connecting) {
        worker_.reactor().mod_fd(upstream_tok_, EPOLLOUT | EPOLLERR | EPOLLHUP);
        return;
    }
    if (state_ == State::TlsHandshake) {
        const uint32_t mask = handshake_want_write_
                                  ? (EPOLLOUT | EPOLLERR | EPOLLHUP)
                                  : (EPOLLIN | EPOLLRDHUP | EPOLLERR | EPOLLHUP);
        worker_.reactor().mod_fd(upstream_tok_, mask);
        return;
    }
    uint32_t mask = want_write_for_read_ ? EPOLLOUT : (EPOLLIN | EPOLLRDHUP);
    if (!write_buf_.empty()) {
        mask |= want_read_for_write_ ? EPOLLIN : EPOLLOUT;
    }
    worker_.reactor().mod_fd(upstream_tok_, mask);

    if (!want_write_for_read_ && upstream_io_ && upstream_io_->has_pending_read_bytes()) {
        schedule_deferred_read();
    }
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
