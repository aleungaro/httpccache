#include "proxy/client_conn.hpp"

#include "proxy/worker.hpp"

namespace httpccache::proxy {

// -----------------------------------------------------------------------------
// BackgroundReval — RFC 5861 stale-while-revalidate singleflight background refresh
// Unified onto ClientConn's upstream exchange, TLS handshake, pool, balancer,
// 1xx/304/storability/retry, and singleflight state machine.
// -----------------------------------------------------------------------------

BackgroundReval::BackgroundReval(Worker& worker,
                                 uint64_t reval_id,
                                 BackgroundRevalParams params,
                                 uint64_t flight_id,
                                 uint64_t flight_leader_gen)
    : worker_(worker),
      reval_id_(reval_id),
      params_(std::move(params)),
      flight_id_(flight_id),
      flight_leader_gen_(flight_leader_gen) {}

BackgroundReval::~BackgroundReval() {
    if (!conn_ && flight_id_ != 0 && !params_.flight_key.empty()) {
        try {
            worker_.cache_mgr().coalesce().leader_abort(
                params_.flight_key, flight_id_, flight_leader_gen_, params_.flight_hash);
        } catch (...) {
        }
        flight_id_ = 0;
    }
    conn_.reset();
}

void BackgroundReval::start() {
    try {
        std::string peer_ip = params_.peer_ip;
        conn_ = std::make_unique<ClientConn>(
            worker_, /*conn_id=*/0, static_cast<ClientSink*>(nullptr), std::move(peer_ip));
        const uint64_t fid = std::exchange(flight_id_, 0);
        const uint64_t fgen = flight_leader_gen_;
        conn_->start_background_reval(reval_id_, std::move(params_), fid, fgen);
    } catch (...) {
        if (!conn_ && flight_id_ != 0 && !params_.flight_key.empty()) {
            try {
                worker_.cache_mgr().coalesce().leader_abort(
                    params_.flight_key, flight_id_, flight_leader_gen_, params_.flight_hash);
            } catch (...) {
            }
            flight_id_ = 0;
        }
        conn_.reset();
        worker_.close_bg_reval(reval_id_);
    }
}

void BackgroundReval::on_timeout() noexcept {
    if (conn_) {
        conn_->on_timeout();
    }
}

void BackgroundReval::on_deferred_read() noexcept {
    if (conn_) {
        conn_->on_pipelined_resume();
    }
}

MonotonicNs BackgroundReval::deadline_ns() const noexcept {
    return conn_ ? conn_->deadline_ns() : 0;
}

} // namespace httpccache::proxy
