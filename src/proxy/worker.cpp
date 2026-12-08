#include "proxy/worker.hpp"

#include "net/socket.hpp"
#include "proxy/client_conn.hpp"
#include "util/logger.hpp"

#include <cerrno>
#include <pthread.h>
#include <sched.h>
#include <sys/epoll.h>

namespace httpccache::proxy {

Worker::Worker(uint16_t worker_id,
               cache::CacheManager& cache_mgr,
               WorkerStats& stats,
               std::shared_ptr<const RuntimeSnapshot> initial_snapshot)
    : worker_id_(worker_id),
      cache_mgr_(cache_mgr),
      stats_(stats),
      snapshot_(std::move(initial_snapshot)),
      l0_(cache_mgr_.create_l0_cache()),
      pool_(reactor_) {
    if (snapshot_) {
        balancer_.sync_backends(snapshot_->clusters, {}, snapshot_->generation);
        pool_.sync_backends(snapshot_->clusters);
    }
}

Worker::~Worker() {
    join();
}

VoidResult Worker::bind_listener(const config::EndpointAddr& listen_addr,
                                 bool reuseport,
                                 int backlog) {
    auto fd = net::create_listen_socket(listen_addr, reuseport, backlog);
    if (!fd) return std::unexpected(fd.error());
    listen_fd_ = std::move(*fd);
    return {};
}

uint16_t Worker::bound_port() const noexcept {
    return listen_fd_.valid() ? net::get_bound_port(listen_fd_.get()) : 0;
}

VoidResult Worker::start(int pin_cpu) {
    pin_cpu_ = pin_cpu;
    if (auto r = reactor_.init(); !r) return r;

    reactor_.set_wakeup_handler([this]() { drain_inbox(); });

    if (listen_fd_.valid()) {
        auto tok = reactor_.add_fd(listen_fd_.get(), EPOLLIN, [this](uint32_t) {
            on_accept_ready();
        });
        if (!tok) return std::unexpected(tok.error());
        listen_tok_ = *tok;
    }

    thread_ = std::jthread([this]() { run_thread(); });
    // SEC2-CRIT-04: Ensure any events posted prior to reactor_.run() are drained inside run().
    reactor_.notify_wakeup();
    return {};
}

void Worker::join() {
    if (thread_.joinable()) {
        thread_.join();
    }
}

void Worker::post(WorkerEvent ev) {
    {
        std::scoped_lock lk(inbox_mu_);
        inbox_.push_back(std::move(ev));
    }
    reactor_.notify_wakeup();
}

void Worker::post_batch(std::vector<WorkerEvent>& batch) {
    if (batch.empty()) return;
    {
        std::scoped_lock lk(inbox_mu_);
        inbox_.reserve(inbox_.size() + batch.size());
        for (auto& ev : batch) {
            inbox_.push_back(std::move(ev));
        }
    }
    batch.clear();
    reactor_.notify_wakeup();
}

void Worker::post_disk_read_batch(std::span<cache::L2ReadCompletion> items) {
    if (items.empty()) return;
    {
        std::scoped_lock lk(inbox_mu_);
        inbox_.reserve(inbox_.size() + items.size());
        for (auto& it : items) {
            inbox_.emplace_back(EvDiskReadDone{
                .conn_id = it.conn_id,
                .flight_id = it.flight_id,
                .result = std::move(it.result),
            });
        }
    }
    reactor_.notify_wakeup();
}

void Worker::post_coalesce_batch(std::span<cache::CoalesceNotification> items) {
    if (items.empty()) return;
    {
        std::scoped_lock lk(inbox_mu_);
        inbox_.reserve(inbox_.size() + items.size());
        for (auto& n : items) {
            inbox_.emplace_back(EvCoalesceDone{.notif = std::move(n)});
        }
    }
    reactor_.notify_wakeup();
}

void Worker::run_thread() {
    if (pin_cpu_ >= 0 && pin_cpu_ < CPU_SETSIZE) {
        cpu_set_t mask;
        CPU_ZERO(&mask);
        CPU_SET(static_cast<size_t>(pin_cpu_), &mask);
        (void)::pthread_setaffinity_np(::pthread_self(), sizeof(mask), &mask);
    }
    // SEC2-CRIT-04: Never drain EvStartDrain before reactor_.run(); Reactor drains wakeup_fn_()
    // at the top of its loop and preserves stop_requested_ if stop() was already called.
    reactor_.run();

    // Clean teardown on worker thread before exit.
    reactor_.cancel_timer(accept_backoff_timer_);
    reactor_.cancel_timer(drain_timer_);
    reactor_.cancel_timer(sweep_timer_);
    reactor_.remove_fd(listen_tok_);
    listen_fd_.reset();
    pool_.close_all();
    conns_.clear();
    retired_snaps_.clear();
    active_snap_refs_ = 0;
    txn_freelist_.clear();
    l0_->clear();
}

std::unique_ptr<UpstreamTxn> Worker::acquire_upstream_txn() {
    if (!txn_freelist_.empty()) {
        auto ptr = std::move(txn_freelist_.back());
        txn_freelist_.pop_back();
        return ptr;
    }
    return std::make_unique<UpstreamTxn>();
}

void Worker::release_upstream_txn(std::unique_ptr<UpstreamTxn> txn) noexcept {
    if (!txn) return;
    // PERF5-M3: Bound per-worker UpstreamTxn freelist to 16 (~100 KiB/worker vs ~400 KiB at 64).
    if (txn_freelist_.size() < 16) {
        txn_freelist_.push_back(std::move(txn));
        return;
    }
    // SEC4-CRIT-01 defense-in-depth: never destroy UpstreamTxn synchronously beneath a
    // resp_parser.consume_body() call stack; defer deletion to end of current reactor tick.
    reactor_.defer([dead = std::move(txn)]() {});
}

void Worker::drain_inbox() {
    inbox_drain_buf_.clear();
    {
        std::scoped_lock lk(inbox_mu_);
        inbox_drain_buf_.swap(inbox_);
    }
    for (auto& ev : inbox_drain_buf_) {
        handle_event(ev);
    }
    // Release any unmoved WorkerEvent payloads (e.g. EvDiskReadDone for a closed conn) immediately
    // while retaining the vector's backing capacity for the next drain.
    inbox_drain_buf_.clear();
}

void Worker::handle_event(WorkerEvent& ev) {
    std::visit(
        [this](auto& e) {
            using T = std::decay_t<decltype(e)>;
            if constexpr (std::is_same_v<T, EvReloadSnapshot>) {
                // GAP-LOW-19: Guard against duplicate/identical snapshot reload corrupting active_snap_refs_.
                if (e.snapshot.get() == snapshot_.get()) return;
                if (snapshot_ && active_snap_refs_ > 0) {
                    retired_snaps_.emplace_back(std::move(snapshot_), active_snap_refs_);
                    active_snap_refs_ = 0;
                }
                snapshot_ = std::move(e.snapshot);
                pool_.prune_except(snapshot_->active_endpoints);
                for (const auto& ep : snapshot_->changed_ip_endpoints) {
                    pool_.purge_endpoint(ep);
                }
                pool_.sync_backends(snapshot_->clusters);
                // SEC3-HIGH-04: Run sync_backends() BEFORE prune_except() so removed dense entries
                // are flushed to states_ first and then pruned cleanly.
                balancer_.sync_backends(
                    snapshot_->clusters, snapshot_->changed_ip_endpoints, snapshot_->generation);
                balancer_.prune_except(snapshot_->active_endpoints);
            } else if constexpr (std::is_same_v<T, EvStartDrain>) {
                if (draining_) return;
                draining_ = true;
                reactor_.cancel_timer(accept_backoff_timer_);
                reactor_.remove_fd(listen_tok_);
                listen_fd_.reset();
                pool_.close_all();

                std::vector<uint64_t> idle_ids;
                for (auto& [cid, conn] : conns_) {
                    conn->mark_force_close();
                    if (conn->is_idle()) {
                        idle_ids.push_back(cid);
                    }
                }
                for (uint64_t cid : idle_ids) {
                    conns_.erase(cid);
                }

                drain_timer_ = reactor_.schedule_timer(e.deadline_ns, [this]() {
                    // Drain deadline reached: force-abort stuck connections cleanly.
                    std::vector<uint64_t> remaining;
                    remaining.reserve(conns_.size());
                    for (const auto& [cid, _] : conns_) remaining.push_back(cid);
                    for (uint64_t cid : remaining) {
                        if (auto it = conns_.find(cid); it != conns_.end()) {
                            it->second->force_abort_now();
                        }
                    }
                    conns_.clear();
                    reactor_.stop();
                });

                check_drain_complete();
            } else if constexpr (std::is_same_v<T, EvPurgeBackendIdle>) {
                pool_.purge_endpoint(e.endpoint_key);
            } else if constexpr (std::is_same_v<T, EvCoalesceDone>) {
                if (auto it = conns_.find(e.notif.conn_id); it != conns_.end()) {
                    it->second->on_coalesce_done(std::move(e.notif));
                } else if (e.notif.outcome == cache::CoalesceOutcome::PromotedToLeader &&
                           !e.notif.flight_key.empty()) {
                    // SEC-04 + SEC2-CRIT-03: re-abort with exact leader_gen!
                    cache_mgr_.coalesce().leader_abort(
                        e.notif.flight_key, e.notif.flight_id, e.notif.leader_gen,
                        e.notif.flight_hash);
                }
            } else if constexpr (std::is_same_v<T, EvDiskReadDone>) {
                if (auto it = conns_.find(e.conn_id); it != conns_.end()) {
                    it->second->on_disk_read_done(e.flight_id, std::move(e.result));
                }
            }
        },
        ev);
}

void Worker::on_accept_ready() {
    if (draining_ || !listen_fd_.valid()) return;

    const uint32_t max_conns = snapshot_->cfg->limits.max_connections_per_worker;
    constexpr int kAcceptBatch = 64;

    for (int i = 0; i < kAcceptBatch; ++i) {
        std::string peer_ip;
        auto res = net::accept_nonblocking(listen_fd_.get(), peer_ip);
        if (!res) {
            if (res.error().sys_errno == EMFILE || res.error().sys_errno == ENFILE) {
                log_warn("worker", "worker={} fd_exhausted pausing accept 100ms", worker_id_);
                reactor_.mod_fd(listen_tok_, 0);
                reactor_.cancel_timer(accept_backoff_timer_);
                accept_backoff_timer_ = reactor_.schedule_after(
                    std::chrono::milliseconds(100), [this]() {
                        if (!draining_ && listen_tok_.valid()) {
                            reactor_.mod_fd(listen_tok_, EPOLLIN);
                        }
                    });
            }
            break;
        }
        if (!res->valid()) {
            break; // EAGAIN: no more pending connections
        }

        if (conns_.size() >= max_conns) {
            // Hard connection ceiling: reject cleanly without exceeding worker memory cap.
            WorkerStats::inc(stats_.client_errors);
            continue;
        }

        const uint64_t cid = next_conn_id_++;
        auto conn = std::make_unique<ClientConn>(*this, cid, std::move(*res), std::move(peer_ip));
        if (auto started = conn->start(); started) {
            conns_.emplace(cid, std::move(conn));
            if (!sweep_timer_.valid()) {
                schedule_timeout_sweep();
            }
        }
    }
}

void Worker::ensure_sweep_timer_armed() {
    if (!sweep_timer_.valid() && (!conns_.empty() || pool_.total_idle() > 0)) {
        schedule_timeout_sweep();
    }
}

void Worker::schedule_timeout_sweep() {
    // SEC3-MED-07: Keep sweep timer armed while either client conns OR idle upstream sockets exist!
    if (conns_.empty() && pool_.total_idle() == 0) {
        reactor_.cancel_timer(sweep_timer_);
        return;
    }
    // PERF3-L2: 250ms periodic sweep (all configured timeouts are >= 1s; cuts timer wakeups 2.5x).
    sweep_timer_ = reactor_.schedule_after(std::chrono::milliseconds(250), [this]() {
        run_timeout_sweep();
    });
}

void Worker::run_timeout_sweep() {
    const MonotonicNs now_ns = reactor_.cached_mono_ns();
    // PERF2-07: Expire idle upstream pool connections during periodic sweep (0 TimerHeap ops/req).
    pool_.sweep_expired(now_ns);
    // PERF5-H2: Incrementally reap invalidated L0 entries so stale clones don't linger in RSS.
    l0_->reap_stale_epochs(64);
    std::vector<uint64_t> expired;
    for (const auto& [cid, conn] : conns_) {
        const MonotonicNs dl = conn->deadline_ns();
        if (dl > 0 && now_ns >= dl) {
            expired.push_back(cid);
        }
    }
    for (uint64_t cid : expired) {
        if (auto it = conns_.find(cid); it != conns_.end()) {
            const MonotonicNs dl = it->second->deadline_ns();
            if (dl > 0 && now_ns >= dl) {
                it->second->on_timeout();
            }
        }
    }
    if (!conns_.empty() || pool_.total_idle() > 0) {
        schedule_timeout_sweep();
    } else {
        reactor_.cancel_timer(sweep_timer_);
    }
}

void Worker::resume_pipelined(uint64_t conn_id) {
    if (auto it = conns_.find(conn_id); it != conns_.end()) {
        it->second->on_pipelined_resume();
    }
}

void Worker::close_connection(uint64_t conn_id) {
    reactor_.defer([this, conn_id]() {
        conns_.erase(conn_id);
        if (conns_.empty() && pool_.total_idle() == 0) {
            reactor_.cancel_timer(sweep_timer_);
        }
        check_drain_complete();
    });
}

void Worker::on_connection_idle_change() {
    if (draining_) {
        check_drain_complete();
    }
}

void Worker::check_drain_complete() {
    if (draining_ && conns_.empty()) {
        reactor_.cancel_timer(drain_timer_);
        reactor_.stop();
    }
}

#ifdef HTTPCCACHE_FAULT_INJECTION
bool Worker::inject_client_fd_for_test(UniqueFd client_fd, std::string peer_ip) {
    if (!client_fd.valid() || draining_) return false;
    const uint64_t cid = next_conn_id_++;
    auto conn = std::make_unique<ClientConn>(*this, cid, std::move(client_fd), std::move(peer_ip));
    if (auto started = conn->start(); started) {
        conns_.emplace(cid, std::move(conn));
        if (!sweep_timer_.valid()) {
            schedule_timeout_sweep();
        }
        return true;
    }
    return false;
}
#endif

} // namespace httpccache::proxy
