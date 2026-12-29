#include "proxy/worker.hpp"

#include "net/socket.hpp"
#include "proxy/client_conn.hpp"
#include "util/clock.hpp"
#include "util/hash.hpp"
#include "util/logger.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <pthread.h>
#include <sched.h>
#include <sys/epoll.h>

namespace httpccache::proxy {

bool Worker::try_acquire_ip_slot(uint64_t conn_id, const shield::ClientNetKey& key) {
    if (!key.valid()) {
        return true;
    }
    const uint32_t max_per_ip = snapshot_->cfg->server.max_connections_per_ip;
    auto it = ip_conn_counts_.find(key);
    if (max_per_ip > 0 && it != ip_conn_counts_.end() && it->second >= max_per_ip) {
        WorkerStats::inc(stats_.per_ip_conn_rejects);
        return false;
    }
    if (it != ip_conn_counts_.end()) {
        ++it->second;
    } else {
        ip_conn_counts_.emplace(key, 1u);
    }
    try {
        conn_ip_keys_.emplace(conn_id, key);
    } catch (...) {
        if (auto cit = ip_conn_counts_.find(key); cit != ip_conn_counts_.end()) {
            if (--cit->second == 0) {
                ip_conn_counts_.erase(cit);
            }
        }
        throw;
    }
    return true;
}

void Worker::release_conn_ip(uint64_t conn_id) noexcept {
    auto it = conn_ip_keys_.find(conn_id);
    if (it == conn_ip_keys_.end()) {
        return;
    }
    if (auto cit = ip_conn_counts_.find(it->second); cit != ip_conn_counts_.end()) {
        if (--cit->second == 0) {
            ip_conn_counts_.erase(cit);
        }
    }
    conn_ip_keys_.erase(it);
}

Worker::Worker(uint16_t worker_id,
               cache::CacheManager& cache_mgr,
               WorkerStats& stats,
               std::shared_ptr<const RuntimeSnapshot> initial_snapshot)
    : worker_id_(worker_id),
      cache_mgr_(cache_mgr),
      stats_(stats),
      snapshot_(std::move(initial_snapshot)),
      l0_(cache_mgr_.create_l0_cache()),
      pool_(reactor_)
#ifdef HTTPCCACHE_ENABLE_H2
      ,
      h2_upstream_pool_(reactor_)
#endif
{
    // V166-HIGH-02 + V166-MED-01: Pre-reserve freelist and close reaper so noexcept teardown
    // paths never heap-allocate or std::terminate() under OOM.
    txn_freelist_.reserve(16);
    pending_close_ids_.reserve(64);
    pending_close_bg_revals_.reserve(kMaxBackgroundRevals);
    req_id_rng_state_ =
        static_cast<uint64_t>(SystemClock::instance().now_mono().time_since_epoch().count()) ^
        (static_cast<uint64_t>(worker_id) << 48) ^
        reinterpret_cast<uintptr_t>(this);
    if (snapshot_) {
        balancer_.sync_backends(snapshot_->clusters, {}, snapshot_->generation);
        pool_.sync_backends(snapshot_->clusters);
        if (snapshot_->cfg) {
            rate_limiter_.configure(snapshot_->cfg->shield);
        }
    }
}

Worker::~Worker() {
    join();
}

std::unique_ptr<net::Transport> Worker::create_upstream_transport(
    UniqueFd fd,
    const config::UpstreamConfig& ucfg,
    const upstream::BackendInfo& backend) const {
    if (!fd.valid()) {
        return nullptr;
    }
    if (upstream_transport_factory_) {
        return upstream_transport_factory_(std::move(fd), ucfg, backend);
    }
    return std::make_unique<net::PlainTcpTransport>(std::move(fd));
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

VoidResult Worker::init_reactor_inline() {
    if (auto r = reactor_.init(); !r) return r;

    reactor_.set_wakeup_handler([this]() { drain_inbox(); });
    reactor_.set_post_tick_handler([this]() noexcept {
        last_heartbeat_ms_.store(reactor_.cached_mono_ns() / 1'000'000LL,
                                 std::memory_order_relaxed);
        reap_pending_closes();
    });
    last_heartbeat_ms_.store(
        SystemClock::instance().now_mono().time_since_epoch().count() / 1'000'000LL,
        std::memory_order_relaxed);
    return {};
}

VoidResult Worker::start(int pin_cpu) {
    pin_cpu_ = pin_cpu;
    if (auto r = init_reactor_inline(); !r) return r;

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

void Worker::request_drain(MonotonicNs deadline_ns) noexcept {
    drain_deadline_ns_.store(deadline_ns, std::memory_order_relaxed);
    drain_requested_.store(true, std::memory_order_release);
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

ClientSession* Worker::find_session(uint64_t conn_id) noexcept {
    if (auto it = conns_.find(conn_id); it != conns_.end()) {
        return it->second.get();
    }
    if (auto it = virtual_conns_.find(conn_id); it != virtual_conns_.end()) {
        return it->second.get();
    }
    return nullptr;
}

bool Worker::adopt_client_session(uint64_t conn_id, std::unique_ptr<ClientSession> session) {
    if (!session || draining_) {
        return false;
    }
    // V166-MED-01: Pre-reserve close reaper BEFORE inserting into conns_ so
    // close_connection() is guaranteed non-allocating / noexcept.
    const size_t needed_cap = conns_.size() + virtual_conns_.size() + 1;
    if (pending_close_ids_.capacity() < needed_cap) {
        pending_close_ids_.reserve(std::max<size_t>(64, needed_cap * 2));
    }
    // v2.2.1 (#128 Low #2): Reserve/insert conn_ip_keys_ BEFORE committing ALPN handoff adoption so
    // an OOM allocation error cleanly rolls back instead of leaving an untracked H2 session.
    const std::optional<uint64_t> handoff_from_cid = active_alpn_handoff_from_cid_;
    const std::optional<shield::ClientNetKey> handoff_ip = active_alpn_handoff_ip_;
    bool inserted_handoff_ip = false;
    if (handoff_from_cid.has_value() && handoff_ip.has_value()) {
        conn_ip_keys_.emplace(conn_id, *handoff_ip);
        inserted_handoff_ip = true;
    }
    struct HandoffIpRollback {
        Worker& w;
        uint64_t cid;
        bool armed{false};
        ~HandoffIpRollback() noexcept {
            if (armed) {
                w.conn_ip_keys_.erase(cid);
            }
        }
    } handoff_ip_guard{*this, conn_id, inserted_handoff_ip};

    if (!handoff_from_cid.has_value()) {
        last_alpn_handoff_from_cid_ = 0;
    }
    last_wheeled_conn_id_ = 0;
    if (auto started = session->start(); !started) {
        return false;
    }
    // Synchronous ALPN handoff inside ClientConn::start(): the replacement session (e.g. H2)
    // was already adopted into conns_ and owns the IP slot; do not insert the closed ClientConn.
    if (!handoff_from_cid.has_value() && last_alpn_handoff_from_cid_ == conn_id) {
        last_alpn_handoff_from_cid_ = 0;
        return true;
    }
    const bool is_wheeled = (last_wheeled_conn_id_ == conn_id);
    conns_.emplace(conn_id, std::move(session));
    if (!is_wheeled) {
        try {
            unwheeled_conns_.insert(conn_id);
        } catch (...) {
            conns_.erase(conn_id);
            throw;
        }
    }
    if (handoff_from_cid.has_value()) {
        handoff_ip_guard.armed = false;
        if (inserted_handoff_ip) {
            conn_ip_keys_.erase(*handoff_from_cid);
        }
        active_alpn_handoff_from_cid_.reset();
        active_alpn_handoff_ip_.reset();
        active_alpn_handoff_ip_addr_.reset();
        last_alpn_handoff_from_cid_ = *handoff_from_cid;
    }
    sync_connection_gauges();
    if (!sweep_timer_.valid()) {
        try {
            schedule_timeout_sweep();
        } catch (...) {
            // V166-LOW-01: Roll back adopted session if sweep timer failed to arm.
            if (handoff_from_cid.has_value() && inserted_handoff_ip) {
                conn_ip_keys_.erase(conn_id);
                // Re-attach IP key to from_cid best-effort (actually release if unable).
                try {
                    conn_ip_keys_.emplace(*handoff_from_cid, *handoff_ip);
                } catch (...) {
                    if (auto cit = ip_conn_counts_.find(*handoff_ip);
                        cit != ip_conn_counts_.end()) {
                        if (--cit->second == 0) ip_conn_counts_.erase(cit);
                    }
                }
            } else {
                release_conn_ip(conn_id);
            }
            unwheeled_conns_.erase(conn_id);
            conns_.erase(conn_id);
            sync_connection_gauges();
            throw;
        }
    }
    return true;
}

bool Worker::try_acquire_h2_stream(bool allow_during_drain) noexcept {
    if (draining_ && !allow_during_drain) {
        return false;
    }
    if (!snapshot_ || !snapshot_->cfg) {
        return false;
    }
    if (active_h2_streams_ >= snapshot_->cfg->server.max_total_h2_streams) {
        WorkerStats::inc(stats_.h2_stream_cap_rejects);
        return false;
    }
    ++active_h2_streams_;
    WorkerStats::set_gauge(stats_.active_h2_streams, static_cast<int64_t>(active_h2_streams_));
    return true;
}

void Worker::release_h2_stream() noexcept {
    if (active_h2_streams_ > 0) {
        --active_h2_streams_;
    }
    WorkerStats::set_gauge(stats_.active_h2_streams, static_cast<int64_t>(active_h2_streams_));
}

bool Worker::can_adopt_virtual_session(bool allow_during_drain) const noexcept {
    if (draining_ && !allow_during_drain) {
        return false;
    }
    if (!snapshot_ || !snapshot_->cfg) {
        return false;
    }
    return active_h2_streams_ < snapshot_->cfg->server.max_total_h2_streams;
}

bool Worker::adopt_virtual_session(uint64_t conn_id,
                                   std::unique_ptr<ClientSession> session,
                                   bool allow_during_drain,
                                   bool slot_preacquired) {
    if (!session || (draining_ && !allow_during_drain)) {
        return false;
    }
    if (!slot_preacquired) {
        const uint32_t max_h2_streams = snapshot_->cfg->server.max_total_h2_streams;
        if (active_h2_streams_ >= max_h2_streams) {
            WorkerStats::inc(stats_.h2_stream_cap_rejects);
            return false;
        }
    }
    const size_t needed_cap = conns_.size() + virtual_conns_.size() + 1;
    if (pending_close_ids_.capacity() < needed_cap) {
        pending_close_ids_.reserve(std::max<size_t>(64, needed_cap * 2));
    }
    last_wheeled_conn_id_ = 0;
    if (auto started = session->start(); !started) {
        return false;
    }
    const bool is_wheeled = (last_wheeled_conn_id_ == conn_id);
    virtual_conns_.emplace(conn_id, std::move(session));
    if (!is_wheeled) {
        try {
            unwheeled_conns_.insert(conn_id);
        } catch (...) {
            virtual_conns_.erase(conn_id);
            throw;
        }
    }
    sync_connection_gauges();
    if (!sweep_timer_.valid()) {
        try {
            schedule_timeout_sweep();
        } catch (...) {
            unwheeled_conns_.erase(conn_id);
            virtual_conns_.erase(conn_id);
            sync_connection_gauges();
            throw;
        }
    }
    return true;
}

bool Worker::accept_client_transport(std::unique_ptr<net::Transport> transport,
                                     std::string peer_ip) {
    if (!transport || transport->fd() < 0 || draining_) {
        return false;
    }
    const uint32_t max_conns = snapshot_->cfg->limits.max_connections_per_worker;
    if (conns_.size() >= max_conns) {
        WorkerStats::inc(stats_.client_errors);
        return false;
    }
    const uint64_t cid = next_conn_id_++;
    const shield::ClientIpAddr ip_addr = shield::make_client_ip_addr(peer_ip);
    const shield::ClientNetKey net_key =
        ip_addr.mask_for_rate_limit(snapshot_->shield.ipv6_prefix_len());
    if (!try_acquire_ip_slot(cid, net_key)) {
        return false;
    }
    struct IpSlotGuard {
        Worker& w;
        uint64_t cid;
        bool armed{true};
        ~IpSlotGuard() noexcept {
            if (armed) w.release_conn_ip(cid);
        }
    } ip_guard{*this, cid};
    auto conn = std::make_unique<ClientConn>(
        *this, cid, std::move(transport), std::move(peer_ip), net_key, ip_addr);
    if (!adopt_client_session(cid, std::move(conn))) {
        return false;
    }
    ip_guard.armed = false;
    return true;
}

bool Worker::handoff_alpn_transport(std::string_view alpn_protocol,
                                    std::unique_ptr<net::Transport> transport,
                                    std::string peer_ip,
                                    uint64_t from_conn_id,
                                    shield::ClientNetKey net_key,
                                    shield::ClientIpAddr ip_addr) {
    if (!alpn_handoff_ || !transport || draining_) {
        return false;
    }
    struct HandoffGuard {
        Worker& w;
        ~HandoffGuard() noexcept {
            w.active_alpn_handoff_from_cid_.reset();
            w.active_alpn_handoff_ip_.reset();
            w.active_alpn_handoff_ip_addr_.reset();
        }
    } guard{*this};
    if (from_conn_id != 0) {
        active_alpn_handoff_from_cid_ = from_conn_id;
        if (auto it = conn_ip_keys_.find(from_conn_id); it != conn_ip_keys_.end()) {
            active_alpn_handoff_ip_ = it->second;
        } else if (net_key.valid()) {
            active_alpn_handoff_ip_ = net_key;
        }
    } else if (net_key.valid()) {
        active_alpn_handoff_ip_ = net_key;
    }
    if (ip_addr.valid()) {
        active_alpn_handoff_ip_addr_ = ip_addr;
    } else {
        const shield::ClientIpAddr parsed = shield::make_client_ip_addr(peer_ip);
        if (parsed.valid()) {
            active_alpn_handoff_ip_addr_ = parsed;
        }
    }
    return alpn_handoff_(*this, alpn_protocol, std::move(transport), std::move(peer_ip));
}

void Worker::run_thread() {
    if (pin_cpu_ >= 0 && pin_cpu_ < CPU_SETSIZE) {
        cpu_set_t mask;
        CPU_ZERO(&mask);
        CPU_SET(static_cast<size_t>(pin_cpu_), &mask);
        (void)::pthread_setaffinity_np(::pthread_self(), sizeof(mask), &mask);
    }
    // SEC2-CRIT-04 + V166-HIGH-03: Never drain EvStartDrain before reactor_.run(); keep worker
    // alive across transient OOM exceptions instead of escaping std::jthread into std::terminate().
    while (true) {
        try {
            reactor_.run();
            break;
        } catch (const std::exception& ex) {
            try {
                log_error("worker", "worker={} unhandled_exception={}", worker_id_, ex.what());
            } catch (...) {
            }
        } catch (...) {
            try {
                log_error("worker", "worker={} unhandled_exception=unknown", worker_id_);
            } catch (...) {
            }
        }
        reap_pending_closes();
        if (drain_requested_.load(std::memory_order_acquire) && !draining_) {
            start_drain(drain_deadline_ns_.load(std::memory_order_relaxed));
        }
        if (draining_ && conns_.empty() && virtual_conns_.empty()) {
            break;
        }
    }

    // Clean teardown on worker thread before exit.
    reactor_.cancel_timer(accept_backoff_timer_);
    reactor_.cancel_timer(drain_timer_);
    reactor_.cancel_timer(sweep_timer_);
    reactor_.remove_fd(listen_tok_);
    listen_fd_.reset();
    bg_revals_.clear();
    pending_close_bg_revals_.clear();
    pool_.close_all();
#ifdef HTTPCCACHE_ENABLE_H2
    h2_upstream_pool_.sweep_idle(reactor_.cached_mono_ns(), 0);
#endif
    // Clear physical sessions (including Http2ClientSession) BEFORE virtual_conns_ so
    // Http2ClientSession::~Http2ClientSession() abort_virtual_client() sees valid pointers.
    conns_.clear();
    virtual_conns_.clear();
#ifdef HTTPCCACHE_ENABLE_H2
    h2_upstream_pool_.close_all();
#endif
    unwheeled_conns_.clear();
    conn_ip_keys_.clear();
    ip_conn_counts_.clear();
    pending_close_ids_.clear();
    sync_connection_gauges();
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
    // PERF5-M3 + V166-HIGH-02: Bound per-worker UpstreamTxn freelist to 16 (pre-reserved in ctor
    // so push_back never allocates).
    if (txn_freelist_.size() < 16) {
        txn_freelist_.push_back(std::move(txn));
        return;
    }
    // SEC4-CRIT-01 + V167-CRIT-01: Swap with an already-idle freelist slot FIRST (0 allocs) so
    // the just-released txn stays alive across any active resp_parser.consume_body() frame and
    // txn_freelist_.back() is NEVER null even if reactor_.defer() throws std::bad_alloc.
    std::swap(txn_freelist_.back(), txn);
    try {
        reactor_.defer([dead = std::move(txn)]() {});
    } catch (...) {
        // `dead` is an already-idle entry (not on any active call stack); safe to drop on OOM.
    }
}

void Worker::drain_inbox() {
    if (drain_requested_.load(std::memory_order_acquire) && !draining_) {
        start_drain(drain_deadline_ns_.load(std::memory_order_relaxed));
    }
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

void Worker::start_drain(MonotonicNs deadline_ns) noexcept {
    if (draining_) return;
    draining_ = true;
    reactor_.cancel_timer(accept_backoff_timer_);
    reactor_.remove_fd(listen_tok_);
    listen_fd_.reset();
    bg_revals_.clear();
    pending_close_bg_revals_.clear();
    pool_.close_all();
#ifdef HTTPCCACHE_ENABLE_H2
    h2_upstream_pool_.sweep_idle(reactor_.cached_mono_ns(), 0);
#endif

    // V166-LOW-01: Erase idle connections in-place (0 heap allocations during drain).
    // Note: Http2ClientSession enters Phase 1 GOAWAY grace in mark_force_close() and returns
    // is_idle() == false during grace so in-flight HEADERS arrive cleanly before Phase 2.
    for (auto it = conns_.begin(); it != conns_.end();) {
        it->second->mark_force_close();
        if (it->second->is_idle()) {
            unwheeled_conns_.erase(it->first);
            release_conn_ip(it->first);
            it = conns_.erase(it);
        } else {
            ++it;
        }
    }
    for (auto& [vcid, vconn] : virtual_conns_) {
        (void)vcid;
        vconn->mark_force_close();
    }
    sync_connection_gauges();

    if (conns_.empty() && virtual_conns_.empty()) {
        check_drain_complete();
        return;
    }
    ensure_sweep_timer_armed();

    try {
        drain_timer_ = reactor_.schedule_timer(deadline_ns, [this]() {
            // Drain deadline reached: force-abort stuck connections cleanly (0 allocs).
            bg_revals_.clear();
            pending_close_bg_revals_.clear();
            for (auto& [cid, conn] : conns_) {
                (void)cid;
                conn->force_abort_now();
            }
            for (auto& [vcid, vconn] : virtual_conns_) {
                (void)vcid;
                vconn->force_abort_now();
            }
            conns_.clear();
            virtual_conns_.clear();
#ifdef HTTPCCACHE_ENABLE_H2
            h2_upstream_pool_.close_all();
#endif
            unwheeled_conns_.clear();
            conn_ip_keys_.clear();
            ip_conn_counts_.clear();
            sync_connection_gauges();
            reactor_.stop();
        });
    } catch (...) {
        // OOM scheduling drain timer: abort remaining conns cleanly and stop.
        bg_revals_.clear();
        pending_close_bg_revals_.clear();
        for (auto& [cid, conn] : conns_) {
            (void)cid;
            conn->force_abort_now();
        }
        for (auto& [vcid, vconn] : virtual_conns_) {
            (void)vcid;
            vconn->force_abort_now();
        }
        conns_.clear();
        virtual_conns_.clear();
#ifdef HTTPCCACHE_ENABLE_H2
        h2_upstream_pool_.close_all();
#endif
        unwheeled_conns_.clear();
        conn_ip_keys_.clear();
        ip_conn_counts_.clear();
        sync_connection_gauges();
        reactor_.stop();
    }
}

void Worker::handle_event(WorkerEvent& ev) noexcept {
    try {
        std::visit(
            [this](auto& e) {
                using T = std::decay_t<decltype(e)>;
                if constexpr (std::is_same_v<T, EvReloadSnapshot>) {
                    // GAP-LOW-19: Guard against duplicate/identical snapshot reload corrupting active_snap_refs_.
                    if (e.snapshot.get() == snapshot_.get()) return;
                    const auto prev_snap = snapshot_;
                    if (snapshot_ && active_snap_refs_ > 0) {
                        retired_snaps_.emplace_back(std::move(snapshot_), active_snap_refs_);
                        active_snap_refs_ = 0;
                    }
                    snapshot_ = std::move(e.snapshot);
                    pool_.prune_except(snapshot_->active_endpoints);
                    for (const auto& ep : snapshot_->changed_ip_endpoints) {
                        pool_.purge_endpoint(ep);
                    }
#ifdef HTTPCCACHE_ENABLE_H2
                    for (const auto& ep : snapshot_->changed_ip_endpoints) {
                        h2_upstream_pool_.purge_profile(ep);
                    }
                    if (prev_snap) {
                        for (const auto& old_ep : prev_snap->active_endpoints) {
                            if (snapshot_->active_endpoints.find(old_ep) ==
                                snapshot_->active_endpoints.end()) {
                                h2_upstream_pool_.purge_profile(old_ep);
                            }
                        }
                    }
#else
                    (void)prev_snap;
#endif
                    // V1610-LOW-03: Isolate optional pool dense-ID sync so OOM cannot skip
                    // balancer_.sync_backends() / prune_except() for DNS-changed endpoints.
                    try {
                        pool_.sync_backends(snapshot_->clusters);
                    } catch (const std::exception& ex) {
                        try {
                            log_error("worker", "worker={} pool_sync_exception={}", worker_id_,
                                      ex.what());
                        } catch (...) {
                        }
                    } catch (...) {
                    }
                    // SEC3-HIGH-04: Run sync_backends() BEFORE prune_except() so removed dense entries
                    // are flushed to states_ first and then pruned cleanly.
                    balancer_.sync_backends(
                        snapshot_->clusters, snapshot_->changed_ip_endpoints, snapshot_->generation);
                    balancer_.prune_except(snapshot_->active_endpoints);
                    if (snapshot_->cfg) {
                        rate_limiter_.configure(snapshot_->cfg->shield);
                    }
                    sync_idle_pool_gauge();
                } else if constexpr (std::is_same_v<T, EvStartDrain>) {
                    start_drain(e.deadline_ns);
                } else if constexpr (std::is_same_v<T, EvPurgeBackendIdle>) {
                    pool_.purge_endpoint(e.endpoint_key);
#ifdef HTTPCCACHE_ENABLE_H2
                    h2_upstream_pool_.purge_profile(e.endpoint_key);
#endif
                    sync_idle_pool_gauge();
                } else if constexpr (std::is_same_v<T, EvCoalesceDone>) {
                    if (ClientSession* sess = find_session(e.notif.conn_id)) {
                        sess->on_coalesce_done(std::move(e.notif));
                    } else if (e.notif.outcome == cache::CoalesceOutcome::PromotedToLeader &&
                               !e.notif.flight_key.empty()) {
                        // SEC-04 + SEC2-CRIT-03: re-abort with exact leader_gen!
                        cache_mgr_.coalesce().leader_abort(
                            e.notif.flight_key, e.notif.flight_id, e.notif.leader_gen,
                            e.notif.flight_hash);
                    }
                } else if constexpr (std::is_same_v<T, EvDiskReadDone>) {
                    if (ClientSession* sess = find_session(e.conn_id)) {
                        sess->on_disk_read_done(e.flight_id, std::move(e.result));
                    }
                }
            },
            ev);
    } catch (const std::exception& ex) {
        // V167-MED-01: Guard log_error so secondary OOM cannot abort remaining inbox_drain_buf_.
        try {
            log_error("worker", "worker={} event_exception={}", worker_id_, ex.what());
        } catch (...) {
        }
    } catch (...) {
        try {
            log_error("worker", "worker={} event_exception=unknown", worker_id_);
        } catch (...) {
        }
    }
}

void Worker::on_accept_ready() {
    if (draining_ || !listen_fd_.valid()) return;

    const uint32_t max_conns = snapshot_->cfg->limits.max_connections_per_worker;
    constexpr int kAcceptBatch = 64;

    for (int i = 0; i < kAcceptBatch; ++i) {
        try {
            std::string peer_ip;
            auto res = net::accept_nonblocking(listen_fd_.get(), peer_ip);
            if (!res) {
                if (res.error().sys_errno == EMFILE || res.error().sys_errno == ENFILE) {
                    try {
                        log_warn("worker", "worker={} fd_exhausted pausing accept 100ms", worker_id_);
                    } catch (...) {
                    }
                    // V167-MED-02: Schedule backoff timer BEFORE muting listen_tok_ so OOM cannot
                    // leave the listener permanently muted with no timer armed.
                    reactor_.cancel_timer(accept_backoff_timer_);
                    accept_backoff_timer_ = reactor_.schedule_after(
                        std::chrono::milliseconds(100), [this]() {
                            if (!draining_ && listen_tok_.valid()) {
                                reactor_.mod_fd(listen_tok_, EPOLLIN);
                            }
                        });
                    reactor_.mod_fd(listen_tok_, 0);
                }
                break;
            }
            if (!res->valid()) {
                break; // EAGAIN: no more pending connections
            }

            const shield::ClientIpAddr ip_addr = shield::make_client_ip_addr(peer_ip);
            const shield::ClientNetKey net_key =
                ip_addr.mask_for_rate_limit(snapshot_->shield.ipv6_prefix_len());

            if (snapshot_->shield.has_ip_acl()) [[unlikely]] {
                const auto verdict = snapshot_->shield.check_accept(ip_addr);
                if (verdict.is_blocked()) {
                    WorkerStats::inc(stats_.shield_ip_denied);
                    try {
                        log_info("shield", "action=deny stage=accept peer={} rule={}",
                                 peer_ip, verdict.rule_name);
                    } catch (...) {
                    }
                    continue;
                }
                if (verdict.is_shadow()) {
                    WorkerStats::inc(stats_.shield_shadow_matches);
                    try {
                        log_info("shield", "action=shadow stage=accept peer={} rule={}",
                                 peer_ip, verdict.rule_name);
                    } catch (...) {
                    }
                }
            }

            if (snapshot_->shield.has_tls_rate_limit() && snapshot_->cfg->server.tls.enabled &&
                !snapshot_->shield.is_allowlisted(ip_addr)) [[unlikely]] {
                const auto verdict =
                    rate_limiter_.consume_tls_handshake(net_key, reactor_.cached_mono_ns());
                if (verdict.is_blocked()) {
                    WorkerStats::inc(stats_.shield_tls_rate_limited);
                    try {
                        log_info("shield",
                                 "action=rate_limit stage=tls_accept peer={} rule={} retry_after={}",
                                 peer_ip, verdict.rule_name, verdict.retry_after_s);
                    } catch (...) {
                    }
                    continue;
                }
                if (verdict.is_shadow()) {
                    WorkerStats::inc(stats_.shield_shadow_matches);
                    try {
                        log_info("shield", "action=shadow stage=tls_accept peer={} rule={}",
                                 peer_ip, verdict.rule_name);
                    } catch (...) {
                    }
                }
            }

            if (conns_.size() >= max_conns) {
                // Hard connection ceiling: reject cleanly without exceeding worker memory cap.
                WorkerStats::inc(stats_.client_errors);
                continue;
            }

            const uint64_t cid = next_conn_id_++;
            if (!try_acquire_ip_slot(cid, net_key)) {
                continue;
            }
            struct IpSlotGuard {
                Worker& w;
                uint64_t cid;
                bool armed{true};
                ~IpSlotGuard() noexcept {
                    if (armed) w.release_conn_ip(cid);
                }
            } ip_guard{*this, cid};

            std::unique_ptr<ClientSession> conn;
            if (client_transport_factory_) {
                auto transport = client_transport_factory_(std::move(*res), *snapshot_);
                if (!transport) {
                    WorkerStats::inc(stats_.tls_handshake_errors);
                    WorkerStats::inc(stats_.client_errors);
                    continue;
                }
                conn = std::make_unique<ClientConn>(
                    *this, cid, std::move(transport), std::move(peer_ip), net_key, ip_addr);
            } else {
                // Zero-allocation PlainTcpTransport hot path!
                conn = std::make_unique<ClientConn>(
                    *this, cid, std::move(*res), std::move(peer_ip), net_key, ip_addr);
            }
            if (adopt_client_session(cid, std::move(conn))) {
                ip_guard.armed = false;
            }
        } catch (const std::exception& ex) {
            try {
                log_error("worker", "worker={} accept_exception={}", worker_id_, ex.what());
            } catch (...) {
            }
            break;
        } catch (...) {
            try {
                log_error("worker", "worker={} accept_exception=unknown", worker_id_);
            } catch (...) {
            }
            break;
        }
    }
}

bool Worker::has_active_h2_upstream_conns() const noexcept {
#ifdef HTTPCCACHE_ENABLE_H2
    return h2_upstream_pool_.active_connection_count() > 0 ||
           h2_upstream_pool_.draining_connection_count() > 0;
#else
    return false;
#endif
}

void Worker::ensure_sweep_timer_armed() {
    sync_idle_pool_gauge();
    if (!sweep_timer_.valid() &&
        (!conns_.empty() || !virtual_conns_.empty() || !bg_revals_.empty() ||
         pool_.total_idle() > 0 || has_active_h2_upstream_conns())) {
        try {
            schedule_timeout_sweep();
        } catch (const std::exception& ex) {
            try {
                log_error("worker", "worker={} sweep_arm_exception={}", worker_id_, ex.what());
            } catch (...) {
            }
        } catch (...) {
        }
    }
}

void Worker::schedule_timeout_sweep() {
    // SEC3-MED-07: Keep sweep timer armed while client conns, virtual streams, background revals, OR idle sockets exist!
    if (conns_.empty() && virtual_conns_.empty() && bg_revals_.empty() &&
        pool_.total_idle() == 0 && !has_active_h2_upstream_conns()) {
        reactor_.cancel_timer(sweep_timer_);
        return;
    }
    // PERF3-L2: 250ms periodic sweep (all configured timeouts are >= 1s; cuts timer wakeups 2.5x).
    sweep_timer_ = reactor_.schedule_after(std::chrono::milliseconds(250), [this]() {
        run_timeout_sweep();
    });
}

void Worker::wheel_push_back(uint8_t bucket, TimerWheelNode& node) noexcept {
    auto& list = wheel_buckets_[bucket];
    node.prev = list.tail;
    node.next = nullptr;
    node.bucket_idx = bucket;
    if (list.tail) {
        list.tail->next = &node;
    } else {
        list.head = &node;
    }
    list.tail = &node;
    ++wheel_count_;
}

void Worker::wheel_unlink(TimerWheelNode& node) noexcept {
    if (node.bucket_idx == TimerWheelNode::kUnlinked) {
        return;
    }
    auto& list = wheel_buckets_[node.bucket_idx];
    if (node.prev) {
        node.prev->next = node.next;
    } else {
        list.head = node.next;
    }
    if (node.next) {
        node.next->prev = node.prev;
    } else {
        list.tail = node.prev;
    }
    node.prev = nullptr;
    node.next = nullptr;
    node.bucket_idx = TimerWheelNode::kUnlinked;
    if (wheel_count_ > 0) {
        --wheel_count_;
    }
}

uint8_t Worker::wheel_bucket_for_tick(int64_t target_tick) const noexcept {
    if (target_tick < wheel_tick_) {
        target_tick = wheel_tick_;
    }
    const int64_t l0_diff = target_tick - wheel_tick_;
    if (l0_diff < static_cast<int64_t>(kWheelL0Slots)) {
        return static_cast<uint8_t>(target_tick & 63);
    }
    const int64_t l1_diff = (target_tick >> 6) - (wheel_tick_ >> 6);
    if (l1_diff < static_cast<int64_t>(kWheelL1Slots)) {
        return static_cast<uint8_t>(kWheelL0Slots + ((target_tick >> 6) & 63));
    }
    return kWheelOverflowSlot;
}

void Worker::wheel_arm_or_update(TimerWheelNode& node,
                                 uint64_t conn_id,
                                 MonotonicNs deadline_ns) noexcept {
    last_wheeled_conn_id_ = conn_id;
    if (deadline_ns <= 0) {
        wheel_unlink(node);
        return;
    }
    if (wheel_count_ == 0 && !in_wheel_sweep_) {
        const MonotonicNs now_ns = reactor_.cached_mono_ns();
        wheel_tick_ = (now_ns > 0) ? (now_ns / kWheelTickNs) : 0;
    }
    int64_t target_tick = ((deadline_ns - 1) / kWheelTickNs) + 1;
    if (in_wheel_sweep_ && target_tick <= wheel_tick_) {
        target_tick = wheel_tick_ + 1;
    }
    const uint8_t target_bucket = wheel_bucket_for_tick(target_tick);
    node.conn_id = conn_id;
    node.deadline_ns = deadline_ns;
    if (node.bucket_idx == target_bucket) {
        return; // O(1) hot-path in-place update: zero list mutations
    }
    if (node.bucket_idx != TimerWheelNode::kUnlinked) {
        wheel_unlink(node);
    }
    wheel_push_back(target_bucket, node);
}

void Worker::wheel_cascade_bucket(uint8_t src_bucket) noexcept {
    while (TimerWheelNode* n = wheel_buckets_[src_bucket].head) {
        wheel_unlink(*n);
        wheel_push_back(kWheelFiringSlot, *n);
    }
    while (TimerWheelNode* n = wheel_buckets_[kWheelFiringSlot].head) {
        wheel_unlink(*n);
        if (n->deadline_ns <= 0) {
            continue;
        }
        const int64_t target_tick = ((n->deadline_ns - 1) / kWheelTickNs) + 1;
        const uint8_t dst = wheel_bucket_for_tick(target_tick);
        wheel_push_back(dst, *n);
    }
}

void Worker::process_wheel_firing_slot(MonotonicNs now_ns, int64_t now_tick) {
    size_t fired = 0;
    while (TimerWheelNode* n = wheel_buckets_[kWheelFiringSlot].head) {
        const uint64_t cid = n->conn_id;
        const MonotonicNs dl = n->deadline_ns;
        wheel_unlink(*n);
        if (dl <= 0) {
            continue;
        }
        if (now_ns >= dl) {
            if (ClientSession* sess = find_session(cid)) {
                const MonotonicNs live_dl = sess->deadline_ns();
                if (live_dl > 0 && now_ns >= live_dl) {
                    sess->on_timeout();
                    if (++fired >= 64) {
                        fired = 0;
                        reap_pending_closes();
                    }
                }
            }
        } else {
            const int64_t next_tick = std::max<int64_t>(
                now_tick + 1, ((dl - 1) / kWheelTickNs) + 1);
            const uint8_t dst = wheel_bucket_for_tick(next_tick);
            wheel_push_back(dst, *n);
        }
    }
}

void Worker::run_timeout_sweep() {
    // V167-HIGH-04: Clear fired handle immediately so an OOM failure while re-arming never leaves
    // sweep_timer_.valid() == true (which would permanently disable all worker timeouts).
    sweep_timer_ = net::TimerHandle{};
    const MonotonicNs now_ns = reactor_.cached_mono_ns();
    // PERF2-07: Expire idle upstream pool connections during periodic sweep (0 TimerHeap ops/req).
    pool_.sweep_expired(now_ns);
#ifdef HTTPCCACHE_ENABLE_H2
    if (has_active_h2_upstream_conns()) {
        int64_t idle_ns = 60'000'000'000LL;
        if (snapshot_) {
            bool found = false;
            for (const auto& cl : snapshot_->clusters) {
                if (cl.cfg.http2 && cl.cfg.tls) {
                    const int64_t cl_ns = cl.cfg.pool_idle_timeout.count() * 1'000'000LL;
                    if (!found || cl_ns < idle_ns) {
                        idle_ns = cl_ns;
                        found = true;
                    }
                }
            }
        }
        h2_upstream_pool_.sweep_idle(now_ns, idle_ns);
    }
#endif
    // PERF5-H2: Incrementally reap invalidated L0 entries so stale clones don't linger in RSS.
    l0_->reap_stale_epochs(64);
    // Sweep background SWR revalidations.
    if (!bg_revals_.empty()) {
        std::array<uint64_t, kMaxBackgroundRevals> expired_bg{};
        size_t bg_count = 0;
        for (const auto& [rid, rev] : bg_revals_) {
            const MonotonicNs dl = rev->deadline_ns();
            if (dl > 0 && now_ns >= dl) {
                expired_bg[bg_count++] = rid;
                if (bg_count == expired_bg.size()) break;
            }
        }
        for (size_t i = 0; i < bg_count; ++i) {
            if (auto it = bg_revals_.find(expired_bg[i]); it != bg_revals_.end()) {
                const MonotonicNs dl = it->second->deadline_ns();
                if (dl > 0 && now_ns >= dl) {
                    it->second->on_timeout();
                }
            }
        }
    }

    // v2.3.0 + v3.0.1 (#204 #5): O(1)-per-tick / O(expired) 2-level hierarchical timing wheel sweep
    // with re-entrancy guard so on_timeout() re-arms never reset wheel_tick_ or wrap 16s in L0.
    {
        struct WheelSweepGuard {
            bool& flag;
            explicit WheelSweepGuard(bool& f) noexcept : flag(f) { flag = true; }
            ~WheelSweepGuard() noexcept { flag = false; }
        } wheel_sweep_guard(in_wheel_sweep_);

        const int64_t now_tick = (now_ns > 0) ? (now_ns / kWheelTickNs) : 0;
        if (wheel_count_ == 0) {
            wheel_tick_ = now_tick + 1;
        } else {
            if (wheel_tick_ == 0) {
                wheel_tick_ = now_tick;
            }
            if (now_tick - wheel_tick_ > static_cast<int64_t>(kWheelL0Slots * kWheelL1Slots)) {
                for (uint8_t b = 0; b <= kWheelOverflowSlot; ++b) {
                    while (TimerWheelNode* n = wheel_buckets_[b].head) {
                        wheel_unlink(*n);
                        wheel_push_back(kWheelFiringSlot, *n);
                    }
                }
                wheel_tick_ = now_tick + 1;
                process_wheel_firing_slot(now_ns, now_tick);
            } else {
                while (wheel_tick_ <= now_tick) {
                    if ((wheel_tick_ & 63) == 0) {
                        const uint8_t l1_bucket =
                            static_cast<uint8_t>(kWheelL0Slots + ((wheel_tick_ >> 6) & 63));
                        if (wheel_buckets_[l1_bucket].head != nullptr) {
                            wheel_cascade_bucket(l1_bucket);
                        }
                        if (wheel_buckets_[kWheelOverflowSlot].head != nullptr) {
                            wheel_cascade_bucket(kWheelOverflowSlot);
                        }
                    }
                    const uint8_t l0_bucket = static_cast<uint8_t>(wheel_tick_ & 63);
                    if (wheel_buckets_[l0_bucket].head != nullptr) {
                        while (TimerWheelNode* n = wheel_buckets_[l0_bucket].head) {
                            wheel_unlink(*n);
                            wheel_push_back(kWheelFiringSlot, *n);
                        }
                        process_wheel_firing_slot(now_ns, now_tick);
                    }
                    ++wheel_tick_;
                }
            }
        }
    }

    // Fallback sweep only for non-wheeled sessions (e.g. physical Http2ClientSession).
    if (!unwheeled_conns_.empty()) {
        std::array<uint64_t, 64> expired{};
        for (size_t batch_idx = 0; batch_idx < 1024; ++batch_idx) {
            size_t count = 0;
            for (uint64_t cid : unwheeled_conns_) {
                if (ClientSession* sess = find_session(cid)) {
                    const MonotonicNs dl = sess->deadline_ns();
                    if (dl > 0 && now_ns >= dl) {
                        expired[count++] = cid;
                        if (count == expired.size()) break;
                    }
                }
            }
            if (count == 0) break;
            for (size_t i = 0; i < count; ++i) {
                if (ClientSession* sess = find_session(expired[i])) {
                    const MonotonicNs dl = sess->deadline_ns();
                    if (dl > 0 && now_ns >= dl) {
                        sess->on_timeout();
                    }
                }
            }
            reap_pending_closes();
            if (count < expired.size()) break;
        }
    }

    reap_pending_closes();
    sync_connection_gauges();
    if (!conns_.empty() || !virtual_conns_.empty() || !bg_revals_.empty() ||
        pool_.total_idle() > 0 || has_active_h2_upstream_conns()) {
        try {
            schedule_timeout_sweep();
        } catch (const std::exception& ex) {
            try {
                log_error("worker", "worker={} sweep_rearm_exception={}", worker_id_, ex.what());
            } catch (...) {
            }
        } catch (...) {
        }
    }
}

void Worker::start_background_reval(BackgroundRevalParams params) noexcept {
    if (draining_ || bg_revals_.size() >= kMaxBackgroundRevals) {
        return;
    }
    try {
        if (pending_close_bg_revals_.capacity() < kMaxBackgroundRevals) {
            pending_close_bg_revals_.reserve(kMaxBackgroundRevals);
        }
        const auto join = cache_mgr_.coalesce().join_or_lead(
            params.flight_key, worker_id_, /*conn_id=*/0, params.flight_hash);
        if (join.role == cache::JoinResult::Role::Waiter) {
            cache_mgr_.coalesce().cancel_waiter(
                params.flight_key, join.flight_id, join.waiter_id, params.flight_hash);
            return;
        }
        if (join.role != cache::JoinResult::Role::Leader) {
            return;
        }
        std::unique_ptr<BackgroundReval> rev;
        const uint64_t rid = next_bg_reval_id_++;
        try {
            rev = std::make_unique<BackgroundReval>(
                *this, rid, std::move(params), join.flight_id, join.leader_gen);
        } catch (...) {
            cache_mgr_.coalesce().leader_abort(
                params.flight_key, join.flight_id, join.leader_gen, params.flight_hash);
            return;
        }
        BackgroundReval* raw = rev.get();
        bg_revals_.emplace(rid, std::move(rev));
        ensure_sweep_timer_armed();
        raw->start();
    } catch (...) {
        // Background SWR is strictly best-effort and must never fail the client response.
    }
}

void Worker::resume_bg_reval(uint64_t reval_id) {
    if (auto it = bg_revals_.find(reval_id); it != bg_revals_.end()) {
        it->second->on_deferred_read();
    }
}

void Worker::close_bg_reval(uint64_t reval_id) noexcept {
    if (pending_close_bg_revals_.size() < pending_close_bg_revals_.capacity()) {
        pending_close_bg_revals_.push_back(reval_id);
        return;
    }
    try {
        pending_close_bg_revals_.push_back(reval_id);
    } catch (...) {
        bg_revals_.erase(reval_id);
    }
}

void Worker::resume_pipelined(uint64_t conn_id) {
    if (ClientSession* sess = find_session(conn_id)) {
        sess->on_pipelined_resume();
    }
}

void Worker::close_connection(uint64_t conn_id) noexcept {
    // V166-MED-01: OOM-safe noexcept deferred close via pre-reserved pending_close_ids_.
    if (pending_close_ids_.size() < pending_close_ids_.capacity()) {
        pending_close_ids_.push_back(conn_id);
        return;
    }
    try {
        pending_close_ids_.push_back(conn_id);
    } catch (...) {
        // Unreachable while pre-reserved >= conns_.size()+virtual_conns_.size()+1; safe fallback.
        unwheeled_conns_.erase(conn_id);
        if (conns_.erase(conn_id) > 0) {
            release_conn_ip(conn_id);
        } else {
            virtual_conns_.erase(conn_id);
        }
        sync_connection_gauges();
        if (conns_.empty() && virtual_conns_.empty() && bg_revals_.empty() &&
            pool_.total_idle() == 0 && !has_active_h2_upstream_conns()) {
            reactor_.cancel_timer(sweep_timer_);
        }
        check_drain_complete();
    }
}

void Worker::reap_pending_closes() noexcept {
    if (!pending_close_ids_.empty()) {
        for (size_t i = 0; i < pending_close_ids_.size(); ++i) {
            const uint64_t id = pending_close_ids_[i];
            unwheeled_conns_.erase(id);
            if (conns_.erase(id) > 0) {
                release_conn_ip(id);
            } else {
                virtual_conns_.erase(id);
            }
        }
        pending_close_ids_.clear();
    }
    if (!pending_close_bg_revals_.empty()) {
        for (size_t i = 0; i < pending_close_bg_revals_.size(); ++i) {
            bg_revals_.erase(pending_close_bg_revals_[i]);
        }
        pending_close_bg_revals_.clear();
    }
    sync_connection_gauges();
    if (conns_.empty() && virtual_conns_.empty() && bg_revals_.empty() &&
        pool_.total_idle() == 0 && !has_active_h2_upstream_conns()) {
        reactor_.cancel_timer(sweep_timer_);
    }
    check_drain_complete();
}

void Worker::on_connection_idle_change() {
    if (draining_) {
        check_drain_complete();
    }
}

void Worker::check_drain_complete() noexcept {
    if (draining_ && conns_.empty() && virtual_conns_.empty()) {
        reactor_.cancel_timer(drain_timer_);
        reactor_.stop();
    }
}

#ifdef HTTPCCACHE_FAULT_INJECTION
bool Worker::inject_client_fd_for_test(UniqueFd client_fd, std::string peer_ip) {
    if (!client_fd.valid() || draining_) return false;
    const uint64_t cid = next_conn_id_++;
    const shield::ClientIpAddr ip_addr = shield::make_client_ip_addr(peer_ip);
    const shield::ClientNetKey net_key =
        ip_addr.mask_for_rate_limit(snapshot_->shield.ipv6_prefix_len());
    auto conn = std::make_unique<ClientConn>(
        *this, cid, std::move(client_fd), std::move(peer_ip), net_key, ip_addr);
    return adopt_client_session(cid, std::move(conn));
}

bool Worker::inject_client_transport_for_test(std::unique_ptr<net::Transport> transport,
                                              std::string peer_ip) {
    return accept_client_transport(std::move(transport), std::move(peer_ip));
}
#endif

} // namespace httpccache::proxy
