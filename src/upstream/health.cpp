#include "upstream/health.hpp"

#ifdef HTTPCCACHE_ENABLE_TLS
#include "net/tls_context.hpp"
#include "net/tls_transport.hpp"
#endif
#include "util/logger.hpp"

#include <algorithm>
#include <cerrno>
#include <cmath>
#include <format>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>

namespace httpccache::upstream {

namespace {

uint64_t xorshift64(uint64_t& s) noexcept {
    s ^= s << 13;
    s ^= s >> 7;
    s ^= s << 17;
    return s;
}

bool parse_probe_2xx(std::string_view buf) noexcept {
    // GAP-MED-17 + CONF-MED-08 + V161-LOW-01: Strict RFC 9112 status-line validation:
    // "HTTP/1.[01] 2[0-9][0-9]" followed by either "\r\n" or SP + valid reason-phrase bytes
    // (no bare CR/LF/CTL) terminated by "\r\n" (or reaching the 64-byte read cap).
    if (buf.size() < 13) return false;
    if (!buf.starts_with("HTTP/1.")) return false;
    if (buf[7] != '0' && buf[7] != '1') return false;
    if (buf[8] != ' ' || buf[9] != '2') return false;
    if (buf[10] < '0' || buf[10] > '9' || buf[11] < '0' || buf[11] > '9') return false;
    if (buf[12] == '\r') {
        return buf.size() >= 14 && buf[13] == '\n';
    }
    if (buf[12] != ' ') {
        return false;
    }
    const size_t crlf = buf.find("\r\n", 13);
    if (crlf == std::string_view::npos && buf.size() < 64) {
        return false;
    }
    const size_t end = (crlf != std::string_view::npos) ? crlf : buf.size();
    for (size_t i = 13; i < end; ++i) {
        const auto uc = static_cast<unsigned char>(buf[i]);
        // RFC 9112 §4 reason-phrase = 1*( HTAB / SP / VCHAR / obs-text )
        if (!(uc == '\t' || (uc >= 0x20 && uc <= 0x7E) || uc >= 0x80)) {
            return false;
        }
    }
    return true;
}

} // namespace

HealthChecker::HealthChecker(UnhealthyTransitionCallback on_unhealthy)
    : on_unhealthy_(std::move(on_unhealthy)) {}

HealthChecker::~HealthChecker() {
    stop();
}

VoidResult HealthChecker::start(std::vector<ProbeTarget> initial_targets) {
    if (started_) return {};
    if (auto r = reactor_.init(); !r) return r;

    {
        std::scoped_lock lk(mu_);
        pending_targets_ = std::move(initial_targets);
        stop_requested_ = false;
    }

    reactor_.set_wakeup_handler([this]() {
        bool do_stop = false;
        {
            std::scoped_lock lk(mu_);
            do_stop = stop_requested_;
        }
        if (do_stop) {
            needs_probe_reschedule_ = false;
            pending_retry_after_ns_ = 0;
            for (auto& p : probes_) {
                reactor_.cancel_timer(p->next_timer);
                cancel_probe_io(*p);
            }
            probes_.clear();
            reactor_.stop();
            return;
        }
        apply_pending_targets();
    });
    // V168-HIGH-01 + V168-MED-01: Retry any OOM-deferred probe scheduling or pending_targets_
    // apply on every reactor tick (including the 100ms idle epoll_wait timeout).
    reactor_.set_post_tick_handler([this]() noexcept { retry_deferred_work(); });

    thread_ = std::jthread([this]() { run_loop(); });
    started_ = true;
    reactor_.notify_wakeup();
    return {};
}

void HealthChecker::update_targets(std::vector<ProbeTarget> new_targets) {
    if (!started_) return;
    {
        std::scoped_lock lk(mu_);
        pending_targets_ = std::move(new_targets);
    }
    reactor_.notify_wakeup();
}

void HealthChecker::stop() {
    if (!started_) return;
    {
        std::scoped_lock lk(mu_);
        stop_requested_ = true;
    }
    reactor_.notify_wakeup();
    if (thread_.joinable()) {
        thread_.join();
    }
    started_ = false;
}

void HealthChecker::run_loop() {
    // V167-HIGH-05: Keep health-checker thread alive across transient OOM exceptions so
    // std::bad_alloc never escapes std::jthread into std::terminate().
    while (true) {
        try {
            reactor_.run();
            break;
        } catch (const std::exception& ex) {
            try {
                log_error("health", "health_loop exception={}", ex.what());
            } catch (...) {
            }
        } catch (...) {
        }
        bool do_stop = false;
        {
            std::scoped_lock lk(mu_);
            do_stop = stop_requested_;
        }
        if (do_stop) break;
        for (size_t i = 0; i < probes_.size(); ++i) {
            if (!probes_[i]->in_flight && !probes_[i]->next_timer.valid()) {
                try {
                    schedule_probe(i, probes_[i]->target.interval);
                } catch (...) {
                    needs_probe_reschedule_ = true;
                }
            }
        }
    }
    needs_probe_reschedule_ = false;
    pending_retry_after_ns_ = 0;
    for (auto& p : probes_) {
        reactor_.cancel_timer(p->next_timer);
        cancel_probe_io(*p);
    }
    probes_.clear();
}

void HealthChecker::retry_deferred_work() noexcept {
    if (pending_retry_after_ns_ != 0 &&
        reactor_.cached_mono_ns() >= pending_retry_after_ns_) {
        pending_retry_after_ns_ = 0;
        try {
            apply_pending_targets();
        } catch (...) {
            pending_retry_after_ns_ = reactor_.cached_mono_ns() + 500'000'000LL;
        }
    }
    if (needs_probe_reschedule_) {
        bool all_armed = true;
        for (size_t i = 0; i < probes_.size(); ++i) {
            if (!probes_[i]->in_flight && !probes_[i]->next_timer.valid()) {
                try {
                    schedule_probe(i, probes_[i]->target.interval);
                } catch (...) {
                    all_armed = false;
                }
            }
        }
        needs_probe_reschedule_ = !all_armed;
    }
}

void HealthChecker::cancel_probe_io(ActiveProbe& p) {
    reactor_.cancel_timer(p.timeout_timer);
    reactor_.remove_fd(p.tok);
    if (p.io) {
        p.io->close();
        p.io.reset();
    }
    p.in_flight = false;
    p.connecting = false;
    p.handshaking = false;
    p.handshake_want_write = false;
    p.want_read_for_write = false;
    p.want_write_for_read = false;
    p.send_off = 0;
    p.recv_buf.clear();
}

void HealthChecker::apply_pending_targets() {
    pending_retry_after_ns_ = 0;
    std::optional<std::vector<ProbeTarget>> next;
    {
        std::scoped_lock lk(mu_);
        next.swap(pending_targets_);
    }
    if (!next) return;

    // V167-HIGH-05 + GAP-MED-17 + CONF-MED-07: Build new_probes completely into a local vector
    // BEFORE cancelling existing probes_ so OOM leaves existing probing intact. Preserve
    // consec_fail/consec_ok ONLY when SharedBackendHealth identity is unchanged.
    std::vector<std::unique_ptr<ActiveProbe>> new_probes;
    try {
        new_probes.reserve(next->size());
        for (size_t i = 0; i < next->size(); ++i) {
            auto ap = std::make_unique<ActiveProbe>();
            ap->target = (*next)[i];
            for (const auto& old_p : probes_) {
                const bool same_tls =
#ifdef HTTPCCACHE_ENABLE_TLS
                    (static_cast<bool>(old_p->target.tls_ctx) ==
                     static_cast<bool>(ap->target.tls_ctx));
#else
                    true;
#endif
                if (old_p->target.health == ap->target.health &&
                    old_p->target.endpoint_key == ap->target.endpoint_key &&
                    old_p->target.health_check_path == ap->target.health_check_path && same_tls) {
                    ap->consec_fail = old_p->consec_fail;
                    ap->consec_ok = old_p->consec_ok;
                    break;
                }
            }
            const bool is_ipv6 = ap->target.endpoint.host.find(':') != std::string::npos &&
                                 ap->target.endpoint.host.front() != '[';
            const std::string base_host = is_ipv6 ? std::format("[{}]", ap->target.endpoint.host)
                                                  : ap->target.endpoint.host;
            // GAP-MED-17: Emit explicit :port in Host header when port != default (RFC 9110 §7.2).
            const uint16_t default_port =
#ifdef HTTPCCACHE_ENABLE_TLS
                ap->target.tls_ctx ? 443u : 80u;
#else
                80u;
#endif
            const std::string host_hdr =
                (ap->target.endpoint.port == default_port)
                    ? base_host
                    : std::format("{}:{}", base_host, ap->target.endpoint.port);
            ap->send_buf = std::format(
                "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: httpccache-health\r\nConnection: close\r\n\r\n",
                ap->target.health_check_path, host_hdr);
            // Pre-reserve recv_buf for < 64 + 256B status-line reads (0 allocs on probe read path).
            ap->recv_buf.reserve(320);
            new_probes.push_back(std::move(ap));
        }
    } catch (const std::exception& ex) {
        {
            std::scoped_lock lk(mu_);
            if (!pending_targets_.has_value()) {
                pending_targets_ = std::move(next);
            }
        }
        pending_retry_after_ns_ = reactor_.cached_mono_ns() + 500'000'000LL;
        try {
            log_error("health", "apply_targets oom={}", ex.what());
        } catch (...) {
        }
        return;
    } catch (...) {
        {
            std::scoped_lock lk(mu_);
            if (!pending_targets_.has_value()) {
                pending_targets_ = std::move(next);
            }
        }
        pending_retry_after_ns_ = reactor_.cached_mono_ns() + 500'000'000LL;
        return;
    }

    for (auto& p : probes_) {
        reactor_.cancel_timer(p->next_timer);
        cancel_probe_io(*p);
    }
    probes_.swap(new_probes);
    needs_probe_reschedule_ = false;

    for (size_t i = 0; i < probes_.size(); ++i) {
        // Stagger initial probes slightly (50ms..250ms) so backends aren't hit simultaneously.
        const auto jitter = std::chrono::milliseconds(50 + static_cast<int64_t>((i * 37) % 200));
        try {
            schedule_probe(i, jitter);
        } catch (...) {
            needs_probe_reschedule_ = true;
        }
    }
}

void HealthChecker::schedule_probe(size_t idx, std::chrono::milliseconds delay) {
    if (idx >= probes_.size()) return;
    auto& p = *probes_[idx];
    reactor_.cancel_timer(p.next_timer);
    p.next_timer = reactor_.schedule_after(delay, [this, idx]() { start_probe(idx); });
}

void HealthChecker::update_probe_interest(ActiveProbe& p) {
    if (!p.in_flight || !p.tok.valid()) return;
    uint32_t mask = 0;
    if (p.connecting) {
        mask = EPOLLOUT | EPOLLERR | EPOLLHUP;
    } else if (p.handshaking) {
        mask = p.handshake_want_write ? (EPOLLOUT | EPOLLERR | EPOLLHUP)
                                      : (EPOLLIN | EPOLLRDHUP | EPOLLERR | EPOLLHUP);
    } else if (p.send_off < p.send_buf.size()) {
        mask = p.want_read_for_write ? (EPOLLIN | EPOLLRDHUP) : EPOLLOUT;
    } else {
        mask = p.want_write_for_read ? EPOLLOUT : (EPOLLIN | EPOLLRDHUP);
    }
    reactor_.mod_fd(p.tok, mask);
}

void HealthChecker::on_probe_event(size_t idx, uint32_t ev) {
    if (idx >= probes_.size()) return;
    auto& pr = *probes_[idx];
    if (!pr.in_flight || !pr.io) return;

    if ((ev & EPOLLERR) != 0u) {
        finish_probe(idx, false);
        return;
    }

    if (pr.connecting) {
        if ((ev & EPOLLHUP) != 0u || net::check_connect_error(pr.io->fd()) != 0) {
            finish_probe(idx, false);
            return;
        }
        pr.connecting = false;
        pr.handshaking = !pr.io->handshake_done();
    }

    if (pr.handshaking) {
        if ((ev & EPOLLHUP) != 0u) {
            finish_probe(idx, false);
            return;
        }
        const auto io = pr.io->handshake();
        if (io.status == net::IoStatus::Ok && pr.io->handshake_done()) {
            pr.handshaking = false;
            pr.handshake_want_write = false;
        } else if (io.status == net::IoStatus::WantWrite) {
            pr.handshake_want_write = true;
            update_probe_interest(pr);
            return;
        } else if (io.status == net::IoStatus::WantRead ||
                   io.status == net::IoStatus::WouldBlock) {
            pr.handshake_want_write = false;
            update_probe_interest(pr);
            return;
        } else {
            finish_probe(idx, false);
            return;
        }
    }

    if (pr.send_off < pr.send_buf.size()) {
        while (pr.send_off < pr.send_buf.size()) {
            struct iovec iov{};
            iov.iov_base = const_cast<char*>(pr.send_buf.data() + pr.send_off);
            iov.iov_len = pr.send_buf.size() - pr.send_off;
            const auto io = pr.io->writev(std::span<const struct iovec>{&iov, 1});
            if (io.status == net::IoStatus::Ok) {
                pr.want_read_for_write = false;
                pr.send_off += io.bytes;
                if (io.bytes == 0) break;
            } else if (io.status == net::IoStatus::WouldBlock ||
                       io.status == net::IoStatus::WantWrite) {
                pr.want_read_for_write = false;
                break;
            } else if (io.status == net::IoStatus::WantRead) {
                pr.want_read_for_write = true;
                break;
            } else {
                finish_probe(idx, false);
                return;
            }
        }
    }

    if (pr.send_off == pr.send_buf.size()) {
        std::byte buf[256];
        while (pr.recv_buf.size() < 64) {
            const auto io = pr.io->read(buf);
            if (io.status == net::IoStatus::Ok) {
                pr.want_write_for_read = false;
                pr.recv_buf.append(reinterpret_cast<const char*>(buf), io.bytes);
                if (pr.recv_buf.find("\r\n") != std::string::npos) {
                    finish_probe(idx, parse_probe_2xx(pr.recv_buf));
                    return;
                }
            } else if (io.status == net::IoStatus::Eof) {
                finish_probe(idx, parse_probe_2xx(pr.recv_buf));
                return;
            } else if (io.status == net::IoStatus::WouldBlock ||
                       io.status == net::IoStatus::WantRead) {
                pr.want_write_for_read = false;
                break;
            } else if (io.status == net::IoStatus::WantWrite) {
                pr.want_write_for_read = true;
                break;
            } else {
                finish_probe(idx, false);
                return;
            }
        }
        // CONF-MED-08: Only force-evaluate on the 64-byte status-line read cap, NOT on EAGAIN
        // at 12 bytes (which would skip byte-12 delimiter validation on split TCP segments!).
        if (pr.recv_buf.size() >= 64) {
            finish_probe(idx, parse_probe_2xx(pr.recv_buf));
            return;
        }
    }

    update_probe_interest(pr);
}

void HealthChecker::start_probe(size_t idx) {
    if (idx >= probes_.size()) return;
    auto& p = *probes_[idx];
    p.next_timer = net::TimerHandle{};
    if (p.in_flight) return;

    try {
        bool connected = false;
        auto fd = net::connect_nonblocking(p.target.resolved, connected);
        if (!fd) {
            finish_probe(idx, false);
            return;
        }

        std::unique_ptr<net::Transport> transport;
#ifdef HTTPCCACHE_ENABLE_TLS
        if (p.target.tls_ctx) {
            auto tls = net::TlsTransport::create_client(
                std::move(*fd), p.target.tls_ctx, p.target.endpoint.host);
            if (!tls) {
                finish_probe(idx, false);
                return;
            }
            transport = std::move(*tls);
        } else
#endif
        {
            transport = std::make_unique<net::PlainTcpTransport>(std::move(*fd));
        }

        p.io = std::move(transport);
        p.in_flight = true;
        p.connecting = !connected;
        p.handshaking = connected && !p.io->handshake_done();
        p.handshake_want_write = false;
        p.want_read_for_write = false;
        p.want_write_for_read = false;
        p.send_off = 0;
        p.recv_buf.clear();

        p.timeout_timer = reactor_.schedule_after(p.target.timeout, [this, idx]() {
            if (idx < probes_.size()) {
                probes_[idx]->timeout_timer = net::TimerHandle{};
            }
            finish_probe(idx, false);
        });

        const uint32_t init_ev =
            p.connecting ? (EPOLLOUT | EPOLLERR | EPOLLHUP) : (EPOLLOUT | EPOLLIN | EPOLLRDHUP);
        auto tok = reactor_.add_fd(p.io->fd(), init_ev, [this, idx](uint32_t ev) {
            on_probe_event(idx, ev);
        });

        if (!tok) {
            finish_probe(idx, false);
            return;
        }
        p.tok = *tok;

        if (connected) {
            on_probe_event(idx, EPOLLOUT);
        }
    } catch (...) {
        // V167-HIGH-05 + V168-HIGH-01: Never leak p.io or wedge p.in_flight on OOM; cancel IO and
        // re-schedule (flagging post-tick retry if timer scheduling itself fails under OOM).
        cancel_probe_io(p);
        try {
            schedule_probe(idx, p.target.interval);
        } catch (...) {
            needs_probe_reschedule_ = true;
        }
    }
}

void HealthChecker::finish_probe(size_t idx, bool ok) {
    if (idx >= probes_.size()) return;
    auto& p = *probes_[idx];
    cancel_probe_io(p);

    const bool was_healthy = p.target.health->active_healthy.load(std::memory_order_relaxed);
    if (ok) {
        p.consec_fail = 0;
        ++p.consec_ok;
        if (!was_healthy && p.consec_ok >= p.target.rise) {
            p.target.health->active_healthy.store(true, std::memory_order_release);
            try {
                log_info("health", "backend={} status=healthy", p.target.endpoint_key);
            } catch (...) {
            }
        }
    } else {
        p.consec_ok = 0;
        ++p.consec_fail;
        if (was_healthy && p.consec_fail >= p.target.fall) {
            p.target.health->active_healthy.store(false, std::memory_order_release);
            try {
                log_warn("health", "backend={} status=unhealthy", p.target.endpoint_key);
            } catch (...) {
            }
            if (on_unhealthy_) {
                try {
                    on_unhealthy_(p.target.endpoint_key);
                } catch (...) {
                }
            }
        }
    }

    try {
        schedule_probe(idx, p.target.interval);
    } catch (...) {
        needs_probe_reschedule_ = true;
    }
}

void ClusterRetryBudget::record_request(MonotonicNs now_ns) noexcept {
    const uint32_t ep = epoch_of(now_ns);
    auto& cell = buckets_[ep % kWindowSec].req_packed;
    uint64_t cur = cell.load(std::memory_order_relaxed);
    while (true) {
        const uint32_t cur_ep = static_cast<uint32_t>(cur >> 32);
        if (cur_ep > ep) {
            return;
        }
        const uint32_t cur_cnt = (cur_ep == ep) ? static_cast<uint32_t>(cur) : 0u;
        const uint32_t next_cnt = (cur_cnt == UINT32_MAX) ? UINT32_MAX : (cur_cnt + 1u);
        const uint64_t next = (static_cast<uint64_t>(ep) << 32) | static_cast<uint64_t>(next_cnt);
        if (cell.compare_exchange_weak(cur, next, std::memory_order_relaxed,
                                       std::memory_order_relaxed)) {
            break;
        }
    }
}

void ClusterRetryBudget::record_request() noexcept {
    const auto now_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                            std::chrono::steady_clock::now().time_since_epoch())
                            .count();
    record_request(now_ns);
}

bool ClusterRetryBudget::try_consume_retry(uint32_t budget_pct, MonotonicNs now_ns) noexcept {
    if (budget_pct == 0u) {
        return false;
    }
    const uint32_t clamped_pct = std::min<uint32_t>(budget_pct, 100u);
    const uint32_t ep = epoch_of(now_ns);
    const size_t cur_slot = ep % kWindowSec;

    uint64_t total_reqs = 0;
    uint64_t other_retries = 0;
    for (size_t i = 0; i < kWindowSec; ++i) {
        const uint64_t rp = buckets_[i].req_packed.load(std::memory_order_relaxed);
        const uint32_t r_ep = static_cast<uint32_t>(rp >> 32);
        if (r_ep != 0u && ep >= r_ep && (ep - r_ep) < static_cast<uint32_t>(kWindowSec)) {
            total_reqs += static_cast<uint32_t>(rp);
        }
        if (i != cur_slot) {
            const uint64_t tp = buckets_[i].retry_packed.load(std::memory_order_relaxed);
            const uint32_t t_ep = static_cast<uint32_t>(tp >> 32);
            if (t_ep != 0u && ep >= t_ep && (ep - t_ep) < static_cast<uint32_t>(kWindowSec)) {
                other_retries += static_cast<uint32_t>(tp);
            }
        }
    }
    const uint64_t pct_allowance = (total_reqs * static_cast<uint64_t>(clamped_pct)) / 100ULL;

    auto& cur_cell = buckets_[cur_slot].retry_packed;
    uint64_t cur = cur_cell.load(std::memory_order_relaxed);
    while (true) {
        const uint32_t cur_ep = static_cast<uint32_t>(cur >> 32);
        if (cur_ep > ep) {
            return false;
        }
        const uint32_t cur_retries = (cur_ep == ep) ? static_cast<uint32_t>(cur) : 0u;
        const uint64_t total_retries = other_retries + static_cast<uint64_t>(cur_retries);
        const bool allowed =
            (total_retries < pct_allowance) || (cur_retries < min_retries_per_sec_);
        if (!allowed || cur_retries == UINT32_MAX) {
            return false;
        }
        const uint64_t next =
            (static_cast<uint64_t>(ep) << 32) | static_cast<uint64_t>(cur_retries + 1u);
        if (cur_cell.compare_exchange_weak(cur, next, std::memory_order_acq_rel,
                                           std::memory_order_relaxed)) {
            return true;
        }
    }
}

bool ClusterRetryBudget::try_consume_retry(uint32_t budget_pct) noexcept {
    const auto now_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                            std::chrono::steady_clock::now().time_since_epoch())
                            .count();
    return try_consume_retry(budget_pct, now_ns);
}

void WorkerBalancer::record_request(const ClusterInfo& cluster, MonotonicNs now_ns) noexcept {
    if (cluster.retry_budget) {
        cluster.retry_budget->record_request(now_ns);
    }
}

bool WorkerBalancer::try_consume_retry(const ClusterInfo& cluster, MonotonicNs now_ns) noexcept {
    if (!cluster.retry_budget) {
        return false;
    }
    return cluster.retry_budget->try_consume_retry(cluster.cfg.retry_budget_percent, now_ns);
}

bool WorkerBalancer::is_healthy(const BackendInfo& b,
                                PassiveState& ps,
                                MonotonicNs now_ns,
                                bool& claim_half_open) const noexcept {
    claim_half_open = false;
    const SharedBackendHealth* h = b.health ? b.health.get() : ps.shared_health.get();
    if (h != nullptr) {
        if (!h->active_healthy.load(std::memory_order_acquire)) {
            return false;
        }
        const MonotonicNs ejected_until =
            h->passive_ejected_until_ns.load(std::memory_order_acquire);
        if (ejected_until == 0) {
            return true;
        }
        if (now_ns < ejected_until) {
            return false;
        }
        if (h->passive_half_open_inflight.load(std::memory_order_acquire)) {
            return false;
        }
        claim_half_open = true;
        return true;
    }
    if (ps.ejected_until_ns == 0) {
        return true;
    }
    if (now_ns < ps.ejected_until_ns) {
        return false;
    }
    if (ps.half_open_in_flight) {
        return false;
    }
    claim_half_open = true;
    return true;
}

WorkerBalancer::PassiveState& WorkerBalancer::state_for(const BackendInfo& b,
                                                        uint64_t snap_generation) {
    // PERF3-L3: Skip string compare when snapshot generation matches synced dense table.
    if (snap_generation != 0 && snap_generation == synced_snap_gen_ &&
        b.backend_id < dense_states_.size()) [[likely]] {
        return dense_states_[b.backend_id];
    }
    return state_for(b.backend_id, b.endpoint_key);
}

WorkerBalancer::PassiveState& WorkerBalancer::state_for(uint32_t backend_id,
                                                        const std::string& endpoint_key) {
    if (backend_id < dense_states_.size() && dense_keys_[backend_id] == endpoint_key) [[likely]] {
        return dense_states_[backend_id];
    }
    // SEC3-HIGH-04: If SIGHUP shifted backend_id while a request was in flight, resolve against
    // the live dense table so inflight and half_open_in_flight are never leaked/wedged!
    if (const auto it = key_to_dense_id_.find(endpoint_key); it != key_to_dense_id_.end()) {
        return dense_states_[it->second];
    }
    return states_[endpoint_key];
}

void WorkerBalancer::sync_backends(const std::vector<ClusterInfo>& clusters,
                                   const std::vector<std::string>& reset_endpoints,
                                   uint64_t snap_generation) {
    for (size_t i = 0; i < dense_states_.size(); ++i) {
        if (!dense_keys_[i].empty()) {
            states_[dense_keys_[i]] = dense_states_[i];
        }
    }
    for (const auto& ep : reset_endpoints) {
        states_.erase(ep);
    }

    uint32_t max_id = 0;
    bool has_any = false;
    for (const auto& cl : clusters) {
        for (const auto& b : cl.backends) {
            has_any = true;
            max_id = std::max(max_id, b.backend_id);
        }
    }
    if (!has_any) {
        dense_states_.clear();
        dense_keys_.clear();
        key_to_dense_id_.clear();
        synced_snap_gen_ = snap_generation;
        return;
    }

    // V165-HIGH-01: Build new dense tables into locals first and commit via noexcept swap() so
    // std::bad_alloc can never leave dense_states_.size() > dense_keys_.size() or corrupt state.
    const size_t n_slots = static_cast<size_t>(max_id) + 1;
    std::vector<PassiveState> new_dense_states(n_slots);
    std::vector<std::string> new_dense_keys(n_slots);
    decltype(key_to_dense_id_) new_key_to_dense_id;
    new_key_to_dense_id.reserve(n_slots);
    for (const auto& cl : clusters) {
        for (const auto& b : cl.backends) {
            new_dense_keys[b.backend_id] = b.endpoint_key;
            new_key_to_dense_id[b.endpoint_key] = b.backend_id;
            const bool is_reset =
                std::find(reset_endpoints.begin(), reset_endpoints.end(), b.endpoint_key) !=
                reset_endpoints.end();
            if (const auto it = states_.find(b.endpoint_key); it != states_.end()) {
                new_dense_states[b.backend_id] = it->second;
            } else if (snap_generation > 0 && is_reset) {
                // SEC4-MED-02: Stamp reset generation so in-flight old-IP completions cannot
                // decrement inflight or trip the circuit breaker for the newly resolved IP.
                new_dense_states[b.backend_id].reset_snap_gen = snap_generation;
            }
            new_dense_states[b.backend_id].shared_health = b.health;
            if (b.health && is_reset) {
                if (snap_generation > 0) {
                    uint64_t cur_gen = b.health->passive_reset_gen.load(std::memory_order_acquire);
                    while (snap_generation > cur_gen) {
                        if (b.health->passive_reset_gen.compare_exchange_weak(
                                cur_gen, snap_generation, std::memory_order_acq_rel,
                                std::memory_order_acquire)) {
                            b.health->reset_passive();
                            break;
                        }
                    }
                } else {
                    b.health->reset_passive();
                }
            }
        }
    }
    std::unordered_map<std::string, uint64_t, TransparentStringHash, TransparentStringEqual>
        new_rr_counters;
    new_rr_counters.reserve(clusters.size());
    for (const auto& cl : clusters) {
        if (const auto it = cluster_rr_counters_.find(cl.cfg.name);
            it != cluster_rr_counters_.end()) {
            new_rr_counters.emplace(cl.cfg.name, it->second);
        } else {
            new_rr_counters.emplace(cl.cfg.name, 0u);
        }
    }
    dense_states_.swap(new_dense_states);
    dense_keys_.swap(new_dense_keys);
    key_to_dense_id_.swap(new_key_to_dense_id);
    cluster_rr_counters_.swap(new_rr_counters);
    synced_snap_gen_ = snap_generation;
}

size_t WorkerBalancer::pick(const ClusterInfo& cluster,
                            MonotonicNs now_ns,
                            std::optional<size_t> exclude_idx) {
    return pick(cluster, now_ns, exclude_idx, 0);
}

size_t WorkerBalancer::pick(const ClusterInfo& cluster,
                            MonotonicNs now_ns,
                            std::optional<size_t> exclude_idx,
                            uint64_t snap_generation,
                            bool* claimed_half_open_out) {
    if (exclude_idx) {
        const size_t ex = *exclude_idx;
        return pick(cluster, now_ns, std::span<const size_t>{&ex, 1}, snap_generation,
                    claimed_half_open_out, AF_UNSPEC);
    }
    return pick(cluster, now_ns, std::span<const size_t>{}, snap_generation, claimed_half_open_out,
                AF_UNSPEC);
}

size_t WorkerBalancer::pick(const ClusterInfo& cluster,
                            MonotonicNs now_ns,
                            std::span<const size_t> excluded_backends,
                            uint64_t snap_generation,
                            bool* claimed_half_open_out,
                            sa_family_t prefer_family) {
    if (claimed_half_open_out) *claimed_half_open_out = false;
    const size_t n = cluster.backends.size();
    if (n == 0) return 0;
    if (n == 1) {
        auto& ps = state_for(cluster.backends[0], snap_generation);
        if (cluster.backends[0].health && ps.shared_health != cluster.backends[0].health) {
            ps.shared_health = cluster.backends[0].health;
        }
        SharedBackendHealth* h =
            cluster.backends[0].health ? cluster.backends[0].health.get() : ps.shared_health.get();
        if (snap_generation == 0 || snap_generation >= ps.reset_snap_gen) {
            if (h != nullptr) {
                const MonotonicNs ejected_until =
                    h->passive_ejected_until_ns.load(std::memory_order_acquire);
                if (ejected_until > 0 && now_ns >= ejected_until) {
                    bool expected = false;
                    if (h->passive_half_open_inflight.compare_exchange_strong(
                            expected, true, std::memory_order_acq_rel, std::memory_order_acquire)) {
                        if (claimed_half_open_out) *claimed_half_open_out = true;
                    }
                }
            } else if (ps.ejected_until_ns > 0 && now_ns >= ps.ejected_until_ns &&
                       !ps.half_open_in_flight) {
                ps.half_open_in_flight = true;
                if (claimed_half_open_out) *claimed_half_open_out = true;
            }
        }
        return 0;
    }

    auto is_excluded = [&](size_t idx) noexcept -> bool {
        for (const size_t ex : excluded_backends) {
            if (ex == idx) return true;
        }
        return false;
    };

    auto try_pick_healthy = [&](bool filter_family) -> std::optional<size_t> {
        // PERF-09: avoid heap-allocating std::vector<size_t> for up to 64 backends.
        size_t stack_healthy[64];
        std::vector<size_t> heap_healthy;
        size_t healthy_count = 0;
        auto push_healthy = [&](size_t idx) {
            if (healthy_count < 64 && heap_healthy.empty()) {
                stack_healthy[healthy_count++] = idx;
            } else {
                if (heap_healthy.empty()) {
                    heap_healthy.assign(stack_healthy, stack_healthy + healthy_count);
                }
                heap_healthy.push_back(idx);
                ++healthy_count;
            }
        };
        auto get_healthy = [&](size_t pos) noexcept -> size_t {
            return heap_healthy.empty() ? stack_healthy[pos] : heap_healthy[pos];
        };
        auto erase_healthy_value = [&](size_t val) noexcept {
            for (size_t pos = 0; pos < healthy_count; ++pos) {
                if (get_healthy(pos) == val) {
                    const size_t last = healthy_count - 1;
                    if (pos != last) {
                        if (heap_healthy.empty()) {
                            stack_healthy[pos] = stack_healthy[last];
                        } else {
                            heap_healthy[pos] = heap_healthy[last];
                        }
                    }
                    if (!heap_healthy.empty()) {
                        heap_healthy.pop_back();
                    }
                    --healthy_count;
                    return;
                }
            }
        };

        for (size_t i = 0; i < n; ++i) {
            if (is_excluded(i)) continue;
            if (filter_family && cluster.backends[i].resolved.addr.ss_family != prefer_family) {
                continue;
            }
            auto& ps = state_for(cluster.backends[i], snap_generation);
            if (cluster.backends[i].health && ps.shared_health != cluster.backends[i].health) {
                ps.shared_health = cluster.backends[i].health;
            }
            bool half_open = false;
            if (is_healthy(cluster.backends[i], ps, now_ns, half_open)) {
                push_healthy(i);
            }
        }

        while (healthy_count > 0) {
            size_t chosen = get_healthy(0);
            if (healthy_count == 1) {
                chosen = get_healthy(0);
            } else if (cluster.cfg.balancer == config::BalancerPolicy::RoundRobin) {
                // V1611-LOW-01: Per-cluster RR counter avoids cross-cluster parity starvation.
                uint64_t& rr = cluster_rr_counters_[cluster.cfg.name];
                chosen = get_healthy(static_cast<size_t>(rr++ % healthy_count));
            } else {
                // Power-of-Two-Choices (P2C) using score = (inflight + 1) * ewma_rtt_us
                const size_t idx_a = static_cast<size_t>(xorshift64(rng_state_) % healthy_count);
                size_t idx_b = static_cast<size_t>(xorshift64(rng_state_) % (healthy_count - 1));
                if (idx_b >= idx_a) ++idx_b;

                const size_t a = get_healthy(idx_a);
                const size_t b = get_healthy(idx_b);
                const auto& sa = state_for(cluster.backends[a], snap_generation);
                const auto& sb = state_for(cluster.backends[b], snap_generation);
                const double score_a = static_cast<double>(sa.inflight + 1u) * sa.ewma_rtt_us;
                const double score_b = static_cast<double>(sb.inflight + 1u) * sb.ewma_rtt_us;
                chosen = (score_a <= score_b) ? a : b;
            }

            auto& ps = state_for(cluster.backends[chosen], snap_generation);
            SharedBackendHealth* h = cluster.backends[chosen].health
                                         ? cluster.backends[chosen].health.get()
                                         : ps.shared_health.get();
            // GAP-HIGH-04: Never claim half_open_in_flight for a pre-reset snapshot whose
            // completions will be dropped by on_request_done() — otherwise half_open_in_flight
            // would wedge forever!
            if (h != nullptr) {
                const MonotonicNs ejected_until =
                    h->passive_ejected_until_ns.load(std::memory_order_acquire);
                if (ejected_until > 0 && now_ns >= ejected_until) {
                    if (snap_generation == 0 || snap_generation >= ps.reset_snap_gen) {
                        bool expected = false;
                        if (h->passive_half_open_inflight.compare_exchange_strong(
                                expected, true, std::memory_order_acq_rel,
                                std::memory_order_acquire)) {
                            if (claimed_half_open_out) *claimed_half_open_out = true;
                            return chosen;
                        }
                        // Another worker already claimed the single process-wide half-open probe:
                        // exclude this backend and select from remaining healthy candidates.
                        erase_healthy_value(chosen);
                        continue;
                    }
                }
                return chosen;
            }
            if (ps.ejected_until_ns > 0 && now_ns >= ps.ejected_until_ns &&
                !ps.half_open_in_flight &&
                (snap_generation == 0 || snap_generation >= ps.reset_snap_gen)) {
                ps.half_open_in_flight = true;
                if (claimed_half_open_out) *claimed_half_open_out = true;
            }
            return chosen;
        }
        return std::nullopt;
    };

    if (prefer_family != AF_UNSPEC) {
        if (auto chosen = try_pick_healthy(/*filter_family=*/true); chosen.has_value()) {
            return *chosen;
        }
    }
    if (auto chosen = try_pick_healthy(/*filter_family=*/false); chosen.has_value()) {
        return *chosen;
    }

    // Panic fail-open fallback: if zero backends report healthy, choose least-inflight
    // (preferring non-excluded preferred family, then non-excluded, then all backends).
    auto pick_least_inflight = [&](bool respect_exclude,
                                   bool filter_family) -> std::optional<size_t> {
        std::optional<size_t> best;
        uint32_t best_inflight = std::numeric_limits<uint32_t>::max();
        for (size_t i = 0; i < n; ++i) {
            if (respect_exclude && is_excluded(i)) continue;
            if (filter_family && cluster.backends[i].resolved.addr.ss_family != prefer_family) {
                continue;
            }
            const uint32_t inf = state_for(cluster.backends[i], snap_generation).inflight;
            if (!best.has_value() || inf < best_inflight) {
                best = i;
                best_inflight = inf;
            }
        }
        return best;
    };

    if (prefer_family != AF_UNSPEC) {
        if (auto best = pick_least_inflight(/*respect_exclude=*/true, /*filter_family=*/true);
            best.has_value()) {
            return *best;
        }
    }
    if (auto best = pick_least_inflight(/*respect_exclude=*/true, /*filter_family=*/false);
        best.has_value()) {
        return *best;
    }
    return pick_least_inflight(/*respect_exclude=*/false, /*filter_family=*/false).value_or(0);
}

void WorkerBalancer::on_request_start(uint32_t backend_id,
                                      const std::string& endpoint_key,
                                      uint64_t req_snap_gen) {
    auto& ps = state_for(backend_id, endpoint_key);
    if (req_snap_gen != 0 && req_snap_gen < ps.reset_snap_gen) {
        return;
    }
    ++ps.inflight;
}

void WorkerBalancer::on_request_start(const std::string& endpoint_key, uint64_t req_snap_gen) {
    on_request_start(std::numeric_limits<uint32_t>::max(), endpoint_key, req_snap_gen);
}

void WorkerBalancer::on_request_done(uint32_t backend_id,
                                     const std::string& endpoint_key,
                                     bool transport_or_5xx_failure,
                                     double rtt_us,
                                     const config::UpstreamConfig& cfg,
                                     MonotonicNs now_ns,
                                     uint64_t req_snap_gen,
                                     bool was_half_open_probe,
                                     const SharedBackendHealth* expected_health) {
    auto& ps = state_for(backend_id, endpoint_key);
    // SEC4-MED-02: Drop completions from pre-DNS-reset snapshots so old-IP failures never
    // corrupt the newly resolved endpoint's inflight count or passive circuit breaker.
    // Still release half-open ownership if this completion WAS a half-open probe for the
    // same SharedBackendHealth instance (never clear a freshly allocated replacement instance).
    if (req_snap_gen != 0 && req_snap_gen < ps.reset_snap_gen) {
        if (was_half_open_probe) {
            if (SharedBackendHealth* h = ps.shared_health.get(); h != nullptr) {
                if (expected_health == nullptr || expected_health == h) {
                    h->passive_half_open_inflight.store(false, std::memory_order_release);
                }
            } else if (expected_health == nullptr) {
                ps.half_open_in_flight = false;
            }
        }
        return;
    }
    if (ps.inflight > 0) --ps.inflight;

    if (std::isfinite(rtt_us) && rtt_us > 1.0) {
        constexpr double kAlpha = 0.2;
        ps.ewma_rtt_us = kAlpha * rtt_us + (1.0 - kAlpha) * ps.ewma_rtt_us;
    }

    if (SharedBackendHealth* h = ps.shared_health.get(); h != nullptr) {
        if (transport_or_5xx_failure) {
            const uint32_t fails =
                h->passive_consec_failures.fetch_add(1, std::memory_order_acq_rel) + 1u;
            if (fails >= cfg.passive_fail_threshold) {
                uint32_t strikes = h->passive_eject_strikes.load(std::memory_order_relaxed);
                while (strikes < 3u && !h->passive_eject_strikes.compare_exchange_weak(
                                           strikes, strikes + 1u, std::memory_order_acq_rel,
                                           std::memory_order_relaxed)) {
                }
                const uint32_t mult = 1u << std::min<uint32_t>(strikes, 3u);
                // GAP-LOW-19: Clamp base duration before multiplying to prevent int64_t overflow.
                const int64_t base_ms =
                    std::clamp<int64_t>(cfg.passive_eject_duration.count(), 1, 60'000);
                const int64_t eject_ns =
                    std::min<int64_t>(60'000'000'000LL, base_ms * 1'000'000LL * mult);
                const MonotonicNs target_until = now_ns + eject_ns;
                MonotonicNs cur_until =
                    h->passive_ejected_until_ns.load(std::memory_order_acquire);
                while (target_until > cur_until &&
                       !h->passive_ejected_until_ns.compare_exchange_weak(
                           cur_until, target_until, std::memory_order_release,
                           std::memory_order_acquire)) {
                }
            }
            if (was_half_open_probe) {
                h->passive_half_open_inflight.store(false, std::memory_order_release);
            }
        } else {
            h->passive_consec_failures.store(0, std::memory_order_relaxed);
            h->passive_eject_strikes.store(0, std::memory_order_relaxed);
            h->passive_ejected_until_ns.store(0, std::memory_order_release);
            h->passive_half_open_inflight.store(false, std::memory_order_release);
        }
        return;
    }

    if (was_half_open_probe) {
        ps.half_open_in_flight = false;
    }
    if (transport_or_5xx_failure) {
        ++ps.consec_failures;
        if (ps.consec_failures >= cfg.passive_fail_threshold) {
            const uint32_t mult = 1u << std::min<uint32_t>(ps.eject_strikes, 3u);
            // GAP-LOW-19: Clamp base duration before multiplying to prevent int64_t overflow.
            const int64_t base_ms = std::clamp<int64_t>(cfg.passive_eject_duration.count(), 1, 60'000);
            const int64_t eject_ns =
                std::min<int64_t>(60'000'000'000LL, base_ms * 1'000'000LL * mult);
            ps.ejected_until_ns = now_ns + eject_ns;
            if (ps.eject_strikes < 3u) ++ps.eject_strikes;
        }
    } else {
        ps.consec_failures = 0;
        ps.eject_strikes = 0;
        ps.ejected_until_ns = 0;
        ps.half_open_in_flight = false;
    }
}

void WorkerBalancer::on_request_cancelled(uint32_t backend_id,
                                          const std::string& endpoint_key,
                                          uint64_t req_snap_gen,
                                          bool was_half_open_probe,
                                          const SharedBackendHealth* expected_health) noexcept {
    // V166-HIGH-02: Never insert into states_[] on cancellation so teardown paths stay noexcept.
    PassiveState* ps = nullptr;
    if (backend_id < dense_states_.size() && dense_keys_[backend_id] == endpoint_key) [[likely]] {
        ps = &dense_states_[backend_id];
    } else if (const auto it = key_to_dense_id_.find(endpoint_key); it != key_to_dense_id_.end()) {
        ps = &dense_states_[it->second];
    } else if (const auto sit = states_.find(endpoint_key); sit != states_.end()) {
        ps = &sit->second;
    } else {
        return;
    }
    if (req_snap_gen != 0 && req_snap_gen < ps->reset_snap_gen) {
        if (was_half_open_probe) {
            if (SharedBackendHealth* h = ps->shared_health.get(); h != nullptr) {
                if (expected_health == nullptr || expected_health == h) {
                    h->passive_half_open_inflight.store(false, std::memory_order_release);
                }
            } else if (expected_health == nullptr) {
                ps->half_open_in_flight = false;
            }
        }
        return;
    }
    if (ps->inflight > 0) --ps->inflight;
    if (was_half_open_probe) {
        if (SharedBackendHealth* h = ps->shared_health.get(); h != nullptr) {
            h->passive_half_open_inflight.store(false, std::memory_order_release);
        } else {
            ps->half_open_in_flight = false;
        }
    }
}

void WorkerBalancer::on_request_done(const std::string& endpoint_key,
                                     bool transport_or_5xx_failure,
                                     double rtt_us,
                                     const config::UpstreamConfig& cfg,
                                     MonotonicNs now_ns,
                                     uint64_t req_snap_gen,
                                     bool was_half_open_probe,
                                     const SharedBackendHealth* expected_health) {
    on_request_done(std::numeric_limits<uint32_t>::max(), endpoint_key, transport_or_5xx_failure,
                    rtt_us, cfg, now_ns, req_snap_gen, was_half_open_probe, expected_health);
}

void WorkerBalancer::prune_except(const std::unordered_set<std::string>& active_endpoints) {
    for (auto it = states_.begin(); it != states_.end();) {
        if (!active_endpoints.contains(it->first) && it->second.inflight == 0) {
            it = states_.erase(it);
        } else {
            ++it;
        }
    }
}

} // namespace httpccache::upstream
