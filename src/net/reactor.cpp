#include "net/reactor.hpp"

#include <bit>
#include <cerrno>
#include <sys/eventfd.h>
#include <unistd.h>

namespace httpccache::net {

VoidResult Reactor::init() {
    const int ep = ::epoll_create1(EPOLL_CLOEXEC);
    if (ep < 0) {
        return std::unexpected(Error::from_errno(errno, "epoll_create1()"));
    }
    epfd_.reset(ep);

    if (auto r = timers_.init(); !r) {
        return r;
    }

    const int efd = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (efd < 0) {
        return std::unexpected(Error::from_errno(errno, "eventfd()"));
    }
    efd_.reset(efd);

    auto t_tok = add_fd(timers_.fd(), EPOLLIN, [this](uint32_t) {
        timers_.fire_expired(clock_.now_mono_ns());
    });
    if (!t_tok) return std::unexpected(t_tok.error());
    timer_tok_ = *t_tok;

    auto e_tok = add_fd(efd_.get(), EPOLLIN, [this](uint32_t) {
        // PERF2-13: Non-semaphore eventfd drains to 0 in a single read() (avoid 2nd EAGAIN syscall).
        uint64_t val = 0;
        while (::read(efd_.get(), &val, sizeof(val)) < 0 && errno == EINTR) {}
        wakeup_pending_.store(false, std::memory_order_seq_cst);
        if (wakeup_fn_) {
            wakeup_fn_();
        }
    });
    if (!e_tok) return std::unexpected(e_tok.error());
    event_tok_ = *e_tok;

    return {};
}

Result<FdToken> Reactor::add_fd(int fd, uint32_t events, FdCallback cb) {
    uint32_t slot_idx = 0;
    if (!free_slots_.empty()) {
        slot_idx = free_slots_.back();
        free_slots_.pop_back();
    } else {
        // SEC-28 + SEC3-LOW-06 + V165-MED-02: Geometric pre-reserve BEFORE slots_.emplace_back()
        // so std::bad_alloc cannot leak a slot or break noexcept remove_fd()'s capacity invariant.
        if (free_slots_.capacity() < slots_.size() + 1) {
            free_slots_.reserve(std::bit_ceil(slots_.size() + 1));
        }
        slot_idx = static_cast<uint32_t>(slots_.size());
        slots_.emplace_back();
    }

    auto& s = slots_[slot_idx];
    const FdToken tok{.slot = slot_idx, .gen = s.gen};

    struct epoll_event ev{};
    ev.events = events;
    ev.data.u64 = tok.pack();
    if (::epoll_ctl(epfd_.get(), EPOLL_CTL_ADD, fd, &ev) != 0) {
        free_slots_.push_back(slot_idx);
        return std::unexpected(Error::from_errno(errno, "epoll_ctl(ADD)"));
    }

    s.fd = fd;
    s.events = events;
    s.alive = true;
    s.cb = std::move(cb);
    return tok;
}

void Reactor::mod_fd(FdToken tok, uint32_t events) noexcept {
    if (!tok.valid() || tok.slot >= slots_.size()) return;
    auto& s = slots_[tok.slot];
    if (!s.alive || s.gen != tok.gen) return;
    if (s.events == events) return; // Elide redundant epoll_ctl syscall

    struct epoll_event ev{};
    ev.events = events;
    ev.data.u64 = tok.pack();
    if (::epoll_ctl(epfd_.get(), EPOLL_CTL_MOD, s.fd, &ev) == 0) {
        s.events = events;
    }
}

bool Reactor::rebind_cb(FdToken tok, uint32_t events, FdCallback cb) {
    if (!tok.valid() || tok.slot >= slots_.size()) return false;
    auto& s = slots_[tok.slot];
    if (!s.alive || s.gen != tok.gen) return false;
    if (s.events != events) {
        struct epoll_event ev{};
        ev.events = events;
        ev.data.u64 = tok.pack();
        if (::epoll_ctl(epfd_.get(), EPOLL_CTL_MOD, s.fd, &ev) != 0) {
            return false;
        }
        s.events = events;
    }
    s.cb = std::move(cb);
    return true;
}

void Reactor::remove_fd(FdToken& tok) noexcept {
    if (!tok.valid() || tok.slot >= slots_.size()) {
        tok = FdToken{};
        return;
    }
    auto& s = slots_[tok.slot];
    if (!s.alive || s.gen != tok.gen) {
        tok = FdToken{};
        return;
    }

    (void)::epoll_ctl(epfd_.get(), EPOLL_CTL_DEL, s.fd, nullptr);
    s.alive = false;
    s.fd = -1;
    s.events = 0;
    if (++s.gen == 0u) s.gen = 1u;
    // Note: if called from inside the active callback, Reactor::run() moved s.cb onto the stack,
    // so s.cb is empty here (zero allocation!). Otherwise move to a local and destroy AFTER
    // updating free_slots_ and clearing tok (V1610-LOW-02, matching TimerHeap::cancel()).
    const uint32_t slot = tok.slot;
    FdCallback old_cb = std::move(s.cb);
    free_slots_.push_back(slot);
    tok = FdToken{};
    old_cb = nullptr;
}

void Reactor::notify_wakeup() noexcept {
    if (!efd_.valid()) return;
    const bool already = wakeup_pending_.exchange(true, std::memory_order_seq_cst);
    // PERF2-13: Dekker wakeup suppression — if the worker is actively executing a batch
    // (not in epoll_wait), it will drain wakeup_fn_() right before sleeping without a syscall.
    if (!already && in_epoll_wait_.load(std::memory_order_seq_cst)) {
        const uint64_t one = 1;
        while (::write(efd_.get(), &one, sizeof(one)) < 0 && errno == EINTR) {}
    }
}

void Reactor::reap_deferred() {
    // V168-MED-02: Track deferred_drain_pos_ and move each callback onto the stack before
    // invoking so an exception neither drops remaining tail callbacks nor retains executed
    // closures; RAII guard ensures post_tick_fn_() always runs on unwind.
    struct ReapGuard {
        Reactor& r;
        ~ReapGuard() noexcept {
            if (r.deferred_drain_pos_ >= r.deferred_drain_.size()) {
                r.deferred_drain_.clear();
                r.deferred_drain_pos_ = 0;
            }
            if (r.post_tick_fn_) {
                r.post_tick_fn_();
            }
        }
    } guard{*this};

    while (true) {
        if (post_tick_fn_) {
            post_tick_fn_();
        }
        if (deferred_drain_pos_ < deferred_drain_.size()) {
            while (deferred_drain_pos_ < deferred_drain_.size()) {
                DeferredCallback fn = std::move(deferred_drain_[deferred_drain_pos_++]);
                if (fn) fn();
            }
            deferred_drain_.clear();
            deferred_drain_pos_ = 0;
            continue;
        }
        if (deferred_.empty()) {
            break;
        }
        deferred_drain_.clear();
        deferred_drain_pos_ = 0;
        deferred_drain_.swap(deferred_);
    }
}

void Reactor::run() {
    // SEC2-CRIT-04: Never re-enter run() if stop() was already requested before run() started.
    if (stop_requested_) {
        reap_deferred();
        return;
    }
    // V168-MED-03: Ensure post_tick_fn_() always runs even if an exception escapes run().
    struct PostTickGuard {
        Reactor& r;
        ~PostTickGuard() noexcept {
            if (r.post_tick_fn_) {
                r.post_tick_fn_();
            }
        }
    } post_tick_guard{*this};

    running_ = true;
    constexpr int kMaxEvents = 256;
    struct epoll_event events[kMaxEvents];

    cached_mono_ns_ = clock_.now_mono_ns();
    cached_wall_epoch_s_ = clock_.now_wall_epoch_s();
    last_wall_refresh_mono_ns_ = cached_mono_ns_;

    while (running_) {
        // V168-MED-03: Drain any leftover deferred callbacks immediately on re-entry after
        // exception recovery instead of sleeping up to 100ms in epoll_wait first.
        if (!deferred_.empty() || deferred_drain_pos_ < deferred_drain_.size()) {
            reap_deferred();
            if (!running_) break;
        }

        // Drain any cross-thread wakeup posted before sleeping without needing an eventfd write.
        // PERF3-M3: Relaxed pre-check skips lock xchg on the common empty-inbox tick; the full
        // seq_cst Dekker handshake below guarantees zero lost wakeups.
        if (wakeup_pending_.load(std::memory_order_relaxed) &&
            wakeup_pending_.exchange(false, std::memory_order_acq_rel)) {
            if (wakeup_fn_) {
                wakeup_fn_();
            }
            reap_deferred();
            if (!running_) break;
        }

        timers_.sync_timerfd(cached_mono_ns_);

        // Dekker protocol: publish in_epoll_wait_=true BEFORE re-checking wakeup_pending_.
        in_epoll_wait_.store(true, std::memory_order_seq_cst);
        if (wakeup_pending_.load(std::memory_order_seq_cst)) {
            in_epoll_wait_.store(false, std::memory_order_relaxed);
            continue;
        }

        const int n = ::epoll_wait(epfd_.get(), events, kMaxEvents, 100);
        in_epoll_wait_.store(false, std::memory_order_relaxed);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        // PERF2-13: Single clock_gettime(CLOCK_MONOTONIC) per epoll_wait batch; refresh wall
        // clock at most once every 100ms to avoid redundant CLOCK_REALTIME calls on L2 reads.
        cached_mono_ns_ = clock_.now_mono_ns();
        if (cached_mono_ns_ - last_wall_refresh_mono_ns_ >= 100'000'000LL) {
            cached_wall_epoch_s_ = clock_.now_wall_epoch_s();
            last_wall_refresh_mono_ns_ = cached_mono_ns_;
        }
        for (int i = 0; i < n && running_; ++i) {
            const FdToken tok = FdToken::unpack(events[i].data.u64);
            if (tok.slot >= slots_.size()) continue;
            auto& s = slots_[tok.slot];
            if (!s.alive || s.gen != tok.gen || !s.cb) continue;
            // SEC-05 + V166-HIGH-03: move callback onto stack during invocation so re-entrant
            // add_fd/remove_fd/rebind_cb can never invalidate the active closure, and restore s.cb
            // via RAII even if cb() throws an exception.
            FdCallback cb = std::move(s.cb);
            struct CbRestoreGuard {
                FdSlot& slot;
                uint32_t gen;
                FdCallback& cb_ref;
                ~CbRestoreGuard() noexcept {
                    if (slot.alive && slot.gen == gen && !slot.cb) {
                        slot.cb = std::move(cb_ref);
                    }
                }
            } restore_guard{s, tok.gen, cb};
            cb(events[i].events);
        }
        reap_deferred();
    }
    reap_deferred();
}

} // namespace httpccache::net
