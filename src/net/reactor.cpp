#include "net/reactor.hpp"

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
        uint64_t val = 0;
        while (::read(efd_.get(), &val, sizeof(val)) > 0) {}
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
        slot_idx = static_cast<uint32_t>(slots_.size());
        slots_.emplace_back();
        // SEC-28: pre-reserve so noexcept remove_fd() never allocates on push_back.
        free_slots_.reserve(slots_.size());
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

void Reactor::rebind_cb(FdToken tok, uint32_t events, FdCallback cb) {
    if (!tok.valid() || tok.slot >= slots_.size()) return;
    auto& s = slots_[tok.slot];
    if (!s.alive || s.gen != tok.gen) return;
    s.cb = std::move(cb);
    mod_fd(tok, events);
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
    // so s.cb is empty here (zero allocation!). Only if removing another FD's callback do we drop it.
    s.cb = nullptr;
    free_slots_.push_back(tok.slot);
    tok = FdToken{};
}

void Reactor::notify_wakeup() noexcept {
    if (!efd_.valid()) return;
    if (!wakeup_pending_.exchange(true, std::memory_order_seq_cst)) {
        const uint64_t one = 1;
        const ssize_t n = ::write(efd_.get(), &one, sizeof(one));
        (void)n;
    }
}

void Reactor::reap_deferred() {
    while (!deferred_.empty()) {
        std::vector<DeferredCallback> batch;
        batch.swap(deferred_);
        for (auto& fn : batch) {
            if (fn) fn();
        }
    }
}

void Reactor::run() {
    running_ = true;
    constexpr int kMaxEvents = 256;
    struct epoll_event events[kMaxEvents];

    while (running_) {
        cached_mono_ns_ = clock_.now_mono_ns();
        timers_.sync_timerfd(cached_mono_ns_);
        const int n = ::epoll_wait(epfd_.get(), events, kMaxEvents, 100);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        // PERF-04: refresh cached monotonic clock once per epoll_wait batch.
        cached_mono_ns_ = clock_.now_mono_ns();
        for (int i = 0; i < n && running_; ++i) {
            const FdToken tok = FdToken::unpack(events[i].data.u64);
            if (tok.slot >= slots_.size()) continue;
            auto& s = slots_[tok.slot];
            if (!s.alive || s.gen != tok.gen || !s.cb) continue;
            // SEC-05: move callback onto stack during invocation so re-entrant add_fd/remove_fd/rebind_cb
            // can never invalidate or overwrite the active closure.
            FdCallback cb = std::move(s.cb);
            cb(events[i].events);
            if (s.alive && s.gen == tok.gen && !s.cb) {
                s.cb = std::move(cb);
            }
        }
        reap_deferred();
    }
    reap_deferred();
}

} // namespace httpccache::net
