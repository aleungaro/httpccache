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
    // Defer destroying the callback closure in case remove_fd was called from inside it.
    if (s.cb) {
        auto old_cb = std::move(s.cb);
        defer([cb = std::move(old_cb)]() mutable { cb = nullptr; });
    }
    free_slots_.push_back(tok.slot);
    tok = FdToken{};
}

void Reactor::notify_wakeup() noexcept {
    if (!efd_.valid()) return;
    if (!wakeup_pending_.exchange(true, std::memory_order_seq_cst)) {
        const uint64_t one = 1;
        (void)::write(efd_.get(), &one, sizeof(one));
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
        timers_.sync_timerfd(clock_.now_mono_ns());
        const int n = ::epoll_wait(epfd_.get(), events, kMaxEvents, 100);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        for (int i = 0; i < n && running_; ++i) {
            const FdToken tok = FdToken::unpack(events[i].data.u64);
            if (tok.slot >= slots_.size()) continue;
            auto& s = slots_[tok.slot];
            if (!s.alive || s.gen != tok.gen || !s.cb) continue;
            s.cb(events[i].events);
        }
        reap_deferred();
    }
    reap_deferred();
}

} // namespace httpccache::net
