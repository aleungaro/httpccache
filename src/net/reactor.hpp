#pragma once

#include "net/timer_heap.hpp"
#include "util/clock.hpp"
#include "util/error.hpp"
#include "util/unique_fd.hpp"

#include <atomic>
#include <cstdint>
#include <deque>
#include <functional>
#include <limits>
#include <sys/epoll.h>
#include <vector>

namespace httpccache::net {

struct FdToken {
    uint32_t slot{std::numeric_limits<uint32_t>::max()};
    uint32_t gen{0};

    [[nodiscard]] constexpr bool valid() const noexcept {
        return slot != std::numeric_limits<uint32_t>::max();
    }
    [[nodiscard]] constexpr uint64_t pack() const noexcept {
        return (static_cast<uint64_t>(gen) << 32) | static_cast<uint64_t>(slot);
    }
    [[nodiscard]] static constexpr FdToken unpack(uint64_t v) noexcept {
        return FdToken{
            .slot = static_cast<uint32_t>(v & 0xFFFFFFFFULL),
            .gen = static_cast<uint32_t>(v >> 32),
        };
    }
};

using FdCallback = std::move_only_function<void(uint32_t events)>;
using DeferredCallback = std::move_only_function<void()>;

// Level-triggered Linux epoll reactor with generation-tagged FdTokens (zero stale-FD UAF),
// indexed TimerHeap (single timerfd), coalesced cross-thread eventfd wakeup, and end-of-tick
// deferred destruction.
class Reactor {
public:
    explicit Reactor(IClock& clock = SystemClock::instance()) noexcept : clock_(clock) {}

    [[nodiscard]] VoidResult init();

    [[nodiscard]] Result<FdToken> add_fd(int fd, uint32_t events, FdCallback cb);
    void mod_fd(FdToken tok, uint32_t events) noexcept;
    [[nodiscard]] bool rebind_cb(FdToken tok, uint32_t events, FdCallback cb);
    void remove_fd(FdToken& tok) noexcept;

    [[nodiscard]] TimerHandle schedule_timer(MonotonicNs deadline_ns, TimerCallback cb) {
        return timers_.schedule(deadline_ns, std::move(cb));
    }
    [[nodiscard]] TimerHandle schedule_after(std::chrono::milliseconds delay, TimerCallback cb) {
        const MonotonicNs base = cached_mono_ns_ > 0 ? cached_mono_ns_ : clock_.now_mono_ns();
        return timers_.schedule(base + delay.count() * 1'000'000LL, std::move(cb));
    }
    void cancel_timer(TimerHandle& handle) noexcept { timers_.cancel(handle); }

    // Schedule cleanup to run at the end of the current epoll_wait batch (prevents inline UAF).
    void defer(DeferredCallback fn) { deferred_.push_back(std::move(fn)); }
    // V166-MED-01: Non-allocating per-tick reaper hook invoked after each epoll batch / defer pass.
    void set_post_tick_handler(std::move_only_function<void() noexcept> fn) {
        post_tick_fn_ = std::move(fn);
    }

    void set_wakeup_handler(std::move_only_function<void()> fn) { wakeup_fn_ = std::move(fn); }
    // Thread-safe: coalesces multiple notifications into a single eventfd write().
    void notify_wakeup() noexcept;

    [[nodiscard]] MonotonicNs now_mono_ns() const noexcept { return clock_.now_mono_ns(); }
    [[nodiscard]] MonotonicNs cached_mono_ns() const noexcept {
        return cached_mono_ns_ > 0 ? cached_mono_ns_ : clock_.now_mono_ns();
    }
    [[nodiscard]] int64_t now_wall_epoch_s() const noexcept { return clock_.now_wall_epoch_s(); }
    [[nodiscard]] int64_t cached_wall_epoch_s() const noexcept {
        return cached_wall_epoch_s_ > 0 ? cached_wall_epoch_s_ : clock_.now_wall_epoch_s();
    }
    [[nodiscard]] IClock& clock() noexcept { return clock_; }

    void run();
    void stop() noexcept {
        stop_requested_ = true;
        running_ = false;
    }

private:
    struct FdSlot {
        int fd{-1};
        uint32_t gen{1};
        uint32_t events{0};
        bool alive{false};
        FdCallback cb;
    };

    void reap_deferred();

    IClock& clock_;
    UniqueFd epfd_;
    UniqueFd efd_;
    TimerHeap timers_;

    FdToken timer_tok_;
    FdToken event_tok_;

    // Pointer-stable deque prevents reallocation UAF if callbacks call add_fd() (SEC-05).
    std::deque<FdSlot> slots_;
    std::vector<uint32_t> free_slots_;
    std::vector<DeferredCallback> deferred_;
    std::vector<DeferredCallback> deferred_drain_;
    size_t deferred_drain_pos_{0};

    // PERF3-M3: Isolate cross-thread wakeup atomics on their own cache line so notify_wakeup()
    // never invalidates the worker's hot cached_mono_ns_ cache line.
    alignas(64) std::atomic<bool> wakeup_pending_{false};
    std::atomic<bool> in_epoll_wait_{false};
    alignas(64) std::move_only_function<void()> wakeup_fn_;
    std::move_only_function<void() noexcept> post_tick_fn_;
    MonotonicNs cached_mono_ns_{0};
    MonotonicNs last_wall_refresh_mono_ns_{0};
    int64_t cached_wall_epoch_s_{0};
    bool running_{false};
    bool stop_requested_{false};
};

} // namespace httpccache::net
