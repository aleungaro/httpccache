#pragma once

#include "util/clock.hpp"
#include "util/error.hpp"
#include "util/unique_fd.hpp"

#include <cstdint>
#include <functional>
#include <limits>
#include <vector>

namespace httpccache::net {

struct TimerHandle {
    uint32_t slot{std::numeric_limits<uint32_t>::max()};
    uint32_t gen{0};

    [[nodiscard]] constexpr bool valid() const noexcept {
        return slot != std::numeric_limits<uint32_t>::max();
    }
};

using TimerCallback = std::move_only_function<void()>;

// Indexed binary min-heap backed by a single Linux timerfd with syscall coalescing.
class TimerHeap {
public:
    TimerHeap() = default;

    [[nodiscard]] VoidResult init();
    [[nodiscard]] int fd() const noexcept { return tfd_.get(); }

    [[nodiscard]] TimerHandle schedule(MonotonicNs deadline_ns, TimerCallback cb);
    void cancel(TimerHandle& handle) noexcept;

    // Drain timerfd and execute all expired timers (cb may safely schedule/cancel timers).
    void fire_expired(MonotonicNs now_ns);

    // Arm timerfd once per epoll iteration if earliest deadline changed.
    void sync_timerfd(MonotonicNs now_ns) noexcept;

private:
    struct Slot {
        MonotonicNs deadline_ns{0};
        uint32_t gen{1};
        uint32_t heap_idx{std::numeric_limits<uint32_t>::max()};
        bool alive{false};
        TimerCallback cb;
    };

    void sift_up(uint32_t idx) noexcept;
    void sift_down(uint32_t idx) noexcept;
    void swap_heap(uint32_t a, uint32_t b) noexcept;

    UniqueFd tfd_;
    std::vector<Slot> slots_;
    std::vector<uint32_t> free_slots_;
    std::vector<uint32_t> heap_; // stores slot indices
    MonotonicNs armed_deadline_ns_{0};
};

} // namespace httpccache::net
