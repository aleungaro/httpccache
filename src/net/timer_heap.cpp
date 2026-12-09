#include "net/timer_heap.hpp"

#include <bit>
#include <cerrno>
#include <sys/timerfd.h>
#include <unistd.h>

namespace httpccache::net {

VoidResult TimerHeap::init() {
    const int fd = ::timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
    if (fd < 0) {
        return std::unexpected(Error::from_errno(errno, "timerfd_create()"));
    }
    tfd_.reset(fd);
    armed_deadline_ns_ = 0;
    return {};
}

void TimerHeap::swap_heap(uint32_t a, uint32_t b) noexcept {
    std::swap(heap_[a], heap_[b]);
    slots_[heap_[a]].heap_idx = a;
    slots_[heap_[b]].heap_idx = b;
}

void TimerHeap::sift_up(uint32_t idx) noexcept {
    while (idx > 0) {
        const uint32_t parent = (idx - 1u) / 2u;
        if (slots_[heap_[idx]].deadline_ns < slots_[heap_[parent]].deadline_ns) {
            swap_heap(idx, parent);
            idx = parent;
        } else {
            break;
        }
    }
}

void TimerHeap::sift_down(uint32_t idx) noexcept {
    const uint32_t n = static_cast<uint32_t>(heap_.size());
    while (true) {
        const uint32_t left = 2u * idx + 1u;
        const uint32_t right = left + 1u;
        uint32_t smallest = idx;
        if (left < n && slots_[heap_[left]].deadline_ns < slots_[heap_[smallest]].deadline_ns) {
            smallest = left;
        }
        if (right < n && slots_[heap_[right]].deadline_ns < slots_[heap_[smallest]].deadline_ns) {
            smallest = right;
        }
        if (smallest != idx) {
            swap_heap(idx, smallest);
            idx = smallest;
        } else {
            break;
        }
    }
}

TimerHandle TimerHeap::schedule(MonotonicNs deadline_ns, TimerCallback cb) {
    // V165-MED-02: Pre-reserve heap_ and free_slots_ BEFORE mutating free_slots_ / slots_ / cb
    // so std::bad_alloc cannot leak slots, break free_slots_ capacity, or strand zombie callbacks.
    if (heap_.size() == heap_.capacity()) {
        heap_.reserve(std::bit_ceil(heap_.size() + 1));
    }
    if (free_slots_.empty() && free_slots_.capacity() < slots_.size() + 1) {
        free_slots_.reserve(std::bit_ceil(slots_.size() + 1));
    }

    uint32_t slot_idx = 0;
    if (!free_slots_.empty()) {
        slot_idx = free_slots_.back();
        free_slots_.pop_back();
    } else {
        slot_idx = static_cast<uint32_t>(slots_.size());
        slots_.emplace_back();
    }

    auto& s = slots_[slot_idx];
    s.deadline_ns = deadline_ns;
    s.alive = true;
    s.cb = std::move(cb);

    const uint32_t hidx = static_cast<uint32_t>(heap_.size());
    heap_.push_back(slot_idx);
    s.heap_idx = hidx;
    sift_up(hidx);

    return TimerHandle{.slot = slot_idx, .gen = s.gen};
}

void TimerHeap::cancel(TimerHandle& handle) noexcept {
    if (!handle.valid() || handle.slot >= slots_.size()) {
        handle = TimerHandle{};
        return;
    }
    auto& s = slots_[handle.slot];
    if (!s.alive || s.gen != handle.gen) {
        handle = TimerHandle{};
        return;
    }

    const uint32_t hidx = s.heap_idx;
    const uint32_t last = static_cast<uint32_t>(heap_.size() - 1u);
    if (hidx != last) {
        swap_heap(hidx, last);
        heap_.pop_back();
        sift_down(hidx);
        sift_up(hidx);
    } else {
        heap_.pop_back();
    }

    TimerCallback old_cb = std::move(s.cb);
    s.alive = false;
    s.heap_idx = std::numeric_limits<uint32_t>::max();
    if (++s.gen == 0u) s.gen = 1u;
    free_slots_.push_back(handle.slot);
    handle = TimerHandle{};
    // Destroy callback AFTER updating slots_/free_slots_ in case dtor re-entrantly schedules.
    old_cb = nullptr;
}

void TimerHeap::fire_expired(MonotonicNs now_ns) {
    if (tfd_.valid()) {
        // PERF-V1612: A single successful read() on a Linux timerfd atomically resets the
        // expiration counter to 0; avoid an unconditional 2nd EAGAIN syscall per timer tick.
        uint64_t expirations = 0;
        while (::read(tfd_.get(), &expirations, sizeof(expirations)) < 0 && errno == EINTR) {}
    }
    armed_deadline_ns_ = 0;

    while (!heap_.empty()) {
        const uint32_t slot_idx = heap_.front();
        if (slots_[slot_idx].deadline_ns > now_ns) {
            break;
        }
        const uint32_t last = static_cast<uint32_t>(heap_.size() - 1u);
        if (last > 0) {
            swap_heap(0, last);
        }
        heap_.pop_back();
        if (!heap_.empty()) {
            sift_down(0);
        }

        auto& s = slots_[slot_idx];
        TimerCallback cb = std::move(s.cb);
        s.alive = false;
        s.heap_idx = std::numeric_limits<uint32_t>::max();
        if (++s.gen == 0u) s.gen = 1u;
        free_slots_.push_back(slot_idx);

        if (cb) {
            cb();
        }
    }
}

void TimerHeap::sync_timerfd(MonotonicNs now_ns) noexcept {
    if (!tfd_.valid()) return;

    if (heap_.empty()) {
        if (armed_deadline_ns_ != 0) {
            struct itimerspec dis{};
            (void)::timerfd_settime(tfd_.get(), 0, &dis, nullptr);
            armed_deadline_ns_ = 0;
        }
        return;
    }

    // PERF-04: only re-arm timerfd if unarmed or a NEW earlier deadline arrived!
    // Never eagerly push a future deadline forward by 1ms on every keep-alive request.
    const MonotonicNs earliest = slots_[heap_.front()].deadline_ns;
    const MonotonicNs target = std::max<MonotonicNs>(earliest, now_ns + 1'000'000LL);
    if (armed_deadline_ns_ != 0 && armed_deadline_ns_ <= target) {
        return;
    }

    struct itimerspec its{};
    const MonotonicNs rel_ns = std::max<MonotonicNs>(1'000'000LL, earliest - now_ns);
    its.it_value.tv_sec = static_cast<time_t>(rel_ns / 1'000'000'000LL);
    its.it_value.tv_nsec = static_cast<long>(rel_ns % 1'000'000'000LL);
    if (::timerfd_settime(tfd_.get(), 0, &its, nullptr) == 0) {
        armed_deadline_ns_ = now_ns + rel_ns;
    }
}

} // namespace httpccache::net
