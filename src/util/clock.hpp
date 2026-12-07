#pragma once

#include <atomic>
#include <chrono>
#include <cstdint>

namespace httpccache {

using MonotonicTime = std::chrono::steady_clock::time_point;
using WallTime = std::chrono::system_clock::time_point;
using MonotonicNs = int64_t;

class IClock {
public:
    virtual ~IClock() = default;

    [[nodiscard]] virtual MonotonicTime now_mono() const noexcept = 0;
    [[nodiscard]] virtual WallTime now_wall() const noexcept = 0;

    [[nodiscard]] MonotonicNs now_mono_ns() const noexcept {
        return std::chrono::duration_cast<std::chrono::nanoseconds>(
                   now_mono().time_since_epoch())
            .count();
    }

    [[nodiscard]] int64_t now_wall_epoch_s() const noexcept {
        return std::chrono::duration_cast<std::chrono::seconds>(
                   now_wall().time_since_epoch())
            .count();
    }
};

class SystemClock final : public IClock {
public:
    [[nodiscard]] MonotonicTime now_mono() const noexcept override {
        return std::chrono::steady_clock::now();
    }

    [[nodiscard]] WallTime now_wall() const noexcept override {
        return std::chrono::system_clock::now();
    }

    [[nodiscard]] static SystemClock& instance() noexcept {
        static SystemClock clock;
        return clock;
    }
};

// Thread-safe deterministic clock for unit and concurrency tests.
class FakeClock final : public IClock {
public:
    explicit FakeClock(int64_t initial_wall_epoch_s = 1'700'000'000,
                       int64_t initial_mono_ns = 1'000'000'000) noexcept
        : mono_ns_(initial_mono_ns),
          wall_ns_(initial_wall_epoch_s * 1'000'000'000LL) {}

    [[nodiscard]] MonotonicTime now_mono() const noexcept override {
        return MonotonicTime{std::chrono::nanoseconds{mono_ns_.load(std::memory_order_acquire)}};
    }

    [[nodiscard]] WallTime now_wall() const noexcept override {
        return WallTime{std::chrono::duration_cast<WallTime::duration>(
            std::chrono::nanoseconds{wall_ns_.load(std::memory_order_acquire)})};
    }

    void advance(std::chrono::nanoseconds delta) noexcept {
        const int64_t ns = delta.count();
        mono_ns_.fetch_add(ns, std::memory_order_acq_rel);
        wall_ns_.fetch_add(ns, std::memory_order_acq_rel);
    }

    void advance_mono_only(std::chrono::nanoseconds delta) noexcept {
        mono_ns_.fetch_add(delta.count(), std::memory_order_acq_rel);
    }

    void set_wall_epoch_s(int64_t epoch_s) noexcept {
        wall_ns_.store(epoch_s * 1'000'000'000LL, std::memory_order_release);
    }

    void set_mono_ns(int64_t ns) noexcept {
        mono_ns_.store(ns, std::memory_order_release);
    }

private:
    std::atomic<int64_t> mono_ns_;
    std::atomic<int64_t> wall_ns_;
};

} // namespace httpccache
