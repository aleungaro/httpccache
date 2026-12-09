#pragma once

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <deque>
#include <format>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>

namespace httpccache {

enum class LogLevel : uint8_t {
    Debug = 0,
    Info = 1,
    Warn = 2,
    Error = 3,
};

[[nodiscard]] constexpr std::string_view to_string(LogLevel level) noexcept {
    switch (level) {
        case LogLevel::Debug: return "debug";
        case LogLevel::Info:  return "info";
        case LogLevel::Warn:  return "warn";
        case LogLevel::Error: return "error";
    }
    return "info";
}

[[nodiscard]] std::optional<LogLevel> parse_log_level(std::string_view sv) noexcept;

namespace detail {
// PERF2-09: Cache-line-isolated inline atomic log level -> 2-instruction check on hot path
// (zero function call, zero Meyers static-local guard, zero false sharing with Logger::mu_).
struct alignas(64) AtomicLogLevel {
    std::atomic<LogLevel> level{LogLevel::Info};
};
inline AtomicLogLevel g_log_level{};
} // namespace detail

[[nodiscard]] inline bool log_enabled(LogLevel lvl) noexcept {
    return static_cast<uint8_t>(lvl) >=
           static_cast<uint8_t>(detail::g_log_level.level.load(std::memory_order_relaxed));
}

[[nodiscard]] inline bool debug_log_enabled() noexcept {
    return detail::g_log_level.level.load(std::memory_order_relaxed) == LogLevel::Debug;
}

// Thread-safe structured logfmt logger writing to stderr (or a custom FILE* in tests).
// All log levels (Debug, Info, Warn, Error) use a bounded non-blocking async queue + dedicated
// writer thread when async mode is active and no synchronous test sink is installed, so slow log
// pipes/Docker drivers can never stall epoll workers or health threads during error storms.
// The top 512 slots of the 4096-line queue are reserved for Warn/Error priority lines.
class Logger {
public:
    static constexpr size_t kMaxAsyncLines = 4096;
    static constexpr size_t kReservedPriorityLines = 512;

    static Logger& instance() noexcept;

    ~Logger();

    void set_level(LogLevel level) noexcept {
        detail::g_log_level.level.store(level, std::memory_order_relaxed);
    }

    [[nodiscard]] LogLevel level() const noexcept {
        return detail::g_log_level.level.load(std::memory_order_relaxed);
    }

    [[nodiscard]] bool should_log(LogLevel lvl) const noexcept {
        return log_enabled(lvl);
    }

    void set_async_enabled(bool enabled) noexcept;
    [[nodiscard]] bool async_enabled() const noexcept {
        return async_enabled_.load(std::memory_order_acquire);
    }

    // Install a custom FILE* sink for unit tests. When allow_async is false (default), logging
    // executes synchronously on the calling thread; pass allow_async = true to exercise the async
    // writer queue against a test sink (e.g., a pipe). Passing nullptr restores stderr + async.
    void set_sink_for_test(std::FILE* sink, bool allow_async = false) noexcept;

    // Flush any queued async log records (called on shutdown / tests).
    void flush() noexcept;

    [[nodiscard]] uint64_t dropped_normal_total() const noexcept {
        return total_dropped_normal_.load(std::memory_order_relaxed);
    }

    [[nodiscard]] uint64_t dropped_priority_total() const noexcept {
        return total_dropped_priority_.load(std::memory_order_relaxed);
    }

    [[nodiscard]] bool should_fast_drop_normal() noexcept {
        constexpr size_t kNormalLimit = kMaxAsyncLines - kReservedPriorityLines;
        if (async_enabled_.load(std::memory_order_relaxed) &&
            !custom_sink_.load(std::memory_order_relaxed) &&
            approx_async_depth_.load(std::memory_order_relaxed) >= kNormalLimit) [[unlikely]] {
            fast_dropped_normal_.fetch_add(1, std::memory_order_relaxed);
            total_dropped_normal_.fetch_add(1, std::memory_order_relaxed);
            return true;
        }
        return false;
    }

    void write_line(LogLevel lvl, std::string_view component, std::string_view message);

    template <typename... Args>
    void log(LogLevel lvl,
             std::string_view component,
             std::format_string<Args...> fmt,
             Args&&... args) {
        if (!log_enabled(lvl)) [[likely]] {
            return;
        }
        if ((lvl == LogLevel::Debug || lvl == LogLevel::Info) &&
            should_fast_drop_normal()) [[unlikely]] {
            return;
        }
        write_line(lvl, component, std::format(fmt, std::forward<Args>(args)...));
    }

private:
    Logger() = default;
    void ensure_async_thread_locked();
    void stop_async_thread();
    void async_writer_loop();

    alignas(64) std::mutex mu_;
    std::FILE* sink_{stderr};
    // SEC3-MED-05: Atomic flags so async logging never locks blocking mu_ when stderr stalls.
    std::atomic<bool> custom_sink_{false};
    std::atomic<bool> async_enabled_{true};
    std::atomic<size_t> approx_async_depth_{0};
    std::atomic<uint64_t> fast_dropped_normal_{0};
    std::atomic<uint64_t> total_dropped_normal_{0};
    std::atomic<uint64_t> total_dropped_priority_{0};

    // Bounded async log queue (never blocks workers when stderr stalls).
    alignas(64) std::mutex async_mu_;
    std::condition_variable async_cv_;
    std::condition_variable async_empty_cv_;
    std::deque<std::string> async_queue_;
    uint64_t async_dropped_normal_{0};
    uint64_t async_dropped_priority_{0};
    bool async_in_flight_{false};
    bool async_started_{false};
    bool async_stop_{false};
    std::thread async_thread_;
};

// Append a single logfmt value (quoting values containing spaces/quotes/control chars).
void append_logfmt_value(std::string& out, std::string_view val);

// Format a single logfmt key=value pair (quoting values containing spaces/quotes/control chars).
[[nodiscard]] std::string format_logfmt_value(std::string_view val);

// Sanitize an attacker-controlled URI for debug logs: strips ?query (avoiding token/key leaks),
// caps length, and quotes via format_logfmt_value() to prevent inner logfmt field spoofing.
[[nodiscard]] std::string format_safe_log_uri(std::string_view uri, size_t max_len = 256);

template <typename... Args>
inline void log_debug(std::string_view comp, std::format_string<Args...> fmt, Args&&... args) {
    if (!debug_log_enabled()) [[likely]] {
        return;
    }
    auto& logger = Logger::instance();
    if (logger.should_fast_drop_normal()) [[unlikely]] {
        return;
    }
    logger.write_line(LogLevel::Debug, comp, std::format(fmt, std::forward<Args>(args)...));
}

template <typename... Args>
inline void log_info(std::string_view comp, std::format_string<Args...> fmt, Args&&... args) {
    if (!log_enabled(LogLevel::Info)) return;
    auto& logger = Logger::instance();
    if (logger.should_fast_drop_normal()) [[unlikely]] {
        return;
    }
    logger.write_line(LogLevel::Info, comp, std::format(fmt, std::forward<Args>(args)...));
}

template <typename... Args>
inline void log_warn(std::string_view comp, std::format_string<Args...> fmt, Args&&... args) {
    if (!log_enabled(LogLevel::Warn)) return;
    Logger::instance().write_line(
        LogLevel::Warn, comp, std::format(fmt, std::forward<Args>(args)...));
}

template <typename... Args>
inline void log_error(std::string_view comp, std::format_string<Args...> fmt, Args&&... args) {
    if (!log_enabled(LogLevel::Error)) return;
    Logger::instance().write_line(
        LogLevel::Error, comp, std::format(fmt, std::forward<Args>(args)...));
}

} // namespace httpccache
