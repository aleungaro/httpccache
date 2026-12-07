#pragma once

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <format>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>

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

// Thread-safe structured logfmt logger writing to stderr (or a custom FILE* in tests).
class Logger {
public:
    static Logger& instance() noexcept;

    void set_level(LogLevel level) noexcept {
        min_level_.store(level, std::memory_order_relaxed);
    }

    [[nodiscard]] LogLevel level() const noexcept {
        return min_level_.load(std::memory_order_relaxed);
    }

    [[nodiscard]] bool should_log(LogLevel lvl) const noexcept {
        return static_cast<uint8_t>(lvl) >= static_cast<uint8_t>(level());
    }

    void set_sink_for_test(std::FILE* sink) noexcept;

    void write_line(LogLevel lvl, std::string_view component, std::string_view message);

    template <typename... Args>
    void log(LogLevel lvl,
             std::string_view component,
             std::format_string<Args...> fmt,
             Args&&... args) {
        if (!should_log(lvl)) {
            return;
        }
        write_line(lvl, component, std::format(fmt, std::forward<Args>(args)...));
    }

private:
    std::atomic<LogLevel> min_level_{LogLevel::Info};
    std::mutex mu_;
    std::FILE* sink_{stderr};
};

// Format a single logfmt key=value pair (quoting values containing spaces/quotes/control chars).
[[nodiscard]] std::string format_logfmt_value(std::string_view val);

template <typename... Args>
inline void log_debug(std::string_view comp, std::format_string<Args...> fmt, Args&&... args) {
    Logger::instance().log(LogLevel::Debug, comp, fmt, std::forward<Args>(args)...);
}

template <typename... Args>
inline void log_info(std::string_view comp, std::format_string<Args...> fmt, Args&&... args) {
    Logger::instance().log(LogLevel::Info, comp, fmt, std::forward<Args>(args)...);
}

template <typename... Args>
inline void log_warn(std::string_view comp, std::format_string<Args...> fmt, Args&&... args) {
    Logger::instance().log(LogLevel::Warn, comp, fmt, std::forward<Args>(args)...);
}

template <typename... Args>
inline void log_error(std::string_view comp, std::format_string<Args...> fmt, Args&&... args) {
    Logger::instance().log(LogLevel::Error, comp, fmt, std::forward<Args>(args)...);
}

} // namespace httpccache
