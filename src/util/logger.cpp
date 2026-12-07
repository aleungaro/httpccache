#include "util/logger.hpp"

#include "util/string_util.hpp"

#include <chrono>
#include <ctime>

namespace httpccache {

std::optional<LogLevel> parse_log_level(std::string_view sv) noexcept {
    if (ascii_iequals(sv, "debug")) return LogLevel::Debug;
    if (ascii_iequals(sv, "info"))  return LogLevel::Info;
    if (ascii_iequals(sv, "warn"))  return LogLevel::Warn;
    if (ascii_iequals(sv, "error")) return LogLevel::Error;
    return std::nullopt;
}

Logger& Logger::instance() noexcept {
    static Logger logger;
    return logger;
}

void Logger::set_sink_for_test(std::FILE* sink) noexcept {
    std::scoped_lock lk(mu_);
    sink_ = sink ? sink : stderr;
}

std::string format_logfmt_value(std::string_view val) {
    bool needs_quote = val.empty();
    for (char c : val) {
        const auto u = static_cast<unsigned char>(c);
        if (u <= 0x20 || u == 0x7F || c == '"' || c == '=' || c == '\\') {
            needs_quote = true;
            break;
        }
    }
    if (!needs_quote) {
        return std::string(val);
    }

    std::string out;
    out.reserve(val.size() + 2);
    out.push_back('"');
    for (char c : val) {
        const auto u = static_cast<unsigned char>(c);
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (u < 0x20 || u == 0x7F) {
                    static constexpr char kHex[] = "0123456789abcdef";
                    out += "\\x";
                    out.push_back(kHex[(u >> 4) & 0x0Fu]);
                    out.push_back(kHex[u & 0x0Fu]);
                } else {
                    out.push_back(c);
                }
                break;
        }
    }
    out.push_back('"');
    return out;
}

void Logger::write_line(LogLevel lvl, std::string_view component, std::string_view message) {
    if (!should_log(lvl)) {
        return;
    }

    const auto now = std::chrono::system_clock::now();
    const auto secs = std::chrono::time_point_cast<std::chrono::seconds>(now);
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(now - secs).count();
    const std::time_t tt = std::chrono::system_clock::to_time_t(secs);
    std::tm utc{};
    ::gmtime_r(&tt, &utc);

    const std::string line = std::format(
        "ts={:04d}-{:02d}-{:02d}T{:02d}:{:02d}:{:02d}.{:03d}Z level={} comp={} msg={}\n",
        utc.tm_year + 1900,
        utc.tm_mon + 1,
        utc.tm_mday,
        utc.tm_hour,
        utc.tm_min,
        utc.tm_sec,
        ms,
        to_string(lvl),
        format_logfmt_value(component),
        format_logfmt_value(message));

    std::scoped_lock lk(mu_);
    (void)std::fwrite(line.data(), 1, line.size(), sink_);
    (void)std::fflush(sink_);
}

} // namespace httpccache
