#include "util/logger.hpp"

#include "util/string_util.hpp"

#include <algorithm>
#include <array>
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

Logger::~Logger() {
    stop_async_thread();
}

void Logger::set_sink_for_test(std::FILE* sink) noexcept {
    // SEC4-LOW-05: Flip custom_sink_ under async_mu_ BEFORE flush() so no concurrent log_debug()
    // can enqueue a new async line after flush() drains.
    {
        std::scoped_lock lk(async_mu_);
        custom_sink_.store(sink != nullptr, std::memory_order_release);
    }
    flush();
    std::scoped_lock lk(mu_);
    sink_ = sink ? sink : stderr;
}

void Logger::ensure_async_thread_locked() {
    if (!async_started_ && !async_stop_) {
        // V165-HIGH-02: Start std::thread BEFORE setting async_started_ = true so thread-creation
        // failure (e.g. container pids_limit / ENOMEM) cannot deadlock Logger::flush() on shutdown.
        std::thread t([this]() { async_writer_loop(); });
        async_thread_ = std::move(t);
        async_started_ = true;
    }
}

void Logger::stop_async_thread() {
    std::thread to_join;
    {
        std::scoped_lock lk(async_mu_);
        if (!async_started_) return;
        async_stop_ = true;
        to_join = std::move(async_thread_);
        async_started_ = false;
    }
    async_cv_.notify_one();
    if (to_join.joinable()) {
        to_join.join();
    }
}

void Logger::flush() noexcept {
    std::unique_lock lk(async_mu_);
    if (!async_started_) return;
    async_cv_.notify_one();
    // SEC3-MED-06: Wait until both the queue is empty AND any popped batch has finished fwrite/fflush.
    async_empty_cv_.wait(lk, [this]() {
        return (async_queue_.empty() && !async_in_flight_) || async_stop_;
    });
}

void Logger::async_writer_loop() {
    // V166-MED-03: Stack-allocated batch avoids heap allocation at thread startup and pop time
    // so OOM can never escape async_writer_loop() and call std::terminate().
    std::array<std::string, 128> batch;
    size_t batch_len = 0;
    std::string combined;

    while (true) {
        for (size_t i = 0; i < batch_len; ++i) {
            batch[i] = std::string{};
        }
        batch_len = 0;
        uint64_t dropped = 0;
        {
            std::unique_lock lk(async_mu_);
            async_cv_.wait(lk, [this]() { return !async_queue_.empty() || async_stop_; });
            while (!async_queue_.empty() && batch_len < batch.size()) {
                batch[batch_len++] = std::move(async_queue_.front());
                async_queue_.pop_front();
            }
            dropped = async_dropped_;
            async_dropped_ = 0;
            if (batch_len == 0 && dropped == 0 && async_stop_) {
                async_in_flight_ = false;
                async_empty_cv_.notify_all();
                break;
            }
            async_in_flight_ = (batch_len > 0) || dropped > 0;
        }

        // V165-HIGH-02 + V166-MED-03: Guard batch concatenation/formatting against std::bad_alloc
        // so OOM never terminates the async writer thread or leaves async_in_flight_ stuck true.
        try {
            if (combined.capacity() < 16384) {
                combined.reserve(16384);
            }
            combined.clear();
            for (size_t i = 0; i < batch_len; ++i) {
                combined.append(batch[i]);
            }
            if (dropped > 0) {
                const auto now = std::chrono::system_clock::now();
                const auto secs = std::chrono::time_point_cast<std::chrono::seconds>(now);
                const auto ms =
                    std::chrono::duration_cast<std::chrono::milliseconds>(now - secs).count();
                const std::time_t tt = std::chrono::system_clock::to_time_t(secs);
                std::tm utc{};
                ::gmtime_r(&tt, &utc);
                char drop_buf[160]{};
                const int n = std::snprintf(
                    drop_buf, sizeof(drop_buf),
                    "ts=%04d-%02d-%02dT%02d:%02d:%02d.%03lldZ level=warn comp=logger "
                    "msg=\"dropped_debug_lines=%llu\"\n",
                    utc.tm_year + 1900, utc.tm_mon + 1, utc.tm_mday, utc.tm_hour, utc.tm_min,
                    utc.tm_sec, static_cast<long long>(ms),
                    static_cast<unsigned long long>(dropped));
                if (n > 0) {
                    const size_t len =
                        std::min(static_cast<size_t>(n), sizeof(drop_buf) - 1);
                    combined.append(drop_buf, len);
                }
            }

            if (!combined.empty()) {
                std::scoped_lock lk(mu_);
                (void)std::fwrite(combined.data(), 1, combined.size(), sink_);
                (void)std::fflush(sink_);
            }
        } catch (...) {
            // Zero-allocation fallback under OOM: flush already-owned strings directly.
            std::scoped_lock lk(mu_);
            for (size_t i = 0; i < batch_len; ++i) {
                if (!batch[i].empty()) {
                    (void)std::fwrite(batch[i].data(), 1, batch[i].size(), sink_);
                }
            }
            (void)std::fflush(sink_);
        }

        {
            std::scoped_lock lk(async_mu_);
            async_in_flight_ = false;
            if (async_queue_.empty()) {
                async_empty_cv_.notify_all();
            }
        }
    }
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

std::string format_safe_log_uri(std::string_view uri, size_t max_len) {
    if (uri.empty()) {
        return "-";
    }
    const size_t q = uri.find('?');
    const bool has_query = (q != std::string_view::npos);
    std::string_view path = has_query ? uri.substr(0, q) : uri;
    const bool truncated = path.size() > max_len;
    if (truncated) {
        path = path.substr(0, max_len);
    }
    if (!has_query && !truncated) {
        return format_logfmt_value(path);
    }
    std::string tmp;
    tmp.reserve(path.size() + 16);
    tmp.append(path);
    if (truncated) tmp.append("...");
    if (has_query) tmp.append("?<redacted>");
    return format_logfmt_value(tmp);
}

void Logger::write_line(LogLevel lvl, std::string_view component, std::string_view message) {
    if (!log_enabled(lvl)) {
        return;
    }

    // Per-thread cached UTC YYYY-MM-DDTHH:MM:SS prefix (avoids gmtime_r on every log line).
    thread_local std::time_t tl_cached_sec = -1;
    thread_local char tl_sec_prefix[80]{};

    const auto now = std::chrono::system_clock::now();
    const auto secs = std::chrono::time_point_cast<std::chrono::seconds>(now);
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(now - secs).count();
    const std::time_t tt = std::chrono::system_clock::to_time_t(secs);
    if (tt != tl_cached_sec) {
        std::tm utc{};
        ::gmtime_r(&tt, &utc);
        (void)std::snprintf(tl_sec_prefix, sizeof(tl_sec_prefix),
                            "%04d-%02d-%02dT%02d:%02d:%02d",
                            utc.tm_year + 1900, utc.tm_mon + 1, utc.tm_mday,
                            utc.tm_hour, utc.tm_min, utc.tm_sec);
        tl_cached_sec = tt;
    }

    std::string line = std::format(
        "ts={}.{:03d}Z level={} comp={} msg={}\n",
        tl_sec_prefix,
        ms,
        to_string(lvl),
        format_logfmt_value(component),
        format_logfmt_value(message));

    // PERF2-09 + SEC3-MED-05 + SEC4-LOW-05: Route Debug lines through bounded async queue (when
    // writing to stderr) without locking blocking mu_, re-checking custom_sink_ under async_mu_.
    if (lvl == LogLevel::Debug && !custom_sink_.load(std::memory_order_acquire)) {
        bool notify = false;
        bool routed_async = false;
        {
            std::scoped_lock lk(async_mu_);
            if (!custom_sink_.load(std::memory_order_acquire) && !async_stop_) {
                // V166-MED-03: Catch thread-spawn (pids_limit/ENOMEM) and queue-push OOM so debug
                // logging never escapes worker/health threads and terminates the daemon.
                try {
                    ensure_async_thread_locked();
                    routed_async = true;
                    if (async_queue_.size() < kMaxAsyncLines) {
                        notify = async_queue_.empty();
                        async_queue_.push_back(std::move(line));
                    } else {
                        ++async_dropped_;
                    }
                } catch (...) {
                    if (async_started_) {
                        routed_async = true;
                        ++async_dropped_;
                    } else {
                        routed_async = false; // Fall back to non-allocating sync fwrite below
                    }
                }
            }
        }
        if (routed_async) {
            if (notify) {
                async_cv_.notify_one();
            }
            return;
        }
    }

    std::scoped_lock lk(mu_);
    (void)std::fwrite(line.data(), 1, line.size(), sink_);
    (void)std::fflush(sink_);
}

} // namespace httpccache
