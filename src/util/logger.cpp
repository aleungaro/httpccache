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

void Logger::set_async_enabled(bool enabled) noexcept {
    {
        std::scoped_lock lk(async_mu_);
        async_enabled_.store(enabled, std::memory_order_release);
    }
    if (!enabled) {
        flush();
    }
}

void Logger::set_sink_for_test(std::FILE* sink, bool allow_async) noexcept {
    // SEC4-LOW-05: Temporarily force custom_sink_ = true under async_mu_ BEFORE flush() so no
    // concurrent write_line() can enqueue into the async queue targeting the old sink during swap.
    {
        std::scoped_lock lk(async_mu_);
        custom_sink_.store(true, std::memory_order_release);
    }
    flush();
    {
        std::scoped_lock lk(mu_);
        sink_ = sink ? sink : stderr;
    }
    {
        std::scoped_lock lk(async_mu_);
        custom_sink_.store((sink != nullptr) && !allow_async, std::memory_order_release);
    }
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
    // SEC3-MED-06: Wait until queue, pending drop counters, and any popped batch have flushed.
    async_empty_cv_.wait(lk, [this]() {
        return (async_queue_.empty() && async_dropped_normal_ == 0 &&
                fast_dropped_normal_.load(std::memory_order_acquire) == 0 &&
                async_dropped_priority_ == 0 && !async_in_flight_) ||
               async_stop_;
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
        uint64_t dropped_normal = 0;
        uint64_t dropped_priority = 0;
        {
            std::unique_lock lk(async_mu_);
            async_cv_.wait(lk, [this]() {
                return !async_queue_.empty() || async_dropped_normal_ > 0 ||
                       fast_dropped_normal_.load(std::memory_order_acquire) > 0 ||
                       async_dropped_priority_ > 0 || async_stop_;
            });
            while (!async_queue_.empty() && batch_len < batch.size()) {
                batch[batch_len++] = std::move(async_queue_.front());
                async_queue_.pop_front();
            }
            approx_async_depth_.store(async_queue_.size(), std::memory_order_relaxed);
            dropped_normal =
                async_dropped_normal_ + fast_dropped_normal_.exchange(0, std::memory_order_relaxed);
            dropped_priority = async_dropped_priority_;
            async_dropped_normal_ = 0;
            async_dropped_priority_ = 0;
            if (batch_len == 0 && dropped_normal == 0 && dropped_priority == 0 && async_stop_) {
                async_in_flight_ = false;
                async_empty_cv_.notify_all();
                break;
            }
            async_in_flight_ = (batch_len > 0) || dropped_normal > 0 || dropped_priority > 0;
        }

        char drop_buf[224]{};
        size_t drop_len = 0;
        if (dropped_normal > 0 || dropped_priority > 0) {
            const auto now = std::chrono::system_clock::now();
            const auto secs = std::chrono::time_point_cast<std::chrono::seconds>(now);
            const auto ms =
                std::chrono::duration_cast<std::chrono::milliseconds>(now - secs).count();
            const std::time_t tt = std::chrono::system_clock::to_time_t(secs);
            std::tm utc{};
            ::gmtime_r(&tt, &utc);
            const int n = std::snprintf(
                drop_buf, sizeof(drop_buf),
                "ts=%04d-%02d-%02dT%02d:%02d:%02d.%03lldZ level=warn comp=logger "
                "msg=\"dropped_async_lines total=%llu normal=%llu priority=%llu\"\n",
                utc.tm_year + 1900, utc.tm_mon + 1, utc.tm_mday, utc.tm_hour, utc.tm_min,
                utc.tm_sec, static_cast<long long>(ms),
                static_cast<unsigned long long>(dropped_normal + dropped_priority),
                static_cast<unsigned long long>(dropped_normal),
                static_cast<unsigned long long>(dropped_priority));
            if (n > 0) {
                drop_len = std::min(static_cast<size_t>(n), sizeof(drop_buf) - 1);
            }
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
            if (drop_len > 0) {
                combined.append(drop_buf, drop_len);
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
            if (drop_len > 0) {
                (void)std::fwrite(drop_buf, 1, drop_len, sink_);
            }
            (void)std::fflush(sink_);
        }

        {
            std::scoped_lock lk(async_mu_);
            async_in_flight_ = false;
            if (async_queue_.empty() && async_dropped_normal_ == 0 &&
                fast_dropped_normal_.load(std::memory_order_acquire) == 0 &&
                async_dropped_priority_ == 0) {
                async_empty_cv_.notify_all();
            }
        }
    }
}

void append_logfmt_value(std::string& out, std::string_view val) {
    bool needs_quote = val.empty();
    for (char c : val) {
        const auto u = static_cast<unsigned char>(c);
        if (u <= 0x20 || u == 0x7F || c == '"' || c == '=' || c == '\\') {
            needs_quote = true;
            break;
        }
    }
    if (!needs_quote) {
        out.append(val);
        return;
    }

    out.push_back('"');
    for (char c : val) {
        const auto u = static_cast<unsigned char>(c);
        switch (c) {
            case '"':  out.append("\\\""); break;
            case '\\': out.append("\\\\"); break;
            case '\n': out.append("\\n"); break;
            case '\r': out.append("\\r"); break;
            case '\t': out.append("\\t"); break;
            default:
                if (u < 0x20 || u == 0x7F) {
                    static constexpr char kHex[] = "0123456789abcdef";
                    out.append("\\x");
                    out.push_back(kHex[(u >> 4) & 0x0Fu]);
                    out.push_back(kHex[u & 0x0Fu]);
                } else {
                    out.push_back(c);
                }
                break;
        }
    }
    out.push_back('"');
}

std::string format_logfmt_value(std::string_view val) {
    std::string out;
    out.reserve(val.size() + 2);
    append_logfmt_value(out, val);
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

    // #61 PERF-03: Fast-path drop Debug/Info lines BEFORE formatting when the async queue is full.
    if ((lvl == LogLevel::Debug || lvl == LogLevel::Info) &&
        should_fast_drop_normal()) [[unlikely]] {
        return;
    }

    // Per-thread cached UTC YYYY-MM-DDTHH:MM:SS prefix (avoids gmtime_r on every log line).
    thread_local std::time_t tl_cached_sec = -1;
    thread_local char tl_sec_prefix[80]{};
    thread_local size_t tl_sec_prefix_len = 0;

    const auto now = std::chrono::system_clock::now();
    const auto secs = std::chrono::time_point_cast<std::chrono::seconds>(now);
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(now - secs).count();
    const std::time_t tt = std::chrono::system_clock::to_time_t(secs);
    if (tt != tl_cached_sec) {
        std::tm utc{};
        ::gmtime_r(&tt, &utc);
        const int n = std::snprintf(tl_sec_prefix, sizeof(tl_sec_prefix),
                                    "%04d-%02d-%02dT%02d:%02d:%02d",
                                    utc.tm_year + 1900, utc.tm_mon + 1, utc.tm_mday,
                                    utc.tm_hour, utc.tm_min, utc.tm_sec);
        tl_sec_prefix_len =
            (n > 0) ? std::min(static_cast<size_t>(n), sizeof(tl_sec_prefix) - 1) : 0u;
        tl_cached_sec = tt;
    }

    // #61 PERF-03: Format into a single pre-reserved std::string instead of 3 temporary strings.
    const std::string_view lvl_sv = to_string(lvl);
    std::string line;
    line.reserve(64 + lvl_sv.size() + component.size() + message.size());
    line.append("ts=");
    line.append(tl_sec_prefix, tl_sec_prefix_len);
    const unsigned int ms_u = static_cast<unsigned int>(std::clamp<long long>(ms, 0, 999));
    char ms_buf[5]{
        '.',
        static_cast<char>('0' + (ms_u / 100u) % 10u),
        static_cast<char>('0' + (ms_u / 10u) % 10u),
        static_cast<char>('0' + (ms_u % 10u)),
        'Z',
    };
    line.append(ms_buf, sizeof(ms_buf));
    line.append(" level=");
    line.append(lvl_sv);
    line.append(" comp=");
    append_logfmt_value(line, component);
    line.append(" msg=");
    append_logfmt_value(line, message);
    line.push_back('\n');

    // Route all log levels through the bounded async writer queue when async mode is enabled and
    // no synchronous custom test sink is installed. Top kReservedPriorityLines (512) slots are
    // reserved for Warn/Error so Debug/Info floods never drop errors.
    if (async_enabled_.load(std::memory_order_acquire) &&
        !custom_sink_.load(std::memory_order_acquire)) {
        const bool is_priority = (lvl == LogLevel::Warn || lvl == LogLevel::Error);
        constexpr size_t kNormalLimit = kMaxAsyncLines - kReservedPriorityLines;
        const size_t queue_limit = is_priority ? kMaxAsyncLines : kNormalLimit;

        bool notify = false;
        bool routed_async = false;
        {
            std::scoped_lock lk(async_mu_);
            if (async_enabled_.load(std::memory_order_acquire) &&
                !custom_sink_.load(std::memory_order_acquire) && !async_stop_) {
                // V166-MED-03: Catch thread-spawn (pids_limit/ENOMEM) and queue-push OOM so
                // logging never escapes worker/health threads and terminates the daemon.
                try {
                    ensure_async_thread_locked();
                    routed_async = true;
                    if (async_queue_.size() < queue_limit) {
                        notify = async_queue_.empty() && async_dropped_normal_ == 0 &&
                                 async_dropped_priority_ == 0;
                        async_queue_.push_back(std::move(line));
                        approx_async_depth_.store(async_queue_.size(), std::memory_order_relaxed);
                    } else {
                        notify = async_queue_.empty() && async_dropped_normal_ == 0 &&
                                 async_dropped_priority_ == 0;
                        if (is_priority) {
                            ++async_dropped_priority_;
                            total_dropped_priority_.fetch_add(1, std::memory_order_relaxed);
                        } else {
                            ++async_dropped_normal_;
                            total_dropped_normal_.fetch_add(1, std::memory_order_relaxed);
                        }
                    }
                } catch (...) {
                    if (async_started_) {
                        routed_async = true;
                        notify = async_queue_.empty() && async_dropped_normal_ == 0 &&
                                 async_dropped_priority_ == 0;
                        if (is_priority) {
                            ++async_dropped_priority_;
                            total_dropped_priority_.fetch_add(1, std::memory_order_relaxed);
                        } else {
                            ++async_dropped_normal_;
                            total_dropped_normal_.fetch_add(1, std::memory_order_relaxed);
                        }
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
