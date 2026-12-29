#include "test_framework.hpp"

#include "util/buffer.hpp"
#include "util/clock.hpp"
#include "util/error.hpp"
#include "util/hash.hpp"
#include "util/logger.hpp"
#include "util/secure_zero.hpp"
#include "util/stats.hpp"
#include "util/string_util.hpp"
#include "util/unique_fd.hpp"

#include <array>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <fcntl.h>
#include <string>
#include <thread>
#include <unistd.h>
#include <unordered_map>
#include <vector>

using namespace httpccache;

TEST(Error, FormatAndExpected) {
    const Error e1 = Error::make(ErrorCode::ParseError, "bad header");
    EXPECT_EQ(e1.code, ErrorCode::ParseError);
    EXPECT_EQ(e1.format(), "[ParseError] bad header");

    const Error e2 = Error::make_at(ErrorCode::ConfigError, 12, 5, "unknown key");
    EXPECT_EQ(e2.format(), "[ConfigError] line 12:5: unknown key");

    const Error e3 = Error::from_errno(ENOENT, "open");
    EXPECT_EQ(e3.code, ErrorCode::IoError);
    EXPECT_EQ(e3.sys_errno, ENOENT);
    EXPECT_TRUE(e3.message.find("open:") != std::string::npos);

    Result<int> ok = 42;
    ASSERT_OK(ok);
    EXPECT_EQ(*ok, 42);

    Result<int> bad = std::unexpected(e1);
    EXPECT_ERR(bad);
}

TEST(UniqueFd, OwnershipAndMove) {
    int fds[2]{-1, -1};
    ASSERT_EQ(::pipe2(fds, O_CLOEXEC), 0);

    UniqueFd rfd(fds[0]);
    UniqueFd wfd(fds[1]);
    ASSERT_TRUE(rfd.valid());
    ASSERT_TRUE(static_cast<bool>(wfd));

    const int raw_r = rfd.get();
    UniqueFd moved_r = std::move(rfd);
    EXPECT_FALSE(rfd.valid());
    EXPECT_EQ(rfd.get(), -1);
    EXPECT_EQ(moved_r.get(), raw_r);

    const char byte = 'X';
    EXPECT_EQ(::write(wfd.get(), &byte, 1), 1);
    char out = 0;
    EXPECT_EQ(::read(moved_r.get(), &out, 1), 1);
    EXPECT_EQ(out, 'X');

    const int released = wfd.release();
    EXPECT_FALSE(wfd.valid());
    EXPECT_GE(released, 0);
    EXPECT_EQ(::close(released), 0);

    moved_r.reset();
    EXPECT_FALSE(moved_r.valid());
    // Descriptor should now be closed.
    EXPECT_EQ(::fcntl(raw_r, F_GETFD), -1);
    EXPECT_EQ(errno, EBADF);
}

TEST(Clock, FakeClockDeterministic) {
    FakeClock clk(1'700'000'000, 500'000'000);
    EXPECT_EQ(clk.now_wall_epoch_s(), 1'700'000'000);
    EXPECT_EQ(clk.now_mono_ns(), 500'000'000);

    clk.advance(std::chrono::seconds(10));
    EXPECT_EQ(clk.now_wall_epoch_s(), 1'700'000'010);
    EXPECT_EQ(clk.now_mono_ns(), 10'500'000'000LL);

    clk.advance_mono_only(std::chrono::milliseconds(250));
    EXPECT_EQ(clk.now_wall_epoch_s(), 1'700'000'010);
    EXPECT_EQ(clk.now_mono_ns(), 10'750'000'000LL);

    // SystemClock sanity check
    EXPECT_GT(SystemClock::instance().now_wall_epoch_s(), 1'700'000'000);
}

TEST(StringUtil, AsciiAndParsers) {
    EXPECT_EQ(ascii_lower('Z'), 'z');
    EXPECT_EQ(ascii_lower('a'), 'a');
    EXPECT_EQ(ascii_to_lower("Content-Type"), "content-type");
    EXPECT_TRUE(ascii_iequals("Cache-Control", "cache-control"));
    EXPECT_FALSE(ascii_iequals("Cache-Control", "cache-contro"));
    EXPECT_TRUE(ascii_istarts_with("Max-Age=60", "max-age="));
    EXPECT_FALSE(ascii_istarts_with("max", "max-age"));

    EXPECT_EQ(trim_ows(" \t hello world \t "), "hello world");
    EXPECT_EQ(trim_ows("   \t"), "");

    EXPECT_TRUE(is_tchar('a'));
    EXPECT_TRUE(is_tchar('-'));
    EXPECT_FALSE(is_tchar(' '));
    EXPECT_FALSE(is_tchar(':'));
    EXPECT_FALSE(is_tchar('\r'));

    EXPECT_EQ(parse_uint64_strict("0"), 0ULL);
    EXPECT_EQ(parse_uint64_strict("18446744073709551615"), 18446744073709551615ULL);
    EXPECT_FALSE(parse_uint64_strict("18446744073709551616").has_value());
    EXPECT_FALSE(parse_uint64_strict("").has_value());
    EXPECT_FALSE(parse_uint64_strict("+5").has_value());
    EXPECT_FALSE(parse_uint64_strict(" 5").has_value());
    EXPECT_FALSE(parse_uint64_strict("5, 5").has_value());

    EXPECT_EQ(parse_hex_uint64_strict("0"), 0ULL);
    EXPECT_EQ(parse_hex_uint64_strict("deadBEEF"), 0xDEADBEEFULL);
    EXPECT_EQ(parse_hex_uint64_strict("ffffffffffffffff"), 0xFFFFFFFFFFFFFFFFULL);
    EXPECT_FALSE(parse_hex_uint64_strict("10000000000000000").has_value());
    EXPECT_FALSE(parse_hex_uint64_strict("0x10").has_value());
}

TEST(Hash, SipHash24ReferenceVectors) {
    // Official SipHash-2-4 reference key: 00 01 02 ... 0f (little-endian)
    constexpr SipHashKey key{0x0706050403020100ULL, 0x0f0e0d0c0b0a0908ULL};

    std::array<std::byte, 16> msg{};
    for (size_t i = 0; i < msg.size(); ++i) {
        msg[i] = static_cast<std::byte>(i);
    }

    EXPECT_EQ(siphash24(std::span<const std::byte>{msg.data(), 0}, key), 0x726fdb47dd0e0e31ULL);
    EXPECT_EQ(siphash24(std::span<const std::byte>{msg.data(), 1}, key), 0x74f839c593dc67fdULL);
    EXPECT_EQ(siphash24(std::span<const std::byte>{msg.data(), 2}, key), 0x0d6c8009d9a94f5aULL);
    EXPECT_EQ(siphash24(std::span<const std::byte>{msg.data(), 15}, key), 0xa129ca6149be45e5ULL);

    // Transparent lookup map works with string_view without allocating std::string
    std::unordered_map<std::string, int, TransparentStringHash, TransparentStringEqual> m;
    m.emplace("example.com", 7);
    const std::string_view probe = "example.com";
    const auto it = m.find(probe);
    ASSERT_TRUE(it != m.end());
    EXPECT_EQ(it->second, 7);
}

TEST(Hash, Crc32cReferenceVectors) {
    EXPECT_EQ(crc32c(""), 0x00000000u);
    EXPECT_EQ(crc32c("123456789"), 0xE3069283u);

    std::array<std::byte, 32> zeros{};
    EXPECT_EQ(crc32c(zeros), 0x8A9136AAu);

    std::array<std::byte, 32> ones{};
    ones.fill(std::byte{0xFF});
    EXPECT_EQ(crc32c(ones), 0x62A8AB43u);

    // Incremental update matches single-shot
    constexpr std::string_view part1 = "1234";
    constexpr std::string_view part2 = "56789";
    uint32_t c = crc32c_update(0u, std::as_bytes(std::span<const char>{part1.data(), part1.size()}));
    c = crc32c_update(c, std::as_bytes(std::span<const char>{part2.data(), part2.size()}));
    EXPECT_EQ(c, 0xE3069283u);
}

TEST(IoBuffer, AppendConsumeCompactAndCap) {
    IoBuffer buf(16, 4);
    EXPECT_TRUE(buf.empty());
    EXPECT_EQ(buf.max_capacity(), 16u);

    ASSERT_TRUE(buf.append("hello"));
    EXPECT_EQ(buf.size(), 5u);
    EXPECT_EQ(buf.readable_str(), "hello");

    buf.consume(3);
    EXPECT_EQ(buf.readable_str(), "lo");

    // Appending 14 bytes fits within max_capacity (2 + 14 == 16) after compaction
    ASSERT_TRUE(buf.append("0123456789abcd"));
    EXPECT_EQ(buf.size(), 16u);
    EXPECT_EQ(buf.remaining_capacity(), 0u);
    EXPECT_EQ(buf.readable_str(), "lo0123456789abcd");

    // Exceeding hard cap is rejected without corrupting existing bytes
    EXPECT_FALSE(buf.append("!"));
    EXPECT_EQ(buf.readable_str(), "lo0123456789abcd");

    buf.consume(16);
    EXPECT_TRUE(buf.empty());
    EXPECT_EQ(buf.remaining_capacity(), 16u);
}

TEST(Logger, LogfmtQuotingAndLevelFilter) {
    EXPECT_EQ(format_logfmt_value("simple"), "simple");
    EXPECT_EQ(format_logfmt_value("hello world"), "\"hello world\"");
    EXPECT_EQ(format_logfmt_value("a=\"b\"\n"), "\"a=\\\"b\\\"\\n\"");
    EXPECT_EQ(format_logfmt_value(""), "\"\"");
    {
        std::string appended;
        append_logfmt_value(appended, "plain");
        appended.push_back('|');
        append_logfmt_value(appended, "a=b c");
        EXPECT_EQ(appended, "plain|\"a=b c\"");
    }

    EXPECT_EQ(parse_log_level("DEBUG"), LogLevel::Debug);
    EXPECT_EQ(parse_log_level("warn"), LogLevel::Warn);
    EXPECT_FALSE(parse_log_level("verbose").has_value());

    // Capture output to an in-memory FILE* via fmemopen (POSIX)
    char sink_buf[512]{};
    std::FILE* mem = ::fmemopen(sink_buf, sizeof(sink_buf) - 1, "w");
    ASSERT_TRUE(mem != nullptr);

    auto& logger = Logger::instance();
    const LogLevel prev = logger.level();
    logger.set_sink_for_test(mem);
    logger.set_level(LogLevel::Warn);

    log_info("test", "filtered out");
    log_warn("test", "kept message id={}", 7);

    logger.set_sink_for_test(nullptr);
    logger.set_level(prev);
    (void)std::fclose(mem);

    const std::string output(sink_buf);
    EXPECT_TRUE(output.find("filtered out") == std::string::npos);
    EXPECT_TRUE(output.find("level=warn comp=test msg=\"kept message id=7\"") != std::string::npos);
}

TEST(Stats, MultithreadedAggregation) {
    std::vector<WorkerStats> workers(4);
    {
        std::vector<std::jthread> threads;
        for (size_t i = 0; i < workers.size(); ++i) {
            threads.emplace_back([&workers, i]() {
                for (int k = 0; k < 1000; ++k) {
                    WorkerStats::inc(workers[i].requests_total);
                    WorkerStats::inc(workers[i].l0_hits);
                }
            });
        }
    }

    const StatsSnapshot snap = StatsSnapshot::aggregate(workers);
    EXPECT_EQ(snap.requests_total, 4000ULL);
    EXPECT_EQ(snap.l0_hits, 4000ULL);
    EXPECT_TRUE(snap.format_logfmt().find("requests=4000 l0_hits=4000") != std::string::npos);
}

TEST(Hash, Crc32cThreeWayHardwareMatchesSoftwareExact) {
    // PERF3-H6: Verify 3-way parallel SSE4.2 CRC32C matches software bit-for-bit across
    // stripe boundaries (3 * 512 = 1536 bytes), unaligned tails, and incremental updates.
    constexpr size_t kLengths[] = {
        0, 1, 7, 8, 9, 63, 64, 511, 512, 513, 1535, 1536, 1537, 3072, 4096, 8192, 16385, 65536};
    std::vector<std::byte> buf(65536);
    uint64_t x = 0x123456789abcdef0ULL;
    for (size_t i = 0; i < buf.size(); ++i) {
        x = x * 6364136223846793005ULL + 1442695040888963407ULL;
        buf[i] = static_cast<std::byte>(x >> 56);
    }

    for (size_t len : kLengths) {
        const auto slice = std::span<const std::byte>(buf.data(), len);
        const uint32_t hw = crc32c_update(0u, slice);
        const uint32_t sw = crc32c_update_sw(0u, slice);
        EXPECT_EQ(hw, sw);
        // Also test non-zero initial CRC chaining (e.g. split at len / 3).
        const size_t split = len / 3;
        const uint32_t hw_inc = crc32c_update(crc32c_update(0u, slice.first(split)),
                                              slice.subspan(split));
        EXPECT_EQ(hw_inc, sw);
    }

    const SipHashKey k{0x0706050403020100ULL, 0x0f0e0d0c0b0a0908ULL};
    using namespace std::string_view_literals;
    EXPECT_EQ(siphash13("GET\0http\0a.com\0/items"sv, k), siphash13("GET\0http\0a.com\0/items"sv, k));
    EXPECT_NE(siphash13("GET\0http\0a.com\0/items"sv, k), siphash13("GET\0http\0a.com\0/item2"sv, k));
}

TEST(IoBuffer, PrepareWriteClampsToDesiredCap) {
    // V1610-MED-01: prepare_write(desired) must never return a span larger than desired even after
    // the buffer has grown to max_capacity_.
    IoBuffer buf(65536, 65536);
    auto sp1 = buf.prepare_write(100);
    EXPECT_EQ(sp1.size(), 100u);
    buf.commit(100);
    auto sp2 = buf.prepare_write(16384);
    EXPECT_EQ(sp2.size(), 16384u);
}

TEST(Logger, AsyncAllLevelsAndPriorityHeadroom) {
    int fds[2]{-1, -1};
    ASSERT_EQ(::pipe2(fds, O_CLOEXEC), 0);
    UniqueFd rfd(fds[0]);

    // Pre-fill the kernel pipe buffer completely so the async writer blocks on its first fwrite,
    // verifying that producer threads never stall and that Warn/Error preserve 512-slot headroom
    // during a Debug/Info burst.
    const int orig_flags = ::fcntl(fds[1], F_GETFL, 0);
    ASSERT_GE(orig_flags, 0);
    ASSERT_EQ(::fcntl(fds[1], F_SETFL, orig_flags | O_NONBLOCK), 0);
    std::array<char, 4096> filler{};
    filler.fill('P');
    size_t prefill_bytes = 0;
    while (true) {
        const ssize_t n = ::write(fds[1], filler.data(), filler.size());
        if (n > 0) {
            prefill_bytes += static_cast<size_t>(n);
        } else {
            ASSERT_TRUE(errno == EAGAIN || errno == EWOULDBLOCK);
            break;
        }
    }
    ASSERT_EQ(::fcntl(fds[1], F_SETFL, orig_flags), 0);

    std::FILE* pipe_out = ::fdopen(fds[1], "w");
    ASSERT_TRUE(pipe_out != nullptr);
    (void)std::setvbuf(pipe_out, nullptr, _IONBF, 0);

    auto& logger = Logger::instance();
    const LogLevel prev_level = logger.level();
    const uint64_t prev_norm_drops = logger.dropped_normal_total();
    const uint64_t prev_prio_drops = logger.dropped_priority_total();

    logger.set_sink_for_test(pipe_out, /*allow_async=*/true);
    logger.set_level(LogLevel::Debug);

    const auto t0 = std::chrono::steady_clock::now();
    log_info("async_test", "info_sentinel_before");
    std::this_thread::sleep_for(std::chrono::milliseconds(15));

    // Burst 4000 Debug + 20 Info lines (> kMaxAsyncLines - kReservedPriorityLines = 3584).
    for (int i = 0; i < 4000; ++i) {
        log_debug("async_test", "burst_dbg_{}", i);
    }
    for (int i = 0; i < 20; ++i) {
        log_info("async_test", "burst_info_{}", i);
    }
    // Emit 50 Warn + 50 Error lines; all 100 must fit cleanly in the 512 reserved priority slots.
    for (int i = 0; i < 50; ++i) {
        log_warn("async_test", "prio_warn_{}", i);
        log_error("async_test", "prio_err_{}", i);
    }
    const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                std::chrono::steady_clock::now() - t0)
                                .count();
    EXPECT_LT(elapsed_ms, 2000);

    // Drain the read end on a helper thread so flush() can drain the writer completely.
    std::string raw_read;
    std::jthread reader([&]() {
        char buf[8192];
        while (true) {
            const ssize_t n = ::read(rfd.get(), buf, sizeof(buf));
            if (n > 0) {
                raw_read.append(buf, static_cast<size_t>(n));
            } else if (n < 0 && errno == EINTR) {
                continue;
            } else {
                break;
            }
        }
    });

    logger.flush();
    logger.set_sink_for_test(nullptr);
    logger.set_level(prev_level);
    (void)std::fclose(pipe_out); // Closes write end -> EOF for reader thread
    reader.join();

    ASSERT_GE(raw_read.size(), prefill_bytes);
    const std::string_view log_output = std::string_view(raw_read).substr(prefill_bytes);

    EXPECT_TRUE(log_output.find("info_sentinel_before") != std::string_view::npos);
    EXPECT_TRUE(log_output.find("dropped_async_lines") != std::string_view::npos);
    for (int i = 0; i < 50; ++i) {
        EXPECT_TRUE(log_output.find("prio_warn_" + std::to_string(i)) != std::string_view::npos);
        EXPECT_TRUE(log_output.find("prio_err_" + std::to_string(i)) != std::string_view::npos);
    }
    EXPECT_GT(logger.dropped_normal_total(), prev_norm_drops);
    EXPECT_EQ(logger.dropped_priority_total(), prev_prio_drops);
}

TEST(Stats, V210ExpandedSlisSplitHistogramsAndEntityCounters) {
    std::vector<WorkerStats> workers(2);

    // Worker 0: split hit/miss latencies, status classes, H2/TLS/abuse counters, routes & upstreams.
    workers[0].record_latency_ns(250'000ULL, /*is_cache_hit=*/true);    // 250us -> bucket 0 (<=500us)
    workers[0].record_latency_ns(7'500'000ULL, /*is_cache_hit=*/false); // 7500us -> bucket 4 (<=10000us)
    workers[0].record_latency_us(15'000'000ULL);                        // +Inf bucket 14 (>10s)

    workers[0].record_status(200);
    workers[0].record_status(204);
    workers[0].record_status(304);
    workers[0].record_status(404);
    workers[0].record_status(429);
    workers[0].record_status(500);
    workers[0].record_status(502);
    workers[0].record_status(504);

    WorkerStats::set_gauge(workers[0].active_h2_streams, 12);
    WorkerStats::add_gauge(workers[0].active_h2_streams, -2);
    WorkerStats::inc(workers[0].h2_stream_cap_rejects, 3);
    WorkerStats::inc(workers[0].per_ip_conn_rejects, 4);
    WorkerStats::inc(workers[0].h2_goaway_sent, 5);
    WorkerStats::inc(workers[0].h2_rst_streams, 6);
    WorkerStats::inc(workers[0].tls_handshake_errors, 7);

    workers[0].record_route_request(0, true, 200);
    workers[0].record_route_request(0, false, 502);
    workers[0].record_route_request(kMaxMetricRoutes, true, 500); // Out-of-bounds safely ignored
    workers[0].record_upstream_request(1, false, 504);
    workers[0].record_upstream_request(kMaxMetricUpstreams + 5, false, 500); // Out-of-bounds safely ignored

    // Worker 1: additional counts to test cross-worker aggregation.
    workers[1].record_latency_ns(400'000ULL, /*is_cache_hit=*/true);     // 400us -> bucket 0
    workers[1].record_latency_ns(15'000'000ULL, /*is_cache_hit=*/false); // 15000us -> bucket 5 (<=25000us)
    workers[1].record_status(200);
    workers[1].record_status(429);
    workers[1].record_status(502);
    WorkerStats::set_gauge(workers[1].active_h2_streams, 5);
    WorkerStats::inc(workers[1].h2_stream_cap_rejects, 1);
    workers[1].record_route_request(0, true, 200);
    workers[1].record_upstream_request(1, true, 200);

    const StatsSnapshot snap = StatsSnapshot::aggregate(workers);

    // Split latency histograms + derived total histogram parity (latency = hit + miss).
    EXPECT_EQ(snap.hit_latency_count, 2ULL);
    EXPECT_EQ(snap.hit_latency_buckets[0], 2ULL);
    EXPECT_EQ(snap.hit_latency_sum_us, 650ULL);

    EXPECT_EQ(snap.miss_latency_count, 3ULL);
    EXPECT_EQ(snap.miss_latency_buckets[4], 1ULL);
    EXPECT_EQ(snap.miss_latency_buckets[5], 1ULL);
    EXPECT_EQ(snap.miss_latency_buckets[kLatencyBucketCount - 1], 1ULL);
    EXPECT_EQ(snap.miss_latency_sum_us, 15'022'500ULL);

    EXPECT_EQ(snap.latency_count, 5ULL);
    EXPECT_EQ(snap.latency_buckets[0], 2ULL);
    EXPECT_EQ(snap.latency_buckets[4], 1ULL);
    EXPECT_EQ(snap.latency_buckets[5], 1ULL);
    EXPECT_EQ(snap.latency_buckets[kLatencyBucketCount - 1], 1ULL);
    EXPECT_EQ(snap.latency_sum_us, 15'023'150ULL);
    for (size_t i = 0; i < kLatencyBucketCount; ++i) {
        EXPECT_EQ(snap.latency_buckets[i],
                  snap.hit_latency_buckets[i] + snap.miss_latency_buckets[i]);
    }
    EXPECT_EQ(snap.latency_sum_us, snap.hit_latency_sum_us + snap.miss_latency_sum_us);

    // Status-class counters.
    EXPECT_EQ(snap.status_2xx, 3ULL);
    EXPECT_EQ(snap.status_3xx, 1ULL);
    EXPECT_EQ(snap.status_4xx, 3ULL);
    EXPECT_EQ(snap.status_429, 2ULL);
    EXPECT_EQ(snap.status_5xx, 4ULL);
    EXPECT_EQ(snap.status_502, 2ULL);
    EXPECT_EQ(snap.status_504, 1ULL);

    // H2 / TLS / abuse counters & gauges.
    EXPECT_EQ(snap.active_h2_streams, 15LL);
    EXPECT_EQ(snap.h2_stream_cap_rejects, 4ULL);
    EXPECT_EQ(snap.per_ip_conn_rejects, 4ULL);
    EXPECT_EQ(snap.h2_goaway_sent, 5ULL);
    EXPECT_EQ(snap.h2_rst_streams, 6ULL);
    EXPECT_EQ(snap.tls_handshake_errors, 7ULL);

    // Bounded per-route & per-upstream counters.
    EXPECT_EQ(snap.route_stats[0].requests, 3ULL);
    EXPECT_EQ(snap.route_stats[0].hits, 2ULL);
    EXPECT_EQ(snap.route_stats[0].errors_5xx, 1ULL);
    EXPECT_EQ(snap.upstream_stats[1].requests, 2ULL);
    EXPECT_EQ(snap.upstream_stats[1].hits, 1ULL);
    EXPECT_EQ(snap.upstream_stats[1].errors_5xx, 1ULL);

    // Logfmt includes new counters cleanly.
    const std::string logfmt = snap.format_logfmt();
    EXPECT_TRUE(logfmt.find("active_h2_streams=15") != std::string::npos);
    EXPECT_TRUE(logfmt.find("status_502=2 status_504=1") != std::string::npos);
    EXPECT_TRUE(logfmt.find("h2_cap_rejects=4 per_ip_rejects=4") != std::string::npos);
    EXPECT_TRUE(logfmt.find("tls_hs_err=7") != std::string::npos);
}

TEST(Stats, V221FifteenLatencyBucketsLabelsAndSecureZero) {
    EXPECT_EQ(kLatencyBucketCount, 15u);
    EXPECT_EQ(stats::kLatencyBucketLabels.size(), 15u);
    EXPECT_EQ(kLatencyBucketLabels[10], "1");
    EXPECT_EQ(kLatencyBucketLabels[11], "2.5");
    EXPECT_EQ(kLatencyBucketLabels[12], "5");
    EXPECT_EQ(kLatencyBucketLabels[13], "10");
    EXPECT_EQ(kLatencyBucketLabels[14], "+Inf");

    EXPECT_EQ(WorkerStats::latency_bucket_index(1'000'000ULL), 10u);
    EXPECT_EQ(WorkerStats::latency_bucket_index(2'500'000ULL), 11u);
    EXPECT_EQ(WorkerStats::latency_bucket_index(5'000'000ULL), 12u);
    EXPECT_EQ(WorkerStats::latency_bucket_index(10'000'000ULL), 13u);
    EXPECT_EQ(WorkerStats::latency_bucket_index(10'000'001ULL), 14u);

    std::vector<WorkerStats> workers(1);
    workers[0].record_latency_us(2'500'000ULL, false);
    workers[0].record_latency_us(5'000'000ULL, false);
    workers[0].record_latency_us(10'000'000ULL, false);
    workers[0].record_latency_us(12'000'000ULL, false);
    workers[0].record_latency_us(200ULL, true);
    const StatsSnapshot snap = StatsSnapshot::aggregate(workers);
    EXPECT_EQ(snap.latency_buckets[0], 1u);
    EXPECT_EQ(snap.latency_buckets[11], 1u);
    EXPECT_EQ(snap.latency_buckets[12], 1u);
    EXPECT_EQ(snap.latency_buckets[13], 1u);
    EXPECT_EQ(snap.latency_buckets[14], 1u);
    EXPECT_EQ(snap.latency_count, 5u);
    EXPECT_EQ(snap.latency_sum_us, 29'500'200ULL);

    // Verify util::secure_zero and util::secure_zero_string wipe memory cleanly.
    char buf[32];
    std::memset(buf, 0x5A, sizeof(buf));
    util::secure_zero(buf, sizeof(buf));
    for (char c : buf) {
        EXPECT_EQ(c, '\0');
    }
    std::string secret(64, 'S');
    const char* raw_ptr = secret.data();
    util::secure_zero_string(secret);
    EXPECT_TRUE(secret.empty());
    // Capacity still holds wiped bytes until string destruction.
    EXPECT_EQ(raw_ptr[0], '\0');
}

TEST(Stats, V240ShieldCountersAndHotCacheLinePreservation) {
    // Preserve hot L0 CL0-CL2 cache-line layout: requests_total..hit_latency_buckets stay at top.
    static_assert(offsetof(WorkerStats, requests_total) == 0);
    static_assert(offsetof(WorkerStats, hit_latency_buckets) < 64);

    std::vector<WorkerStats> workers(2);
    WorkerStats::inc(workers[0].shield_ip_denied, 3);
    WorkerStats::inc(workers[0].shield_rate_limited, 5);
    WorkerStats::inc(workers[0].shield_tls_rate_limited, 2);
    WorkerStats::inc(workers[0].shield_rule_blocked, 7);
    WorkerStats::inc(workers[0].shield_shadow_matches, 11);

    WorkerStats::inc(workers[1].shield_ip_denied, 1);
    WorkerStats::inc(workers[1].shield_rate_limited, 4);
    WorkerStats::inc(workers[1].shield_tls_rate_limited, 6);
    WorkerStats::inc(workers[1].shield_rule_blocked, 3);
    WorkerStats::inc(workers[1].shield_shadow_matches, 9);

    const StatsSnapshot snap = StatsSnapshot::aggregate(workers);
    EXPECT_EQ(snap.shield_ip_denied, 4ULL);
    EXPECT_EQ(snap.shield_rate_limited, 9ULL);
    EXPECT_EQ(snap.shield_tls_rate_limited, 8ULL);
    EXPECT_EQ(snap.shield_rule_blocked, 10ULL);
    EXPECT_EQ(snap.shield_shadow_matches, 20ULL);

    const std::string logfmt = snap.format_logfmt();
    EXPECT_TRUE(logfmt.find("shield_ip_denied=4") != std::string::npos);
    EXPECT_TRUE(logfmt.find("shield_rate_limited=9") != std::string::npos);
    EXPECT_TRUE(logfmt.find("shield_tls_rate_limited=8") != std::string::npos);
    EXPECT_TRUE(logfmt.find("shield_rule_blocked=10") != std::string::npos);
    EXPECT_TRUE(logfmt.find("shield_shadow_matches=20") != std::string::npos);
}

TEST(Stats, V302SecureZeroStringSsoPostMoveAndEntityStatsCacheLineAlignment) {
    // #229 #7: entity_stats must start on a 64B cache-line boundary (CL5, offset 320) so
    // entity_stats[0] (48B) fits completely within a single cache line.
    static_assert(alignof(WorkerStats) >= 64);
    static_assert(sizeof(EntityPairCounters) == 48);
    static_assert(offsetof(WorkerStats, entity_stats) % 64 == 0);
    static_assert((offsetof(WorkerStats, entity_stats) % 64) + sizeof(EntityPairCounters) <= 64);
    EXPECT_EQ(offsetof(WorkerStats, entity_stats) % 64, 0u);
    EXPECT_EQ(offsetof(WorkerStats, entity_stats), 320u);

    // #229 #5: secure_zero_string() must wipe full capacity() including moved-from SSO buffers
    // and trailing bytes beyond current size() after truncation.
    {
        std::string src = "tok-sso-1234"; // Fits in SSO on both libstdc++ (15B) and libc++ (22B)
        const size_t cap = src.capacity();
        ASSERT_GT(cap, 0u);
        std::string dst = std::move(src);
        EXPECT_TRUE(src.empty());
        util::secure_zero_string(src);
        EXPECT_TRUE(src.empty());
        const volatile unsigned char* raw =
            reinterpret_cast<const volatile unsigned char*>(src.data());
        for (size_t i = 0; i < src.capacity(); ++i) {
            EXPECT_EQ(static_cast<unsigned int>(raw[i]), 0u);
        }
        util::secure_zero_string(dst);
        const volatile unsigned char* dst_raw =
            reinterpret_cast<const volatile unsigned char*>(dst.data());
        for (size_t i = 0; i < dst.capacity(); ++i) {
            EXPECT_EQ(static_cast<unsigned int>(dst_raw[i]), 0u);
        }
    }

    {
        std::string s(64, 'K');
        const size_t cap = s.capacity();
        s.resize(4); // Trailing 60 bytes still contain 'K' in buffer
        util::secure_zero_string(s);
        EXPECT_TRUE(s.empty());
        const volatile unsigned char* raw =
            reinterpret_cast<const volatile unsigned char*>(s.data());
        for (size_t i = 0; i < cap; ++i) {
            EXPECT_EQ(static_cast<unsigned int>(raw[i]), 0u);
        }
    }
}
