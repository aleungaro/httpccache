#pragma once

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <format>
#include <span>
#include <string>

namespace httpccache {

// Request latency histogram upper bounds in microseconds (11 finite buckets + 1 +Inf bucket = 12).
// WorkerStats::latency_buckets stores NON-CUMULATIVE per-bucket counts (single O(1) write per
// request on hot path; Prometheus exporters accumulate running sums so buckets are always
// monotonic even under lock-free relaxed reads).
inline constexpr std::array<uint64_t, 11> kLatencyBucketBoundsUs = {
    500, 1'000, 2'000, 5'000, 10'000, 25'000, 50'000, 100'000, 250'000, 500'000, 1'000'000,
};
inline constexpr size_t kLatencyBucketCount = kLatencyBucketBoundsUs.size() + 1;

// Cache-line-aligned per-worker counters, live gauges, and latency histogram (relaxed single-writer
// updates on worker thread; aggregated cleanly on SIGUSR1 / SIGTERM / /metrics without contention).
struct alignas(64) WorkerStats {
    std::atomic<uint64_t> requests_total{0};
    std::atomic<uint64_t> l0_hits{0};
    std::atomic<uint64_t> l1_hits{0};
    std::atomic<uint64_t> l2_hits{0};
    std::atomic<uint64_t> misses{0};
    std::atomic<uint64_t> revalidations_304{0};
    std::atomic<uint64_t> coalesced_waiters{0};
    std::atomic<uint64_t> bypasses{0};
    std::atomic<uint64_t> invalidations{0};
    std::atomic<uint64_t> upstream_errors{0};
    std::atomic<uint64_t> client_errors{0};
    std::atomic<uint64_t> l1_evictions_small{0};
    std::atomic<uint64_t> l1_evictions_main{0};
    std::atomic<uint64_t> l2_writes{0};
    std::atomic<uint64_t> l2_write_drops{0};
    std::atomic<uint64_t> l2_read_sheds{0};

    // v1.7.0 counters
    std::atomic<uint64_t> stale_while_revalidate_hits{0};
    std::atomic<uint64_t> stale_if_error_hits{0};
    std::atomic<uint64_t> upstream_timeouts{0};
    std::atomic<uint64_t> purge_requests{0};
    std::atomic<uint64_t> purge_evictions{0};

    // v1.7.0 live gauges
    std::atomic<int64_t> active_connections{0};
    std::atomic<int64_t> idle_pool_connections{0};

    // v1.7.0 12-bucket request latency histogram (non-cumulative per-bucket counts)
    std::array<std::atomic<uint64_t>, kLatencyBucketCount> latency_buckets{};
    std::atomic<uint64_t> latency_sum_us{0};
    std::atomic<uint64_t> latency_count{0};

    static void inc(std::atomic<uint64_t>& counter, uint64_t delta = 1) noexcept {
        // Single-writer per-worker counter: plain load+store avoids x86 `lock addq`.
        counter.store(counter.load(std::memory_order_relaxed) + delta, std::memory_order_relaxed);
    }

    static void set_gauge(std::atomic<int64_t>& gauge, int64_t value) noexcept {
        gauge.store(value, std::memory_order_relaxed);
    }

    static void add_gauge(std::atomic<int64_t>& gauge, int64_t delta) noexcept {
        gauge.store(gauge.load(std::memory_order_relaxed) + delta, std::memory_order_relaxed);
    }

    void record_latency_us(uint64_t us) noexcept {
        size_t bucket = kLatencyBucketBoundsUs.size(); // +Inf bucket (index 11)
        for (size_t i = 0; i < kLatencyBucketBoundsUs.size(); ++i) {
            if (us <= kLatencyBucketBoundsUs[i]) {
                bucket = i;
                break;
            }
        }
        inc(latency_buckets[bucket]);
        inc(latency_sum_us, us);
        inc(latency_count);
    }
};

struct StatsSnapshot {
    uint64_t requests_total{0};
    uint64_t l0_hits{0};
    uint64_t l1_hits{0};
    uint64_t l2_hits{0};
    uint64_t misses{0};
    uint64_t revalidations_304{0};
    uint64_t coalesced_waiters{0};
    uint64_t bypasses{0};
    uint64_t invalidations{0};
    uint64_t upstream_errors{0};
    uint64_t client_errors{0};
    uint64_t l1_evictions_small{0};
    uint64_t l1_evictions_main{0};
    uint64_t l2_writes{0};
    uint64_t l2_write_drops{0};
    uint64_t l2_read_sheds{0};

    // v1.7.0 counters
    uint64_t stale_while_revalidate_hits{0};
    uint64_t stale_if_error_hits{0};
    uint64_t upstream_timeouts{0};
    uint64_t purge_requests{0};
    uint64_t purge_evictions{0};

    // v1.7.0 live gauges
    int64_t active_connections{0};
    int64_t idle_pool_connections{0};

    // v1.7.0 12-bucket request latency histogram (non-cumulative per-bucket counts)
    std::array<uint64_t, kLatencyBucketCount> latency_buckets{};
    uint64_t latency_sum_us{0};
    uint64_t latency_count{0};

    [[nodiscard]] static StatsSnapshot aggregate(std::span<const WorkerStats> workers) noexcept {
        StatsSnapshot out;
        auto load_u64 = [](const std::atomic<uint64_t>& a) noexcept {
            return a.load(std::memory_order_relaxed);
        };
        auto load_i64 = [](const std::atomic<int64_t>& a) noexcept {
            return a.load(std::memory_order_relaxed);
        };
        for (const auto& w : workers) {
            out.requests_total              += load_u64(w.requests_total);
            out.l0_hits                     += load_u64(w.l0_hits);
            out.l1_hits                     += load_u64(w.l1_hits);
            out.l2_hits                     += load_u64(w.l2_hits);
            out.misses                      += load_u64(w.misses);
            out.revalidations_304           += load_u64(w.revalidations_304);
            out.coalesced_waiters           += load_u64(w.coalesced_waiters);
            out.bypasses                    += load_u64(w.bypasses);
            out.invalidations               += load_u64(w.invalidations);
            out.upstream_errors             += load_u64(w.upstream_errors);
            out.client_errors               += load_u64(w.client_errors);
            out.l1_evictions_small          += load_u64(w.l1_evictions_small);
            out.l1_evictions_main           += load_u64(w.l1_evictions_main);
            out.l2_writes                   += load_u64(w.l2_writes);
            out.l2_write_drops              += load_u64(w.l2_write_drops);
            out.l2_read_sheds               += load_u64(w.l2_read_sheds);
            out.stale_while_revalidate_hits += load_u64(w.stale_while_revalidate_hits);
            out.stale_if_error_hits         += load_u64(w.stale_if_error_hits);
            out.upstream_timeouts           += load_u64(w.upstream_timeouts);
            out.purge_requests              += load_u64(w.purge_requests);
            out.purge_evictions             += load_u64(w.purge_evictions);
            out.active_connections          += load_i64(w.active_connections);
            out.idle_pool_connections       += load_i64(w.idle_pool_connections);
            for (size_t i = 0; i < kLatencyBucketCount; ++i) {
                out.latency_buckets[i] += load_u64(w.latency_buckets[i]);
            }
            out.latency_sum_us              += load_u64(w.latency_sum_us);
            out.latency_count               += load_u64(w.latency_count);
        }
        return out;
    }

    [[nodiscard]] std::string format_logfmt() const {
        return std::format(
            "requests={} l0_hits={} l1_hits={} l2_hits={} misses={} reval_304={} "
            "coalesced={} bypasses={} invalidations={} upstream_err={} client_err={} "
            "evict_small={} evict_main={} l2_writes={} l2_drops={} l2_sheds={} "
            "swr_hits={} sie_hits={} upstream_timeouts={} purge_req={} purge_evict={} "
            "active_conns={} idle_pool_conns={}",
            requests_total, l0_hits, l1_hits, l2_hits, misses, revalidations_304,
            coalesced_waiters, bypasses, invalidations, upstream_errors, client_errors,
            l1_evictions_small, l1_evictions_main, l2_writes, l2_write_drops, l2_read_sheds,
            stale_while_revalidate_hits, stale_if_error_hits, upstream_timeouts,
            purge_requests, purge_evictions, active_connections, idle_pool_connections);
    }
};

[[nodiscard]] inline StatsSnapshot aggregate_stats(std::span<const WorkerStats> workers) noexcept {
    return StatsSnapshot::aggregate(workers);
}

} // namespace httpccache
