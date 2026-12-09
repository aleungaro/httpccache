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

// Bounded per-route / per-upstream lock-free metric cardinality caps (zero-alloc hot path).
inline constexpr size_t kMaxMetricRoutes = 64;
inline constexpr size_t kMaxMetricUpstreams = 64;

struct EntityCounters {
    std::atomic<uint64_t> requests{0};
    std::atomic<uint64_t> hits{0};
    std::atomic<uint64_t> errors_5xx{0};
};

struct EntityStatsSnapshot {
    uint64_t requests{0};
    uint64_t hits{0};
    uint64_t errors_5xx{0};
};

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

    // v2.1.0 response status-class counters
    std::atomic<uint64_t> status_2xx{0};
    std::atomic<uint64_t> status_3xx{0};
    std::atomic<uint64_t> status_4xx{0};
    std::atomic<uint64_t> status_5xx{0};
    std::atomic<uint64_t> status_502{0};
    std::atomic<uint64_t> status_504{0};
    std::atomic<uint64_t> status_429{0};

    // v2.1.0 H2 / TLS / abuse counters & gauges
    std::atomic<int64_t> active_h2_streams{0};
    std::atomic<uint64_t> h2_stream_cap_rejects{0};
    std::atomic<uint64_t> per_ip_conn_rejects{0};
    std::atomic<uint64_t> h2_goaway_sent{0};
    std::atomic<uint64_t> h2_rst_streams{0};
    std::atomic<uint64_t> tls_handshake_errors{0};

    // v1.7.0 12-bucket request latency histogram (non-cumulative per-bucket counts)
    std::array<std::atomic<uint64_t>, kLatencyBucketCount> latency_buckets{};
    std::atomic<uint64_t> latency_sum_us{0};

    // v2.1.0 split hit/miss request latency histograms (non-cumulative per-bucket counts)
    std::array<std::atomic<uint64_t>, kLatencyBucketCount> hit_latency_buckets{};
    std::atomic<uint64_t> hit_latency_sum_us{0};
    std::array<std::atomic<uint64_t>, kLatencyBucketCount> miss_latency_buckets{};
    std::atomic<uint64_t> miss_latency_sum_us{0};

    // v2.1.0 bounded per-route & per-upstream lock-free counters
    std::array<EntityCounters, kMaxMetricRoutes> route_stats{};
    std::array<EntityCounters, kMaxMetricUpstreams> upstream_stats{};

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

    [[nodiscard]] static size_t latency_bucket_index(uint64_t us) noexcept {
        for (size_t i = 0; i < kLatencyBucketBoundsUs.size(); ++i) {
            if (us <= kLatencyBucketBoundsUs[i]) {
                return i;
            }
        }
        return kLatencyBucketBoundsUs.size(); // +Inf bucket (index 11)
    }

    void record_latency_us(uint64_t us) noexcept {
        const size_t bucket = latency_bucket_index(us);
        inc(latency_buckets[bucket]);
        inc(latency_sum_us, us);
    }

    void record_latency_us(uint64_t us, bool is_cache_hit) noexcept {
        const size_t bucket = latency_bucket_index(us);
        inc(latency_buckets[bucket]);
        inc(latency_sum_us, us);
        if (is_cache_hit) {
            inc(hit_latency_buckets[bucket]);
            inc(hit_latency_sum_us, us);
        } else {
            inc(miss_latency_buckets[bucket]);
            inc(miss_latency_sum_us, us);
        }
    }

    void record_latency_ns(uint64_t ns, bool is_cache_hit) noexcept {
        record_latency_us(ns / 1000ULL, is_cache_hit);
    }

    void record_status(uint16_t status) noexcept {
        if (status >= 200 && status < 300) {
            inc(status_2xx);
        } else if (status >= 300 && status < 400) {
            inc(status_3xx);
        } else if (status >= 400 && status < 500) {
            inc(status_4xx);
            if (status == 429) {
                inc(status_429);
            }
        } else if (status >= 500 && status < 600) {
            inc(status_5xx);
            if (status == 502) {
                inc(status_502);
            } else if (status == 504) {
                inc(status_504);
            }
        }
    }

    void record_route_request(size_t route_idx, bool is_cache_hit, uint16_t status) noexcept {
        if (route_idx >= kMaxMetricRoutes) return;
        auto& slot = route_stats[route_idx];
        inc(slot.requests);
        if (is_cache_hit) {
            inc(slot.hits);
        }
        if (status >= 500 && status < 600) {
            inc(slot.errors_5xx);
        }
    }

    void record_upstream_request(size_t upstream_idx, bool is_cache_hit, uint16_t status) noexcept {
        if (upstream_idx >= kMaxMetricUpstreams) return;
        auto& slot = upstream_stats[upstream_idx];
        inc(slot.requests);
        if (is_cache_hit) {
            inc(slot.hits);
        }
        if (status >= 500 && status < 600) {
            inc(slot.errors_5xx);
        }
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

    // v2.1.0 response status-class counters
    uint64_t status_2xx{0};
    uint64_t status_3xx{0};
    uint64_t status_4xx{0};
    uint64_t status_5xx{0};
    uint64_t status_502{0};
    uint64_t status_504{0};
    uint64_t status_429{0};

    // v2.1.0 H2 / TLS / abuse counters & gauges
    int64_t active_h2_streams{0};
    uint64_t h2_stream_cap_rejects{0};
    uint64_t per_ip_conn_rejects{0};
    uint64_t h2_goaway_sent{0};
    uint64_t h2_rst_streams{0};
    uint64_t tls_handshake_errors{0};

    // v1.7.0 12-bucket request latency histogram (non-cumulative per-bucket counts)
    std::array<uint64_t, kLatencyBucketCount> latency_buckets{};
    uint64_t latency_sum_us{0};
    uint64_t latency_count{0};

    // v2.1.0 split hit/miss request latency histograms
    std::array<uint64_t, kLatencyBucketCount> hit_latency_buckets{};
    uint64_t hit_latency_sum_us{0};
    uint64_t hit_latency_count{0};
    std::array<uint64_t, kLatencyBucketCount> miss_latency_buckets{};
    uint64_t miss_latency_sum_us{0};
    uint64_t miss_latency_count{0};

    // v2.1.0 bounded per-route & per-upstream snapshots
    std::array<EntityStatsSnapshot, kMaxMetricRoutes> route_stats{};
    std::array<EntityStatsSnapshot, kMaxMetricUpstreams> upstream_stats{};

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
            out.status_2xx                  += load_u64(w.status_2xx);
            out.status_3xx                  += load_u64(w.status_3xx);
            out.status_4xx                  += load_u64(w.status_4xx);
            out.status_5xx                  += load_u64(w.status_5xx);
            out.status_502                  += load_u64(w.status_502);
            out.status_504                  += load_u64(w.status_504);
            out.status_429                  += load_u64(w.status_429);
            out.active_h2_streams           += load_i64(w.active_h2_streams);
            out.h2_stream_cap_rejects       += load_u64(w.h2_stream_cap_rejects);
            out.per_ip_conn_rejects         += load_u64(w.per_ip_conn_rejects);
            out.h2_goaway_sent              += load_u64(w.h2_goaway_sent);
            out.h2_rst_streams              += load_u64(w.h2_rst_streams);
            out.tls_handshake_errors        += load_u64(w.tls_handshake_errors);
            for (size_t i = 0; i < kLatencyBucketCount; ++i) {
                const uint64_t b = load_u64(w.latency_buckets[i]);
                out.latency_buckets[i] += b;
                out.latency_count += b;
                const uint64_t hb = load_u64(w.hit_latency_buckets[i]);
                out.hit_latency_buckets[i] += hb;
                out.hit_latency_count += hb;
                const uint64_t mb = load_u64(w.miss_latency_buckets[i]);
                out.miss_latency_buckets[i] += mb;
                out.miss_latency_count += mb;
            }
            out.latency_sum_us              += load_u64(w.latency_sum_us);
            out.hit_latency_sum_us          += load_u64(w.hit_latency_sum_us);
            out.miss_latency_sum_us         += load_u64(w.miss_latency_sum_us);
            for (size_t i = 0; i < kMaxMetricRoutes; ++i) {
                out.route_stats[i].requests   += load_u64(w.route_stats[i].requests);
                out.route_stats[i].hits       += load_u64(w.route_stats[i].hits);
                out.route_stats[i].errors_5xx += load_u64(w.route_stats[i].errors_5xx);
            }
            for (size_t i = 0; i < kMaxMetricUpstreams; ++i) {
                out.upstream_stats[i].requests   += load_u64(w.upstream_stats[i].requests);
                out.upstream_stats[i].hits       += load_u64(w.upstream_stats[i].hits);
                out.upstream_stats[i].errors_5xx += load_u64(w.upstream_stats[i].errors_5xx);
            }
        }
        return out;
    }

    [[nodiscard]] std::string format_logfmt() const {
        return std::format(
            "requests={} l0_hits={} l1_hits={} l2_hits={} misses={} reval_304={} "
            "coalesced={} bypasses={} invalidations={} upstream_err={} client_err={} "
            "evict_small={} evict_main={} l2_writes={} l2_drops={} l2_sheds={} "
            "swr_hits={} sie_hits={} upstream_timeouts={} purge_req={} purge_evict={} "
            "active_conns={} idle_pool_conns={} active_h2_streams={} "
            "status_2xx={} status_3xx={} status_4xx={} status_5xx={} "
            "status_429={} status_502={} status_504={} "
            "h2_cap_rejects={} per_ip_rejects={} h2_goaway={} h2_rst={} tls_hs_err={}",
            requests_total, l0_hits, l1_hits, l2_hits, misses, revalidations_304,
            coalesced_waiters, bypasses, invalidations, upstream_errors, client_errors,
            l1_evictions_small, l1_evictions_main, l2_writes, l2_write_drops, l2_read_sheds,
            stale_while_revalidate_hits, stale_if_error_hits, upstream_timeouts,
            purge_requests, purge_evictions, active_connections, idle_pool_connections,
            active_h2_streams, status_2xx, status_3xx, status_4xx, status_5xx,
            status_429, status_502, status_504, h2_stream_cap_rejects, per_ip_conn_rejects,
            h2_goaway_sent, h2_rst_streams, tls_handshake_errors);
    }
};

[[nodiscard]] inline StatsSnapshot aggregate_stats(std::span<const WorkerStats> workers) noexcept {
    return StatsSnapshot::aggregate(workers);
}

} // namespace httpccache
