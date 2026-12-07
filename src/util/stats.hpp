#pragma once

#include <atomic>
#include <cstdint>
#include <format>
#include <span>
#include <string>

namespace httpccache {

// Cache-line-aligned per-worker counters (relaxed increments on worker thread;
// aggregated cleanly on SIGUSR1 / SIGTERM without hot-path contention).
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

    static void inc(std::atomic<uint64_t>& counter, uint64_t delta = 1) noexcept {
        // Single-writer per-worker counter: plain load+store avoids x86 `lock addq`.
        counter.store(counter.load(std::memory_order_relaxed) + delta, std::memory_order_relaxed);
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

    [[nodiscard]] static StatsSnapshot aggregate(std::span<const WorkerStats> workers) noexcept {
        StatsSnapshot out;
        auto load = [](const std::atomic<uint64_t>& a) noexcept {
            return a.load(std::memory_order_relaxed);
        };
        for (const auto& w : workers) {
            out.requests_total     += load(w.requests_total);
            out.l0_hits            += load(w.l0_hits);
            out.l1_hits            += load(w.l1_hits);
            out.l2_hits            += load(w.l2_hits);
            out.misses             += load(w.misses);
            out.revalidations_304  += load(w.revalidations_304);
            out.coalesced_waiters  += load(w.coalesced_waiters);
            out.bypasses           += load(w.bypasses);
            out.invalidations      += load(w.invalidations);
            out.upstream_errors    += load(w.upstream_errors);
            out.client_errors      += load(w.client_errors);
            out.l1_evictions_small += load(w.l1_evictions_small);
            out.l1_evictions_main  += load(w.l1_evictions_main);
            out.l2_writes          += load(w.l2_writes);
            out.l2_write_drops     += load(w.l2_write_drops);
            out.l2_read_sheds      += load(w.l2_read_sheds);
        }
        return out;
    }

    [[nodiscard]] std::string format_logfmt() const {
        return std::format(
            "requests={} l0_hits={} l1_hits={} l2_hits={} misses={} reval_304={} "
            "coalesced={} bypasses={} invalidations={} upstream_err={} client_err={} "
            "evict_small={} evict_main={} l2_writes={} l2_drops={} l2_sheds={}",
            requests_total, l0_hits, l1_hits, l2_hits, misses, revalidations_304,
            coalesced_waiters, bypasses, invalidations, upstream_errors, client_errors,
            l1_evictions_small, l1_evictions_main, l2_writes, l2_write_drops, l2_read_sheds);
    }
};

} // namespace httpccache
