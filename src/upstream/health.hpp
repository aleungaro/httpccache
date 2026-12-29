#pragma once

#include "config/config.hpp"
#include "net/reactor.hpp"
#include "net/socket.hpp"
#include "net/transport.hpp"
#include "util/clock.hpp"
#include "util/hash.hpp"

#include <array>
#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <sys/socket.h>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#ifdef HTTPCCACHE_ENABLE_TLS
namespace httpccache::net {
class TlsClientContext;
} // namespace httpccache::net
#endif

namespace httpccache::upstream {

struct alignas(64) SharedBackendHealth {
    std::atomic<bool> active_healthy{true};
    // Cross-worker shared lock-free passive circuit breaker state (v2.3.0):
    std::atomic<uint32_t> passive_consec_failures{0};
    std::atomic<uint32_t> passive_eject_strikes{0};
    std::atomic<MonotonicNs> passive_ejected_until_ns{0};
    std::atomic<bool> passive_half_open_inflight{false};
    std::atomic<uint64_t> passive_reset_gen{0};

    void reset_passive() noexcept {
        passive_consec_failures.store(0, std::memory_order_relaxed);
        passive_eject_strikes.store(0, std::memory_order_relaxed);
        passive_ejected_until_ns.store(0, std::memory_order_release);
        passive_half_open_inflight.store(false, std::memory_order_release);
    }
};

// Lock-free sliding-window per-cluster retry budget (10 x 1s buckets) capping retries to
// budget_pct% of recent traffic, with a low-QPS floor (min_retries_per_sec) so failover works
// even under low traffic rates.
class ClusterRetryBudget {
public:
    static constexpr size_t kWindowSec = 10;
    static constexpr uint32_t kDefaultMinRetriesPerSec = 2;

    explicit ClusterRetryBudget(uint32_t min_retries_per_sec = kDefaultMinRetriesPerSec) noexcept
        : min_retries_per_sec_(min_retries_per_sec) {}

    void record_request(MonotonicNs now_ns) noexcept;
    void record_request() noexcept;

    [[nodiscard]] bool try_consume_retry(uint32_t budget_pct, MonotonicNs now_ns) noexcept;
    [[nodiscard]] bool try_consume_retry(uint32_t budget_pct) noexcept;

    [[nodiscard]] uint32_t min_retries_per_sec() const noexcept { return min_retries_per_sec_; }

private:
    struct alignas(64) Bucket {
        std::atomic<uint64_t> req_packed{0};   // (epoch_sec << 32) | count
        std::atomic<uint64_t> retry_packed{0}; // (epoch_sec << 32) | count
    };

    [[nodiscard]] static uint32_t epoch_of(MonotonicNs now_ns) noexcept {
        const int64_t sec = (now_ns > 0) ? (now_ns / 1'000'000'000LL) : 0;
        return static_cast<uint32_t>(sec) + 1u;
    }

    std::array<Bucket, kWindowSec> buckets_{};
    uint32_t min_retries_per_sec_{kDefaultMinRetriesPerSec};
};

struct BackendInfo {
    uint32_t backend_id{0}; // Dense index across RuntimeSnapshot (PERF2-07)
    config::EndpointAddr endpoint;
    net::ResolvedAddr resolved;
    std::string endpoint_key; // Canonical "host:port"
    std::shared_ptr<SharedBackendHealth> health;
#ifdef HTTPCCACHE_ENABLE_TLS
    std::shared_ptr<const net::TlsClientContext> tls_ctx{};
#endif
#ifdef HTTPCCACHE_ENABLE_H2
    std::shared_ptr<const net::TlsClientContext> h2_tls_ctx{};
#endif
};

struct ClusterInfo {
    std::string name;
    config::UpstreamConfig cfg;
    std::vector<BackendInfo> backends;
    std::shared_ptr<ClusterRetryBudget> retry_budget{std::make_shared<ClusterRetryBudget>()};
#ifdef HTTPCCACHE_ENABLE_TLS
    std::shared_ptr<const net::TlsClientContext> tls_ctx{};
#endif
#ifdef HTTPCCACHE_ENABLE_H2
    std::shared_ptr<const net::TlsClientContext> h2_tls_ctx{};
#endif
};

struct ProbeTarget {
    std::string endpoint_key;
    config::EndpointAddr endpoint;
    net::ResolvedAddr resolved;
    std::string health_check_path;
    std::chrono::milliseconds interval{5'000};
    std::chrono::milliseconds timeout{2'000};
    uint32_t fall{3};
    uint32_t rise{2};
    std::shared_ptr<SharedBackendHealth> health;
#ifdef HTTPCCACHE_ENABLE_TLS
    std::shared_ptr<const net::TlsClientContext> tls_ctx{};
#endif
};

using UnhealthyTransitionCallback = std::function<void(const std::string& endpoint_key)>;

// Dedicated single-thread active HTTP health checker (avoids N-worker probe amplification).
class HealthChecker {
public:
    explicit HealthChecker(UnhealthyTransitionCallback on_unhealthy = nullptr);
    ~HealthChecker();

    HealthChecker(const HealthChecker&) = delete;
    HealthChecker& operator=(const HealthChecker&) = delete;

    [[nodiscard]] VoidResult start(std::vector<ProbeTarget> initial_targets);
    void update_targets(std::vector<ProbeTarget> new_targets);
    void stop();

private:
    struct ActiveProbe {
        ProbeTarget target;
        uint32_t consec_fail{0};
        uint32_t consec_ok{0};
        net::TimerHandle next_timer;
        net::TimerHandle timeout_timer;
        std::unique_ptr<net::Transport> io;
        net::FdToken tok;
        std::string send_buf;
        size_t send_off{0};
        std::string recv_buf;
        bool in_flight{false};
        bool connecting{false};
        bool handshaking{false};
        bool handshake_want_write{false};
        bool want_read_for_write{false};
        bool want_write_for_read{false};
    };

    void run_loop();
    void apply_pending_targets();
    void schedule_probe(size_t idx, std::chrono::milliseconds delay);
    void start_probe(size_t idx);
    void on_probe_event(size_t idx, uint32_t ev);
    void update_probe_interest(ActiveProbe& p);
    void finish_probe(size_t idx, bool ok);
    void cancel_probe_io(ActiveProbe& p);
    void retry_deferred_work() noexcept;

    UnhealthyTransitionCallback on_unhealthy_;
    net::Reactor reactor_;
    std::jthread thread_;
    bool started_{false};

    std::mutex mu_;
    std::optional<std::vector<ProbeTarget>> pending_targets_;
    bool stop_requested_{false};

    std::vector<std::unique_ptr<ActiveProbe>> probes_;
    // V168-HIGH-01 + V168-MED-01: Health-thread-local OOM retry state driven by Reactor post-tick.
    bool needs_probe_reschedule_{false};
    MonotonicNs pending_retry_after_ns_{0};
};

// Per-worker load balancer (P2C Least-Inflight*EWMA & Round-Robin) backed by lock-free
// cross-worker SharedBackendHealth passive circuit breaker state and ClusterRetryBudget.
class WorkerBalancer {
public:
    WorkerBalancer() = default;

    static void record_request(const ClusterInfo& cluster, MonotonicNs now_ns) noexcept;
    [[nodiscard]] static bool try_consume_retry(const ClusterInfo& cluster,
                                                MonotonicNs now_ns) noexcept;

    // Select a backend index within `cluster` (returns backend index in [0, backends.size())).
    [[nodiscard]] size_t pick(const ClusterInfo& cluster,
                              MonotonicNs now_ns,
                              std::optional<size_t> exclude_idx = std::nullopt);

    // Fast dense-ID overloads (0 SipHash lookups on hot path, PERF2-07 + SEC3-HIGH-04).
    void sync_backends(const std::vector<ClusterInfo>& clusters,
                       const std::vector<std::string>& reset_endpoints = {},
                       uint64_t snap_generation = 0);
    [[nodiscard]] size_t pick(const ClusterInfo& cluster,
                              MonotonicNs now_ns,
                              std::optional<size_t> exclude_idx,
                              uint64_t snap_generation,
                              bool* claimed_half_open_out = nullptr);
    // Multi-exclude + Happy Eyeballs family-preference overload (enforces reset_snap_gen on
    // half-open claims and avoids retry ping-pong across >1 failed backends).
    [[nodiscard]] size_t pick(const ClusterInfo& cluster,
                              MonotonicNs now_ns,
                              std::span<const size_t> excluded_backends,
                              uint64_t snap_generation = 0,
                              bool* claimed_half_open_out = nullptr,
                              sa_family_t prefer_family = AF_UNSPEC);
    void on_request_start(uint32_t backend_id,
                          const std::string& endpoint_key,
                          uint64_t req_snap_gen = 0);
    void on_request_done(uint32_t backend_id,
                         const std::string& endpoint_key,
                         bool transport_or_5xx_failure,
                         double rtt_us,
                         const config::UpstreamConfig& cfg,
                         MonotonicNs now_ns,
                         uint64_t req_snap_gen = 0,
                         bool was_half_open_probe = true,
                         const SharedBackendHealth* expected_health = nullptr);
    // GAP-LOW-06 + LOW-N4 + V166-HIGH-02: Cancel an in-flight request without clearing
    // consec_failures/ejected_until_ns; strictly noexcept (lookup-only, never inserts into states_)
    // so ClientConn::~ClientConn() / destroy_self() cannot std::terminate() on OOM.
    void on_request_cancelled(uint32_t backend_id,
                              const std::string& endpoint_key,
                              uint64_t req_snap_gen = 0,
                              bool was_half_open_probe = true,
                              const SharedBackendHealth* expected_health = nullptr) noexcept;

    void on_request_start(const std::string& endpoint_key, uint64_t req_snap_gen = 0);
    void on_request_done(const std::string& endpoint_key,
                         bool transport_or_5xx_failure,
                         double rtt_us,
                         const config::UpstreamConfig& cfg,
                         MonotonicNs now_ns,
                         uint64_t req_snap_gen = 0,
                         bool was_half_open_probe = true,
                         const SharedBackendHealth* expected_health = nullptr);
    void prune_except(const std::unordered_set<std::string>& active_endpoints);

private:
    struct PassiveState {
        uint32_t inflight{0};
        double ewma_rtt_us{1000.0}; // 1ms initial prior
        uint32_t consec_failures{0};
        uint32_t eject_strikes{0};
        MonotonicNs ejected_until_ns{0};
        uint64_t reset_snap_gen{0}; // SEC4-MED-02: ignore completions from pre-reset snapshots
        bool half_open_in_flight{false};
        std::shared_ptr<SharedBackendHealth> shared_health{};
    };

    [[nodiscard]] PassiveState& state_for(const BackendInfo& b, uint64_t snap_generation = 0);
    [[nodiscard]] PassiveState& state_for(uint32_t backend_id, const std::string& endpoint_key);

    [[nodiscard]] bool is_healthy(const BackendInfo& b,
                                  PassiveState& ps,
                                  MonotonicNs now_ns,
                                  bool& claim_half_open) const noexcept;

    uint64_t synced_snap_gen_{0};
    std::vector<PassiveState> dense_states_;
    std::vector<std::string> dense_keys_;
    std::unordered_map<std::string, uint32_t, TransparentStringHash, TransparentStringEqual>
        key_to_dense_id_;
    std::unordered_map<std::string, PassiveState, TransparentStringHash, TransparentStringEqual>
        states_;
    // V1611-LOW-01: Per-cluster Round-Robin counters prevent alternating multi-cluster starvation.
    std::unordered_map<std::string, uint64_t, TransparentStringHash, TransparentStringEqual>
        cluster_rr_counters_;
    uint64_t rng_state_{0x9e3779b97f4a7c15ULL};
};

} // namespace httpccache::upstream
