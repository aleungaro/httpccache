#pragma once

#include "cache/coalesce.hpp"
#include "cache/l0_hot_cache.hpp"
#include "cache/l2_disk.hpp"
#include "cache/manager.hpp"
#include "net/reactor.hpp"
#include "net/transport.hpp"
#include "proxy/client_sink.hpp"
#include "proxy/runtime_snapshot.hpp"
#include "shield/shield.hpp"
#include "upstream/health.hpp"
#include "upstream/pool.hpp"
#ifdef HTTPCCACHE_ENABLE_H2
#include "upstream/h2_upstream.hpp"
#endif
#include "util/stats.hpp"
#include "util/unique_fd.hpp"

#include <array>
#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <variant>
#include <vector>

namespace httpccache::proxy {

class ClientConn;
class BackgroundReval;
struct BackgroundRevalParams;
struct UpstreamTxn;

struct EvReloadSnapshot {
    std::shared_ptr<const RuntimeSnapshot> snapshot;
};

struct EvStartDrain {
    MonotonicNs deadline_ns{0};
};

struct EvPurgeBackendIdle {
    std::string endpoint_key;
};

struct EvCoalesceDone {
    cache::CoalesceNotification notif;
};

struct EvDiskReadDone {
    uint64_t conn_id{0};
    uint64_t flight_id{0};
    cache::L2ReadResult result;
};

using WorkerEvent = std::variant<EvReloadSnapshot,
                                 EvStartDrain,
                                 EvPurgeBackendIdle,
                                 EvCoalesceDone,
                                 EvDiskReadDone>;

// Shared-nothing thread-per-core epoll Worker.
class Worker {
public:
    // Wave B hook: optional factory wrapping an accepted client fd (e.g. TlsTransport).
    // Returning nullptr rejects the connection (increments client_errors).
    using ClientTransportFactory =
        std::function<std::unique_ptr<net::Transport>(UniqueFd, const RuntimeSnapshot&)>;

    // Wave B hook: optional factory wrapping a dialed upstream fd (e.g. TlsTransport for HTTPS/mTLS).
    // Returning nullptr falls back to PlainTcpTransport when no TLS is configured on the cluster,
    // or signals dial failure when TLS is required.
    using UpstreamTransportFactory =
        std::function<std::unique_ptr<net::Transport>(UniqueFd,
                                                      const config::UpstreamConfig&,
                                                      const upstream::BackendInfo&)>;

    // Wave C hook: invoked on the Worker thread when a client TLS transport negotiates a
    // non-HTTP/1.1 ALPN protocol (e.g. "h2"). Returning true transfers ownership of `transport`
    // to the handler (typically adopting an Http2ClientSession via adopt_client_session()).
    using AlpnHandoffHandler =
        std::function<bool(Worker&,
                           std::string_view alpn_protocol,
                           std::unique_ptr<net::Transport> transport,
                           std::string peer_ip)>;

    Worker(uint16_t worker_id,
           cache::CacheManager& cache_mgr,
           WorkerStats& stats,
           std::shared_ptr<const RuntimeSnapshot> initial_snapshot);
    ~Worker();

    Worker(const Worker&) = delete;
    Worker& operator=(const Worker&) = delete;

    // Configure optional transport/protocol hooks (must be set before start()).
    void set_client_transport_factory(ClientTransportFactory factory) noexcept {
        client_transport_factory_ = std::move(factory);
    }
    void set_upstream_transport_factory(UpstreamTransportFactory factory) noexcept {
        upstream_transport_factory_ = std::move(factory);
    }
    void set_alpn_handoff_handler(AlpnHandoffHandler handler) noexcept {
        alpn_handoff_ = std::move(handler);
    }
    [[nodiscard]] bool has_alpn_handoff_handler() const noexcept {
        return static_cast<bool>(alpn_handoff_);
    }

    // Wrap a freshly dialed upstream socket using the configured factory (or PlainTcpTransport).
    [[nodiscard]] std::unique_ptr<net::Transport> create_upstream_transport(
        UniqueFd fd,
        const config::UpstreamConfig& ucfg,
        const upstream::BackendInfo& backend) const;

    // Bind listening socket (must be called before start(); allows ephemeral port discovery).
    [[nodiscard]] VoidResult bind_listener(const config::EndpointAddr& listen_addr,
                                           bool reuseport,
                                           int backlog);
    [[nodiscard]] uint16_t bound_port() const noexcept;

    [[nodiscard]] VoidResult init_reactor_inline();
    [[nodiscard]] VoidResult start(int pin_cpu = -1);
    void join();

    // Thread-safe cross-thread event posting (coalesced via eventfd).
    void post(WorkerEvent ev);
    void post_batch(std::vector<WorkerEvent>& batch);
    // V167-HIGH-02: Non-allocating noexcept drain trigger for shutdown / startup rollback under OOM.
    void request_drain(MonotonicNs deadline_ns) noexcept;
    // PERF4-M1: Zero-allocation direct batch posting for L2 read and Singleflight completions.
    void post_disk_read_batch(std::span<cache::L2ReadCompletion> items);
    void post_coalesce_batch(std::span<cache::CoalesceNotification> items);

    // Worker-thread session adoption & transport accept hooks (used by Worker, Wave B, Wave C).
    [[nodiscard]] uint64_t next_conn_id() noexcept { return next_conn_id_++; }
    [[nodiscard]] bool adopt_client_session(uint64_t conn_id,
                                            std::unique_ptr<ClientSession> session);
    // V200-HIGH-02 + v2.2.1: Worker-wide H2 stream accounting (incremented on HEADERS admission,
    // decremented on every StreamState erase/abort) so deferred bodyless streams cannot bypass
    // max_total_h2_streams or hide from active_h2_streams gauges.
    [[nodiscard]] bool try_acquire_h2_stream(bool allow_during_drain = false) noexcept;
    void release_h2_stream() noexcept;
    [[nodiscard]] bool can_adopt_virtual_session(bool allow_during_drain = false) const noexcept;
    [[nodiscard]] bool adopt_virtual_session(uint64_t conn_id,
                                             std::unique_ptr<ClientSession> session,
                                             bool allow_during_drain = false,
                                             bool slot_preacquired = false);
    [[nodiscard]] bool accept_client_transport(std::unique_ptr<net::Transport> transport,
                                               std::string peer_ip);
    [[nodiscard]] bool handoff_alpn_transport(std::string_view alpn_protocol,
                                              std::unique_ptr<net::Transport> transport,
                                              std::string peer_ip,
                                              uint64_t from_conn_id = 0,
                                              shield::ClientNetKey net_key = {},
                                              shield::ClientIpAddr ip_addr = {});
    [[nodiscard]] std::optional<shield::ClientNetKey> active_alpn_handoff_net_key() const noexcept {
        return active_alpn_handoff_ip_;
    }
    [[nodiscard]] std::optional<shield::ClientIpAddr> active_alpn_handoff_ip_addr() const noexcept {
        return active_alpn_handoff_ip_addr_;
    }

    // v2.1.0: Liveness heartbeat timestamp (monotonic ms, updated on every epoll tick).
    [[nodiscard]] int64_t last_heartbeat_ms() const noexcept {
        return last_heartbeat_ms_.load(std::memory_order_relaxed);
    }
    // v2.1.0: Fast per-worker SplitMix64 generator for 16-hex-char X-Request-Id values.
    [[nodiscard]] uint64_t next_request_id_u64() noexcept {
        uint64_t z = (req_id_rng_state_ += 0x9e3779b97f4a7c15ULL);
        z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
        z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
        return z ^ (z >> 31);
    }

    // Accessors used by ClientConn / ClientSession on this worker's own thread only.
    [[nodiscard]] uint16_t id() const noexcept { return worker_id_; }
    [[nodiscard]] net::Reactor& reactor() noexcept { return reactor_; }
    [[nodiscard]] cache::CacheManager& cache_mgr() noexcept { return cache_mgr_; }
    [[nodiscard]] cache::L0HotCache& l0() noexcept { return *l0_; }
    [[nodiscard]] upstream::UpstreamPool& pool() noexcept { return pool_; }
#ifdef HTTPCCACHE_ENABLE_H2
    [[nodiscard]] upstream::H2UpstreamPool& h2_upstream_pool() noexcept {
        return h2_upstream_pool_;
    }
#endif
    [[nodiscard]] upstream::WorkerBalancer& balancer() noexcept { return balancer_; }
    [[nodiscard]] shield::WorkerRateLimiter& rate_limiter() noexcept { return rate_limiter_; }
    [[nodiscard]] WorkerStats& stats() noexcept { return stats_; }
    [[nodiscard]] const std::shared_ptr<const RuntimeSnapshot>& snapshot() const noexcept {
        return snapshot_;
    }
    // PERF3-H2: Worker-local non-atomic snapshot pinning (0 cross-core shared_ptr atomics!).
    [[nodiscard]] const RuntimeSnapshot* pin_current_snapshot() noexcept {
        ++active_snap_refs_;
        return snapshot_.get();
    }
    void unpin_snapshot(const RuntimeSnapshot* ptr) noexcept {
        if (!ptr) return;
        if (ptr == snapshot_.get()) [[likely]] {
            if (active_snap_refs_ > 0) --active_snap_refs_;
            return;
        }
        for (size_t i = 0; i < retired_snaps_.size(); ++i) {
            if (retired_snaps_[i].first.get() == ptr) {
                if (--retired_snaps_[i].second == 0) {
                    retired_snaps_[i] = std::move(retired_snaps_.back());
                    retired_snaps_.pop_back();
                }
                return;
            }
        }
    }
    [[nodiscard]] bool is_draining() const noexcept { return draining_; }

    static constexpr size_t kMaxBackgroundRevals = 32;

    // Called by ClientSession to schedule deferred destruction, pipelined resume, pool sweep & drain.
    struct TimerWheelNode {
        static constexpr uint8_t kUnlinked = 0xFFu;
        uint64_t conn_id{0};
        MonotonicNs deadline_ns{0};
        TimerWheelNode* prev{nullptr};
        TimerWheelNode* next{nullptr};
        uint8_t bucket_idx{kUnlinked};
    };

    static constexpr MonotonicNs kWheelTickNs = 250'000'000LL; // 250ms per tick
    static constexpr size_t kWheelL0Slots = 64;                // 0..16s (250ms resolution)
    static constexpr size_t kWheelL1Slots = 64;                // 16s..1024s (16s resolution)
    static constexpr uint8_t kWheelOverflowSlot = 128;         // >= 1024s
    static constexpr uint8_t kWheelFiringSlot = 129;           // transient slot during sweep
    static constexpr size_t kWheelTotalBuckets = 130;

    void wheel_arm_or_update(TimerWheelNode& node,
                             uint64_t conn_id,
                             MonotonicNs deadline_ns) noexcept;
    void wheel_unlink(TimerWheelNode& node) noexcept;

    void close_connection(uint64_t conn_id) noexcept;
    void resume_pipelined(uint64_t conn_id);
    void on_connection_idle_change();
    void ensure_sweep_timer_armed();
    void start_background_reval(BackgroundRevalParams params) noexcept;
    void resume_bg_reval(uint64_t reval_id);
    void close_bg_reval(uint64_t reval_id) noexcept;
    void sync_connection_gauges() noexcept {
        WorkerStats::set_gauge(stats_.active_connections, static_cast<int64_t>(conns_.size()));
        WorkerStats::set_gauge(stats_.active_h2_streams,
                               static_cast<int64_t>(active_h2_streams_));
        WorkerStats::set_gauge(stats_.idle_pool_connections,
                               static_cast<int64_t>(pool_.total_idle()));
    }
    void sync_idle_pool_gauge() noexcept {
        WorkerStats::set_gauge(stats_.idle_pool_connections,
                               static_cast<int64_t>(pool_.total_idle()));
    }

    // PERF2-02: Per-worker freelist for cold upstream/singleflight transaction state.
    [[nodiscard]] std::unique_ptr<UpstreamTxn> acquire_upstream_txn();
    void release_upstream_txn(std::unique_ptr<UpstreamTxn> txn) noexcept;

    // PERF5-H3: 4 KiB direct-mapped 2-hit tag filter — promotes an L2 hit back into L1 only on
    // its 2nd hit on this worker so one-hit L2 reads never thrash L1 Small.
    [[nodiscard]] bool should_promote_l2(uint64_t primary_hash) noexcept {
        const size_t idx = static_cast<size_t>(primary_hash & (l2_promo_tags_.size() - 1));
        uint16_t tag = static_cast<uint16_t>(primary_hash >> 16);
        if (tag == 0) tag = 1;
        if (l2_promo_tags_[idx] == tag) {
            return true;
        }
        l2_promo_tags_[idx] = tag;
        return false;
    }

#ifdef HTTPCCACHE_FAULT_INJECTION
    // VER-01: Test-only injection of a pre-connected client fd or Transport directly into Worker.
    [[nodiscard]] bool inject_client_fd_for_test(UniqueFd client_fd, std::string peer_ip = "127.0.0.1");
    [[nodiscard]] bool inject_client_transport_for_test(std::unique_ptr<net::Transport> transport,
                                                        std::string peer_ip = "127.0.0.1");
    [[nodiscard]] size_t active_connection_count_for_test() const noexcept { return conns_.size(); }
#endif

private:
    struct ClientNetKeyHash {
        [[nodiscard]] size_t operator()(const shield::ClientNetKey& k) const noexcept {
            return static_cast<size_t>(shield::hash_client_net_key(k));
        }
    };

    [[nodiscard]] bool try_acquire_ip_slot(uint64_t conn_id, const shield::ClientNetKey& key);
    void release_conn_ip(uint64_t conn_id) noexcept;

    void run_thread();
    void drain_inbox();
    void handle_event(WorkerEvent& ev) noexcept;
    void start_drain(MonotonicNs deadline_ns) noexcept;
    void on_accept_ready();
    void schedule_timeout_sweep();
    void run_timeout_sweep();
    void wheel_push_back(uint8_t bucket, TimerWheelNode& node) noexcept;
    [[nodiscard]] uint8_t wheel_bucket_for_tick(int64_t target_tick) const noexcept;
    void wheel_cascade_bucket(uint8_t src_bucket) noexcept;
    void process_wheel_firing_slot(MonotonicNs now_ns, int64_t now_tick);
    void reap_pending_closes() noexcept;
    void check_drain_complete() noexcept;
    [[nodiscard]] bool has_active_h2_upstream_conns() const noexcept;
    [[nodiscard]] ClientSession* find_session(uint64_t conn_id) noexcept;

    uint16_t worker_id_{0};
    int pin_cpu_{-1};
    cache::CacheManager& cache_mgr_;
    WorkerStats& stats_;
    std::shared_ptr<const RuntimeSnapshot> snapshot_;
    uint32_t active_snap_refs_{0};
    std::vector<std::pair<std::shared_ptr<const RuntimeSnapshot>, uint32_t>> retired_snaps_;

    ClientTransportFactory client_transport_factory_;
    UpstreamTransportFactory upstream_transport_factory_;
    AlpnHandoffHandler alpn_handoff_;

    net::Reactor reactor_;
    UniqueFd listen_fd_;
    net::FdToken listen_tok_;
    net::TimerHandle accept_backoff_timer_;

    std::unique_ptr<cache::L0HotCache> l0_;
    upstream::UpstreamPool pool_;
#ifdef HTTPCCACHE_ENABLE_H2
    upstream::H2UpstreamPool h2_upstream_pool_;
#endif
    upstream::WorkerBalancer balancer_;
    shield::WorkerRateLimiter rate_limiter_;

    std::mutex inbox_mu_;
    std::vector<WorkerEvent> inbox_;
    std::vector<WorkerEvent> inbox_drain_buf_; // PERF2-13: retain heap capacity across drains
    std::vector<std::unique_ptr<UpstreamTxn>> txn_freelist_;
    std::array<uint16_t, 2048> l2_promo_tags_{}; // 4 KiB per-worker 2-hit L2->L1 admission filter

    uint64_t next_conn_id_{1};
    uint64_t req_id_rng_state_{0};
    std::unordered_map<uint64_t, std::unique_ptr<ClientSession>> conns_;
    std::unordered_map<uint64_t, std::unique_ptr<ClientSession>> virtual_conns_;
    // Non-wheeled sessions (e.g. Http2ClientSession) fallback set; empty for HTTP/1.1 & virtual ClientConns.
    std::unordered_set<uint64_t> unwheeled_conns_;
    uint64_t last_wheeled_conn_id_{0};

    struct WheelList {
        TimerWheelNode* head{nullptr};
        TimerWheelNode* tail{nullptr};
    };
    std::array<WheelList, kWheelTotalBuckets> wheel_buckets_{};
    int64_t wheel_tick_{0};
    size_t wheel_count_{0};
    bool in_wheel_sweep_{false};

    size_t active_h2_streams_{0};
    std::unordered_map<shield::ClientNetKey, uint32_t, ClientNetKeyHash> ip_conn_counts_;
    std::unordered_map<uint64_t, shield::ClientNetKey> conn_ip_keys_;
    std::optional<uint64_t> active_alpn_handoff_from_cid_;
    std::optional<shield::ClientNetKey> active_alpn_handoff_ip_;
    std::optional<shield::ClientIpAddr> active_alpn_handoff_ip_addr_;
    uint64_t last_alpn_handoff_from_cid_{0};
    std::vector<uint64_t> pending_close_ids_; // V166-MED-01: pre-reserved noexcept close reaper

    uint64_t next_bg_reval_id_{1};
    std::unordered_map<uint64_t, std::unique_ptr<BackgroundReval>> bg_revals_;
    std::vector<uint64_t> pending_close_bg_revals_;

    bool draining_{false};
    std::atomic<bool> drain_requested_{false};
    std::atomic<MonotonicNs> drain_deadline_ns_{0};
    std::atomic<int64_t> last_heartbeat_ms_{0};
    net::TimerHandle drain_timer_;
    net::TimerHandle sweep_timer_;
    std::jthread thread_;
};

} // namespace httpccache::proxy
