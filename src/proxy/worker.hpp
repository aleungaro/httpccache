#pragma once

#include "cache/coalesce.hpp"
#include "cache/l0_hot_cache.hpp"
#include "cache/l2_disk.hpp"
#include "cache/manager.hpp"
#include "net/reactor.hpp"
#include "proxy/runtime_snapshot.hpp"
#include "upstream/health.hpp"
#include "upstream/pool.hpp"
#include "util/stats.hpp"
#include "util/unique_fd.hpp"

#include <array>
#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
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
    Worker(uint16_t worker_id,
           cache::CacheManager& cache_mgr,
           WorkerStats& stats,
           std::shared_ptr<const RuntimeSnapshot> initial_snapshot);
    ~Worker();

    Worker(const Worker&) = delete;
    Worker& operator=(const Worker&) = delete;

    // Bind listening socket (must be called before start(); allows ephemeral port discovery).
    [[nodiscard]] VoidResult bind_listener(const config::EndpointAddr& listen_addr,
                                           bool reuseport,
                                           int backlog);
    [[nodiscard]] uint16_t bound_port() const noexcept;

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

    // Accessors used by ClientConn on this worker's own thread only.
    [[nodiscard]] uint16_t id() const noexcept { return worker_id_; }
    [[nodiscard]] net::Reactor& reactor() noexcept { return reactor_; }
    [[nodiscard]] cache::CacheManager& cache_mgr() noexcept { return cache_mgr_; }
    [[nodiscard]] cache::L0HotCache& l0() noexcept { return *l0_; }
    [[nodiscard]] upstream::UpstreamPool& pool() noexcept { return pool_; }
    [[nodiscard]] upstream::WorkerBalancer& balancer() noexcept { return balancer_; }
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

    // Called by ClientConn to schedule deferred destruction, pipelined resume, pool sweep & drain.
    void close_connection(uint64_t conn_id) noexcept;
    void resume_pipelined(uint64_t conn_id);
    void on_connection_idle_change();
    void ensure_sweep_timer_armed();
    void start_background_reval(BackgroundRevalParams params) noexcept;
    void close_bg_reval(uint64_t reval_id) noexcept;
    void sync_connection_gauges() noexcept {
        WorkerStats::set_gauge(stats_.active_connections, static_cast<int64_t>(conns_.size()));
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
    // VER-01: Test-only injection of a pre-connected client fd (socketpair) directly into Worker.
    [[nodiscard]] bool inject_client_fd_for_test(UniqueFd client_fd, std::string peer_ip = "127.0.0.1");
    [[nodiscard]] size_t active_connection_count_for_test() const noexcept { return conns_.size(); }
#endif

private:
    void run_thread();
    void drain_inbox();
    void handle_event(WorkerEvent& ev) noexcept;
    void start_drain(MonotonicNs deadline_ns) noexcept;
    void on_accept_ready();
    void schedule_timeout_sweep();
    void run_timeout_sweep();
    void reap_pending_closes() noexcept;
    void check_drain_complete() noexcept;

    uint16_t worker_id_{0};
    int pin_cpu_{-1};
    cache::CacheManager& cache_mgr_;
    WorkerStats& stats_;
    std::shared_ptr<const RuntimeSnapshot> snapshot_;
    uint32_t active_snap_refs_{0};
    std::vector<std::pair<std::shared_ptr<const RuntimeSnapshot>, uint32_t>> retired_snaps_;

    net::Reactor reactor_;
    UniqueFd listen_fd_;
    net::FdToken listen_tok_;
    net::TimerHandle accept_backoff_timer_;

    std::unique_ptr<cache::L0HotCache> l0_;
    upstream::UpstreamPool pool_;
    upstream::WorkerBalancer balancer_;

    std::mutex inbox_mu_;
    std::vector<WorkerEvent> inbox_;
    std::vector<WorkerEvent> inbox_drain_buf_; // PERF2-13: retain heap capacity across drains
    std::vector<std::unique_ptr<UpstreamTxn>> txn_freelist_;
    std::array<uint16_t, 2048> l2_promo_tags_{}; // 4 KiB per-worker 2-hit L2->L1 admission filter

    uint64_t next_conn_id_{1};
    std::unordered_map<uint64_t, std::unique_ptr<ClientConn>> conns_;
    std::vector<uint64_t> pending_close_ids_; // V166-MED-01: pre-reserved noexcept close reaper

    uint64_t next_bg_reval_id_{1};
    std::unordered_map<uint64_t, std::unique_ptr<BackgroundReval>> bg_revals_;
    std::vector<uint64_t> pending_close_bg_revals_;

    bool draining_{false};
    std::atomic<bool> drain_requested_{false};
    std::atomic<MonotonicNs> drain_deadline_ns_{0};
    net::TimerHandle drain_timer_;
    net::TimerHandle sweep_timer_;
    std::jthread thread_;
};

} // namespace httpccache::proxy
