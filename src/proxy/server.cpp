#include "proxy/server.hpp"

#include "config/reloader.hpp"
#include "http/parser.hpp"
#include "net/reactor.hpp"
#ifdef HTTPCCACHE_ENABLE_TLS
#include "net/tls_transport.hpp"
#endif
#ifdef HTTPCCACHE_ENABLE_H2
#include "proxy/h2_session.hpp"
#endif
#include "util/clock.hpp"
#include "util/logger.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <climits>
#include <condition_variable>
#include <csignal>
#include <fstream>
#include <sched.h>
#include <set>
#include <thread>

namespace httpccache::proxy {

namespace {

// GAP-MED-15 + LOW-N1: Container-aware auto worker count: min(hardware_concurrency,
// sched_getaffinity, cgroup v2 cpu.max / cgroup v1 cfs_quota_us including nested /proc/self/cgroup).
uint32_t detect_effective_cpus() noexcept {
    uint32_t cpus = std::max<uint32_t>(1, std::thread::hardware_concurrency());

    cpu_set_t mask;
    CPU_ZERO(&mask);
    if (::sched_getaffinity(0, sizeof(mask), &mask) == 0) {
        const int aff = CPU_COUNT(&mask);
        if (aff > 0) {
            cpus = std::min<uint32_t>(cpus, static_cast<uint32_t>(aff));
        }
    }

    auto apply_quota = [&](int64_t quota, int64_t period) noexcept {
        if (quota <= 0 || period <= 0) return;
        // Overflow-safe ceil(quota / period), clamped against `cpus` before narrowing.
        const int64_t q = quota / period;
        const int64_t r = quota % period;
        const int64_t ceil_val = (r > 0 && q < INT64_MAX) ? (q + 1) : q;
        const int64_t clamped = std::clamp<int64_t>(ceil_val, 1, static_cast<int64_t>(cpus));
        cpus = std::min<uint32_t>(cpus, static_cast<uint32_t>(clamped));
    };

    try {
        std::string cg_v2_rel;
        std::string cg_v1_rel;
        {
            std::ifstream cg("/proc/self/cgroup");
            std::string line;
            while (std::getline(cg, line)) {
                const size_t c1 = line.find(':');
                if (c1 == std::string::npos) continue;
                const size_t c2 = line.find(':', c1 + 1);
                if (c2 == std::string::npos) continue;
                const std::string_view subsys =
                    std::string_view(line).substr(c1 + 1, c2 - (c1 + 1));
                const std::string_view rel = std::string_view(line).substr(c2 + 1);
                if (subsys.empty()) {
                    cg_v2_rel = std::string(rel);
                } else if (subsys == "cpu" || subsys.find(",cpu,") != std::string_view::npos ||
                           subsys.starts_with("cpu,") || subsys.ends_with(",cpu")) {
                    cg_v1_rel = std::string(rel);
                }
            }
        }

        // cgroup v2: walk from process cgroup directory up to /sys/fs/cgroup/cpu.max
        auto check_v2_dir = [&](const std::string& dir) -> bool {
            std::ifstream f(dir + "/cpu.max");
            std::string quota_s;
            int64_t period = 0;
            if (f >> quota_s >> period && quota_s != "max" && period > 0) {
                const int64_t quota = std::stoll(quota_s);
                if (quota > 0) {
                    apply_quota(quota, period);
                    return true;
                }
            }
            return false;
        };
        bool found_v2 = false;
        if (!cg_v2_rel.empty() && cg_v2_rel.front() == '/' &&
            cg_v2_rel.find("..") == std::string::npos) {
            std::string rel = cg_v2_rel;
            while (true) {
                const std::string dir =
                    (rel == "/" || rel.empty()) ? std::string("/sys/fs/cgroup")
                                                : ("/sys/fs/cgroup" + rel);
                if (check_v2_dir(dir)) found_v2 = true;
                if (rel == "/" || rel.empty()) break;
                const size_t slash = rel.rfind('/');
                if (slash == std::string::npos || slash == 0) {
                    rel = "/";
                } else {
                    rel.resize(slash);
                }
            }
        } else {
            found_v2 = check_v2_dir("/sys/fs/cgroup");
        }

        // cgroup v1 fallback: cpu.cfs_quota_us / cpu.cfs_period_us
        if (!found_v2) {
            auto check_v1_dir = [&](const std::string& dir) {
                std::ifstream fq(dir + "/cpu.cfs_quota_us");
                std::ifstream fp(dir + "/cpu.cfs_period_us");
                int64_t quota = 0;
                int64_t period = 0;
                if (fq >> quota && fp >> period && quota > 0 && period > 0) {
                    apply_quota(quota, period);
                }
            };
            if (!cg_v1_rel.empty() && cg_v1_rel.front() == '/' &&
                cg_v1_rel.find("..") == std::string::npos) {
                std::string rel = cg_v1_rel;
                while (true) {
                    const std::string dir =
                        (rel == "/" || rel.empty()) ? std::string("/sys/fs/cgroup/cpu")
                                                    : ("/sys/fs/cgroup/cpu" + rel);
                    check_v1_dir(dir);
                    if (rel == "/" || rel.empty()) break;
                    const size_t slash = rel.rfind('/');
                    if (slash == std::string::npos || slash == 0) {
                        rel = "/";
                    } else {
                        rel.resize(slash);
                    }
                }
            } else {
                check_v1_dir("/sys/fs/cgroup/cpu");
            }
        }
    } catch (...) {
    }

    return std::max<uint32_t>(1, cpus);
}

// PERF3-H7: Discover allowed logical CPUs ordered with distinct physical cores FIRST
// (preventing workers from colliding on SMT siblings of the same physical core).
std::vector<int> discover_physical_first_cpus() {
    cpu_set_t mask;
    CPU_ZERO(&mask);
    if (::sched_getaffinity(0, sizeof(mask), &mask) != 0) {
        return {};
    }
    std::vector<int> allowed;
    for (int cpu = 0; cpu < CPU_SETSIZE; ++cpu) {
        if (CPU_ISSET(static_cast<size_t>(cpu), &mask)) {
            allowed.push_back(cpu);
        }
    }
    if (allowed.size() < 2) {
        return {};
    }

    std::vector<int> primaries;
    std::vector<int> siblings;
    std::set<int> seen_cores;
    for (int cpu : allowed) {
        int core_rep = cpu;
        std::ifstream f("/sys/devices/system/cpu/cpu" + std::to_string(cpu) +
                        "/topology/thread_siblings_list");
        if (f.is_open()) {
            int first_id = -1;
            if (f >> first_id && first_id >= 0) {
                core_rep = first_id;
            }
        }
        if (seen_cores.insert(core_rep).second) {
            primaries.push_back(cpu);
        } else {
            siblings.push_back(cpu);
        }
    }
    primaries.insert(primaries.end(), siblings.begin(), siblings.end());
    return primaries;
}

std::vector<std::string> resolve_server_alpn(const config::Config& cfg,
                                             const std::vector<std::string>& configured) {
    // Preserve explicit caller overrides via Server::set_tls_alpn_protocols().
    const bool is_default = (configured.size() == 1 && configured[0] == "http/1.1");
    if (!is_default) {
        return configured;
    }
#ifdef HTTPCCACHE_ENABLE_H2
    if (cfg.server.tls.enabled && cfg.server.tls.http2) {
        return {"h2", "http/1.1"};
    }
#else
    (void)cfg;
#endif
    return {"http/1.1"};
}

} // namespace

struct Server::SignalLoopDnsBridge {
    std::mutex mu;
    std::mutex callback_mu;
    Server* server{nullptr};
    bool shutting_down{false};
};

Server::Server(std::shared_ptr<const config::Config> initial_cfg,
               std::string config_path,
               std::optional<LogLevel> cli_log_level_override,
               std::optional<LogLevel> initial_file_log_level)
    : config_path_(std::move(config_path)),
      cli_log_level_override_(cli_log_level_override),
      last_file_log_level_(initial_file_log_level),
      dns_bridge_(std::make_shared<SignalLoopDnsBridge>()) {
    auto snap = std::make_shared<RuntimeSnapshot>();
    snap->cfg = std::move(initial_cfg);
    active_snapshot_ = std::move(snap);
}

Server::~Server() {
    shutdown_gracefully();
}

std::shared_ptr<const RuntimeSnapshot> Server::load_active_snapshot() const noexcept {
    std::scoped_lock lk(snapshot_mu_);
    return active_snapshot_;
}

void Server::store_active_snapshot(std::shared_ptr<const RuntimeSnapshot> snap) noexcept {
    std::scoped_lock lk(snapshot_mu_);
    active_snapshot_ = std::move(snap);
}

bool Server::apply_dns_refresh_sync(const upstream::DnsRefresher::ResolvedMap& resolved_map) {
    if (draining_.load(std::memory_order_acquire)) return false;
    std::scoped_lock lk(reload_apply_mu_);
    if (draining_.load(std::memory_order_acquire)) return false;
    auto base_snap = load_active_snapshot();
    if (!base_snap || !base_snap->cfg) return false;

    SnapshotBuildOptions opts;
    opts.pre_resolved = &resolved_map;
    opts.allow_prev_dns_fallback = true;
    opts.reuse_prev_tls = true;
    opts.cancel_flag = &draining_;

    auto new_snap = build_runtime_snapshot(
        base_snap->cfg, base_snap.get(),
        resolve_server_alpn(*base_snap->cfg, tls_alpn_protocols_), opts);
    if (!new_snap) {
        log_error("dns", "dns_refresh snapshot rebuild failed: {}", new_snap.error().format());
        return false;
    }
    std::vector<upstream::ProbeTarget> probe_targets;
    if (health_checker_) {
        probe_targets = build_probe_targets(**new_snap);
    }
    if (health_checker_) {
        health_checker_->update_targets(std::move(probe_targets));
    }
    store_active_snapshot(*new_snap);
    for (auto& w : workers_) {
        try {
            w->post(EvReloadSnapshot{.snapshot = *new_snap});
        } catch (...) {
        }
    }
    log_info("dns", "published refreshed DNS runtime snapshot gen={}", (*new_snap)->generation);
    return true;
}

VoidResult Server::start() {
    if (started_) return {};
    draining_.store(false, std::memory_order_release);

    auto initial_cfg = load_active_snapshot()->cfg;
    Logger::instance().set_level(initial_cfg->server.log_level);

    auto snap = build_runtime_snapshot(
        initial_cfg, nullptr, resolve_server_alpn(*initial_cfg, tls_alpn_protocols_));
    if (!snap) return std::unexpected(snap.error());
    store_active_snapshot(std::move(*snap));
    auto cur_snap = load_active_snapshot();

    cache_mgr_ = std::make_unique<cache::CacheManager>(initial_cfg->cache, SystemClock::instance());
    if (auto r = cache_mgr_->start(); !r) {
        return r;
    }

    uint32_t num_workers = initial_cfg->server.workers;
    if (num_workers == 0) {
        num_workers = initial_cfg->server.reuseport ? detect_effective_cpus() : 1u;
    }

    // Wire Singleflight single & batched wakeup callbacks to target worker's eventfd inbox.
    cache_mgr_->coalesce().set_wakeup_fn(
        [this](uint16_t reactor_id, cache::CoalesceNotification notif) {
            if (reactor_id < workers_.size()) {
                workers_[reactor_id]->post(EvCoalesceDone{.notif = std::move(notif)});
            }
        });
    cache_mgr_->coalesce().set_batch_wakeup_fn(
        [this](uint16_t reactor_id, std::vector<cache::CoalesceNotification>& batch) {
            if (reactor_id < workers_.size() && !batch.empty()) {
                workers_[reactor_id]->post_coalesce_batch(batch);
                batch.clear();
            }
        });

    worker_stats_ = std::vector<WorkerStats>(num_workers);
    workers_.reserve(num_workers);

    config::EndpointAddr bind_addr = initial_cfg->server.listen;
    if (!initial_cfg->server.reuseport && num_workers > 1) {
        cache_mgr_->shutdown();
        return std::unexpected(Error::make(
            ErrorCode::ConfigError, "server.reuseport=false requires server.workers=1"));
    }
    const bool use_reuseport = initial_cfg->server.reuseport;
    const int backlog = static_cast<int>(
        std::min<uint32_t>(initial_cfg->server.backlog, static_cast<uint32_t>(INT_MAX)));

    // V166-HIGH-01: RAII rollback guard guarantees started workers are always drained/joined and
    // CacheManager is shut down before ~Worker() even if an exception (e.g. pids_limit/ENOMEM)
    // escapes Server::start() before started_ = true.
    struct StartupRollbackGuard {
        Server& srv;
        bool armed{true};
        void run() noexcept {
            if (!armed) return;
            armed = false;
            try {
                srv.draining_.store(true, std::memory_order_release);
                if (srv.dns_bridge_) {
                    {
                        std::scoped_lock lk(srv.dns_bridge_->mu);
                        srv.dns_bridge_->shutting_down = true;
                        srv.dns_bridge_->server = nullptr;
                    }
                    std::scoped_lock cb_lk(srv.dns_bridge_->callback_mu);
                }
                if (srv.dns_refresher_) {
                    srv.dns_refresher_->request_stop();
                }
                if (srv.health_checker_) {
                    srv.health_checker_->stop();
                    srv.health_checker_.reset();
                }
                const MonotonicNs now_ns =
                    SystemClock::instance().now_mono().time_since_epoch().count();
                // V167-HIGH-02: Non-allocating noexcept drain trigger cannot fail under OOM.
                for (auto& w : srv.workers_) {
                    w->request_drain(now_ns);
                }
                for (auto& w : srv.workers_) {
                    w->join();
                }
                if (srv.admin_server_) {
                    srv.admin_server_->stop();
                    srv.admin_server_.reset();
                }
                // SEC3-HIGH-06: Shut down CacheManager (joining L2 reader threads that hold raw
                // Worker*) BEFORE destroying workers_, matching shutdown_gracefully() order.
                if (srv.cache_mgr_) {
                    srv.cache_mgr_->shutdown();
                }
                srv.workers_.clear();
                if (srv.dns_refresher_) {
                    (void)srv.dns_refresher_->stop(std::chrono::milliseconds(250));
                    srv.dns_refresher_.reset();
                }
            } catch (...) {
            }
        }
        ~StartupRollbackGuard() noexcept { run(); }
    } startup_guard{*this};

    for (uint32_t i = 0; i < num_workers; ++i) {
        auto w = std::make_unique<Worker>(
            static_cast<uint16_t>(i), *cache_mgr_, worker_stats_[i], cur_snap);
#ifdef HTTPCCACHE_ENABLE_TLS
        if (initial_cfg->server.tls.enabled) {
            w->set_client_transport_factory(
                [](UniqueFd fd, const RuntimeSnapshot& s) -> std::unique_ptr<net::Transport> {
                    if (!s.server_tls_ctx) return nullptr;
                    auto tls = net::TlsTransport::create_server(std::move(fd), s.server_tls_ctx);
                    if (!tls) {
                        log_warn("tls", "client transport create failed: {}", tls.error().format());
                        return nullptr;
                    }
                    return std::move(*tls);
                });
        }
        w->set_upstream_transport_factory(
            [](UniqueFd fd,
               const config::UpstreamConfig& ucfg,
               const upstream::BackendInfo& backend) -> std::unique_ptr<net::Transport> {
                if (!ucfg.tls) {
                    return std::make_unique<net::PlainTcpTransport>(std::move(fd));
                }
                if (!backend.tls_ctx) {
                    log_warn("tls", "upstream={} backend={} missing TlsClientContext",
                             ucfg.name, backend.endpoint_key);
                    return nullptr;
                }
                auto tls = net::TlsTransport::create_client(
                    std::move(fd), backend.tls_ctx, backend.endpoint.host);
                if (!tls) {
                    log_warn("tls", "upstream={} backend={} tls init failed: {}",
                             ucfg.name, backend.endpoint_key, tls.error().format());
                    return nullptr;
                }
                return std::move(*tls);
            });
#endif
        if (alpn_handoff_handler_) {
            w->set_alpn_handoff_handler(alpn_handoff_handler_);
        }
#ifdef HTTPCCACHE_ENABLE_H2
        else if (initial_cfg->server.tls.enabled) {
            w->set_alpn_handoff_handler(
                [](Worker& worker,
                   std::string_view alpn,
                   std::unique_ptr<net::Transport> transport,
                   std::string peer_ip) -> bool {
                    if (alpn != "h2") {
                        return false;
                    }
                    const uint64_t cid = worker.next_conn_id();
                    auto h2 = std::make_unique<Http2ClientSession>(
                        worker, cid, std::move(transport), std::move(peer_ip));
                    return worker.adopt_client_session(cid, std::move(h2));
                });
        }
#endif
        if (auto r = w->bind_listener(bind_addr, use_reuseport, backlog); !r) {
            startup_guard.run();
            return r;
        }
        if (i == 0) {
            bound_port_ = w->bound_port();
            if (bind_addr.port == 0) {
                bind_addr.port = bound_port_;
            }
        }
        workers_.push_back(std::move(w));
    }

    // SEC-23: start all Worker reactors BEFORE starting HealthChecker so on_unhealthy_
    // can never race against Reactor::init() on efd_.
    // PERF3-H7: Pin workers to distinct physical cores first when cpu_affinity is enabled.
    const std::vector<int> pin_order =
        (initial_cfg->server.cpu_affinity && num_workers > 1) ? discover_physical_first_cpus()
                                                              : std::vector<int>{};
    for (size_t i = 0; i < workers_.size(); ++i) {
        const int target_cpu =
            !pin_order.empty() ? pin_order[i % pin_order.size()] : -1;
        if (auto r = workers_[i]->start(target_cpu); !r) {
            startup_guard.run();
            return r;
        }
    }

    health_checker_ = std::make_unique<upstream::HealthChecker>(
        [this](const std::string& endpoint_key) {
            for (auto& w : workers_) {
                w->post(EvPurgeBackendIdle{.endpoint_key = endpoint_key});
            }
        });
    if (auto r = health_checker_->start(build_probe_targets(*cur_snap)); !r) {
        startup_guard.run();
        return r;
    }

    if (initial_cfg->admin.enabled) {
        AdminHooks hooks;
        hooks.aggregate_stats = [this]() { return stats_snapshot(); };
        hooks.cache_metrics = [this]() -> CacheMetrics {
            CacheMetrics m;
            if (!cache_mgr_) return m;
            m.l1_bytes_used = cache_mgr_->l1().total_bytes_used();
            m.l1_entries = cache_mgr_->l1().total_entries();
            m.inflight_fetch_bytes = cache_mgr_->inflight_fetch_bytes();
            if (auto* l2 = cache_mgr_->l2()) {
                m.l2_enabled = true;
                m.l2_index_entries = l2->indexed_entries();
                m.l2_writes_completed = l2->writes_completed();
                m.l2_write_drops = l2->write_drops();
                m.l2_read_sheds = l2->read_sheds();
            }
            return m;
        };
        hooks.backend_health = [this]() -> std::vector<BackendHealthMetric> {
            std::vector<BackendHealthMetric> out;
            auto snap_now = load_active_snapshot();
            if (!snap_now) return out;
            for (const auto& cluster : snap_now->clusters) {
                for (const auto& b : cluster.backends) {
                    const bool up =
                        b.health ? b.health->active_healthy.load(std::memory_order_acquire) : true;
                    out.push_back(BackendHealthMetric{
                        .cluster = cluster.cfg.name,
                        .backend = b.endpoint_key,
                        .up = up,
                    });
                }
            }
            return out;
        };
        hooks.has_healthy_backend = [this]() -> bool {
            auto snap_now = load_active_snapshot();
            if (!snap_now) return true;
            bool any_backend = false;
            for (const auto& cluster : snap_now->clusters) {
                for (const auto& b : cluster.backends) {
                    any_backend = true;
                    if (!b.health || b.health->active_healthy.load(std::memory_order_acquire)) {
                        return true;
                    }
                }
            }
            return !any_backend;
        };
        hooks.is_draining = [this]() { return draining_.load(std::memory_order_acquire); };
        hooks.record_purge_request = [this]() {
            WorkerStats::inc(admin_purge_stats_.purge_requests);
        };
        hooks.purge_uri = [this](std::string_view host, std::string_view uri,
                                 std::string_view scheme) -> uint64_t {
            if (!cache_mgr_) return 0;
            auto snap_now = load_active_snapshot();
            auto purge_one_scheme = [&](std::string_view s) -> uint64_t {
                std::string norm_host;
                if (!http::HttpParser::validate_and_normalize_host(host, s, norm_host)) {
                    return 0;
                }
                return cache_mgr_->purge_uri(s, norm_host, uri, /*stats=*/nullptr);
            };

            uint64_t evicted = 0;
            if (!scheme.empty()) {
                evicted = purge_one_scheme(scheme);
            } else {
                const bool has_trusted =
                    (snap_now && snap_now->cfg && !snap_now->cfg->server.trusted_proxies.empty());
                if (has_trusted) {
                    evicted += purge_one_scheme("http");
                    evicted += purge_one_scheme("https");
                } else {
                    const std::string_view default_s =
                        (snap_now && snap_now->cfg)
                            ? (snap_now->cfg->server.tls.enabled
                                   ? std::string_view("https")
                                   : std::string_view(snap_now->cfg->server.default_scheme))
                            : std::string_view("http");
                    evicted = purge_one_scheme(default_s);
                }
            }
            if (evicted > 0) {
                WorkerStats::inc(admin_purge_stats_.purge_evictions, evicted);
            }
            return evicted;
        };
        hooks.purge_tag = [this](std::string_view tag) -> uint64_t {
            if (!cache_mgr_) return 0;
            const uint64_t evicted = cache_mgr_->purge_tag(tag, /*stats=*/nullptr);
            if (evicted > 0) {
                WorkerStats::inc(admin_purge_stats_.purge_evictions, evicted);
            }
            return evicted;
        };
        hooks.l2_stats = [this]() -> AdminL2Stats {
            AdminL2Stats out;
            if (!cache_mgr_) return out;
            const auto st = cache_mgr_->l2_stats();
            out.io_errors = st.io_errors;
            out.crc_errors = st.crc_errors;
            out.tombstone_drops = st.tombstone_drops;
            out.tag_index_bytes = st.tag_index_bytes;
            out.tag_index_sheds = st.tag_index_sheds;
            return out;
        };
        hooks.tls_cert_not_after_epoch = [this]() -> int64_t {
#ifdef HTTPCCACHE_ENABLE_TLS
            auto snap_now = load_active_snapshot();
            if (snap_now && snap_now->server_tls_ctx) {
                return snap_now->server_tls_ctx->cert_not_after_epoch();
            }
#endif
            return 0;
        };
        hooks.config_reload_success = [this]() -> bool {
            return last_reload_success_.load(std::memory_order_acquire);
        };
        hooks.config_reload_total = [this]() -> uint64_t {
            return reload_total_.load(std::memory_order_relaxed);
        };
        hooks.workers_healthy = [this]() -> bool {
            if (workers_.empty()) return true;
            const int64_t now_ms =
                SystemClock::instance().now_mono().time_since_epoch().count() / 1'000'000LL;
            constexpr int64_t kMaxStaleMs = 15'000;
            for (const auto& w : workers_) {
                const int64_t hb = w->last_heartbeat_ms();
                if (hb <= 0 || (now_ms - hb) > kMaxStaleMs) {
                    return false;
                }
            }
            return true;
        };
        hooks.all_clusters_healthy = [this]() -> bool {
            auto snap_now = load_active_snapshot();
            if (!snap_now) return true;
            for (const auto& cluster : snap_now->clusters) {
                if (cluster.backends.empty()) continue;
                bool cluster_ok = false;
                for (const auto& b : cluster.backends) {
                    if (!b.health || b.health->active_healthy.load(std::memory_order_acquire)) {
                        cluster_ok = true;
                        break;
                    }
                }
                if (!cluster_ok) return false;
            }
            return true;
        };
        hooks.route_names = [this]() -> std::vector<std::string> {
            auto snap_now = load_active_snapshot();
            return snap_now ? snap_now->route_names : std::vector<std::string>{};
        };
        hooks.upstream_names = [this]() -> std::vector<std::string> {
            auto snap_now = load_active_snapshot();
            return snap_now ? snap_now->upstream_names : std::vector<std::string>{};
        };

        admin_server_ = std::make_unique<admin::AdminServer>(initial_cfg->admin, std::move(hooks));
        if (auto r = admin_server_->start(); !r) {
            startup_guard.run();
            return r;
        }
    }

    {
        std::scoped_lock lk(dns_bridge_->mu);
        dns_bridge_->server = this;
        dns_bridge_->shutting_down = false;
    }
    dns_refresher_ = std::make_unique<upstream::DnsRefresher>(
        [bridge = dns_bridge_](const upstream::DnsRefresher::ResolvedMap& resolved_map) -> bool {
            std::scoped_lock cb_lk(bridge->callback_mu);
            Server* srv = nullptr;
            {
                std::scoped_lock lk(bridge->mu);
                if (bridge->shutting_down || bridge->server == nullptr) {
                    return false;
                }
                srv = bridge->server;
            }
            return srv->apply_dns_refresh_sync(resolved_map);
        });
    if (auto r = dns_refresher_->start(initial_cfg, extract_dns_baselines(*cur_snap)); !r) {
        startup_guard.run();
        return r;
    }

    started_ = true;
    stopped_ = false;
    startup_guard.armed = false;
    log_info("server",
             "started listen={}:{} workers={} routes={} upstreams={} l0={} l1_mib={} l2={} log_level={}",
             initial_cfg->server.listen.host, bound_port_, num_workers,
             initial_cfg->routes.size(), initial_cfg->upstreams.size(),
             initial_cfg->cache.l0.enabled ? "on" : "off",
             initial_cfg->cache.l1.max_bytes / (1024 * 1024),
             initial_cfg->cache.l2.enabled ? "on" : "off",
             to_string(initial_cfg->server.log_level));
    if (Logger::instance().should_log(LogLevel::Debug)) {
        for (const auto& rt : initial_cfg->routes) {
            log_debug("server", "route host={} prefix={} upstream={} cache={} strip_prefix={}",
                      rt.host, rt.prefix, rt.upstream, rt.cache_enabled ? "on" : "off",
                      rt.strip_prefix ? "on" : "off");
        }
    }
    return {};
}

VoidResult Server::run_signal_loop() {
    net::SignalWatcher watcher;
    if (auto r = watcher.init(); !r) return r;

    net::Reactor main_reactor;
    if (auto r = main_reactor.init(); !r) return r;

    // SEC2-MED-08 + SEC3-LOW-05 + v1.7.0: Shared-ownership reload handoff with bounded 250ms
    // cv wait + safe detach on SIGTERM so stuck getaddrinfo() never blocks graceful shutdown.
    // ZERO raw `this` or stack-reference captures inside reload_thread!
    struct PendingReloadResult {
        bool from_file{true};
        std::shared_ptr<const RuntimeSnapshot> new_snap;
        std::vector<upstream::ProbeTarget> probe_targets;
        std::vector<std::string> restart_required;
        size_t live_changes{0};
        std::optional<LogLevel> new_file_log_level;
        bool clear_cli_override{false};
        std::optional<Error> error;
    };
    struct ReloadSharedState {
        std::mutex mu;
        std::condition_variable cv;
        std::optional<PendingReloadResult> result;
        net::Reactor* reactor{nullptr};
        std::atomic<bool> shutting_down{false};
        bool reactor_alive{true};
        bool done{false};
    };
    auto reload_shared = std::make_shared<ReloadSharedState>();
    reload_shared->reactor = &main_reactor;
    bool reload_in_flight = false;
    bool reload_queued_again = false;
    std::thread reload_thread;

    auto launch_reload = [&](bool from_file) {
        if (from_file && config_path_.empty()) {
            log_warn("server", "received SIGHUP but no config path set");
            return;
        }
        if (reload_in_flight) {
            if (from_file) {
                reload_queued_again = true;
            }
            return;
        }
        if (reload_thread.joinable()) {
            reload_thread.join();
        }
        {
            std::scoped_lock lk(reload_shared->mu);
            reload_shared->result.reset();
            reload_shared->done = false;
        }
        // V166-HIGH-03 + V166-LOW-02: Guard reload_thread spawn & body against OOM/pids_limit so
        // reload failures never terminate a live daemon, and pre-build probe_targets off-thread.
        try {
            const std::string path_copy = from_file ? config_path_ : std::string{};
            auto base_snap = load_active_snapshot();
            const auto cli_ovr = cli_log_level_override_;
            const auto last_file_lvl = last_file_log_level_;
            const auto alpn_copy = tls_alpn_protocols_;
            const bool build_probes = (health_checker_ != nullptr);
            reload_thread = std::thread([from_file, path_copy, base_snap, cli_ovr, last_file_lvl,
                                         alpn_copy, build_probes, reload_shared]() {
                PendingReloadResult out;
                out.from_file = from_file;
                try {
                    if (from_file) {
                        auto parsed = config::load_config_file(path_copy);
                        if (!parsed) {
                            out.error = parsed.error();
                        } else {
                            config::Config adjusted = *parsed;
                            out.new_file_log_level = parsed->server.log_level;
                            if (cli_ovr.has_value()) {
                                if (last_file_lvl.has_value() &&
                                    parsed->server.log_level != *last_file_lvl) {
                                    out.clear_cli_override = true;
                                } else {
                                    adjusted.server.log_level = *cli_ovr;
                                }
                            }
                            auto plan = config::merge_for_hot_reload(*base_snap->cfg, adjusted);
                            if (!plan) {
                                out.error = plan.error();
                            } else {
                                SnapshotBuildOptions build_opts;
                                build_opts.cancel_flag = &reload_shared->shutting_down;
                                auto built = build_runtime_snapshot(
                                    plan->effective, base_snap.get(),
                                    resolve_server_alpn(*plan->effective, alpn_copy), build_opts);
                                if (!built) {
                                    out.error = built.error();
                                } else {
                                    if (build_probes &&
                                        !reload_shared->shutting_down.load(
                                            std::memory_order_acquire)) {
                                        out.probe_targets = build_probe_targets(**built);
                                    }
                                    out.new_snap = std::move(*built);
                                    out.restart_required = std::move(plan->diff.restart_required);
                                    out.live_changes = plan->diff.live_changes.size();
                                }
                            }
                        }
                    } else {
                        SnapshotBuildOptions build_opts;
                        build_opts.cancel_flag = &reload_shared->shutting_down;
                        auto built = build_runtime_snapshot(
                            base_snap->cfg, base_snap.get(),
                            resolve_server_alpn(*base_snap->cfg, alpn_copy), build_opts);
                        if (!built) {
                            out.error = built.error();
                        } else {
                            if (build_probes &&
                                !reload_shared->shutting_down.load(std::memory_order_acquire)) {
                                out.probe_targets = build_probe_targets(**built);
                            }
                            out.new_snap = std::move(*built);
                        }
                    }
                } catch (const std::exception& ex) {
                    out.new_snap.reset();
                    out.probe_targets.clear();
                    try {
                        out.error = Error::make(ErrorCode::InternalError, ex.what());
                    } catch (...) {
                        Error fallback{};
                        fallback.code = ErrorCode::InternalError;
                        out.error = std::move(fallback);
                    }
                } catch (...) {
                    out.new_snap.reset();
                    out.probe_targets.clear();
                    Error fallback{};
                    fallback.code = ErrorCode::InternalError;
                    out.error = std::move(fallback);
                }
                {
                    std::scoped_lock lk(reload_shared->mu);
                    reload_shared->result = std::move(out);
                    reload_shared->done = true;
                    if (reload_shared->reactor_alive && reload_shared->reactor != nullptr) {
                        reload_shared->reactor->notify_wakeup();
                    }
                }
                reload_shared->cv.notify_all();
            });
            reload_in_flight = true;
        } catch (const std::exception& ex) {
            try {
                log_error("server", "reload launch failed: {}", ex.what());
            } catch (...) {
            }
        } catch (...) {
            try {
                log_error("server", "reload launch failed: unknown error");
            } catch (...) {
            }
        }
    };

    main_reactor.set_wakeup_handler([&]() {
        std::optional<PendingReloadResult> res;
        {
            std::scoped_lock lk(reload_shared->mu);
            res.swap(reload_shared->result);
        }
        if (res) {
            if (reload_thread.joinable()) {
                reload_thread.join();
            }
            reload_in_flight = false;

            try {
                if (res->error) {
                    if (res->from_file) {
                        reload_total_.fetch_add(1, std::memory_order_relaxed);
                        last_reload_success_.store(false, std::memory_order_release);
                    }
                    log_error("server", "{} reload rejected: {}",
                              res->from_file ? "SIGHUP" : "DNS", res->error->format());
                } else if (res->new_snap) {
                    std::scoped_lock apply_lk(reload_apply_mu_);
                    if (res->from_file) {
                        if (res->clear_cli_override) cli_log_level_override_.reset();
                        if (res->new_file_log_level) last_file_log_level_ = res->new_file_log_level;
                        for (const auto& field : res->restart_required) {
                            try {
                                log_warn("reload", "field={} requires restart; keeping active value",
                                         field);
                            } catch (...) {
                            }
                        }
                        Logger::instance().set_level(res->new_snap->cfg->server.log_level);
                        cache_mgr_->apply_live_config(res->new_snap->cfg->cache);
                        if (admin_server_) {
                            admin_server_->update_auth_token(res->new_snap->cfg->admin.auth_token);
                        }
                        if (dns_refresher_) {
                            dns_refresher_->update_config(
                                res->new_snap->cfg, extract_dns_baselines(*res->new_snap));
                        }
                        reload_total_.fetch_add(1, std::memory_order_relaxed);
                        last_reload_success_.store(true, std::memory_order_release);
                    }
                    if (health_checker_) {
                        health_checker_->update_targets(std::move(res->probe_targets));
                    }
                    auto published = std::move(res->new_snap);
                    store_active_snapshot(published);
                    for (auto& w : workers_) {
                        try {
                            w->post(EvReloadSnapshot{.snapshot = published});
                        } catch (const std::exception& ex) {
                            try {
                                log_error("reload", "worker={} snapshot_post_failed={}", w->id(),
                                          ex.what());
                            } catch (...) {
                            }
                        } catch (...) {
                        }
                    }
                    try {
                        if (res->from_file) {
                            log_info("reload",
                                     "applied live_changes={} restart_ignored={} log_level={}",
                                     res->live_changes, res->restart_required.size(),
                                     to_string(published->cfg->server.log_level));
                            if (debug_log_enabled()) {
                                for (const auto& rt : published->cfg->routes) {
                                    log_debug("server",
                                              "route host={} prefix={} upstream={} cache={} "
                                              "strip_prefix={}",
                                              rt.host, rt.prefix, rt.upstream,
                                              rt.cache_enabled ? "on" : "off",
                                              rt.strip_prefix ? "on" : "off");
                                }
                            }
                        } else {
                            log_info("dns", "published refreshed DNS runtime snapshot gen={}",
                                     published->generation);
                        }
                    } catch (...) {
                    }
                }
            } catch (const std::exception& ex) {
                try {
                    log_error("server", "reload apply exception: {}", ex.what());
                } catch (...) {
                }
            } catch (...) {
            }
        }

        if (!reload_in_flight && reload_queued_again) {
            reload_queued_again = false;
            launch_reload(/*from_file=*/true);
        }
    });

    bool stop_requested = false;
    auto tok = main_reactor.add_fd(
        watcher.fd(), EPOLLIN,
        [this, &watcher, &main_reactor, &launch_reload, &stop_requested](uint32_t) {
            while (const auto sig = watcher.read_signal()) {
                if (*sig == SIGHUP) {
                    launch_reload(/*from_file=*/true);
                } else if (*sig == SIGUSR1) {
                    try {
                        log_stats_summary();
                    } catch (...) {
                    }
                } else if (*sig == SIGTERM || *sig == SIGINT) {
                    // V167-HIGH-03: Stop reactor BEFORE logging so OOM in log_info cannot abort drain.
                    stop_requested = true;
                    main_reactor.stop();
                    try {
                        log_info("server", "received signal={} initiating graceful drain", *sig);
                    } catch (...) {
                    }
                    break;
                }
            }
        });
    if (!tok) return std::unexpected(tok.error());

    // V167-HIGH-03: Keep signal loop alive across transient OOM exceptions until SIGTERM/SIGINT.
    while (!stop_requested) {
        try {
            main_reactor.run();
            break;
        } catch (const std::exception& ex) {
            try {
                log_error("server", "signal_loop exception={}", ex.what());
            } catch (...) {
            }
        } catch (...) {
        }
    }
    // #61 HIGH-01 + MED-04: Mark draining and shutting_down FIRST before detaching reactors,
    // then drain workers immediately without blocking behind DNS in reload_thread or DnsRefresher!
    draining_.store(true, std::memory_order_release);
    reload_shared->shutting_down.store(true, std::memory_order_release);
    {
        std::scoped_lock lk(reload_shared->mu);
        reload_shared->reactor_alive = false;
        reload_shared->reactor = nullptr;
    }
    shutdown_gracefully();
    if (reload_thread.joinable()) {
        std::unique_lock lk(reload_shared->mu);
        const bool finished = reload_shared->cv.wait_for(
            lk, std::chrono::milliseconds(250), [&]() { return reload_shared->done; });
        lk.unlock();
        if (finished) {
            reload_thread.join();
        } else {
            try {
                log_warn("server", "reload thread still blocked in DNS on shutdown; detaching");
            } catch (...) {
            }
            reload_thread.detach();
        }
    }
    return {};
}

VoidResult Server::reload_from_file(std::string_view path) {
    auto parsed = config::load_config_file(path);
    if (!parsed) {
        reload_total_.fetch_add(1, std::memory_order_relaxed);
        last_reload_success_.store(false, std::memory_order_release);
        return std::unexpected(parsed.error());
    }
    return reload_from_config(*parsed);
}

VoidResult Server::reload_from_config(const config::Config& candidate) {
    std::scoped_lock apply_lk(reload_apply_mu_);
    reload_total_.fetch_add(1, std::memory_order_relaxed);
    auto base_snap = load_active_snapshot();
    // SEC2-MED-08 + V162-LOW-03: Preserve CLI --log-level override across reload unless the
    // operator edited server.log_level, deferring state mutation until validation & snapshot succeed.
    config::Config adjusted = candidate;
    bool clear_cli_override = false;
    std::optional<LogLevel> next_file_log_level = last_file_log_level_;
    if (cli_log_level_override_.has_value()) {
        if (last_file_log_level_.has_value() &&
            candidate.server.log_level != *last_file_log_level_) {
            clear_cli_override = true;
            next_file_log_level = candidate.server.log_level;
        } else {
            adjusted.server.log_level = *cli_log_level_override_;
        }
    } else {
        next_file_log_level = candidate.server.log_level;
    }

    auto plan = config::merge_for_hot_reload(*base_snap->cfg, adjusted);
    if (!plan) {
        last_reload_success_.store(false, std::memory_order_release);
        return std::unexpected(plan.error());
    }

    for (const auto& field : plan->diff.restart_required) {
        log_warn("reload", "field={} requires restart; keeping active value", field);
    }

    auto new_snap = build_runtime_snapshot(
        plan->effective, base_snap.get(),
        resolve_server_alpn(*plan->effective, tls_alpn_protocols_));
    if (!new_snap) {
        last_reload_success_.store(false, std::memory_order_release);
        return std::unexpected(new_snap.error());
    }

    // V166-LOW-02: Build probe targets before mutating logger/cache live state.
    std::vector<upstream::ProbeTarget> probe_targets;
    if (health_checker_) {
        probe_targets = build_probe_targets(**new_snap);
    }

    if (clear_cli_override) {
        cli_log_level_override_.reset();
    }
    last_file_log_level_ = next_file_log_level;

    Logger::instance().set_level(plan->effective->server.log_level);
    cache_mgr_->apply_live_config(plan->effective->cache);
    if (admin_server_) {
        admin_server_->update_auth_token(plan->effective->admin.auth_token);
    }
    if (dns_refresher_) {
        dns_refresher_->update_config(plan->effective, extract_dns_baselines(**new_snap));
    }
    if (health_checker_) {
        health_checker_->update_targets(std::move(probe_targets));
    }

    auto published = std::move(*new_snap);
    store_active_snapshot(published);
    last_reload_success_.store(true, std::memory_order_release);
    for (auto& w : workers_) {
        w->post(EvReloadSnapshot{.snapshot = published});
    }

    log_info("reload", "applied live_changes={} restart_ignored={} log_level={}",
             plan->diff.live_changes.size(), plan->diff.restart_required.size(),
             to_string(plan->effective->server.log_level));
    if (Logger::instance().should_log(LogLevel::Debug)) {
        for (const auto& rt : plan->effective->routes) {
            log_debug("server", "route host={} prefix={} upstream={} cache={} strip_prefix={}",
                      rt.host, rt.prefix, rt.upstream, rt.cache_enabled ? "on" : "off",
                      rt.strip_prefix ? "on" : "off");
        }
    }
    return {};
}

void Server::shutdown_gracefully() {
    if (!started_ || stopped_) return;
    stopped_ = true;

    // 1. Mark draining FIRST so AdminServer /readyz serves 503 and callbacks reject new refreshes!
    draining_.store(true, std::memory_order_release);

    // 2. Fence out future DnsRefresher callbacks without blocking behind ::getaddrinfo(),
    //    signal DnsRefresher stop non-blockingly, and stop HealthChecker.
    if (dns_bridge_) {
        {
            std::scoped_lock lk(dns_bridge_->mu);
            dns_bridge_->shutting_down = true;
            dns_bridge_->server = nullptr;
        }
        std::scoped_lock cb_lk(dns_bridge_->callback_mu);
    }
    if (dns_refresher_) {
        dns_refresher_->request_stop();
    }
    if (health_checker_) {
        health_checker_->stop();
    }

    // 3. Broadcast graceful drain with configured deadline to all workers immediately (0-alloc).
    auto snap_now = load_active_snapshot();
    const MonotonicNs deadline =
        SystemClock::instance().now_mono().time_since_epoch().count() +
        snap_now->cfg->server.shutdown_grace.count() * 1'000'000LL;
    for (auto& w : workers_) {
        w->request_drain(deadline);
    }

    // 4. Join all Worker threads (AdminServer stays alive serving /readyz 503 during drain).
    for (auto& w : workers_) {
        w->join();
    }

    // 5. Stop AdminServer AFTER workers join and BEFORE shutting down CacheManager / workers_.
    if (admin_server_) {
        admin_server_->stop();
    }

    // 6. SEC-03: shut down CacheManager/L2DiskCache BEFORE destroying Worker objects so
    //    any in-flight L2 reader callback posting EvDiskReadDone never hits freed Worker memory!
    if (cache_mgr_) {
        cache_mgr_->shutdown();
    }

    // 7. Destroy Worker instances now that all background threads have joined.
    workers_.clear();

    // 8. #61 HIGH-01: Bounded 250ms join/detach of DnsRefresher AFTER workers have drained cleanly.
    if (dns_refresher_) {
        if (!dns_refresher_->stop(std::chrono::milliseconds(250))) {
            try {
                log_warn("server", "dns refresher still blocked in DNS on shutdown; detached");
            } catch (...) {
            }
        }
    }

    try {
        log_stats_summary();
    } catch (...) {
    }
    Logger::instance().flush();
}

StatsSnapshot Server::stats_snapshot() const noexcept {
    StatsSnapshot out = StatsSnapshot::aggregate(worker_stats_);
    out.purge_requests += admin_purge_stats_.purge_requests.load(std::memory_order_relaxed);
    out.purge_evictions += admin_purge_stats_.purge_evictions.load(std::memory_order_relaxed);
    return out;
}

void Server::log_stats_summary() const {
    const StatsSnapshot snap = stats_snapshot();
    log_info("stats", "{}", snap.format_logfmt());
}

} // namespace httpccache::proxy
