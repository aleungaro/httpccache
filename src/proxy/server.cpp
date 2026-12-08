#include "proxy/server.hpp"

#include "config/reloader.hpp"
#include "net/reactor.hpp"
#include "util/clock.hpp"
#include "util/logger.hpp"

#include <algorithm>
#include <atomic>
#include <climits>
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

} // namespace

Server::Server(std::shared_ptr<const config::Config> initial_cfg,
               std::string config_path,
               std::optional<LogLevel> cli_log_level_override,
               std::optional<LogLevel> initial_file_log_level)
    : config_path_(std::move(config_path)),
      cli_log_level_override_(cli_log_level_override),
      last_file_log_level_(initial_file_log_level) {
    auto snap = std::make_shared<RuntimeSnapshot>();
    snap->cfg = std::move(initial_cfg);
    active_snapshot_ = std::move(snap);
}

Server::~Server() {
    shutdown_gracefully();
}

VoidResult Server::start() {
    if (started_) return {};

    auto initial_cfg = active_snapshot_->cfg;
    Logger::instance().set_level(initial_cfg->server.log_level);

    auto snap = build_runtime_snapshot(initial_cfg, nullptr);
    if (!snap) return std::unexpected(snap.error());
    active_snapshot_ = std::move(*snap);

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
                // SEC3-HIGH-06: Shut down CacheManager (joining L2 reader threads that hold raw
                // Worker*) BEFORE destroying workers_, matching shutdown_gracefully() order.
                if (srv.cache_mgr_) {
                    srv.cache_mgr_->shutdown();
                }
                srv.workers_.clear();
            } catch (...) {
            }
        }
        ~StartupRollbackGuard() noexcept { run(); }
    } startup_guard{*this};

    for (uint32_t i = 0; i < num_workers; ++i) {
        auto w = std::make_unique<Worker>(
            static_cast<uint16_t>(i), *cache_mgr_, worker_stats_[i], active_snapshot_);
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
    if (auto r = health_checker_->start(build_probe_targets(*active_snapshot_)); !r) {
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

    // SEC2-MED-08 + SEC3-LOW-05: Shared-ownership reload handoff + jthread RAII guard so
    // stuck DNS never leaks references or delays SIGTERM graceful worker drain.
    struct PendingReloadResult {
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
        std::optional<PendingReloadResult> result;
        std::atomic<bool> reactor_alive{true};
    };
    auto reload_shared = std::make_shared<ReloadSharedState>();
    bool reload_in_flight = false;
    bool reload_queued_again = false;
    std::jthread reload_thread;

    auto launch_reload = [&]() {
        if (config_path_.empty()) {
            log_warn("server", "received SIGHUP but no config path set");
            return;
        }
        if (reload_in_flight) {
            reload_queued_again = true;
            return;
        }
        if (reload_thread.joinable()) {
            reload_thread.join();
        }
        // V166-HIGH-03 + V166-LOW-02: Guard reload_thread spawn & body against OOM/pids_limit so
        // reload failures never terminate a live daemon, and pre-build probe_targets off-thread.
        try {
            const std::string path_copy = config_path_;
            auto base_snap = active_snapshot_;
            const auto cli_ovr = cli_log_level_override_;
            const auto last_file_lvl = last_file_log_level_;
            const bool build_probes = (health_checker_ != nullptr);
            reload_thread = std::jthread([path_copy, base_snap, cli_ovr, last_file_lvl,
                                          build_probes, reload_shared, &main_reactor]() {
                PendingReloadResult out;
                try {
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
                            auto built = build_runtime_snapshot(plan->effective, base_snap.get());
                            if (!built) {
                                out.error = built.error();
                            } else {
                                if (build_probes) {
                                    out.probe_targets = build_probe_targets(**built);
                                }
                                out.new_snap = std::move(*built);
                                out.restart_required = std::move(plan->diff.restart_required);
                                out.live_changes = plan->diff.live_changes.size();
                            }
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
                    if (reload_shared->reactor_alive.load(std::memory_order_acquire)) {
                        main_reactor.notify_wakeup();
                    }
                }
            });
            reload_in_flight = true;
        } catch (const std::exception& ex) {
            try {
                log_error("server", "SIGHUP reload launch failed: {}", ex.what());
            } catch (...) {
            }
        } catch (...) {
            try {
                log_error("server", "SIGHUP reload launch failed: unknown error");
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
        if (!res) return;
        if (reload_thread.joinable()) {
            reload_thread.join();
        }
        reload_in_flight = false;

        try {
            if (res->error) {
                log_error("server", "SIGHUP reload rejected: {}", res->error->format());
            } else if (res->new_snap) {
                if (res->clear_cli_override) cli_log_level_override_.reset();
                if (res->new_file_log_level) last_file_log_level_ = res->new_file_log_level;
                for (const auto& field : res->restart_required) {
                    try {
                        log_warn("reload", "field={} requires restart; keeping active value", field);
                    } catch (...) {
                    }
                }
                Logger::instance().set_level(res->new_snap->cfg->server.log_level);
                cache_mgr_->apply_live_config(res->new_snap->cfg->cache);
                if (health_checker_) {
                    health_checker_->update_targets(std::move(res->probe_targets));
                }
                active_snapshot_ = std::move(res->new_snap);
                for (auto& w : workers_) {
                    try {
                        w->post(EvReloadSnapshot{.snapshot = active_snapshot_});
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
                    log_info("reload", "applied live_changes={} restart_ignored={} log_level={}",
                             res->live_changes, res->restart_required.size(),
                             to_string(active_snapshot_->cfg->server.log_level));
                    if (debug_log_enabled()) {
                        for (const auto& rt : active_snapshot_->cfg->routes) {
                            log_debug("server",
                                      "route host={} prefix={} upstream={} cache={} strip_prefix={}",
                                      rt.host, rt.prefix, rt.upstream,
                                      rt.cache_enabled ? "on" : "off",
                                      rt.strip_prefix ? "on" : "off");
                        }
                    }
                } catch (...) {
                }
            }
        } catch (const std::exception& ex) {
            try {
                log_error("server", "SIGHUP apply exception: {}", ex.what());
            } catch (...) {
            }
        } catch (...) {
        }
        if (reload_queued_again) {
            reload_queued_again = false;
            launch_reload();
        }
    });

    bool stop_requested = false;
    auto tok = main_reactor.add_fd(
        watcher.fd(), EPOLLIN,
        [this, &watcher, &main_reactor, &launch_reload, &stop_requested](uint32_t) {
            while (const auto sig = watcher.read_signal()) {
                if (*sig == SIGHUP) {
                    launch_reload();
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
    // SEC3-LOW-05: Mark reactor stopped under lock, then drain workers immediately without
    // blocking SIGTERM behind a potentially stalled DNS lookup in reload_thread!
    {
        std::scoped_lock lk(reload_shared->mu);
        reload_shared->reactor_alive.store(false, std::memory_order_release);
    }
    shutdown_gracefully();
    if (reload_thread.joinable()) {
        reload_thread.join();
    }
    return {};
}

VoidResult Server::reload_from_file(std::string_view path) {
    auto parsed = config::load_config_file(path);
    if (!parsed) return std::unexpected(parsed.error());
    return reload_from_config(*parsed);
}

VoidResult Server::reload_from_config(const config::Config& candidate) {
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

    auto plan = config::merge_for_hot_reload(*active_snapshot_->cfg, adjusted);
    if (!plan) return std::unexpected(plan.error());

    for (const auto& field : plan->diff.restart_required) {
        log_warn("reload", "field={} requires restart; keeping active value", field);
    }

    auto new_snap = build_runtime_snapshot(plan->effective, active_snapshot_.get());
    if (!new_snap) return std::unexpected(new_snap.error());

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
    if (health_checker_) {
        health_checker_->update_targets(std::move(probe_targets));
    }

    active_snapshot_ = std::move(*new_snap);
    for (auto& w : workers_) {
        w->post(EvReloadSnapshot{.snapshot = active_snapshot_});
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

    // 1. Stop HealthChecker first so no new purge events are posted during drain.
    if (health_checker_) {
        health_checker_->stop();
    }

    // 2. Broadcast graceful drain with configured deadline to all workers (0-alloc noexcept).
    const MonotonicNs deadline =
        SystemClock::instance().now_mono().time_since_epoch().count() +
        active_snapshot_->cfg->server.shutdown_grace.count() * 1'000'000LL;
    for (auto& w : workers_) {
        w->request_drain(deadline);
    }

    // 3. Join all Worker threads so no new L2 jobs are submitted.
    for (auto& w : workers_) {
        w->join();
    }

    // 4. SEC-03: shut down CacheManager/L2DiskCache BEFORE destroying Worker objects so
    //    any in-flight L2 reader callback posting EvDiskReadDone never hits freed Worker memory!
    if (cache_mgr_) {
        cache_mgr_->shutdown();
    }

    // 5. Destroy Worker instances now that all background threads have joined.
    workers_.clear();

    try {
        log_stats_summary();
    } catch (...) {
    }
    Logger::instance().flush();
}

StatsSnapshot Server::stats_snapshot() const noexcept {
    return StatsSnapshot::aggregate(worker_stats_);
}

void Server::log_stats_summary() const {
    const StatsSnapshot snap = stats_snapshot();
    log_info("stats", "{}", snap.format_logfmt());
}

} // namespace httpccache::proxy
