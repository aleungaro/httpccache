#include "proxy/server.hpp"

#include "config/reloader.hpp"
#include "net/reactor.hpp"
#include "util/clock.hpp"
#include "util/logger.hpp"

#include <algorithm>
#include <climits>
#include <csignal>
#include <thread>

namespace httpccache::proxy {

Server::Server(std::shared_ptr<const config::Config> initial_cfg, std::string config_path)
    : config_path_(std::move(config_path)) {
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
        num_workers = std::max<uint32_t>(1, std::thread::hardware_concurrency());
    }

    // Wire Singleflight wakeup callback to target worker's eventfd inbox.
    cache_mgr_->coalesce().set_wakeup_fn(
        [this](uint16_t reactor_id, cache::CoalesceNotification notif) {
            if (reactor_id < workers_.size()) {
                workers_[reactor_id]->post(EvCoalesceDone{.notif = std::move(notif)});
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

    auto rollback_startup = [&]() {
        if (health_checker_) {
            health_checker_->stop();
            health_checker_.reset();
        }
        const MonotonicNs now_ns =
            SystemClock::instance().now_mono().time_since_epoch().count();
        for (auto& w : workers_) {
            w->post(EvStartDrain{.deadline_ns = now_ns});
        }
        for (auto& w : workers_) {
            w->join();
        }
        workers_.clear();
        if (cache_mgr_) {
            cache_mgr_->shutdown();
        }
    };

    for (uint32_t i = 0; i < num_workers; ++i) {
        auto w = std::make_unique<Worker>(
            static_cast<uint16_t>(i), *cache_mgr_, worker_stats_[i], active_snapshot_);
        if (auto r = w->bind_listener(bind_addr, use_reuseport, backlog); !r) {
            rollback_startup();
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
    for (auto& w : workers_) {
        if (auto r = w->start(); !r) {
            rollback_startup();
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
        rollback_startup();
        return r;
    }

    started_ = true;
    stopped_ = false;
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

    auto tok = main_reactor.add_fd(watcher.fd(), EPOLLIN, [this, &watcher, &main_reactor](uint32_t) {
        while (const auto sig = watcher.read_signal()) {
            if (*sig == SIGHUP) {
                if (config_path_.empty()) {
                    log_warn("server", "received SIGHUP but no config path set");
                } else if (auto r = reload_from_file(config_path_); !r) {
                    log_error("server", "SIGHUP reload rejected: {}", r.error().format());
                }
            } else if (*sig == SIGUSR1) {
                log_stats_summary();
            } else if (*sig == SIGTERM || *sig == SIGINT) {
                log_info("server", "received signal={} initiating graceful drain", *sig);
                main_reactor.stop();
                break;
            }
        }
    });
    if (!tok) return std::unexpected(tok.error());

    main_reactor.run();
    shutdown_gracefully();
    return {};
}

VoidResult Server::reload_from_file(std::string_view path) {
    auto parsed = config::load_config_file(path);
    if (!parsed) return std::unexpected(parsed.error());
    return reload_from_config(*parsed);
}

VoidResult Server::reload_from_config(const config::Config& candidate) {
    auto plan = config::merge_for_hot_reload(*active_snapshot_->cfg, candidate);
    if (!plan) return std::unexpected(plan.error());

    for (const auto& field : plan->diff.restart_required) {
        log_warn("reload", "field={} requires restart; keeping active value", field);
    }

    auto new_snap = build_runtime_snapshot(plan->effective, active_snapshot_.get());
    if (!new_snap) return std::unexpected(new_snap.error());

    Logger::instance().set_level(plan->effective->server.log_level);
    cache_mgr_->apply_live_config(plan->effective->cache);
    if (health_checker_) {
        health_checker_->update_targets(build_probe_targets(**new_snap));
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

    // 2. Broadcast graceful drain with configured deadline to all workers.
    const MonotonicNs deadline =
        SystemClock::instance().now_mono().time_since_epoch().count() +
        active_snapshot_->cfg->server.shutdown_grace.count() * 1'000'000LL;
    for (auto& w : workers_) {
        w->post(EvStartDrain{.deadline_ns = deadline});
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

    log_stats_summary();
}

StatsSnapshot Server::stats_snapshot() const noexcept {
    return StatsSnapshot::aggregate(worker_stats_);
}

void Server::log_stats_summary() const {
    const StatsSnapshot snap = stats_snapshot();
    log_info("stats", "{}", snap.format_logfmt());
}

} // namespace httpccache::proxy
