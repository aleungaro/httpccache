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

    // SEC2-MED-08: Run SIGHUP config parse + blocking DNS resolution on a dedicated worker thread
    // so slow/unreachable DNS never blocks SIGTERM / SIGINT / SIGUSR1 on the signal loop!
    struct PendingReloadResult {
        std::shared_ptr<const RuntimeSnapshot> new_snap;
        std::vector<std::string> restart_required;
        size_t live_changes{0};
        std::optional<LogLevel> new_file_log_level;
        bool clear_cli_override{false};
        std::optional<Error> error;
    };
    std::mutex reload_mu;
    std::optional<PendingReloadResult> reload_result;
    bool reload_in_flight = false;
    bool reload_queued_again = false;
    std::thread reload_thread;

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
        reload_in_flight = true;
        const std::string path_copy = config_path_;
        auto base_snap = active_snapshot_;
        const auto cli_ovr = cli_log_level_override_;
        const auto last_file_lvl = last_file_log_level_;
        reload_thread = std::thread([path_copy, base_snap, cli_ovr, last_file_lvl, &reload_mu,
                                     &reload_result, &main_reactor]() {
            PendingReloadResult out;
            auto parsed = config::load_config_file(path_copy);
            if (!parsed) {
                out.error = parsed.error();
            } else {
                config::Config adjusted = *parsed;
                out.new_file_log_level = parsed->server.log_level;
                if (cli_ovr.has_value()) {
                    if (last_file_lvl.has_value() && parsed->server.log_level != *last_file_lvl) {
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
                        out.new_snap = std::move(*built);
                        out.restart_required = std::move(plan->diff.restart_required);
                        out.live_changes = plan->diff.live_changes.size();
                    }
                }
            }
            {
                std::scoped_lock lk(reload_mu);
                reload_result = std::move(out);
            }
            main_reactor.notify_wakeup();
        });
    };

    main_reactor.set_wakeup_handler([&]() {
        std::optional<PendingReloadResult> res;
        {
            std::scoped_lock lk(reload_mu);
            res.swap(reload_result);
        }
        if (!res) return;
        if (reload_thread.joinable()) {
            reload_thread.join();
        }
        reload_in_flight = false;

        if (res->error) {
            log_error("server", "SIGHUP reload rejected: {}", res->error->format());
        } else if (res->new_snap) {
            if (res->clear_cli_override) cli_log_level_override_.reset();
            if (res->new_file_log_level) last_file_log_level_ = res->new_file_log_level;
            for (const auto& field : res->restart_required) {
                log_warn("reload", "field={} requires restart; keeping active value", field);
            }
            Logger::instance().set_level(res->new_snap->cfg->server.log_level);
            cache_mgr_->apply_live_config(res->new_snap->cfg->cache);
            if (health_checker_) {
                health_checker_->update_targets(build_probe_targets(*res->new_snap));
            }
            active_snapshot_ = std::move(res->new_snap);
            for (auto& w : workers_) {
                w->post(EvReloadSnapshot{.snapshot = active_snapshot_});
            }
            log_info("reload", "applied live_changes={} restart_ignored={} log_level={}",
                     res->live_changes, res->restart_required.size(),
                     to_string(active_snapshot_->cfg->server.log_level));
            if (debug_log_enabled()) {
                for (const auto& rt : active_snapshot_->cfg->routes) {
                    log_debug("server", "route host={} prefix={} upstream={} cache={} strip_prefix={}",
                              rt.host, rt.prefix, rt.upstream, rt.cache_enabled ? "on" : "off",
                              rt.strip_prefix ? "on" : "off");
                }
            }
        }
        if (reload_queued_again) {
            reload_queued_again = false;
            launch_reload();
        }
    });

    auto tok = main_reactor.add_fd(watcher.fd(), EPOLLIN, [this, &watcher, &main_reactor, &launch_reload](uint32_t) {
        while (const auto sig = watcher.read_signal()) {
            if (*sig == SIGHUP) {
                launch_reload();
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
    if (reload_thread.joinable()) {
        reload_thread.join();
    }
    shutdown_gracefully();
    return {};
}

VoidResult Server::reload_from_file(std::string_view path) {
    auto parsed = config::load_config_file(path);
    if (!parsed) return std::unexpected(parsed.error());
    return reload_from_config(*parsed);
}

VoidResult Server::reload_from_config(const config::Config& candidate) {
    // SEC2-MED-08: Preserve CLI --log-level override across SIGHUP unless the operator
    // explicitly edited server.log_level in the config file.
    config::Config adjusted = candidate;
    if (cli_log_level_override_.has_value()) {
        if (last_file_log_level_.has_value() &&
            candidate.server.log_level != *last_file_log_level_) {
            cli_log_level_override_.reset();
            last_file_log_level_ = candidate.server.log_level;
        } else {
            adjusted.server.log_level = *cli_log_level_override_;
        }
    } else {
        last_file_log_level_ = candidate.server.log_level;
    }

    auto plan = config::merge_for_hot_reload(*active_snapshot_->cfg, adjusted);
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
