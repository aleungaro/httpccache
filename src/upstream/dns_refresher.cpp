#include "upstream/dns_refresher.hpp"

#include "util/logger.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <exception>
#include <format>
#include <mutex>
#include <string>
#include <unordered_map>
#include <utility>

namespace httpccache::upstream {

struct ResolveOutcome {
    std::string key;
    uint64_t config_gen{0};
    Result<std::vector<net::ResolvedAddr>> result;
    std::chrono::steady_clock::time_point finished_at{};
};

struct DnsRefresher::SharedState {
    std::mutex mu;
    std::condition_variable cv;
    std::condition_variable done_cv;
    PublishCallback on_publish;
    ResolverFn resolver;
    std::shared_ptr<const config::Config> cfg;
    ResolvedMap seeded_baselines;
    ResolvedMap resolved_snapshot;
    std::deque<ResolveOutcome> completed_resolves;
    size_t active_resolves{0};
    uint64_t config_gen{0};
    uint64_t baseline_gen{0};
    std::atomic<bool> stop_flag{false};
    bool stop_requested{false};
    bool finished{false};
};

namespace {

struct TrackedEndpoint {
    config::EndpointAddr ep;
    std::string key;
    std::chrono::milliseconds interval{0};
    std::chrono::steady_clock::time_point next_check{};
    std::vector<std::string> last_ips;
    std::vector<net::ResolvedAddr> last_addrs;
    bool has_baseline{false};
};

std::vector<std::string> extract_sorted_ips(const std::vector<net::ResolvedAddr>& addrs) {
    std::vector<std::string> ips;
    ips.reserve(addrs.size());
    for (const auto& a : addrs) {
        std::string ip = net::format_resolved_ip(a);
        if (!ip.empty()) {
            ips.push_back(std::move(ip));
        }
    }
    std::sort(ips.begin(), ips.end());
    ips.erase(std::unique(ips.begin(), ips.end()), ips.end());
    return ips;
}

std::vector<TrackedEndpoint> rebuild_tracked(
    const config::Config* cfg,
    const std::vector<TrackedEndpoint>& prev,
    const DnsRefresher::ResolvedMap& seeded,
    bool baseline_changed,
    std::chrono::steady_clock::time_point now) {
    if (!cfg) {
        return {};
    }

    std::unordered_map<std::string, size_t, TransparentStringHash, TransparentStringEqual>
        prev_idx;
    prev_idx.reserve(prev.size());
    for (size_t i = 0; i < prev.size(); ++i) {
        prev_idx.emplace(prev[i].key, i);
    }

    std::vector<TrackedEndpoint> out;
    std::unordered_map<std::string, size_t, TransparentStringHash, TransparentStringEqual>
        out_idx;

    for (const auto& u : cfg->upstreams) {
        if (u.dns_refresh_interval <= std::chrono::milliseconds::zero()) {
            continue;
        }
        for (const auto& ep : u.servers) {
            if (net::is_numeric_ip(ep.host)) {
                continue;
            }
            std::string key = ep.to_string();
            if (const auto it = out_idx.find(key); it != out_idx.end()) {
                auto& existing = out[it->second];
                if (u.dns_refresh_interval < existing.interval) {
                    existing.interval = u.dns_refresh_interval;
                    if (existing.has_baseline &&
                        existing.next_check != std::chrono::steady_clock::time_point::min()) {
                        const auto capped = now + existing.interval;
                        if (existing.next_check > capped) {
                            existing.next_check = capped;
                        }
                    }
                }
                continue;
            }

            TrackedEndpoint item;
            item.ep = ep;
            item.key = key;
            item.interval = u.dns_refresh_interval;

            const auto pit = prev_idx.find(key);
            const auto sit = seeded.find(key);
            const bool has_seeded = (sit != seeded.end() && !sit->second.empty());

            if (baseline_changed && has_seeded) {
                auto seeded_ips = extract_sorted_ips(sit->second);
                if (pit != prev_idx.end()) {
                    const auto& old = prev[pit->second];
                    const bool had_deferred_change =
                        (old.next_check == std::chrono::steady_clock::time_point::min());
                    if (had_deferred_change && old.has_baseline && seeded_ips == old.last_ips) {
                        // SIGHUP seeded the OLD IP while an unpublished IP change was pending:
                        // re-check immediately under the new config so the update is never dropped.
                        item.next_check = now;
                    } else if (old.has_baseline && seeded_ips == old.last_ips) {
                        item.next_check = std::min(old.next_check, now + item.interval);
                    } else {
                        item.next_check = now + item.interval;
                    }
                } else {
                    item.next_check = now + item.interval;
                }
                item.last_ips = std::move(seeded_ips);
                item.last_addrs = sit->second;
                item.has_baseline = true;
            } else if (pit != prev_idx.end()) {
                const auto& old = prev[pit->second];
                item.last_ips = old.last_ips;
                item.last_addrs = old.last_addrs;
                item.has_baseline = old.has_baseline;
                item.next_check = old.has_baseline
                                      ? std::min(old.next_check, now + item.interval)
                                      : now;
            } else if (has_seeded) {
                item.last_ips = extract_sorted_ips(sit->second);
                item.last_addrs = sit->second;
                item.has_baseline = true;
                item.next_check = now + item.interval;
            } else {
                item.has_baseline = false;
                item.next_check = now;
            }
            out_idx.emplace(std::move(key), out.size());
            out.push_back(std::move(item));
        }
    }

    return out;
}

void apply_seeded_baselines(std::vector<TrackedEndpoint>& tracked,
                            const DnsRefresher::ResolvedMap& seeded,
                            std::chrono::steady_clock::time_point now) {
    for (auto& item : tracked) {
        const auto sit = seeded.find(item.key);
        if (sit == seeded.end() || sit->second.empty()) {
            continue;
        }
        auto seeded_ips = extract_sorted_ips(sit->second);
        const bool was_uninitialized = !item.has_baseline;
        const bool changed_from_prev = item.has_baseline && (seeded_ips != item.last_ips);
        item.last_ips = std::move(seeded_ips);
        item.last_addrs = sit->second;
        item.has_baseline = true;
        if (was_uninitialized || changed_from_prev) {
            item.next_check = now + item.interval;
        }
    }
}

} // namespace

DnsRefresher::DnsRefresher() : state_(std::make_shared<SharedState>()) {}

DnsRefresher::DnsRefresher(std::nullptr_t, ResolverFn resolver)
    : state_(std::make_shared<SharedState>()) {
    state_->resolver = std::move(resolver);
}

DnsRefresher::DnsRefresher(ChangeCallback on_change, ResolverFn resolver)
    : state_(std::make_shared<SharedState>()) {
    if (on_change) {
        state_->on_publish = [cb = std::move(on_change)](const ResolvedMap&) -> bool {
            cb();
            return true;
        };
    }
    state_->resolver = std::move(resolver);
}

DnsRefresher::DnsRefresher(PublishCallback on_publish, ResolverFn resolver)
    : state_(std::make_shared<SharedState>()) {
    state_->on_publish = std::move(on_publish);
    state_->resolver = std::move(resolver);
}

DnsRefresher::~DnsRefresher() {
    (void)stop();
}

VoidResult DnsRefresher::start(std::shared_ptr<const config::Config> cfg,
                               std::optional<ResolvedMap> initial_baselines) {
    if (!state_) {
        state_ = std::make_shared<SharedState>();
    }
    {
        std::scoped_lock lk(state_->mu);
        state_->cfg = std::move(cfg);
        ++state_->config_gen;
        if (initial_baselines) {
            state_->seeded_baselines = std::move(*initial_baselines);
            for (const auto& [k, v] : state_->seeded_baselines) {
                if (!v.empty()) {
                    state_->resolved_snapshot[k] = v;
                }
            }
            ++state_->baseline_gen;
        }
        if (started_) {
            state_->cv.notify_one();
            return {};
        }
        state_->stop_requested = false;
        state_->stop_flag.store(false, std::memory_order_release);
        state_->finished = false;
        detached_on_stop_ = false;
        try {
            // #61 HIGH-01: Capture ONLY std::shared_ptr<SharedState> (zero raw `this`), so
            // detaching on SIGTERM when ::getaddrinfo() hangs is 100% UAF-free.
            thread_ = std::thread([st = state_]() { run_loop(st); });
        } catch (const std::exception& ex) {
            return std::unexpected(
                Error::make(ErrorCode::IoError, std::format("start DnsRefresher: {}", ex.what())));
        } catch (...) {
            return std::unexpected(Error::make(ErrorCode::IoError, "start DnsRefresher failed"));
        }
        started_ = true;
    }
    state_->cv.notify_one();
    return {};
}

void DnsRefresher::update_config(std::shared_ptr<const config::Config> cfg,
                                 std::optional<ResolvedMap> baselines) {
    if (!state_) {
        return;
    }
    {
        std::scoped_lock lk(state_->mu);
        state_->cfg = std::move(cfg);
        ++state_->config_gen;
        if (baselines) {
            state_->seeded_baselines = std::move(*baselines);
            for (const auto& [k, v] : state_->seeded_baselines) {
                if (!v.empty()) {
                    state_->resolved_snapshot[k] = v;
                }
            }
            ++state_->baseline_gen;
        }
    }
    state_->cv.notify_one();
}

void DnsRefresher::seed_baselines(ResolvedMap baselines) {
    if (!state_) {
        return;
    }
    {
        std::scoped_lock lk(state_->mu);
        state_->seeded_baselines = std::move(baselines);
        for (const auto& [k, v] : state_->seeded_baselines) {
            if (!v.empty()) {
                state_->resolved_snapshot[k] = v;
            }
        }
        ++state_->baseline_gen;
    }
    state_->cv.notify_one();
}

DnsRefresher::ResolvedMap DnsRefresher::snapshot_resolved() const {
    if (!state_) {
        return {};
    }
    std::scoped_lock lk(state_->mu);
    return state_->resolved_snapshot;
}

void DnsRefresher::request_stop() noexcept {
    if (!state_) {
        return;
    }
    {
        std::scoped_lock lk(state_->mu);
        state_->stop_requested = true;
        state_->stop_flag.store(true, std::memory_order_release);
    }
    state_->cv.notify_all();
}

bool DnsRefresher::stop(std::chrono::milliseconds wait_timeout) {
    std::shared_ptr<SharedState> st = state_;
    if (!st) {
        started_ = false;
        return true;
    }
    {
        std::scoped_lock lk(st->mu);
        st->stop_requested = true;
        st->stop_flag.store(true, std::memory_order_release);
        st->cfg.reset();
    }
    st->cv.notify_all();

    if (!started_) {
        return true;
    }
    started_ = false;
    std::thread to_join = std::move(thread_);
    if (!to_join.joinable()) {
        return true;
    }

    bool done = false;
    {
        std::unique_lock lk(st->mu);
        if (wait_timeout <= std::chrono::milliseconds::zero()) {
            done = st->finished;
        } else {
            done = st->done_cv.wait_for(lk, wait_timeout, [&]() { return st->finished; });
        }
    }

    if (done) {
        to_join.join();
        detached_on_stop_ = false;
        return true;
    }

    // #61 HIGH-01: Worker is still blocked inside ::getaddrinfo() past wait_timeout. Detach
    // safely (worker owns its shared_ptr<SharedState> and never touches DnsRefresher::this).
    log_warn("dns", "dns_refresher stop timed out after {}ms; detaching worker thread",
             wait_timeout.count());
    to_join.detach();
    detached_on_stop_ = true;

    // Allocate a clean SharedState in case start() is ever invoked again on this instance.
    auto fresh = std::make_shared<SharedState>();
    fresh->on_publish = st->on_publish;
    fresh->resolver = st->resolver;
    state_ = std::move(fresh);
    return false;
}

void DnsRefresher::run_loop(std::shared_ptr<SharedState> st) {
    struct InflightWorker {
        std::thread thr;
        std::shared_ptr<std::atomic<bool>> done;
        std::shared_ptr<std::atomic<bool>> outcome_enqueued;
        std::string key;
    };
    std::vector<InflightWorker> workers;

    struct FinishGuard {
        std::shared_ptr<SharedState> state;
        std::vector<InflightWorker>& workers_ref;
        ~FinishGuard() noexcept {
            for (auto& w : workers_ref) {
                if (w.thr.joinable()) {
                    w.thr.join();
                }
            }
            workers_ref.clear();
            {
                std::scoped_lock lk(state->mu);
                state->finished = true;
            }
            state->done_cv.notify_all();
        }
    } finish_guard{st, workers};

    try {
        workers.reserve(kMaxConcurrentResolves);

        uint64_t seen_config_gen = 0;
        uint64_t seen_baseline_gen = 0;
        std::vector<TrackedEndpoint> tracked;
        // Track per-endpoint inflight counts independently of `tracked` so SIGHUP
        // remove+re-add cycles can never reset inflight state and launch duplicate resolves.
        std::unordered_map<std::string, uint32_t, TransparentStringHash, TransparentStringEqual>
            inflight_counts;

        auto is_inflight = [&](const std::string& key) noexcept -> bool {
            const auto it = inflight_counts.find(key);
            return it != inflight_counts.end() && it->second > 0u;
        };
        auto dec_inflight = [&](const std::string& key) noexcept {
            if (const auto it = inflight_counts.find(key); it != inflight_counts.end()) {
                if (it->second <= 1u) {
                    inflight_counts.erase(it);
                } else {
                    --it->second;
                }
            }
        };

        auto reap_finished_workers = [&]() noexcept {
            for (size_t i = 0; i < workers.size();) {
                if (workers[i].done->load(std::memory_order_acquire)) {
                    if (workers[i].thr.joinable()) {
                        workers[i].thr.join();
                    }
                    // If an OOM inside the worker prevented enqueuing a ResolveOutcome, release
                    // the per-key inflight count here so the endpoint is never permanently wedged.
                    if (!workers[i].outcome_enqueued->load(std::memory_order_acquire)) {
                        dec_inflight(workers[i].key);
                        const auto now = std::chrono::steady_clock::now();
                        for (auto& item : tracked) {
                            if (item.key == workers[i].key) {
                                item.next_check = now + item.interval;
                                break;
                            }
                        }
                    }
                    workers.erase(workers.begin() + static_cast<ptrdiff_t>(i));
                } else {
                    ++i;
                }
            }
        };

        while (!st->stop_flag.load(std::memory_order_acquire)) {
            reap_finished_workers();

            std::shared_ptr<const config::Config> cfg_copy;
            ResolvedMap seeded_copy;
            std::deque<ResolveOutcome> completed;
            bool config_changed = false;
            bool baseline_changed = false;
            size_t active_now = 0;

            {
                std::unique_lock lk(st->mu);
                if (st->stop_requested) {
                    break;
                }
                if (st->config_gen != seen_config_gen || st->baseline_gen != seen_baseline_gen) {
                    config_changed = (st->config_gen != seen_config_gen);
                    baseline_changed = (st->baseline_gen != seen_baseline_gen);
                    seen_config_gen = st->config_gen;
                    seen_baseline_gen = st->baseline_gen;
                    if (config_changed) {
                        cfg_copy = st->cfg;
                    }
                    seeded_copy = st->seeded_baselines;
                } else if (!st->completed_resolves.empty()) {
                    completed.swap(st->completed_resolves);
                } else if (tracked.empty()) {
                    st->cv.wait(lk, [&]() {
                        return st->stop_requested || st->config_gen != seen_config_gen ||
                               st->baseline_gen != seen_baseline_gen ||
                               !st->completed_resolves.empty();
                    });
                    continue;
                } else {
                    active_now = st->active_resolves;
                    bool has_idle = false;
                    auto next_wake = std::chrono::steady_clock::time_point::max();
                    for (const auto& item : tracked) {
                        if (!is_inflight(item.key)) {
                            has_idle = true;
                            if (item.next_check < next_wake) {
                                next_wake = item.next_check;
                            }
                        }
                    }
                    if (!has_idle || active_now >= kMaxConcurrentResolves) {
                        st->cv.wait(lk, [&]() {
                            return st->stop_requested || st->config_gen != seen_config_gen ||
                                   st->baseline_gen != seen_baseline_gen ||
                                   !st->completed_resolves.empty();
                        });
                        continue;
                    }
                    const auto now = std::chrono::steady_clock::now();
                    if (next_wake > now) {
                        st->cv.wait_until(lk, next_wake, [&]() {
                            return st->stop_requested || st->config_gen != seen_config_gen ||
                                   st->baseline_gen != seen_baseline_gen ||
                                   !st->completed_resolves.empty();
                        });
                        continue;
                    }
                }
            }

            if (config_changed) {
                tracked = rebuild_tracked(cfg_copy.get(), tracked, seeded_copy, baseline_changed,
                                          std::chrono::steady_clock::now());
                // Keep resolved_snapshot bounded to currently tracked endpoints + seeded baselines.
                ResolvedMap pruned;
                for (const auto& item : tracked) {
                    if (item.has_baseline && !item.last_addrs.empty()) {
                        pruned.emplace(item.key, item.last_addrs);
                    }
                }
                std::scoped_lock lk(st->mu);
                if (!st->stop_requested && st->config_gen == seen_config_gen &&
                    st->baseline_gen == seen_baseline_gen) {
                    st->resolved_snapshot = std::move(pruned);
                }
                continue;
            }

            if (baseline_changed) {
                apply_seeded_baselines(tracked, seeded_copy, std::chrono::steady_clock::now());
                continue;
            }

            if (!completed.empty()) {
                struct PendingChange {
                    size_t idx{0};
                    std::vector<std::string> new_ips;
                    std::vector<net::ResolvedAddr> new_addrs;
                };

                ResolvedMap candidate_map;
                candidate_map.reserve(tracked.size());
                for (const auto& item : tracked) {
                    if (item.has_baseline && !item.last_addrs.empty()) {
                        candidate_map.emplace(item.key, item.last_addrs);
                    }
                }

                std::vector<PendingChange> pending_changes;
                bool snapshot_dirty = false;

                for (auto& out : completed) {
                    dec_inflight(out.key);
                    if (st->stop_flag.load(std::memory_order_acquire)) {
                        break;
                    }
                    size_t match_idx = tracked.size();
                    for (size_t i = 0; i < tracked.size(); ++i) {
                        if (tracked[i].key == out.key) {
                            match_idx = i;
                            break;
                        }
                    }
                    if (match_idx == tracked.size()) {
                        continue; // Endpoint removed by concurrent config reload
                    }
                    auto& item = tracked[match_idx];

                    if (out.config_gen != seen_config_gen) {
                        // #61 HIGH-02: Concurrent SIGHUP bumped config_gen while this resolve was
                        // in flight. Re-check immediately under the new config if IPs differ.
                        if (out.result) {
                            auto new_ips = extract_sorted_ips(*out.result);
                            if (!item.has_baseline || new_ips != item.last_ips) {
                                item.next_check = std::chrono::steady_clock::time_point::min();
                                continue;
                            }
                        }
                        item.next_check = out.finished_at + item.interval;
                        continue;
                    }

                    item.next_check = out.finished_at + item.interval;
                    if (!out.result) {
                        log_warn("dns",
                                 "dns refresh failed endpoint={} err={} keeping_last_known_ips={}",
                                 item.key, out.result.error().message, item.last_ips.size());
                        continue;
                    }

                    auto new_ips = extract_sorted_ips(*out.result);
                    if (!item.has_baseline) {
                        item.last_ips = std::move(new_ips);
                        item.last_addrs = std::move(*out.result);
                        item.has_baseline = true;
                        candidate_map[item.key] = item.last_addrs;
                        snapshot_dirty = true;
                        continue;
                    }
                    if (new_ips != item.last_ips) {
                        log_info("dns", "dns ip set changed endpoint={} prev_count={} new_count={}",
                                 item.key, item.last_ips.size(), new_ips.size());
                        candidate_map[item.key] = *out.result;
                        // #61 HIGH-02: Do NOT commit last_ips until snapshot publication succeeds!
                        pending_changes.push_back(PendingChange{
                            .idx = match_idx,
                            .new_ips = std::move(new_ips),
                            .new_addrs = std::move(*out.result),
                        });
                    } else {
                        // Same IP set (e.g. DNS round-robin order change): keep freshest order.
                        item.last_addrs = std::move(*out.result);
                        candidate_map[item.key] = item.last_addrs;
                        snapshot_dirty = true;
                    }
                }

                if (st->stop_flag.load(std::memory_order_acquire)) {
                    break;
                }

                if (snapshot_dirty && pending_changes.empty()) {
                    std::scoped_lock lk(st->mu);
                    if (!st->stop_requested && st->config_gen == seen_config_gen) {
                        for (const auto& [k, v] : candidate_map) {
                            if (!v.empty()) {
                                st->resolved_snapshot[k] = v;
                            }
                        }
                    }
                }

                if (!pending_changes.empty()) {
                    bool stop_now = false;
                    bool stale_gen = false;
                    {
                        std::scoped_lock lk(st->mu);
                        stop_now = st->stop_requested;
                        stale_gen = (st->config_gen != seen_config_gen);
                    }
                    if (stop_now) {
                        break;
                    }
                    if (stale_gen) {
                        // #61 HIGH-02: Concurrent SIGHUP bumped config_gen_. Leave last_ips
                        // uncommitted and mark changed endpoints due immediately so the update is
                        // re-evaluated under the new config/baselines and never silently dropped.
                        for (const auto& pc : pending_changes) {
                            tracked[pc.idx].next_check =
                                std::chrono::steady_clock::time_point::min();
                        }
                        continue;
                    }

                    bool published = true;
                    if (st->on_publish) {
                        try {
                            published = st->on_publish(candidate_map);
                        } catch (const std::exception& ex) {
                            published = false;
                            log_warn("dns", "dns change callback threw: {}", ex.what());
                        } catch (...) {
                            published = false;
                            log_warn("dns", "dns change callback threw unknown exception");
                        }
                    }

                    if (published) {
                        for (auto& pc : pending_changes) {
                            tracked[pc.idx].last_ips = std::move(pc.new_ips);
                            tracked[pc.idx].last_addrs = std::move(pc.new_addrs);
                        }
                        std::scoped_lock lk(st->mu);
                        if (!st->stop_requested && st->config_gen == seen_config_gen) {
                            for (const auto& [k, v] : candidate_map) {
                                if (!v.empty()) {
                                    st->resolved_snapshot[k] = v;
                                }
                            }
                        }
                    } else if (snapshot_dirty) {
                        // Publication failed: keep pending_changes uncommitted for retry, but still
                        // persist any newly discovered baselines for unchanged endpoints.
                        std::scoped_lock lk(st->mu);
                        if (!st->stop_requested && st->config_gen == seen_config_gen) {
                            for (const auto& item : tracked) {
                                if (item.has_baseline && !item.last_addrs.empty()) {
                                    st->resolved_snapshot[item.key] = item.last_addrs;
                                }
                            }
                        }
                    }
                }
                continue;
            }

            // Dispatch due endpoints in parallel (bounded by kMaxConcurrentResolves) so one slow or
            // blackholed DNS zone can never head-of-line block other clusters.
            const auto now = std::chrono::steady_clock::now();
            for (size_t i = 0; i < tracked.size(); ++i) {
                if (st->stop_flag.load(std::memory_order_acquire)) {
                    break;
                }
                auto& item = tracked[i];
                if (is_inflight(item.key) || item.next_check > now) {
                    continue;
                }
                if (workers.size() >= kMaxConcurrentResolves) {
                    reap_finished_workers();
                    if (workers.size() >= kMaxConcurrentResolves) {
                        break;
                    }
                }
                {
                    std::scoped_lock lk(st->mu);
                    if (st->stop_requested || st->active_resolves >= kMaxConcurrentResolves) {
                        break;
                    }
                    ++st->active_resolves;
                }

                bool inflight_bumped = false;
                try {
                    auto done_flag = std::make_shared<std::atomic<bool>>(false);
                    auto outcome_enqueued = std::make_shared<std::atomic<bool>>(false);
                    std::string ep_key = item.key;
                    std::string worker_key = item.key;
                    const config::EndpointAddr ep_addr = item.ep;
                    const uint64_t launch_gen = seen_config_gen;
                    ++inflight_counts[ep_key];
                    inflight_bumped = true;

                    // Guaranteed workers.size() < workers.capacity() (reserved up front), so
                    // workers.push_back() cannot allocate or throw after thread creation.
                    std::thread thr([st, done_flag, outcome_enqueued, ep_key = std::move(ep_key),
                                     ep_addr, launch_gen]() noexcept {
                        struct WorkerGuard {
                            std::shared_ptr<SharedState> state;
                            std::shared_ptr<std::atomic<bool>> done;
                            bool decremented{false};
                            ~WorkerGuard() noexcept {
                                if (!decremented) {
                                    std::scoped_lock lk(state->mu);
                                    if (state->active_resolves > 0) {
                                        --state->active_resolves;
                                    }
                                }
                                done->store(true, std::memory_order_release);
                                state->cv.notify_one();
                            }
                        } guard{st, done_flag, false};

                        try {
                            Result<std::vector<net::ResolvedAddr>> res =
                                st->resolver ? st->resolver(ep_addr)
                                             : net::resolve_endpoint_all(ep_addr);
                            const auto after = std::chrono::steady_clock::now();
                            {
                                std::scoped_lock lk(st->mu);
                                if (st->active_resolves > 0) {
                                    --st->active_resolves;
                                }
                                guard.decremented = true;
                                if (!st->stop_requested) {
                                    st->completed_resolves.push_back(ResolveOutcome{
                                        .key = ep_key,
                                        .config_gen = launch_gen,
                                        .result = std::move(res),
                                        .finished_at = after,
                                    });
                                    outcome_enqueued->store(true, std::memory_order_release);
                                }
                            }
                        } catch (const std::exception& ex) {
                            try {
                                const auto after = std::chrono::steady_clock::now();
                                std::scoped_lock lk(st->mu);
                                if (!guard.decremented) {
                                    if (st->active_resolves > 0) {
                                        --st->active_resolves;
                                    }
                                    guard.decremented = true;
                                }
                                if (!st->stop_requested) {
                                    st->completed_resolves.push_back(ResolveOutcome{
                                        .key = ep_key,
                                        .config_gen = launch_gen,
                                        .result = std::unexpected(Error::make(
                                            ErrorCode::IoError,
                                            std::format("dns resolve exception: {}", ex.what()))),
                                        .finished_at = after,
                                    });
                                    outcome_enqueued->store(true, std::memory_order_release);
                                }
                            } catch (...) {
                            }
                        } catch (...) {
                            try {
                                const auto after = std::chrono::steady_clock::now();
                                std::scoped_lock lk(st->mu);
                                if (!guard.decremented) {
                                    if (st->active_resolves > 0) {
                                        --st->active_resolves;
                                    }
                                    guard.decremented = true;
                                }
                                if (!st->stop_requested) {
                                    st->completed_resolves.push_back(ResolveOutcome{
                                        .key = ep_key,
                                        .config_gen = launch_gen,
                                        .result = std::unexpected(Error::make(
                                            ErrorCode::IoError, "dns resolve unknown exception")),
                                        .finished_at = after,
                                    });
                                    outcome_enqueued->store(true, std::memory_order_release);
                                }
                            } catch (...) {
                            }
                        }
                    });
                    workers.push_back(InflightWorker{
                        .thr = std::move(thr),
                        .done = std::move(done_flag),
                        .outcome_enqueued = std::move(outcome_enqueued),
                        .key = std::move(worker_key),
                    });
                } catch (const std::exception& ex) {
                    if (inflight_bumped) {
                        dec_inflight(item.key);
                    }
                    item.next_check = now + item.interval;
                    {
                        std::scoped_lock lk(st->mu);
                        if (st->active_resolves > 0) {
                            --st->active_resolves;
                        }
                    }
                    try {
                        log_warn("dns", "dns worker spawn failed endpoint={} err={}", item.key,
                                 ex.what());
                    } catch (...) {
                    }
                    break;
                } catch (...) {
                    if (inflight_bumped) {
                        dec_inflight(item.key);
                    }
                    item.next_check = now + item.interval;
                    {
                        std::scoped_lock lk(st->mu);
                        if (st->active_resolves > 0) {
                            --st->active_resolves;
                        }
                    }
                    break;
                }
            }
        }
    } catch (const std::exception& ex) {
        try {
            log_error("dns", "dns_refresher run_loop exception={}", ex.what());
        } catch (...) {
        }
    } catch (...) {
    }
}

} // namespace httpccache::upstream
