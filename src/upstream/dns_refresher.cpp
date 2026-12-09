#include "upstream/dns_refresher.hpp"

#include "util/hash.hpp"
#include "util/logger.hpp"

#include <algorithm>
#include <chrono>
#include <exception>
#include <format>
#include <string>
#include <unordered_map>
#include <utility>

namespace httpccache::upstream {

namespace {

struct TrackedEndpoint {
    config::EndpointAddr ep;
    std::string key;
    std::chrono::milliseconds interval{0};
    std::chrono::steady_clock::time_point next_check{};
    std::vector<std::string> last_ips;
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

std::vector<TrackedEndpoint> rebuild_tracked(const config::Config* cfg,
                                             const std::vector<TrackedEndpoint>& prev,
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
                    if (existing.has_baseline) {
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
            if (const auto pit = prev_idx.find(key); pit != prev_idx.end()) {
                const auto& old = prev[pit->second];
                item.last_ips = old.last_ips;
                item.has_baseline = old.has_baseline;
                item.next_check = old.has_baseline
                                      ? std::min(old.next_check, now + item.interval)
                                      : now;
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

} // namespace

DnsRefresher::DnsRefresher(ChangeCallback on_change, ResolverFn resolver)
    : on_change_(std::move(on_change)), resolver_(std::move(resolver)) {}

DnsRefresher::~DnsRefresher() {
    stop();
}

VoidResult DnsRefresher::start(std::shared_ptr<const config::Config> cfg) {
    {
        std::scoped_lock lk(mu_);
        cfg_ = std::move(cfg);
        ++config_gen_;
        if (started_) {
            cv_.notify_one();
            return {};
        }
        stop_requested_ = false;
        try {
            thread_ = std::jthread([this](std::stop_token st) { run_loop(std::move(st)); });
        } catch (const std::exception& ex) {
            return std::unexpected(
                Error::make(ErrorCode::IoError, std::format("start DnsRefresher: {}", ex.what())));
        } catch (...) {
            return std::unexpected(Error::make(ErrorCode::IoError, "start DnsRefresher failed"));
        }
        started_ = true;
    }
    cv_.notify_one();
    return {};
}

void DnsRefresher::update_config(std::shared_ptr<const config::Config> cfg) {
    {
        std::scoped_lock lk(mu_);
        cfg_ = std::move(cfg);
        ++config_gen_;
    }
    cv_.notify_one();
}

void DnsRefresher::stop() {
    std::jthread to_join;
    {
        std::scoped_lock lk(mu_);
        if (!started_) {
            cfg_.reset();
            return;
        }
        started_ = false;
        stop_requested_ = true;
        to_join = std::move(thread_);
    }
    to_join.request_stop();
    cv_.notify_all();
    if (to_join.joinable()) {
        to_join.join();
    }
    {
        std::scoped_lock lk(mu_);
        cfg_.reset();
    }
}

void DnsRefresher::run_loop(std::stop_token st) {
    uint64_t seen_gen = 0;
    std::vector<TrackedEndpoint> tracked;

    while (!st.stop_requested()) {
        std::shared_ptr<const config::Config> cfg_copy;
        bool config_changed = false;
        {
            std::unique_lock lk(mu_);
            if (stop_requested_ || st.stop_requested()) {
                break;
            }
            if (config_gen_ != seen_gen) {
                cfg_copy = cfg_;
                seen_gen = config_gen_;
                config_changed = true;
            } else if (tracked.empty()) {
                cv_.wait(lk, st, [&]() { return stop_requested_ || config_gen_ != seen_gen; });
                continue;
            } else {
                auto next_wake = tracked[0].next_check;
                for (size_t i = 1; i < tracked.size(); ++i) {
                    if (tracked[i].next_check < next_wake) {
                        next_wake = tracked[i].next_check;
                    }
                }
                const auto now = std::chrono::steady_clock::now();
                if (next_wake > now) {
                    cv_.wait_until(lk, st, next_wake, [&]() {
                        return stop_requested_ || config_gen_ != seen_gen;
                    });
                    continue;
                }
            }
        }

        if (config_changed) {
            tracked = rebuild_tracked(cfg_copy.get(), tracked, std::chrono::steady_clock::now());
            continue;
        }

        bool any_changed = false;
        const auto now = std::chrono::steady_clock::now();
        for (auto& item : tracked) {
            if (st.stop_requested()) {
                break;
            }
            if (item.next_check > now) {
                continue;
            }

            Result<std::vector<net::ResolvedAddr>> res =
                resolver_ ? resolver_(item.ep) : net::resolve_endpoint_all(item.ep);
            const auto after = std::chrono::steady_clock::now();
            item.next_check = after + item.interval;

            if (!res) {
                log_warn("dns",
                         "dns refresh failed endpoint={} err={} keeping_last_known_ips={}",
                         item.key, res.error().message, item.last_ips.size());
                continue;
            }

            auto new_ips = extract_sorted_ips(*res);
            if (!item.has_baseline) {
                item.last_ips = std::move(new_ips);
                item.has_baseline = true;
                continue;
            }
            if (new_ips != item.last_ips) {
                log_info("dns", "dns ip set changed endpoint={} prev_count={} new_count={}",
                         item.key, item.last_ips.size(), new_ips.size());
                item.last_ips = std::move(new_ips);
                any_changed = true;
            }
        }

        if (any_changed && on_change_ && !st.stop_requested()) {
            bool should_notify = false;
            {
                std::scoped_lock lk(mu_);
                should_notify = !stop_requested_ && (config_gen_ == seen_gen);
            }
            if (should_notify) {
                try {
                    on_change_();
                } catch (const std::exception& ex) {
                    log_warn("dns", "dns change callback threw: {}", ex.what());
                } catch (...) {
                    log_warn("dns", "dns change callback threw unknown exception");
                }
            }
        }
    }
}

} // namespace httpccache::upstream
