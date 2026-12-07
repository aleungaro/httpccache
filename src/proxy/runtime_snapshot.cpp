#include "proxy/runtime_snapshot.hpp"

#include "net/socket.hpp"
#include "util/hash.hpp"

#include <unordered_map>

namespace httpccache::proxy {

Result<std::shared_ptr<const RuntimeSnapshot>> build_runtime_snapshot(
    std::shared_ptr<const config::Config> cfg,
    const RuntimeSnapshot* prev) {
    // Reuse SharedBackendHealth across SIGHUP for unchanged endpoints so healthy backends
    // do not flash unhealthy on reload.
    std::unordered_map<std::string_view, std::shared_ptr<upstream::SharedBackendHealth>>
        prev_health;
    if (prev) {
        for (const auto& cl : prev->clusters) {
            for (const auto& b : cl.backends) {
                prev_health.emplace(b.endpoint_key, b.health);
            }
        }
    }

    auto snap = std::make_shared<RuntimeSnapshot>();
    snap->cfg = cfg;
    snap->routes = upstream::RouteTable::build(*cfg);
    snap->clusters.reserve(cfg->upstreams.size());

    std::unordered_map<std::string, std::shared_ptr<upstream::SharedBackendHealth>,
                       TransparentStringHash, TransparentStringEqual>
        dedup_health;

    for (const auto& u : cfg->upstreams) {
        upstream::ClusterInfo ci;
        ci.name = u.name;
        ci.cfg = u;
        ci.backends.reserve(u.servers.size());

        for (const auto& ep : u.servers) {
            auto resolved = net::resolve_endpoint(ep);
            if (!resolved) {
                return std::unexpected(resolved.error());
            }
            std::string key = ep.to_string();
            std::shared_ptr<upstream::SharedBackendHealth> health_ptr;
            if (const auto it = dedup_health.find(key); it != dedup_health.end()) {
                health_ptr = it->second;
            } else if (const auto pit = prev_health.find(key); pit != prev_health.end()) {
                health_ptr = pit->second;
                dedup_health.emplace(key, health_ptr);
            } else {
                health_ptr = std::make_shared<upstream::SharedBackendHealth>();
                dedup_health.emplace(key, health_ptr);
            }

            snap->active_endpoints.insert(key);
            ci.backends.push_back(upstream::BackendInfo{
                .endpoint = ep,
                .resolved = *resolved,
                .endpoint_key = std::move(key),
                .health = std::move(health_ptr),
            });
        }

        snap->clusters.push_back(std::move(ci));
    }

    return snap;
}

std::vector<upstream::ProbeTarget> build_probe_targets(const RuntimeSnapshot& snap) {
    std::vector<upstream::ProbeTarget> out;
    std::unordered_set<std::string_view> seen;

    for (const auto& cl : snap.clusters) {
        for (const auto& b : cl.backends) {
            if (!seen.insert(b.endpoint_key).second) {
                continue;
            }
            out.push_back(upstream::ProbeTarget{
                .endpoint_key = b.endpoint_key,
                .endpoint = b.endpoint,
                .resolved = b.resolved,
                .health_check_path = cl.cfg.health_check_path,
                .interval = cl.cfg.health_check_interval,
                .timeout = cl.cfg.health_check_timeout,
                .fall = cl.cfg.health_fall,
                .rise = cl.cfg.health_rise,
                .health = b.health,
            });
        }
    }
    return out;
}

} // namespace httpccache::proxy
