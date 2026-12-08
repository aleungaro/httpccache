#include "proxy/runtime_snapshot.hpp"

#include "http/parser.hpp"
#include "net/socket.hpp"
#include "util/hash.hpp"

#include <atomic>
#include <cstring>
#include <unordered_map>

namespace httpccache::proxy {

namespace {

bool resolved_addr_equal(const net::ResolvedAddr& a, const net::ResolvedAddr& b) noexcept {
    return a.len == b.len && std::memcmp(&a.addr, &b.addr, a.len) == 0;
}

std::atomic<uint64_t> g_snapshot_gen{1};

} // namespace

Result<std::shared_ptr<const RuntimeSnapshot>> build_runtime_snapshot(
    std::shared_ptr<const config::Config> cfg,
    const RuntimeSnapshot* prev) {
    struct PrevBackend {
        net::ResolvedAddr resolved;
        std::shared_ptr<upstream::SharedBackendHealth> health;
    };

    std::unordered_map<std::string_view, PrevBackend> prev_backends;
    if (prev) {
        for (const auto& cl : prev->clusters) {
            for (const auto& b : cl.backends) {
                prev_backends.emplace(b.endpoint_key,
                                      PrevBackend{.resolved = b.resolved, .health = b.health});
            }
        }
    }

    auto snap = std::make_shared<RuntimeSnapshot>();
    snap->generation = g_snapshot_gen.fetch_add(1, std::memory_order_relaxed);
    snap->cfg = cfg;
    snap->routes = upstream::RouteTable::build(*cfg);
    snap->clusters.reserve(cfg->upstreams.size());

    // PERF2-12 + CONF-MED-09: Pre-normalize allowed_hosts (including *.domain wildcards) once.
    if (!cfg->server.allowed_hosts.empty()) {
        snap->allowed_hosts_http.reserve(cfg->server.allowed_hosts.size());
        snap->allowed_hosts_https.reserve(cfg->server.allowed_hosts.size());
        std::string norm;
        for (const auto& ah : cfg->server.allowed_hosts) {
            if (ah.starts_with("*.") && ah.size() > 2) {
                std::string suffix = ascii_to_lower(ah.substr(2));
                if (suffix.size() > 1 && suffix.back() == '.') {
                    suffix.pop_back();
                }
                std::string wc = "*." + suffix;
                snap->allowed_hosts_http.push_back(wc);
                snap->allowed_hosts_https.push_back(std::move(wc));
                continue;
            }
            if (http::HttpParser::validate_and_normalize_host(ah, "http", norm)) {
                snap->allowed_hosts_http.push_back(norm);
            } else {
                snap->allowed_hosts_http.push_back(ah);
            }
            if (http::HttpParser::validate_and_normalize_host(ah, "https", norm)) {
                snap->allowed_hosts_https.push_back(norm);
            } else {
                snap->allowed_hosts_https.push_back(ah);
            }
        }
    }

    struct DedupEntry {
        uint32_t backend_id{0};
        net::ResolvedAddr resolved{};
        std::shared_ptr<upstream::SharedBackendHealth> health;
    };
    std::unordered_map<std::string, DedupEntry, TransparentStringHash, TransparentStringEqual>
        dedup_backends;
    uint32_t next_backend_id = 0;

    for (const auto& u : cfg->upstreams) {
        upstream::ClusterInfo ci;
        ci.name = u.name;
        ci.cfg = u;
        ci.backends.reserve(u.servers.size());

        for (const auto& ep : u.servers) {
            std::string key = ep.to_string();
            uint32_t bid = 0;
            net::ResolvedAddr resolved_addr{};
            std::shared_ptr<upstream::SharedBackendHealth> health_ptr;

            // GAP-MED-16: Deduplicate BEFORE DNS resolution so duplicate endpoints across
            // clusters share one consistent resolved IP instead of diverging on round-robin DNS.
            if (const auto it = dedup_backends.find(key); it != dedup_backends.end()) {
                bid = it->second.backend_id;
                resolved_addr = it->second.resolved;
                health_ptr = it->second.health;
            } else {
                auto resolved = net::resolve_endpoint(ep);
                if (!resolved) {
                    return std::unexpected(resolved.error());
                }
                resolved_addr = *resolved;
                bid = next_backend_id++;
                if (const auto pit = prev_backends.find(key); pit != prev_backends.end()) {
                    if (resolved_addr_equal(pit->second.resolved, resolved_addr)) {
                        health_ptr = pit->second.health;
                    } else {
                        // SEC2-MED-08: DNS IP changed -> fresh health + purge stale idle pool!
                        health_ptr = std::make_shared<upstream::SharedBackendHealth>();
                        snap->changed_ip_endpoints.push_back(key);
                    }
                } else {
                    health_ptr = std::make_shared<upstream::SharedBackendHealth>();
                }
                dedup_backends.emplace(
                    key, DedupEntry{.backend_id = bid, .resolved = resolved_addr, .health = health_ptr});
            }

            snap->active_endpoints.insert(key);
            ci.backends.push_back(upstream::BackendInfo{
                .backend_id = bid,
                .endpoint = ep,
                .resolved = resolved_addr,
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
