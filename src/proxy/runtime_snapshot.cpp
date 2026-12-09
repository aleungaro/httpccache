#include "proxy/runtime_snapshot.hpp"

#include "http/parser.hpp"
#include "net/socket.hpp"
#include "util/hash.hpp"

#include <atomic>
#include <cstring>
#include <format>
#include <unordered_map>

namespace httpccache::proxy {

namespace {

std::atomic<uint64_t> g_snapshot_gen{1};

} // namespace

Result<std::shared_ptr<const RuntimeSnapshot>> build_runtime_snapshot(
    std::shared_ptr<const config::Config> cfg,
    const RuntimeSnapshot* prev,
    std::vector<std::string> server_alpn_protocols) {
    struct PrevTlsParams {
        bool tls{false};
        std::string tls_sni;
        std::string tls_ca_file;
        bool tls_verify{true};
        std::string tls_client_cert;
        std::string tls_client_key;

        [[nodiscard]] bool operator==(const PrevTlsParams&) const noexcept = default;
    };
    struct PrevBackend {
        net::ResolvedAddr resolved;
        std::shared_ptr<upstream::SharedBackendHealth> health;
        PrevTlsParams tls_params;
    };

    std::unordered_map<std::string_view, PrevBackend> prev_backends;
    if (prev) {
        for (const auto& cl : prev->clusters) {
            const PrevTlsParams tp{
                .tls = cl.cfg.tls,
                .tls_sni = cl.cfg.tls_sni,
                .tls_ca_file = cl.cfg.tls_ca_file,
                .tls_verify = cl.cfg.tls_verify,
                .tls_client_cert = cl.cfg.tls_client_cert,
                .tls_client_key = cl.cfg.tls_client_key,
            };
            for (const auto& b : cl.backends) {
                prev_backends.emplace(b.endpoint_key,
                                      PrevBackend{.resolved = b.resolved,
                                                  .health = b.health,
                                                  .tls_params = tp});
            }
        }
    }

    auto snap = std::make_shared<RuntimeSnapshot>();
    snap->generation = g_snapshot_gen.fetch_add(1, std::memory_order_relaxed);
    snap->cfg = cfg;
    snap->tls_server_cfg = cfg->server;
    snap->tls_server_cfg.default_scheme = "https";

#ifdef HTTPCCACHE_ENABLE_TLS
    if (cfg->server.tls.enabled) {
        auto srv_ctx = net::TlsServerContext::create(
            cfg->server.tls, std::move(server_alpn_protocols));
        if (!srv_ctx) {
            return std::unexpected(std::move(srv_ctx.error()));
        }
        snap->server_tls_ctx = std::move(*srv_ctx);
    }
#else
    (void)server_alpn_protocols;
    if (cfg->server.tls.enabled) {
        return std::unexpected(Error::make(
            ErrorCode::ConfigError,
            "server.tls.enabled requires TLS support; rebuild with -DHTTPCCACHE_ENABLE_TLS=ON"));
    }
#endif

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

    struct ExpandedBackend {
        uint32_t backend_id{0};
        net::ResolvedAddr resolved{};
        std::string endpoint_key;
        std::shared_ptr<upstream::SharedBackendHealth> health;
    };
    std::unordered_map<std::string, std::vector<ExpandedBackend>, TransparentStringHash,
                       TransparentStringEqual>
        dedup_by_base;
    std::unordered_map<std::string, ExpandedBackend, TransparentStringHash, TransparentStringEqual>
        dedup_by_key;
    uint32_t next_backend_id = 0;

    std::unordered_set<std::string> purged_keys;

    for (const auto& u : cfg->upstreams) {
        upstream::ClusterInfo ci;
        ci.name = u.name;
        ci.cfg = u;
        ci.backends.reserve(u.servers.size());

#ifdef HTTPCCACHE_ENABLE_TLS
        if (u.tls) {
            auto cli_ctx = net::TlsClientContext::create(u);
            if (!cli_ctx) {
                return std::unexpected(std::move(cli_ctx.error()));
            }
            ci.tls_ctx = std::move(*cli_ctx);
        }
#else
        if (u.tls) {
            return std::unexpected(Error::make(
                ErrorCode::ConfigError,
                std::format(
                    "upstream '{}' tls=true requires TLS support; rebuild with -DHTTPCCACHE_ENABLE_TLS=ON",
                    u.name)));
        }
#endif

        const PrevTlsParams cur_tp{
            .tls = u.tls,
            .tls_sni = u.tls_sni,
            .tls_ca_file = u.tls_ca_file,
            .tls_verify = u.tls_verify,
            .tls_client_cert = u.tls_client_cert,
            .tls_client_key = u.tls_client_key,
        };

        for (const auto& ep : u.servers) {
            const std::string base_key = ep.to_string();

            // GAP-MED-16: Deduplicate BEFORE DNS resolution so duplicate endpoints across
            // clusters share one consistent resolved IP set instead of diverging on round-robin DNS.
            auto base_it = dedup_by_base.find(base_key);
            if (base_it == dedup_by_base.end()) {
                auto resolved_all = net::resolve_endpoint_all(ep);
                if (!resolved_all) {
                    return std::unexpected(std::move(resolved_all.error()));
                }

                const bool multi_ip = resolved_all->size() > 1;
                std::vector<ExpandedBackend> expanded;
                expanded.reserve(resolved_all->size());

                for (const auto& resolved_addr : *resolved_all) {
                    std::string key =
                        multi_ip ? std::format("{}@{}", base_key,
                                               net::format_resolved_ip(resolved_addr))
                                 : base_key;

                    if (const auto kit = dedup_by_key.find(key); kit != dedup_by_key.end()) {
                        expanded.push_back(kit->second);
                        continue;
                    }

                    const uint32_t bid = next_backend_id++;
                    std::shared_ptr<upstream::SharedBackendHealth> health_ptr;
                    if (const auto pit = prev_backends.find(key); pit != prev_backends.end()) {
                        if (net::resolved_addr_equal(pit->second.resolved, resolved_addr)) {
                            health_ptr = pit->second.health;
                        } else {
                            // SEC2-MED-08: DNS IP changed -> fresh health + purge stale idle pool!
                            health_ptr = std::make_shared<upstream::SharedBackendHealth>();
                            if (purged_keys.insert(key).second) {
                                snap->changed_ip_endpoints.push_back(key);
                            }
                        }
                    } else {
                        health_ptr = std::make_shared<upstream::SharedBackendHealth>();
                    }

                    ExpandedBackend entry{
                        .backend_id = bid,
                        .resolved = resolved_addr,
                        .endpoint_key = key,
                        .health = std::move(health_ptr),
                    };
                    dedup_by_key.emplace(key, entry);
                    expanded.push_back(std::move(entry));
                }

                base_it = dedup_by_base.emplace(base_key, std::move(expanded)).first;
            }

            for (const auto& eb : base_it->second) {
                if (const auto pit = prev_backends.find(eb.endpoint_key);
                    pit != prev_backends.end() && pit->second.tls_params != cur_tp) {
                    // Upstream TLS parameters changed on SIGHUP -> purge idle pool sockets.
                    if (purged_keys.insert(eb.endpoint_key).second) {
                        snap->changed_ip_endpoints.push_back(eb.endpoint_key);
                    }
                }
                snap->active_endpoints.insert(eb.endpoint_key);
                upstream::BackendInfo bi{
                    .backend_id = eb.backend_id,
                    .endpoint = ep,
                    .resolved = eb.resolved,
                    .endpoint_key = eb.endpoint_key,
                    .health = eb.health,
#ifdef HTTPCCACHE_ENABLE_TLS
                    .tls_ctx = ci.tls_ctx,
#endif
                };
                ci.backends.push_back(std::move(bi));
            }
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
#ifdef HTTPCCACHE_ENABLE_TLS
                .tls_ctx = cl.tls_ctx,
#endif
            });
        }
    }
    return out;
}

} // namespace httpccache::proxy
