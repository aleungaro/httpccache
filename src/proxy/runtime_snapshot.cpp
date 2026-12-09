#include "proxy/runtime_snapshot.hpp"

#include "http/parser.hpp"
#include "net/socket.hpp"
#include "util/hash.hpp"
#include "util/stats.hpp"
#include "util/string_util.hpp"

#include <algorithm>
#include <atomic>
#include <cstring>
#include <format>
#include <unordered_map>
#include <utility>

namespace httpccache::proxy {

namespace {

std::atomic<uint64_t> g_snapshot_gen{1};

// V200-CRIT-02: Canonical per-profile TLS suffix so clusters sharing host:port with different
// TLS settings (tls=false vs tls=true, tls_verify, tls_sni, CA, or mTLS client cert/key paths)
// never share UpstreamPool buckets, backend_ids, or SharedBackendHealth. Plaintext endpoints
// keep the exact "ip:port" / "host:port@ip" key format unchanged.
std::string make_tls_profile_suffix(const config::UpstreamConfig& u) {
    if (!u.tls) {
        return {};
    }
    std::string canonical;
    canonical.reserve(32 + u.tls_sni.size() + u.tls_ca_file.size() + u.tls_client_cert.size() +
                      u.tls_client_key.size());
    canonical.push_back(u.tls_verify ? '1' : '0');
    canonical.push_back('\0');
    canonical.append(u.tls_sni);
    canonical.push_back('\0');
    canonical.append(u.tls_ca_file);
    canonical.push_back('\0');
    canonical.append(u.tls_client_cert);
    canonical.push_back('\0');
    canonical.append(u.tls_client_key);
    return std::format("|tls:{:016x}", hash64(canonical));
}

struct ProbeKeyHash {
    [[nodiscard]] size_t operator()(
        const std::pair<std::string_view, std::string_view>& p) const noexcept {
        const uint64_t h1 = hash64(p.first);
        const uint64_t h2 = hash64(p.second);
        return static_cast<size_t>(h1 ^ (h2 + 0x9e3779b97f4a7c15ULL + (h1 << 6) + (h1 >> 2)));
    }
};

} // namespace

upstream::DnsRefresher::ResolvedMap extract_dns_baselines(const RuntimeSnapshot& snap) {
    upstream::DnsRefresher::ResolvedMap out;
    for (const auto& cl : snap.clusters) {
        for (const auto& b : cl.backends) {
            const std::string base_key = b.endpoint.to_string();
            auto& vec = out[base_key];
            bool exists = false;
            for (const auto& existing : vec) {
                if (net::resolved_addr_equal(existing, b.resolved)) {
                    exists = true;
                    break;
                }
            }
            if (!exists) {
                vec.push_back(b.resolved);
            }
        }
    }
    return out;
}

Result<std::shared_ptr<const RuntimeSnapshot>> build_runtime_snapshot(
    std::shared_ptr<const config::Config> cfg,
    const RuntimeSnapshot* prev,
    std::vector<std::string> server_alpn_protocols,
    SnapshotBuildOptions opts) {
    auto is_cancelled = [&]() noexcept {
        return opts.cancel_flag != nullptr &&
               opts.cancel_flag->load(std::memory_order_acquire);
    };

    struct PrevTlsParams {
        bool tls{false};
        std::string tls_sni;
        std::string tls_ca_file;
        bool tls_verify{true};
        std::string tls_client_cert;
        std::string tls_client_key;
        uint64_t content_fingerprint{0};

        [[nodiscard]] bool operator==(const PrevTlsParams&) const noexcept = default;
    };
    struct PrevBackend {
        net::ResolvedAddr resolved;
        std::shared_ptr<upstream::SharedBackendHealth> health;
        PrevTlsParams tls_params;
    };

    std::unordered_map<std::string_view, PrevBackend> prev_backends;
    upstream::DnsRefresher::ResolvedMap prev_resolved_by_base;
#ifdef HTTPCCACHE_ENABLE_TLS
    std::unordered_map<std::string_view, std::shared_ptr<const net::TlsClientContext>>
        prev_cluster_tls;
#endif
    if (prev) {
        prev_resolved_by_base = extract_dns_baselines(*prev);
        for (const auto& cl : prev->clusters) {
            uint64_t fp = 0;
#ifdef HTTPCCACHE_ENABLE_TLS
            if (cl.tls_ctx) {
                fp = cl.tls_ctx->content_fingerprint();
                prev_cluster_tls.emplace(cl.name, cl.tls_ctx);
            }
#endif
            const PrevTlsParams tp{
                .tls = cl.cfg.tls,
                .tls_sni = cl.cfg.tls_sni,
                .tls_ca_file = cl.cfg.tls_ca_file,
                .tls_verify = cl.cfg.tls_verify,
                .tls_client_cert = cl.cfg.tls_client_cert,
                .tls_client_key = cl.cfg.tls_client_key,
                .content_fingerprint = fp,
            };
            for (const auto& b : cl.backends) {
                prev_backends.emplace(b.endpoint_key,
                                      PrevBackend{.resolved = b.resolved,
                                                  .health = b.health,
                                                  .tls_params = tp});
            }
        }
    }

    // Phase 1 (#61 MED-04 + #61 HIGH-02): Resolve all unique upstream base endpoints BEFORE
    // creating any OpenSSL SSL_CTX so a detached reload_thread cancelled during blocking DNS
    // exits immediately without touching OpenSSL during SIGTERM teardown.
    upstream::DnsRefresher::ResolvedMap resolved_by_base;
    for (const auto& u : cfg->upstreams) {
        for (const auto& ep : u.servers) {
            if (is_cancelled()) {
                return std::unexpected(
                    Error::make(ErrorCode::InternalError, "snapshot build cancelled during shutdown"));
            }
            const std::string base_key = ep.to_string();
            if (resolved_by_base.contains(base_key)) {
                continue;
            }
            if (opts.pre_resolved != nullptr) {
                if (const auto it = opts.pre_resolved->find(base_key);
                    it != opts.pre_resolved->end() && !it->second.empty()) {
                    resolved_by_base.emplace(base_key, it->second);
                    continue;
                }
                // On DNS-refresher updates, avoid re-resolving unchanged/untracked endpoints if
                // `prev` already holds their resolved addresses.
                if (opts.allow_prev_dns_fallback) {
                    if (const auto pit = prev_resolved_by_base.find(base_key);
                        pit != prev_resolved_by_base.end() && !pit->second.empty()) {
                        resolved_by_base.emplace(base_key, pit->second);
                        continue;
                    }
                }
            }

            auto resolved_all = net::resolve_endpoint_all(ep);
            if (!resolved_all) {
                if (opts.allow_prev_dns_fallback) {
                    if (const auto pit = prev_resolved_by_base.find(base_key);
                        pit != prev_resolved_by_base.end() && !pit->second.empty()) {
                        resolved_by_base.emplace(base_key, pit->second);
                        continue;
                    }
                }
                return std::unexpected(std::move(resolved_all.error()));
            }
            resolved_by_base.emplace(base_key, std::move(*resolved_all));
        }
    }

    if (is_cancelled()) {
        return std::unexpected(
            Error::make(ErrorCode::InternalError, "snapshot build cancelled during shutdown"));
    }

    auto snap = std::make_shared<RuntimeSnapshot>();
    snap->generation = g_snapshot_gen.fetch_add(1, std::memory_order_relaxed);
    snap->cfg = cfg;
    snap->tls_server_cfg = cfg->server;
    snap->tls_server_cfg.default_scheme = "https";

#ifdef HTTPCCACHE_ENABLE_TLS
    if (cfg->server.tls.enabled) {
        if (opts.reuse_prev_tls && prev && prev->server_tls_ctx) {
            snap->server_tls_ctx = prev->server_tls_ctx;
        } else {
            auto srv_ctx = net::TlsServerContext::create(
                cfg->server.tls, std::move(server_alpn_protocols));
            if (!srv_ctx) {
                return std::unexpected(std::move(srv_ctx.error()));
            }
            snap->server_tls_ctx = std::move(*srv_ctx);
        }
    }
#else
    (void)server_alpn_protocols;
    (void)opts.reuse_prev_tls;
    if (cfg->server.tls.enabled) {
        return std::unexpected(Error::make(
            ErrorCode::ConfigError,
            "server.tls.enabled requires TLS support; rebuild with -DHTTPCCACHE_ENABLE_TLS=ON"));
    }
#endif

    snap->routes = upstream::RouteTable::build(*cfg);
    snap->clusters.reserve(cfg->upstreams.size());

    // v2.1.0: Pre-build bounded route & upstream label tables and route metadata mirror
    // (mirrors RouteTable::build() exact host/wildcard/longest-prefix precedence, 0 hot-path alloc).
    {
        const size_t n_up = std::min(cfg->upstreams.size(), kMaxMetricUpstreams);
        snap->upstream_names.reserve(n_up);
        for (size_t i = 0; i < n_up; ++i) {
            snap->upstream_names.push_back(cfg->upstreams[i].name);
        }

        const size_t n_rt = std::min(cfg->routes.size(), kMaxMetricRoutes);
        snap->route_names.reserve(n_rt);
        for (size_t i = 0; i < n_rt; ++i) {
            snap->route_names.push_back(cfg->routes[i].host + cfg->routes[i].prefix);
        }

        std::unordered_set<std::string_view> valid_upstreams;
        valid_upstreams.reserve(cfg->upstreams.size());
        for (const auto& u : cfg->upstreams) {
            valid_upstreams.insert(u.name);
        }
        const std::string_view effective_scheme =
            cfg->server.tls.enabled ? std::string_view{"https"}
                                    : std::string_view{cfg->server.default_scheme};
        auto authority_has_port = [](std::string_view auth) noexcept {
            if (auth.empty()) return false;
            return (auth.front() == '[') ? (auth.find("]:") != std::string_view::npos)
                                         : (auth.find(':') != std::string_view::npos);
        };
        for (size_t i = 0; i < cfg->routes.size(); ++i) {
            const auto& r = cfg->routes[i];
            if (!valid_upstreams.contains(r.upstream)) continue;
            RuntimeSnapshot::RouteMetaRule rule{
                .path_prefix = r.prefix,
                .route_idx = i,
                .allow_ttl_synthesis_with_cookie = r.allow_ttl_synthesis_with_cookie,
                .query_key_policy = cache::query_key_policy_from_route(r),
            };
            if (r.host == "*") {
                if (!snap->route_meta_default) snap->route_meta_default.emplace();
                snap->route_meta_default->rules.push_back(std::move(rule));
            } else if (r.host.starts_with("*.") && r.host.size() > 2) {
                std::string norm_base;
                if (!http::HttpParser::validate_and_normalize_host(
                        r.host.substr(2), effective_scheme, norm_base)) {
                    norm_base = ascii_to_lower(r.host.substr(2));
                }
                std::string suffix;
                suffix.reserve(norm_base.size() + 1);
                suffix.push_back('.');
                suffix.append(norm_base);
                auto wit = std::find_if(
                    snap->route_meta_wildcards.begin(), snap->route_meta_wildcards.end(),
                    [&](const RuntimeSnapshot::RouteMetaWildcard& w) { return w.suffix == suffix; });
                if (wit == snap->route_meta_wildcards.end()) {
                    snap->route_meta_wildcards.push_back(
                        RuntimeSnapshot::RouteMetaWildcard{.suffix = std::move(suffix), .entry = {}});
                    snap->route_meta_wildcards.back().entry.rules.push_back(std::move(rule));
                } else {
                    wit->entry.rules.push_back(std::move(rule));
                }
            } else {
                std::string norm_host;
                if (!http::HttpParser::validate_and_normalize_host(
                        r.host, effective_scheme, norm_host)) {
                    norm_host = ascii_to_lower(r.host);
                }
                if (authority_has_port(norm_host)) {
                    snap->route_meta_has_port_hosts = true;
                }
                if (!cfg->server.trusted_proxies.empty()) {
                    const std::string_view alt_scheme =
                        (effective_scheme == "https") ? "http" : "https";
                    std::string norm_alt;
                    if (http::HttpParser::validate_and_normalize_host(
                            r.host, alt_scheme, norm_alt) &&
                        norm_alt != norm_host) {
                        if (authority_has_port(norm_alt)) {
                            snap->route_meta_has_port_hosts = true;
                        }
                        snap->route_meta_hosts[std::move(norm_alt)].rules.push_back(rule);
                    }
                }
                snap->route_meta_hosts[std::move(norm_host)].rules.push_back(std::move(rule));
            }
        }
        auto sort_rules = [](RuntimeSnapshot::RouteMetaHost& he) {
            std::stable_sort(he.rules.begin(), he.rules.end(),
                             [](const RuntimeSnapshot::RouteMetaRule& a,
                                const RuntimeSnapshot::RouteMetaRule& b) {
                                 return a.path_prefix.size() > b.path_prefix.size();
                             });
        };
        for (auto& [_, he] : snap->route_meta_hosts) sort_rules(he);
        for (auto& wc : snap->route_meta_wildcards) sort_rules(wc.entry);
        std::stable_sort(snap->route_meta_wildcards.begin(), snap->route_meta_wildcards.end(),
                         [](const RuntimeSnapshot::RouteMetaWildcard& a,
                            const RuntimeSnapshot::RouteMetaWildcard& b) {
                             return a.suffix.size() > b.suffix.size();
                         });
        if (snap->route_meta_default) sort_rules(*snap->route_meta_default);
    }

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
    std::unordered_map<std::string, ExpandedBackend, TransparentStringHash, TransparentStringEqual>
        dedup_by_key;
    uint32_t next_backend_id = 0;

    std::unordered_set<std::string> purged_keys;

    for (const auto& u : cfg->upstreams) {
        if (is_cancelled()) {
            return std::unexpected(
                Error::make(ErrorCode::InternalError, "snapshot build cancelled during shutdown"));
        }

        upstream::ClusterInfo ci;
        ci.name = u.name;
        ci.cfg = u;
        ci.backends.reserve(u.servers.size());

        uint64_t cur_tls_fp = 0;
#ifdef HTTPCCACHE_ENABLE_TLS
        if (u.tls) {
            if (opts.reuse_prev_tls) {
                if (const auto pit = prev_cluster_tls.find(u.name); pit != prev_cluster_tls.end()) {
                    ci.tls_ctx = pit->second;
                }
            }
            if (!ci.tls_ctx) {
                auto cli_ctx = net::TlsClientContext::create(u);
                if (!cli_ctx) {
                    return std::unexpected(std::move(cli_ctx.error()));
                }
                ci.tls_ctx = std::move(*cli_ctx);
            }
            cur_tls_fp = ci.tls_ctx->content_fingerprint();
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

        const std::string tls_suffix = make_tls_profile_suffix(u);
        const PrevTlsParams cur_tp{
            .tls = u.tls,
            .tls_sni = u.tls_sni,
            .tls_ca_file = u.tls_ca_file,
            .tls_verify = u.tls_verify,
            .tls_client_cert = u.tls_client_cert,
            .tls_client_key = u.tls_client_key,
            .content_fingerprint = cur_tls_fp,
        };

        for (const auto& ep : u.servers) {
            const std::string base_key = ep.to_string();
            const auto& resolved_all = resolved_by_base.at(base_key);
            const bool multi_ip = resolved_all.size() > 1;

            for (const auto& resolved_addr : resolved_all) {
                std::string key =
                    multi_ip ? std::format("{}@{}{}", base_key,
                                           net::format_resolved_ip(resolved_addr), tls_suffix)
                             : (base_key + tls_suffix);

                ExpandedBackend eb;
                if (const auto kit = dedup_by_key.find(key); kit != dedup_by_key.end()) {
                    eb = kit->second;
                } else {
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

                    eb = ExpandedBackend{
                        .backend_id = bid,
                        .resolved = resolved_addr,
                        .endpoint_key = key,
                        .health = std::move(health_ptr),
                    };
                    dedup_by_key.emplace(key, eb);
                }

                if (const auto pit = prev_backends.find(eb.endpoint_key);
                    pit != prev_backends.end() && pit->second.tls_params != cur_tp) {
                    // V200-CRIT-02 (#63 MED-02): Upstream TLS parameters or CA/client-cert file
                    // contents changed on SIGHUP -> purge idle pool sockets!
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
    std::unordered_set<std::pair<std::string_view, std::string_view>, ProbeKeyHash> seen;

    for (const auto& cl : snap.clusters) {
        for (const auto& b : cl.backends) {
            if (!seen.emplace(b.endpoint_key, cl.cfg.health_check_path).second) {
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

std::optional<RuntimeSnapshot::RouteMeta> RuntimeSnapshot::match_route_meta(
    std::string_view normalized_authority,
    std::string_view path) const noexcept {
    auto match_entry = [](const RouteMetaHost& entry,
                          std::string_view p) noexcept -> std::optional<RouteMeta> {
        for (const auto& r : entry.rules) {
            if (!p.starts_with(r.path_prefix)) {
                continue;
            }
            const bool boundary_ok = (r.path_prefix == "/") || (r.path_prefix.back() == '/') ||
                                     (p.size() == r.path_prefix.size()) ||
                                     (p[r.path_prefix.size()] == '/');
            if (boundary_ok) {
                return RouteMeta{
                    .route_idx = r.route_idx,
                    .allow_ttl_synthesis_with_cookie = r.allow_ttl_synthesis_with_cookie,
                    .query_key_policy = r.query_key_policy,
                };
            }
        }
        return std::nullopt;
    };

    if (!route_meta_hosts.empty() || !route_meta_wildcards.empty()) {
        const size_t colon = (!normalized_authority.empty() && normalized_authority.front() == '[')
                                 ? normalized_authority.find("]:")
                                 : normalized_authority.find(':');
        const std::string_view host_only =
            (colon != std::string_view::npos)
                ? normalized_authority.substr(
                      0, normalized_authority.front() == '[' ? colon + 1 : colon)
                : normalized_authority;

        if (!route_meta_hosts.empty()) {
            if (colon == std::string_view::npos || route_meta_has_port_hosts) {
                if (const auto it = route_meta_hosts.find(normalized_authority);
                    it != route_meta_hosts.end()) {
                    if (auto m = match_entry(it->second, path)) return m;
                }
            }
            if (colon != std::string_view::npos) {
                if (const auto it = route_meta_hosts.find(host_only);
                    it != route_meta_hosts.end()) {
                    if (auto m = match_entry(it->second, path)) return m;
                }
            }
        }

        if (!route_meta_wildcards.empty() && !host_only.empty() && host_only.front() != '[') {
            for (const auto& wc : route_meta_wildcards) {
                if (host_only.size() > wc.suffix.size() && host_only.ends_with(wc.suffix)) {
                    if (auto m = match_entry(wc.entry, path)) return m;
                }
            }
        }
    }

    if (route_meta_default) {
        return match_entry(*route_meta_default, path);
    }
    return std::nullopt;
}

} // namespace httpccache::proxy
