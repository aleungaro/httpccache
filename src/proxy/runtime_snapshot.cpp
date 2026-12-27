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
    canonical.reserve(32 + u.tls_sni.size() + u.tls_ca_file.size() + u.tls_crl_file.size() +
                      u.tls_client_cert.size() + u.tls_client_key.size());
    canonical.push_back(u.tls_verify ? '1' : '0');
    canonical.push_back(u.http2 ? '1' : '0');
    canonical.push_back('\0');
    canonical.append(u.tls_sni);
    canonical.push_back('\0');
    canonical.append(u.tls_ca_file);
    canonical.push_back('\0');
    canonical.append(u.tls_crl_file);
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
        bool http2{false};
        std::string tls_sni;
        std::string tls_ca_file;
        std::string tls_crl_file;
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
    std::unordered_map<std::string_view, std::shared_ptr<upstream::ClusterRetryBudget>>
        prev_retry_budgets;
    upstream::DnsRefresher::ResolvedMap prev_resolved_by_base;
#ifdef HTTPCCACHE_ENABLE_TLS
    std::unordered_map<std::string_view, std::shared_ptr<const net::TlsClientContext>>
        prev_cluster_tls;
#endif
#ifdef HTTPCCACHE_ENABLE_H2
    std::unordered_map<std::string_view, std::shared_ptr<const net::TlsClientContext>>
        prev_cluster_h2_tls;
#endif
    if (prev) {
        prev_resolved_by_base = extract_dns_baselines(*prev);
        for (const auto& cl : prev->clusters) {
            if (cl.retry_budget) {
                prev_retry_budgets.emplace(cl.name, cl.retry_budget);
            }
            uint64_t fp = 0;
#ifdef HTTPCCACHE_ENABLE_TLS
            if (cl.tls_ctx) {
                fp = cl.tls_ctx->content_fingerprint();
                prev_cluster_tls.emplace(cl.name, cl.tls_ctx);
            }
#endif
#ifdef HTTPCCACHE_ENABLE_H2
            if (cl.h2_tls_ctx) {
                fp ^= cl.h2_tls_ctx->content_fingerprint();
                prev_cluster_h2_tls.emplace(cl.name, cl.h2_tls_ctx);
            }
#endif
            const PrevTlsParams tp{
                .tls = cl.cfg.tls,
                .http2 = cl.cfg.http2,
                .tls_sni = cl.cfg.tls_sni,
                .tls_ca_file = cl.cfg.tls_ca_file,
                .tls_crl_file = cl.cfg.tls_crl_file,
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
    snap->shield = shield::CompiledShieldPolicy::compile(cfg->shield);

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
    if (cfg->admin.enabled && cfg->admin.tls_enabled) {
        if (opts.reuse_prev_tls && prev && prev->admin_tls_ctx) {
            snap->admin_tls_ctx = prev->admin_tls_ctx;
        } else {
            config::ServerTlsConfig admin_tls_cfg;
            admin_tls_cfg.enabled = true;
            admin_tls_cfg.cert_file = cfg->admin.tls_cert_file;
            admin_tls_cfg.key_file = cfg->admin.tls_key_file;
            admin_tls_cfg.min_version = "1.3";
            admin_tls_cfg.client_ca_file = cfg->admin.tls_client_ca_file;
            admin_tls_cfg.crl_file = cfg->admin.tls_crl_file;
            admin_tls_cfg.require_client_cert = !cfg->admin.tls_client_ca_file.empty();
            admin_tls_cfg.http2 = false;
            admin_tls_cfg.session_tickets = false;

            auto adm_ctx = net::TlsServerContext::create(admin_tls_cfg, {"http/1.1"});
            if (!adm_ctx) {
                return std::unexpected(std::move(adm_ctx.error()));
            }
            snap->admin_tls_ctx = std::move(*adm_ctx);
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
    if (cfg->admin.enabled && cfg->admin.tls_enabled) {
        return std::unexpected(Error::make(
            ErrorCode::ConfigError,
            "admin.tls_enabled requires TLS support; rebuild with -DHTTPCCACHE_ENABLE_TLS=ON"));
    }
#endif

    snap->routes = upstream::RouteTable::build(*cfg);
    snap->clusters.reserve(cfg->upstreams.size());

    // v2.1.0: Pre-build bounded route & upstream label tables for /metrics & access logs.
    // v2.2.1: Route metadata (route_idx, WCD cookie flag, QueryKeyPolicy) lives directly in
    // RouteTable/RouteMatch (0 duplicate route lookup on hot path).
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
        if (const auto rbit = prev_retry_budgets.find(u.name);
            rbit != prev_retry_budgets.end() && rbit->second) {
            ci.retry_budget = rbit->second;
        }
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
                // Always pin HTTP/1.1 ALPN for HealthChecker probes & HTTP/1.1 fallback sockets.
                auto cli_ctx = net::TlsClientContext::create(u, {"http/1.1"});
                if (!cli_ctx) {
                    return std::unexpected(std::move(cli_ctx.error()));
                }
                ci.tls_ctx = std::move(*cli_ctx);
            }
            cur_tls_fp = ci.tls_ctx->content_fingerprint();
#ifdef HTTPCCACHE_ENABLE_H2
            if (u.http2) {
                if (opts.reuse_prev_tls) {
                    if (const auto pit = prev_cluster_h2_tls.find(u.name);
                        pit != prev_cluster_h2_tls.end()) {
                        ci.h2_tls_ctx = pit->second;
                    }
                }
                if (!ci.h2_tls_ctx) {
                    auto h2_ctx = net::TlsClientContext::create(u, {"h2", "http/1.1"});
                    if (!h2_ctx) {
                        return std::unexpected(std::move(h2_ctx.error()));
                    }
                    ci.h2_tls_ctx = std::move(*h2_ctx);
                }
                cur_tls_fp ^= ci.h2_tls_ctx->content_fingerprint();
            }
#endif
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
            .http2 = u.http2,
            .tls_sni = u.tls_sni,
            .tls_ca_file = u.tls_ca_file,
            .tls_crl_file = u.tls_crl_file,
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
                    if (const auto pit = prev_backends.find(eb.endpoint_key);
                        pit != prev_backends.end() && pit->second.tls_params != cur_tp) {
                        if (purged_keys.insert(eb.endpoint_key).second) {
                            eb.health = std::make_shared<upstream::SharedBackendHealth>();
                            kit->second.health = eb.health;
                            snap->changed_ip_endpoints.push_back(eb.endpoint_key);
                        }
                    }
                } else {
                    const uint32_t bid = next_backend_id++;
                    std::shared_ptr<upstream::SharedBackendHealth> health_ptr;
                    if (const auto pit = prev_backends.find(key); pit != prev_backends.end()) {
                        const bool same_addr =
                            net::resolved_addr_equal(pit->second.resolved, resolved_addr);
                        const bool same_tls = (pit->second.tls_params == cur_tp);
                        if (same_addr && same_tls) {
                            health_ptr = pit->second.health;
                        } else {
                            // SEC2-MED-08 + V200-CRIT-02 + v3.0.1 (#206 #4): DNS IP or TLS
                            // params/cert changed -> allocate fresh SharedBackendHealth + purge
                            // stale idle pool so old-snapshot workers can never wedge
                            // passive_half_open_inflight!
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
#ifdef HTTPCCACHE_ENABLE_H2
                    .h2_tls_ctx = ci.h2_tls_ctx,
#endif
                };
                ci.backends.push_back(std::move(bi));
            }
        }

        // RFC 8305 §4 Happy Eyeballs: when enabled and a cluster contains both IPv6 and IPv4
        // backends, interleave address families (IPv6, IPv4, IPv6, IPv4...) preserving per-family order.
        if (u.happy_eyeballs && ci.backends.size() > 1) {
            std::vector<upstream::BackendInfo> v6;
            std::vector<upstream::BackendInfo> v4;
            std::vector<upstream::BackendInfo> other;
            bool has_v6 = false;
            bool has_v4 = false;
            for (const auto& b : ci.backends) {
                if (b.resolved.addr.ss_family == AF_INET6) {
                    has_v6 = true;
                } else if (b.resolved.addr.ss_family == AF_INET) {
                    has_v4 = true;
                }
            }
            if (has_v6 && has_v4) {
                v6.reserve(ci.backends.size());
                v4.reserve(ci.backends.size());
                for (auto& b : ci.backends) {
                    if (b.resolved.addr.ss_family == AF_INET6) {
                        v6.push_back(std::move(b));
                    } else if (b.resolved.addr.ss_family == AF_INET) {
                        v4.push_back(std::move(b));
                    } else {
                        other.push_back(std::move(b));
                    }
                }
                ci.backends.clear();
                const size_t max_len = std::max(v6.size(), v4.size());
                for (size_t i = 0; i < max_len; ++i) {
                    if (i < v6.size()) {
                        ci.backends.push_back(std::move(v6[i]));
                    }
                    if (i < v4.size()) {
                        ci.backends.push_back(std::move(v4[i]));
                    }
                }
                for (auto& b : other) {
                    ci.backends.push_back(std::move(b));
                }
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

} // namespace httpccache::proxy
