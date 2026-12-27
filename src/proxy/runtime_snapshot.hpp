#pragma once

#include "cache/key.hpp"
#include "config/config.hpp"
#ifdef HTTPCCACHE_ENABLE_TLS
#include "net/tls_context.hpp"
#endif
#include "shield/shield.hpp"
#include "upstream/dns_refresher.hpp"
#include "upstream/health.hpp"
#include "upstream/router.hpp"
#include "util/error.hpp"
#include "util/hash.hpp"

#include <atomic>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace httpccache::proxy {

struct RuntimeSnapshot {
    uint64_t generation{1}; // Monotonic snapshot generation (PERF2-10)
    std::shared_ptr<const config::Config> cfg;
    upstream::RouteTable routes;
    std::vector<upstream::ClusterInfo> clusters;
    std::unordered_set<std::string> active_endpoints;
    // SEC2-MED-08: Endpoints whose DNS IP changed on SIGHUP (require idle pool purge).
    std::vector<std::string> changed_ip_endpoints;
    // PERF2-12: Pre-normalized allowed_hosts sets (0 per-request host parsing).
    std::vector<std::string> allowed_hosts_http;
    std::vector<std::string> allowed_hosts_https;
    // v2.1.0: Bounded route & upstream names for /metrics labels and access logs.
    std::vector<std::string> route_names;
    std::vector<std::string> upstream_names;

    // Pre-built copy of cfg->server with default_scheme = "https" for TLS ingress (0 per-req alloc).
    config::ServerConfig tls_server_cfg;
    // v2.4.0: Immutable compiled L7 shield policy (rebuilt atomically on SIGHUP).
    shield::CompiledShieldPolicy shield;
#ifdef HTTPCCACHE_ENABLE_TLS
    std::shared_ptr<const net::TlsServerContext> server_tls_ctx;
    std::shared_ptr<const net::TlsServerContext> admin_tls_ctx;
#endif
};

struct SnapshotBuildOptions {
    // Optional pre-resolved hostname -> ResolvedAddr map (e.g. from DnsRefresher).
    const upstream::DnsRefresher::ResolvedMap* pre_resolved{nullptr};
    // On DNS refresh, fall back to `prev` resolved addresses for endpoints missing/failing DNS
    // instead of aborting the entire snapshot.
    bool allow_prev_dns_fallback{false};
    // On DNS-only refreshes (config unchanged), reuse TLS contexts from `prev`.
    bool reuse_prev_tls{false};
    // Optional atomic shutdown/cancel flag checked after blocking DNS completes so a detached
    // reload thread skips OpenSSL SSL_CTX creation during SIGTERM teardown.
    const std::atomic<bool>* cancel_flag{nullptr};
};

[[nodiscard]] Result<std::shared_ptr<const RuntimeSnapshot>> build_runtime_snapshot(
    std::shared_ptr<const config::Config> cfg,
    const RuntimeSnapshot* prev = nullptr,
    std::vector<std::string> server_alpn_protocols = {"http/1.1"},
    SnapshotBuildOptions opts = {});

[[nodiscard]] upstream::DnsRefresher::ResolvedMap extract_dns_baselines(
    const RuntimeSnapshot& snap);

[[nodiscard]] std::vector<upstream::ProbeTarget> build_probe_targets(
    const RuntimeSnapshot& snap);

} // namespace httpccache::proxy
