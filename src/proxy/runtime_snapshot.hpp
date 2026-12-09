#pragma once

#include "config/config.hpp"
#ifdef HTTPCCACHE_ENABLE_TLS
#include "net/tls_context.hpp"
#endif
#include "upstream/health.hpp"
#include "upstream/router.hpp"
#include "util/error.hpp"

#include <cstdint>
#include <memory>
#include <string>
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
    // Pre-built copy of cfg->server with default_scheme = "https" for TLS ingress (0 per-req alloc).
    config::ServerConfig tls_server_cfg;
#ifdef HTTPCCACHE_ENABLE_TLS
    std::shared_ptr<const net::TlsServerContext> server_tls_ctx;
#endif
};

[[nodiscard]] Result<std::shared_ptr<const RuntimeSnapshot>> build_runtime_snapshot(
    std::shared_ptr<const config::Config> cfg,
    const RuntimeSnapshot* prev = nullptr,
    std::vector<std::string> server_alpn_protocols = {"http/1.1"});

[[nodiscard]] std::vector<upstream::ProbeTarget> build_probe_targets(
    const RuntimeSnapshot& snap);

} // namespace httpccache::proxy
