#pragma once

#include "util/stats.hpp"

#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace httpccache::proxy {

struct CacheMetrics {
    uint64_t l1_bytes_used{0};
    uint64_t l1_entries{0};
    uint64_t inflight_fetch_bytes{0};
    bool l2_enabled{false};
    uint64_t l2_index_entries{0};
    uint64_t l2_writes_completed{0};
    uint64_t l2_write_drops{0};
    uint64_t l2_read_sheds{0};
};

struct BackendHealthMetric {
    std::string cluster{};
    std::string backend{};
    bool up{false};
    bool required{true};
};

struct AdminL2Stats {
    uint64_t io_errors{0};
    uint64_t crc_errors{0};
    uint64_t tombstone_drops{0};
    uint64_t tag_index_bytes{0};
    uint64_t tag_index_sheds{0};
};

// Pure callback interface passed from Server to AdminServer so httpccache_admin
// compiles and unit-tests with zero dependency on Server or CacheManager.
struct AdminHooks {
    std::function<StatsSnapshot()> aggregate_stats{};
    std::function<CacheMetrics()> cache_metrics{};
    std::function<std::vector<BackendHealthMetric>()> backend_health{};
    // Zero-alloc /readyz fast path (returns true if no backends exist or >=1 backend is healthy).
    // When unset, AdminServer falls back to scanning backend_health().
    std::function<bool()> has_healthy_backend{};
    std::function<bool()> is_draining{};
    // scheme is "" when unspecified, or lowercase "http"/"https" when explicitly requested.
    std::function<uint64_t(std::string_view host, std::string_view uri, std::string_view scheme)>
        purge_uri{};
    std::function<uint64_t(std::string_view tag)> purge_tag{};
    // v2.2.0 soft-purge & prefix-purge hooks (scheme is "" when unspecified, or "http"/"https").
    std::function<uint64_t(std::string_view scheme, std::string_view host, std::string_view uri, bool soft)>
        purge_uri_mode{};
    std::function<uint64_t(std::string_view tag, bool soft)> purge_tag_mode{};
    std::function<uint64_t(std::string_view scheme, std::string_view host, std::string_view prefix, bool soft)>
        purge_prefix_mode{};
    // Called once per valid HTTP POST /purge request so purge_requests counts requests, not tags.
    std::function<void()> record_purge_request{};

    // v2.1.0 observability & liveness/readiness hooks (all optional; default empty).
    std::function<AdminL2Stats()> l2_stats{};
    std::function<int64_t()> tls_cert_not_after_epoch{};
    std::function<bool()> config_reload_success{};
    std::function<uint64_t()> config_reload_total{};
    std::function<bool()> workers_healthy{};
    std::function<bool()> all_clusters_healthy{};
    std::function<std::vector<std::string>()> route_names{};
    std::function<std::vector<std::string>()> upstream_names{};

    // v2.3.0: Policy-aware readiness & split ingress/admin TLS certificate expiry hooks.
    std::function<bool()> readiness_ok{};
    std::function<int64_t()> ingress_tls_cert_not_after_epoch{};
    std::function<int64_t()> admin_tls_cert_not_after_epoch{};
};

} // namespace httpccache::proxy
