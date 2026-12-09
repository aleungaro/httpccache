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
    // Called once per valid HTTP POST /purge request so purge_requests counts requests, not tags.
    std::function<void()> record_purge_request{};
};

} // namespace httpccache::proxy
