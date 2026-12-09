#pragma once

#include "config/config.hpp"
#include "http/types.hpp"
#include "util/error.hpp"

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace httpccache::cache {

// Canonical primary cache key: "<METHOD>\0<scheme>\0<normalized_authority>\0<target_uri>"
struct PrimaryKey {
    std::string raw;
    uint64_t hash{0};

    [[nodiscard]] bool operator==(const PrimaryKey& other) const noexcept {
        return hash == other.hash && raw == other.raw;
    }
};

// Per-route query-string normalization policy applied ONLY to the cache key
// (the upstream request target URI is always forwarded verbatim).
struct QueryKeyPolicy {
    config::QueryKeyMode mode{config::QueryKeyMode::Raw};
    std::span<const std::string> params{};
    bool sort_params{false};
    bool params_sorted{false}; // True when `params` is pre-sorted for O(log P) binary search

    [[nodiscard]] bool is_identity() const noexcept {
        return mode == config::QueryKeyMode::Raw && !sort_params;
    }
};

[[nodiscard]] inline QueryKeyPolicy query_key_policy_from_route(
    const config::RouteConfig& route) noexcept {
    std::span<const std::string> list{};
    if (route.query_key_mode == config::QueryKeyMode::StripList) {
        list = route.query_strip_params;
    } else if (route.query_key_mode == config::QueryKeyMode::AllowList) {
        list = route.query_allow_params;
    }
    return QueryKeyPolicy{
        .mode = route.query_key_mode,
        .params = list,
        .sort_params = route.query_sort_params,
    };
}

// Normalize a target URI's query string according to `policy` for cache-key construction.
// Zero-allocation reuse variant populating `out` in place (retains string capacity).
void normalize_target_uri_query_into(std::string& out,
                                     std::string_view target_uri,
                                     const QueryKeyPolicy& policy);

[[nodiscard]] std::string normalize_target_uri_query(std::string_view target_uri,
                                                     const QueryKeyPolicy& policy);

// Exact match helper for "<METHOD>\0<scheme>\0<normalized_authority>\0<target_uri>"
// against normalized lowercase (scheme, host) and target URI prefix.
[[nodiscard]] bool primary_key_matches_prefix(std::string_view primary_key_raw,
                                              std::string_view norm_scheme,
                                              std::string_view norm_host,
                                              std::string_view uri_prefix) noexcept;

void build_primary_key_into(PrimaryKey& dst,
                            http::Method method,
                            std::string_view scheme,
                            std::string_view normalized_authority,
                            std::string_view target_uri);

void build_primary_key_into(PrimaryKey& dst,
                            http::Method method,
                            std::string_view scheme,
                            std::string_view normalized_authority,
                            std::string_view target_uri,
                            const QueryKeyPolicy& query_policy);

[[nodiscard]] PrimaryKey build_primary_key(http::Method method,
                                           std::string_view scheme,
                                           std::string_view normalized_authority,
                                           std::string_view target_uri);

[[nodiscard]] PrimaryKey build_primary_key(http::Method method,
                                           std::string_view scheme,
                                           std::string_view normalized_authority,
                                           std::string_view target_uri,
                                           const QueryKeyPolicy& query_policy);

// Validated and normalized request identity (enforces Golden Anti-Differential Invariant:
// exact normalized_host and target_uri used in PrimaryKey are forwarded verbatim upstream).
struct NormalizedTarget {
    std::string scheme;               // "http" or "https"
    std::string normalized_authority; // lowercase host[:non-default-port]
    std::string target_uri;           // origin-form "/path[?query]" (or "*" for OPTIONS *)
    bool peer_is_trusted{false};
};

// Optional pre-computed per-connection / per-snapshot hints avoiding inet_pton & allowlist work.
struct TargetNormHints {
    std::optional<bool> peer_is_trusted{};
    const std::vector<std::string>* prenormalized_allowed_http{nullptr};
    const std::vector<std::string>* prenormalized_allowed_https{nullptr};
    bool collapse_dot_segments{false}; // True when reject_dot_segments == false
};

// Extract scheme (respecting trusted_proxies X-Forwarded-Proto), normalized Host, and
// origin-form target_uri. Returns BadRequest / 421 error on invalid proxy headers or
// disallowed Host.
// Zero-allocation reuse variant populating `dst` in place (retains string capacities).
[[nodiscard]] VoidResult normalize_request_target_into(
    NormalizedTarget& dst,
    const http::ParsedHead& req,
    std::string_view req_base,
    std::string_view peer_ip,
    const config::ServerConfig& server_cfg,
    const TargetNormHints& hints = {});

[[nodiscard]] Result<NormalizedTarget> normalize_request_target(
    const http::ParsedHead& req,
    std::string_view req_base,
    std::string_view peer_ip,
    const config::ServerConfig& server_cfg);

// RFC 3986 §5.2 relative/absolute URI resolution for RFC 9111 §4.4 invalidation of
// Location / Content-Location headers. Returns std::nullopt if invalid or cross-origin.
[[nodiscard]] std::optional<std::string> resolve_same_origin_target(
    std::string_view req_scheme,
    std::string_view req_authority,
    std::string_view req_target_uri,
    std::string_view header_uri);

} // namespace httpccache::cache
