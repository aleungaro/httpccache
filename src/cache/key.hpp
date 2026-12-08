#pragma once

#include "config/config.hpp"
#include "http/types.hpp"
#include "util/error.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace httpccache::cache {

// Canonical primary cache key: "<METHOD>\0<scheme>\0<normalized_authority>\0<target_uri>"
struct PrimaryKey {
    std::string raw;
    uint64_t hash{0};

    [[nodiscard]] bool operator==(const PrimaryKey& other) const noexcept {
        return hash == other.hash && raw == other.raw;
    }
};

void build_primary_key_into(PrimaryKey& dst,
                            http::Method method,
                            std::string_view scheme,
                            std::string_view normalized_authority,
                            std::string_view target_uri);

[[nodiscard]] PrimaryKey build_primary_key(http::Method method,
                                           std::string_view scheme,
                                           std::string_view normalized_authority,
                                           std::string_view target_uri);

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
