#pragma once

#include "cache/entry.hpp"
#include "cache/key.hpp"
#include "config/config.hpp"
#include "http/types.hpp"
#include "util/clock.hpp"

#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace httpccache::cache {

// Whether an incoming request is allowed to participate in cache lookup/storage/coalescing.
enum class RequestCacheMode : uint8_t {
    Cacheable = 0, // GET / HEAD eligible for lookup + coalescing
    Bypass,        // Unsafe method, GET+body, req no-store, or Range when disabled -> bypass cache
    NoCoalesce,    // Cacheable lookup/store allowed, but never coalesce (e.g., Authorization)
    RangeLookup,   // GET with Range when serve_range_from_cache=true: lookup cached 200 for 206/416, bypass on miss
};

[[nodiscard]] RequestCacheMode classify_request_cache_mode(const http::ParsedHead& req,
                                                           std::string_view req_base,
                                                           bool serve_range_from_cache = false);

struct RouteTtlOverrides {
    std::optional<int64_t> default_ttl_s{std::nullopt};
    std::optional<int64_t> min_ttl_s{std::nullopt};
    std::optional<int64_t> max_ttl_s{std::nullopt};
    bool allow_ttl_synthesis_with_cookie{false};
};

struct StoreDecision {
    bool should_store{false};
    bool should_mark_hit_for_miss{false}; // True for uncacheable GET/HEAD (no-store/private/Set-Cookie/Vary:*)
    bool strip_set_cookie{false};
    bool requires_revalidation{false};
    bool forbid_stale{false};
    int64_t freshness_lifetime_s{0};
    int64_t corrected_initial_age_s{0};
    int64_t stale_while_revalidate_s{0};
    int64_t stale_if_error_s{0};
    std::vector<std::string> surrogate_keys{};
    VaryRule vary;
};

// RFC 9111 §3 storing decision + §4.2 freshness lifetime + §5.1 Age calculation
// + RFC 9213 CDN-Cache-Control / Surrogate-Control / RouteTtlOverrides + RFC 5861 SWR/SIE.
[[nodiscard]] StoreDecision evaluate_storability(const http::ParsedHead& req,
                                                 std::string_view req_base,
                                                 const http::ParsedHead& resp,
                                                 std::string_view resp_base,
                                                 size_t body_len,
                                                 bool response_complete,
                                                 MonotonicNs req_mono_ns,
                                                 MonotonicNs resp_mono_ns,
                                                 int64_t resp_wall_s,
                                                 const config::CacheConfig& cfg,
                                                 bool peer_is_trusted = false,
                                                 const RouteTtlOverrides& route_ttl = {});

// Build an immutable StoredResponse from a storable upstream exchange.
[[nodiscard]] std::shared_ptr<const StoredResponse> build_stored_response(
    const http::ParsedHead& resp,
    std::string_view resp_base,
    std::span<const std::byte> body,
    const StoreDecision& decision,
    MonotonicNs resp_mono_ns,
    int64_t resp_wall_s,
    bool is_head_request = false);

enum class ReuseAction : uint8_t {
    ServeFresh = 0,            // Satisfies freshness & client Cache-Control
    Revalidate,                // Stale or client demanded revalidation -> send conditional GET/HEAD
    Bypass,                    // Client sent no-store
    OnlyIfCachedMiss,          // Client sent only-if-cached and entry is unusable -> 504
    ServeStaleWhileRevalidate, // Stale within RFC 5861 SWR window -> serve stale + async revalidate
};

[[nodiscard]] ReuseAction evaluate_reuse(const http::ParsedHead& req,
                                         std::string_view req_base,
                                         int64_t freshness_lifetime_s,
                                         int64_t current_age_s,
                                         bool requires_revalidation,
                                         bool forbid_stale,
                                         const config::CacheConfig& cfg,
                                         int64_t stale_while_revalidate_s = 0);

// RFC 5861 §4 stale-if-error eligibility check when upstream returns 5xx / error / timeout.
[[nodiscard]] bool evaluate_stale_if_error(const StoredResponse& entry,
                                           const http::ParsedHead& req,
                                           std::string_view req_base,
                                           int64_t current_age_s,
                                           const config::CacheConfig& cfg);

enum class ClientConditionalAction : uint8_t {
    ServeFull = 0,
    Return304,
    Return412,
};

// RFC 9110 §13.2.2 client conditional evaluation against a fresh cached 200 response.
[[nodiscard]] ClientConditionalAction evaluate_client_conditionals(
    const http::ParsedHead& req,
    std::string_view req_base,
    uint16_t stored_status,
    std::string_view stored_etag,
    std::optional<int64_t> stored_last_modified_s);

// Format a proxy-generated 304 Not Modified response directly from cache.
[[nodiscard]] std::string format_cached_304_response(
    std::span<const http::OwnedHeader> stored_headers,
    int64_t current_age_s,
    std::string_view via_value,
    std::string_view cache_status_value,
    bool keep_alive,
    uint8_t client_minor_version = 1);

// PERF4-H3: Zero-allocation overload scanning pre-serialized static_headers_only() wire bytes.
[[nodiscard]] std::string format_cached_304_response(
    std::span<const std::byte> static_headers_wire,
    int64_t current_age_s,
    std::string_view via_value,
    std::string_view cache_status_value,
    bool keep_alive,
    uint8_t client_minor_version = 1);

struct Merge304Result {
    bool etag_mismatch{false};
    bool should_evict{false}; // True if 304 added no-store/private/Vary:*/Set-Cookie
    std::shared_ptr<const StoredResponse> updated;
};

// RFC 9111 §3.2 & §4.3.4: merge 304 Not Modified headers into a stored entry,
// ignoring Content-Length on 304 and recomputing freshness/Age from the 304 exchange.
[[nodiscard]] Merge304Result merge_304_response(const StoredResponse& existing,
                                                const http::ParsedHead& req,
                                                std::string_view req_base,
                                                const http::ParsedHead& resp304,
                                                std::string_view resp304_base,
                                                MonotonicNs req_mono_ns,
                                                MonotonicNs resp_mono_ns,
                                                int64_t resp_wall_s,
                                                const config::CacheConfig& cfg,
                                                bool peer_is_trusted = false,
                                                const RouteTtlOverrides& route_ttl = {});

// RFC 9111 §4.4: collect all GET and HEAD PrimaryKeys to invalidate after a non-error
// (200..399) response to an unsafe method.
[[nodiscard]] std::vector<PrimaryKey> collect_invalidation_keys(
    http::Method req_method,
    uint16_t resp_status,
    const NormalizedTarget& target,
    const http::ParsedHead& resp,
    std::string_view resp_base,
    bool include_head = true,
    std::string_view stripped_prefix = {});

} // namespace httpccache::cache
