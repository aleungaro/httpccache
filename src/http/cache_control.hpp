#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace httpccache::http {

inline constexpr int64_t kMaxDeltaSeconds = 2'147'483'647LL;

struct CacheControl {
    bool no_store{false};
    bool no_cache{false};
    bool is_private{false};
    bool is_public{false};
    bool must_revalidate{false};
    bool proxy_revalidate{false};
    bool only_if_cached{false};
    bool has_max_stale{false};
    bool no_transform{false};

    std::optional<int64_t> max_age;
    std::optional<int64_t> s_maxage;
    std::optional<int64_t> min_fresh;
    std::optional<int64_t> max_stale; // set only when max-stale=N had an explicit value
    std::optional<int64_t> stale_while_revalidate; // RFC 5861 §3
    std::optional<int64_t> stale_if_error;         // RFC 5861 §4
};

// Parse one or more Cache-Control header values per RFC 9111 §5.2 & RFC 5861 (fail-closed on
// duplicate or malformed delta-seconds).
[[nodiscard]] CacheControl parse_cache_control(std::span<const std::string_view> values);
[[nodiscard]] CacheControl parse_cache_control(std::string_view single_value);

// RFC 9213 targeted CDN-Cache-Control header parsing (RFC 8941 Dictionary with ;param=val
// boundaries). Returns std::nullopt if the field is empty or has malformed RFC 8941 syntax so
// callers ignore the unparseable targeted field per RFC 9213 §2.2.
[[nodiscard]] std::optional<CacheControl> parse_cdn_cache_control(
    std::span<const std::string_view> values);
[[nodiscard]] std::optional<CacheControl> parse_cdn_cache_control(std::string_view single_value);

// Surrogate-Control header parsing (max-age=N, no-store, no-store-remote, private, no-cache,
// must-revalidate, proxy-revalidate, stale-while-revalidate=N, stale-if-error=N).
[[nodiscard]] CacheControl parse_surrogate_control(std::span<const std::string_view> values);
[[nodiscard]] CacheControl parse_surrogate_control(std::string_view single_value);

// Parse whitespace-delimited Surrogate-Key tags (deduplicated, rejecting control characters,
// enforcing max_tags and max_len bounds).
[[nodiscard]] std::vector<std::string> parse_surrogate_keys(
    std::span<const std::string_view> values, uint32_t max_tags, uint32_t max_len);
[[nodiscard]] std::vector<std::string> parse_surrogate_keys(
    std::string_view single_value, uint32_t max_tags, uint32_t max_len);

// RFC 9110 §8.8.3.2 ETag comparison.
[[nodiscard]] bool etag_strong_match(std::string_view a, std::string_view b) noexcept;
[[nodiscard]] bool etag_weak_match(std::string_view a, std::string_view b) noexcept;

// Evaluate comma-separated If-None-Match (weak) or If-Match (strong) header lists against a stored ETag.
[[nodiscard]] bool if_none_match_matches(std::span<const std::string_view> header_values,
                                         std::string_view stored_etag) noexcept;
[[nodiscard]] bool if_match_matches(std::span<const std::string_view> header_values,
                                    std::string_view stored_etag) noexcept;

struct ParsedVary {
    bool is_star{false};
    std::vector<std::string> fields; // ASCII lowercased, sorted, deduplicated
};

[[nodiscard]] ParsedVary parse_vary_header(std::span<const std::string_view> values);

// Canonicalize a request header value for Vary comparison (RFC 9111 §4.1).
// Includes RFC-safe Accept-Encoding normalization (dropping q=0 encodings).
[[nodiscard]] std::string canonicalize_vary_value(std::string_view header_name_lower,
                                                  std::span<const std::string_view> values);

// RFC 9211 Cache-Status structured header formatting.
struct CacheStatusInfo {
    std::string_view proxy_name{"httpccache"};
    bool hit{false};
    std::optional<int64_t> ttl_s{};
    std::string_view fwd{}; // e.g. "miss", "stale", "request", "bypass"
    std::optional<uint16_t> fwd_status{};
    bool stored{false};
    bool collapsed{false};
    std::string_view detail{}; // e.g. "l2-hit", "only-if-cached"
};

void format_cache_status_into(std::string& out, const CacheStatusInfo& info);
[[nodiscard]] std::string format_cache_status(const CacheStatusInfo& info);

} // namespace httpccache::http
