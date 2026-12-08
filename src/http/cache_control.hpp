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
    bool must_understand{false}; // RFC 9111 §5.2.2.3 (GAP-MED-11)
    bool only_if_cached{false};
    bool has_max_stale{false};
    bool no_transform{false};

    std::optional<int64_t> max_age;
    std::optional<int64_t> s_maxage;
    std::optional<int64_t> min_fresh;
    std::optional<int64_t> max_stale; // set only when max-stale=N had an explicit value
};

// Parse one or more Cache-Control header values per RFC 9111 §5.2 (fail-closed on
// duplicate or malformed delta-seconds).
[[nodiscard]] CacheControl parse_cache_control(std::span<const std::string_view> values);
[[nodiscard]] CacheControl parse_cache_control(std::string_view single_value);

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
