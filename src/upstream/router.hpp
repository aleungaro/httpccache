#pragma once

#include "cache/key.hpp"
#include "config/config.hpp"
#include "util/hash.hpp"

#include <chrono>
#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace httpccache::upstream {

struct RouteRule {
    std::string path_prefix{};
    size_t route_idx{0};
    size_t cluster_idx{0};
    bool strip_prefix{false};
    bool cache_enabled{true};
    std::optional<std::chrono::milliseconds> default_ttl{std::nullopt};
    std::optional<std::chrono::milliseconds> min_ttl{std::nullopt};
    std::optional<std::chrono::milliseconds> max_ttl{std::nullopt};
    bool allow_ttl_synthesis_with_cookie{false};
    config::QueryKeyMode query_key_mode{config::QueryKeyMode::Raw};
    std::vector<std::string> query_params{}; // Owned, pre-sorted & deduplicated
    bool query_sort_params{false};
    uint64_t max_stream_duration_ms{0};
    bool allow_websocket{false};
};

struct RouteMatch {
    size_t cluster_idx{0};
    bool strip_prefix{false};
    bool cache_enabled{true};
    std::string_view matched_prefix{};
    std::optional<std::chrono::milliseconds> default_ttl{std::nullopt};
    std::optional<std::chrono::milliseconds> min_ttl{std::nullopt};
    std::optional<std::chrono::milliseconds> max_ttl{std::nullopt};
    size_t route_idx{0};
    bool allow_ttl_synthesis_with_cookie{false};
    cache::QueryKeyPolicy query_key_policy{};
    uint64_t max_stream_duration_ms{0};
    bool allow_websocket{false};
};

// Immutable Host + longest-prefix (segment-boundary) route table. Zero locks on hot path.
class RouteTable {
public:
    static RouteTable build(const config::Config& cfg);

    [[nodiscard]] std::optional<RouteMatch> match(std::string_view normalized_authority,
                                                  std::string_view path) const noexcept;

    // Rewrite origin-form target URI if strip_prefix is enabled on the matched route.
    [[nodiscard]] static std::string apply_strip_prefix(std::string_view target_uri,
                                                        std::string_view matched_prefix);

private:
    struct HostEntry {
        std::vector<RouteRule> rules; // Sorted by path_prefix.size() DESC
    };

    struct WildcardEntry {
        std::string suffix; // Leading dot, e.g. ".example.com" (sorted by suffix.size() DESC)
        HostEntry entry;
    };

    static std::optional<RouteMatch> match_entry(const HostEntry& entry,
                                                 std::string_view path) noexcept;

    std::unordered_map<std::string, HostEntry, TransparentStringHash, TransparentStringEqual> hosts_;
    std::vector<WildcardEntry> wildcard_hosts_;
    std::optional<HostEntry> default_host_;
    bool has_port_qualified_hosts_{false};
};

} // namespace httpccache::upstream
