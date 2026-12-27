#include "upstream/router.hpp"

#include "http/parser.hpp"
#include "util/string_util.hpp"

#include <algorithm>

namespace httpccache::upstream {

RouteTable RouteTable::build(const config::Config& cfg) {
    RouteTable rt;
    // #62 MED-07: Normalize configured route hosts against the effective ingress scheme so TLS
    // ingress (server.tls.enabled=true) strips :443 and retains :80 identically to ClientConn.
    const std::string_view effective_scheme =
        cfg.server.tls.enabled ? std::string_view{"https"}
                               : std::string_view{cfg.server.default_scheme};

    std::unordered_map<std::string_view, size_t> name_to_idx;
    for (size_t i = 0; i < cfg.upstreams.size(); ++i) {
        name_to_idx.emplace(cfg.upstreams[i].name, i);
    }

    for (size_t route_idx = 0; route_idx < cfg.routes.size(); ++route_idx) {
        const auto& r = cfg.routes[route_idx];
        const auto it = name_to_idx.find(r.upstream);
        if (it == name_to_idx.end()) continue;

        std::vector<std::string> sorted_params;
        if (r.query_key_mode == config::QueryKeyMode::StripList) {
            sorted_params = r.query_strip_params;
        } else if (r.query_key_mode == config::QueryKeyMode::AllowList) {
            sorted_params = r.query_allow_params;
        }
        if (sorted_params.size() > 1) {
            std::sort(sorted_params.begin(), sorted_params.end());
            sorted_params.erase(std::unique(sorted_params.begin(), sorted_params.end()),
                                sorted_params.end());
        }

        RouteRule rule{
            .path_prefix = r.prefix,
            .route_idx = route_idx,
            .cluster_idx = it->second,
            .strip_prefix = r.strip_prefix,
            .cache_enabled = r.cache_enabled,
            .default_ttl = r.default_ttl,
            .min_ttl = r.min_ttl,
            .max_ttl = r.max_ttl,
            .allow_ttl_synthesis_with_cookie = r.allow_ttl_synthesis_with_cookie,
            .query_key_mode = r.query_key_mode,
            .query_params = std::move(sorted_params),
            .query_sort_params = r.query_sort_params,
            .max_stream_duration_ms = r.max_stream_duration_ms,
            .allow_websocket = r.allow_websocket,
        };
        if (r.host == "*") {
            if (!rt.default_host_) rt.default_host_.emplace();
            rt.default_host_->rules.push_back(std::move(rule));
        } else if (r.host.starts_with("*.") && r.host.size() > 2) {
            // GAP-MED-18: Support "*.example.com" subdomain wildcard routing (matches a.example.com,
            // not bare example.com), ordered longest-suffix first.
            std::string norm_base;
            if (!http::HttpParser::validate_and_normalize_host(
                    r.host.substr(2), effective_scheme, norm_base)) {
                norm_base = ascii_to_lower(r.host.substr(2));
            }
            std::string suffix;
            suffix.reserve(norm_base.size() + 1);
            suffix.push_back('.');
            suffix.append(norm_base);
            auto wit = std::find_if(rt.wildcard_hosts_.begin(), rt.wildcard_hosts_.end(),
                                    [&](const WildcardEntry& w) { return w.suffix == suffix; });
            if (wit == rt.wildcard_hosts_.end()) {
                rt.wildcard_hosts_.push_back(WildcardEntry{.suffix = std::move(suffix), .entry = {}});
                rt.wildcard_hosts_.back().entry.rules.push_back(std::move(rule));
            } else {
                wit->entry.rules.push_back(std::move(rule));
            }
        } else {
            // SEC-16 + V1611-LOW-02: normalize configured route host identically to request Host
            // authority, and also index under the alternate scheme when trusted_proxies is set so
            // trusted X-Forwarded-Proto switching across :80/:443 still matches port-qualified routes.
            auto authority_has_port = [](std::string_view auth) noexcept {
                if (auth.empty()) return false;
                return (auth.front() == '[') ? (auth.find("]:") != std::string_view::npos)
                                             : (auth.find(':') != std::string_view::npos);
            };
            std::string norm_host;
            if (!http::HttpParser::validate_and_normalize_host(
                    r.host, effective_scheme, norm_host)) {
                norm_host = ascii_to_lower(r.host);
            }
            if (authority_has_port(norm_host)) {
                rt.has_port_qualified_hosts_ = true;
            }
            if (!cfg.server.trusted_proxies.empty()) {
                const std::string_view alt_scheme =
                    (effective_scheme == "https") ? "http" : "https";
                std::string norm_alt;
                if (http::HttpParser::validate_and_normalize_host(r.host, alt_scheme, norm_alt) &&
                    norm_alt != norm_host) {
                    if (authority_has_port(norm_alt)) {
                        rt.has_port_qualified_hosts_ = true;
                    }
                    rt.hosts_[std::move(norm_alt)].rules.push_back(rule);
                }
            }
            rt.hosts_[std::move(norm_host)].rules.push_back(std::move(rule));
        }
    }

    auto sort_rules = [](HostEntry& he) {
        std::stable_sort(he.rules.begin(), he.rules.end(),
                         [](const RouteRule& a, const RouteRule& b) {
                             return a.path_prefix.size() > b.path_prefix.size();
                         });
    };
    for (auto& [_, he] : rt.hosts_) sort_rules(he);
    for (auto& wc : rt.wildcard_hosts_) sort_rules(wc.entry);
    std::stable_sort(rt.wildcard_hosts_.begin(), rt.wildcard_hosts_.end(),
                     [](const WildcardEntry& a, const WildcardEntry& b) {
                         return a.suffix.size() > b.suffix.size();
                     });
    if (rt.default_host_) sort_rules(*rt.default_host_);

    return rt;
}

std::optional<RouteMatch> RouteTable::match_entry(const HostEntry& entry,
                                                  std::string_view path) noexcept {
    for (const auto& r : entry.rules) {
        if (!path.starts_with(r.path_prefix)) {
            continue;
        }
        // Segment-boundary check: "/api" matches "/api" and "/api/...", NOT "/apiv2".
        const bool boundary_ok = (r.path_prefix == "/") || (r.path_prefix.back() == '/') ||
                                 (path.size() == r.path_prefix.size()) ||
                                 (path[r.path_prefix.size()] == '/');
        if (boundary_ok) {
            return RouteMatch{
                .cluster_idx = r.cluster_idx,
                .strip_prefix = r.strip_prefix,
                .cache_enabled = r.cache_enabled,
                .matched_prefix = r.path_prefix,
                .default_ttl = r.default_ttl,
                .min_ttl = r.min_ttl,
                .max_ttl = r.max_ttl,
                .route_idx = r.route_idx,
                .allow_ttl_synthesis_with_cookie = r.allow_ttl_synthesis_with_cookie,
                .query_key_policy = cache::QueryKeyPolicy{
                    .mode = r.query_key_mode,
                    .params = r.query_params,
                    .sort_params = r.query_sort_params,
                    .params_sorted = true,
                },
                .max_stream_duration_ms = r.max_stream_duration_ms,
                .allow_websocket = r.allow_websocket,
            };
        }
    }
    return std::nullopt;
}

std::optional<RouteMatch> RouteTable::match(std::string_view normalized_authority,
                                            std::string_view path) const noexcept {
    // PERF-05 + PERF-V1612: Skip ':' scan and SipHash map probes entirely on wildcard-only tables!
    if (!hosts_.empty() || !wildcard_hosts_.empty()) {
        const size_t colon = (!normalized_authority.empty() && normalized_authority.front() == '[')
                                 ? normalized_authority.find("]:")
                                 : normalized_authority.find(':');
        const std::string_view host_only =
            (colon != std::string_view::npos)
                ? normalized_authority.substr(
                      0, normalized_authority.front() == '[' ? colon + 1 : colon)
                : normalized_authority;

        if (!hosts_.empty()) {
            // PERF-V1612: Skip guaranteed-miss authority probe when no port-qualified routes exist.
            if (colon == std::string_view::npos || has_port_qualified_hosts_) {
                if (const auto it = hosts_.find(normalized_authority); it != hosts_.end()) {
                    if (auto m = match_entry(it->second, path)) return m;
                }
            }
            if (colon != std::string_view::npos) {
                if (const auto it = hosts_.find(host_only); it != hosts_.end()) {
                    if (auto m = match_entry(it->second, path)) return m;
                }
            }
        }

        if (!wildcard_hosts_.empty() && !host_only.empty() && host_only.front() != '[') {
            for (const auto& wc : wildcard_hosts_) {
                if (host_only.size() > wc.suffix.size() && host_only.ends_with(wc.suffix)) {
                    if (auto m = match_entry(wc.entry, path)) return m;
                }
            }
        }
    }

    if (default_host_) {
        return match_entry(*default_host_, path);
    }
    return std::nullopt;
}

std::string RouteTable::apply_strip_prefix(std::string_view target_uri,
                                           std::string_view matched_prefix) {
    if (matched_prefix.empty() || matched_prefix == "/") {
        return std::string(target_uri);
    }
    const size_t q = target_uri.find('?');
    const std::string_view path = (q == std::string_view::npos) ? target_uri : target_uri.substr(0, q);
    const std::string_view query = (q == std::string_view::npos) ? std::string_view{} : target_uri.substr(q);

    std::string_view prefix = matched_prefix;
    if (prefix.size() > 1 && prefix.back() == '/') {
        prefix.remove_suffix(1);
    }
    if (!path.starts_with(prefix)) {
        return std::string(target_uri);
    }
    std::string_view rest = path.substr(prefix.size());
    // GAP-MED-18: Collapse repeated leading '/' so stripping "/api" from "/api//foo" yields "/foo",
    // never a scheme-relative "//foo" URI.
    while (rest.size() > 1 && rest[0] == '/' && rest[1] == '/') {
        rest.remove_prefix(1);
    }
    std::string out;
    if (rest.empty()) {
        out = "/";
    } else if (rest.front() != '/') {
        out.push_back('/');
        out.append(rest);
    } else {
        out.assign(rest);
    }
    out.append(query);
    return out;
}

} // namespace httpccache::upstream
