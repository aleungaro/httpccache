#include "cache/policy.hpp"

#include "http/cache_control.hpp"
#include "http/date.hpp"
#include "http/serializer.hpp"
#include "util/string_util.hpp"

#include <algorithm>
#include <array>
#include <format>

namespace httpccache::cache {

namespace {

// PERF3-M4 + PERF-V1612: Reusable stack-backed header slice vector (0 heap allocs for <=4 values).
struct SmallSvVec {
    std::array<std::string_view, 4> inline_buf{};
    size_t inline_n{0};
    std::vector<std::string_view> overflow;

    void push_back(std::string_view sv) {
        if (overflow.empty()) {
            if (inline_n < inline_buf.size()) {
                inline_buf[inline_n++] = sv;
                return;
            }
            overflow.reserve(8);
            overflow.insert(overflow.end(), inline_buf.begin(), inline_buf.end());
        }
        overflow.push_back(sv);
    }
    [[nodiscard]] bool empty() const noexcept { return inline_n == 0 && overflow.empty(); }
    [[nodiscard]] std::span<const std::string_view> span() const noexcept {
        if (!overflow.empty()) return overflow;
        return {inline_buf.data(), inline_n};
    }
};

void collect_headers_small(const http::ParsedHead& head,
                           std::string_view base,
                           std::string_view target,
                           SmallSvVec& out) {
    for (const auto& h : head.headers) {
        const std::string_view n = h.name.view(base);
        if (n.size() == target.size() && ascii_iequals(n, target)) {
            out.push_back(h.value.view(base));
        }
    }
}

bool is_heuristically_cacheable_status(uint16_t status) noexcept {
    switch (status) {
        case 200:
        case 203:
        case 204:
        case 300:
        case 301:
        case 308:
        case 404:
        case 405:
        case 410:
        case 414:
        case 501:
            return true;
        default:
            return false;
    }
}

int64_t compute_corrected_initial_age(const http::ParsedHead& resp,
                                      std::string_view resp_base,
                                      MonotonicNs req_mono_ns,
                                      MonotonicNs resp_mono_ns,
                                      int64_t resp_wall_s) noexcept {
    int64_t apparent_age = 0;
    if (const auto date_hdr = resp.find_header(resp_base, "Date")) {
        if (const auto date_s = http::parse_http_date(*date_hdr)) {
            if (resp_wall_s > *date_s) {
                apparent_age = resp_wall_s - *date_s;
            }
        }
    }

    // V166-LOW-03: Iterate resp.headers directly (0 heap allocations) so noexcept is exact.
    int64_t age_value = 0;
    for (const auto& h : resp.headers) {
        if (!ascii_iequals(h.name.view(resp_base), "Age")) continue;
        const std::string_view raw_age = h.value.view(resp_base);
        size_t pos = 0;
        while (pos < raw_age.size()) {
            const size_t comma = raw_age.find(',', pos);
            const std::string_view tok = trim_ows(
                comma == std::string_view::npos ? raw_age.substr(pos)
                                                : raw_age.substr(pos, comma - pos));
            if (!tok.empty()) {
                if (const auto parsed = parse_uint64_strict(tok)) {
                    const int64_t clamped = *parsed > static_cast<uint64_t>(http::kMaxDeltaSeconds)
                                                ? http::kMaxDeltaSeconds
                                                : static_cast<int64_t>(*parsed);
                    age_value = std::max(age_value, clamped);
                } else {
                    // RFC 9111 §5.1 / §1.2.2: all-digit overflowing Age clamps to kMaxDeltaSeconds!
                    bool all_digits = true;
                    for (char c : tok) {
                        if (!is_ascii_digit(c)) {
                            all_digits = false;
                            break;
                        }
                    }
                    if (all_digits) {
                        age_value = http::kMaxDeltaSeconds;
                    }
                }
            }
            if (comma == std::string_view::npos) break;
            pos = comma + 1;
        }
    }

    const int64_t delay_ns = resp_mono_ns > req_mono_ns ? (resp_mono_ns - req_mono_ns) : 0;
    const int64_t response_delay_s = delay_ns / 1'000'000'000LL;
    const int64_t corrected_age =
        std::min<int64_t>(http::kMaxDeltaSeconds, age_value + response_delay_s);
    return std::min<int64_t>(http::kMaxDeltaSeconds, std::max(apparent_age, corrected_age));
}

bool is_304_preserved_header(std::string_view name) noexcept {
    return ascii_iequals(name, "Date") || ascii_iequals(name, "ETag") ||
           ascii_iequals(name, "Last-Modified") || ascii_iequals(name, "Cache-Control") ||
           ascii_iequals(name, "Expires") || ascii_iequals(name, "Content-Location") ||
           ascii_iequals(name, "Vary");
}

// GAP-MED-11: Explicit RFC 9111 §3 / §5.2.2.3 whitelist of understood cacheable status codes
// (never store unimplemented status codes like 201, 205, 207, 226, 407, 426, or custom 299).
bool is_understood_cacheable_status(uint16_t status, bool cache_5xx) noexcept {
    switch (status) {
        case 200:
        case 203:
        case 204:
        case 300:
        case 301:
        case 302:
        case 303:
        case 307:
        case 308:
        case 404:
        case 405:
        case 410:
        case 414:
        case 501:
            return true;
        case 500:
        case 502:
        case 503:
        case 504:
            return cache_5xx;
        default:
            return false;
    }
}

bool has_non_empty_header_val(std::span<const std::string_view> vals) noexcept {
    for (std::string_view v : vals) {
        if (!trim_ows(v).empty()) {
            return true;
        }
    }
    return false;
}

struct EffectiveControl {
    http::CacheControl active_cc;
    int64_t stale_while_revalidate_s{0};
    int64_t stale_if_error_s{0};
    bool targeted_no_store{false};
};

// RFC 9213 precedence: CDN-Cache-Control > Surrogate-Control > Cache-Control.
// Conservative on targeted no-store: never store if either valid CDN-Cache-Control or
// Surrogate-Control specifies no-store. Per RFC 9213 §2.2, malformed CDN-Cache-Control
// syntax is ignored rather than overriding Cache-Control.
EffectiveControl resolve_effective_control(std::span<const std::string_view> cdn_cc_vals,
                                           std::span<const std::string_view> surr_cc_vals,
                                           std::span<const std::string_view> resp_cc_vals) {
    EffectiveControl out;
    const bool has_cdn_cc = has_non_empty_header_val(cdn_cc_vals);
    const bool has_surr_cc = has_non_empty_header_val(surr_cc_vals);

    const std::optional<http::CacheControl> cdn_cc_opt =
        has_cdn_cc ? http::parse_cdn_cache_control(cdn_cc_vals) : std::nullopt;
    const http::CacheControl surr_cc =
        has_surr_cc ? http::parse_surrogate_control(surr_cc_vals) : http::CacheControl{};
    const http::CacheControl resp_cc = http::parse_cache_control(resp_cc_vals);

    if ((cdn_cc_opt && cdn_cc_opt->no_store) || surr_cc.no_store) {
        out.targeted_no_store = true;
        out.active_cc.no_store = true;
        return out;
    }

    if (cdn_cc_opt) {
        out.active_cc = *cdn_cc_opt;
        out.stale_while_revalidate_s = cdn_cc_opt->stale_while_revalidate.value_or(0);
        out.stale_if_error_s = cdn_cc_opt->stale_if_error.value_or(0);
    } else if (surr_cc.max_age.has_value()) {
        out.active_cc = surr_cc;
        out.stale_while_revalidate_s = surr_cc.stale_while_revalidate.value_or(0);
        out.stale_if_error_s = surr_cc.stale_if_error.value_or(0);
    } else {
        out.active_cc = resp_cc;
        out.active_cc.is_private = out.active_cc.is_private || surr_cc.is_private;
        out.active_cc.no_cache = out.active_cc.no_cache || surr_cc.no_cache;
        out.active_cc.must_revalidate = out.active_cc.must_revalidate || surr_cc.must_revalidate;
        out.active_cc.proxy_revalidate = out.active_cc.proxy_revalidate || surr_cc.proxy_revalidate;
        out.stale_while_revalidate_s =
            surr_cc.stale_while_revalidate.value_or(resp_cc.stale_while_revalidate.value_or(0));
        out.stale_if_error_s =
            surr_cc.stale_if_error.value_or(resp_cc.stale_if_error.value_or(0));
    }

    out.stale_while_revalidate_s =
        std::clamp<int64_t>(out.stale_while_revalidate_s, 0, http::kMaxDeltaSeconds);
    out.stale_if_error_s =
        std::clamp<int64_t>(out.stale_if_error_s, 0, http::kMaxDeltaSeconds);
    return out;
}

bool request_has_pragma_no_cache(const http::ParsedHead& req, std::string_view req_base) {
    if (!req.has_flag(http::kHdrPragma)) {
        return false;
    }
    SmallSvVec pragma_hdrs;
    collect_headers_small(req, req_base, "Pragma", pragma_hdrs);
    for (std::string_view p : pragma_hdrs.span()) {
        size_t pos = 0;
        while (pos < p.size()) {
            const size_t comma = p.find(',', pos);
            const std::string_view tok = trim_ows(
                comma == std::string_view::npos ? p.substr(pos) : p.substr(pos, comma - pos));
            if (ascii_iequals(tok, "no-cache")) {
                return true;
            }
            if (comma == std::string_view::npos) break;
            pos = comma + 1;
        }
    }
    return false;
}

} // namespace

RequestCacheMode classify_request_cache_mode(const http::ParsedHead& req,
                                             std::string_view req_base,
                                             bool serve_range_from_cache) {
    if (!http::is_cacheable_method(req.method)) {
        return RequestCacheMode::Bypass;
    }
    // GET/HEAD with a request body bypasses cache (anti-poisoning)
    if (req.framing != http::BodyFraming::None &&
        !(req.framing == http::BodyFraming::ContentLength && req.content_length == 0)) {
        return RequestCacheMode::Bypass;
    }
    if (req.has_flag(http::kHdrCacheControl)) {
        const auto req_cc = http::parse_cache_control(req.all_headers(req_base, "Cache-Control"));
        if (req_cc.no_store) {
            return RequestCacheMode::Bypass;
        }
    }
    const bool has_auth =
        req.has_flag(http::kHdrAuthorization) && req.has_header(req_base, "Authorization");
    if (req.has_flag(http::kHdrRange | http::kHdrIfRange)) {
        const bool has_range = req.has_flag(http::kHdrRange) && req.has_header(req_base, "Range");
        const bool has_if_range =
            req.has_flag(http::kHdrIfRange) && req.has_header(req_base, "If-Range");
        if (has_range) {
            if (serve_range_from_cache && req.method == http::Method::Get && !has_auth) {
                return RequestCacheMode::RangeLookup;
            }
            return RequestCacheMode::Bypass;
        }
        if (has_if_range) {
            return RequestCacheMode::Bypass;
        }
    }
    // Never coalesce requests carrying Authorization
    if (has_auth) {
        return RequestCacheMode::NoCoalesce;
    }
    return RequestCacheMode::Cacheable;
}

StoreDecision evaluate_storability(const http::ParsedHead& req,
                                   std::string_view req_base,
                                   const http::ParsedHead& resp,
                                   std::string_view resp_base,
                                   size_t body_len,
                                   bool response_complete,
                                   MonotonicNs req_mono_ns,
                                   MonotonicNs resp_mono_ns,
                                   int64_t resp_wall_s,
                                   const config::CacheConfig& cfg,
                                   bool peer_is_trusted,
                                   const RouteTtlOverrides& route_ttl) {
    StoreDecision out;

    // 1. Method must be GET or HEAD
    if (!cfg.enabled || !http::is_cacheable_method(req.method)) {
        return out;
    }
    // 2. Bypass on Range / GET+body (PERF-V1612: avoid duplicate request Cache-Control parse;
    //    req_cc.no_store is checked in step 5 below after single-pass header collection).
    if (req.has_flag(http::kHdrRange) && req.has_header(req_base, "Range")) {
        return out;
    }
    if (req.method == http::Method::Get &&
        ((req.has_content_length && req.content_length > 0) ||
         req.framing == http::BodyFraming::Chunked)) {
        return out;
    }
    // 3. Complete & bounded & not close-delimited
    if (!response_complete || resp.framing == http::BodyFraming::CloseDelimited ||
        body_len > cfg.max_object_bytes) {
        out.should_mark_hit_for_miss = (body_len > cfg.max_object_bytes);
        return out;
    }
    // 4. Only store explicitly understood status codes (RFC 9111 §3 & §5.2.2.3 must-understand)
    const uint16_t st = resp.status_code;
    if (!is_understood_cacheable_status(st, cfg.cache_5xx)) {
        return out;
    }

    // PERF3-M4 + PERF4-M3: Single-pass stack-backed header extraction (0 heap allocs for <=4
    // values per header family on cacheable misses).
    SmallSvVec req_cc_vals;
    bool req_has_auth = false;
    bool req_has_cookie = false;
    if (req.has_flag(http::kHdrCacheControl) || req.has_flag(http::kHdrAuthorization) ||
        !req.flags_populated) {
        for (const auto& h : req.headers) {
            const std::string_view n = h.name.view(req_base);
            switch (n.size()) {
                case 6:
                    if (ascii_iequals(n, "Cookie")) req_has_cookie = true;
                    break;
                case 13:
                    if (ascii_iequals(n, "Cache-Control")) req_cc_vals.push_back(h.value.view(req_base));
                    else if (ascii_iequals(n, "Authorization")) req_has_auth = true;
                    break;
                default:
                    break;
            }
        }
    } else if (cfg.heuristic_freshness_enabled ||
               (!route_ttl.allow_ttl_synthesis_with_cookie &&
                (route_ttl.default_ttl_s.has_value() || route_ttl.min_ttl_s.has_value()))) {
        req_has_cookie = req.has_flag(http::kHdrCookie) && req.has_header(req_base, "Cookie");
    }

    SmallSvVec resp_cc_vals;
    SmallSvVec cdn_cc_vals;
    SmallSvVec surr_cc_vals;
    SmallSvVec surr_key_vals;
    SmallSvVec resp_vary_vals;
    SmallSvVec expires_vals;
    std::optional<std::string_view> date_hdr;
    std::optional<std::string_view> lm_hdr;
    bool has_set_cookie = false;
    bool has_etag = false;
    for (const auto& h : resp.headers) {
        const std::string_view n = h.name.view(resp_base);
        switch (n.size()) {
            case 4:
                if (ascii_iequals(n, "Vary")) resp_vary_vals.push_back(h.value.view(resp_base));
                else if (ascii_iequals(n, "Date") && !date_hdr) date_hdr = h.value.view(resp_base);
                else if (ascii_iequals(n, "ETag")) has_etag = true;
                break;
            case 7:
                if (ascii_iequals(n, "Expires")) expires_vals.push_back(h.value.view(resp_base));
                break;
            case 10:
                if (ascii_iequals(n, "Set-Cookie")) has_set_cookie = true;
                break;
            case 13:
                if (ascii_iequals(n, "Cache-Control")) resp_cc_vals.push_back(h.value.view(resp_base));
                else if (ascii_iequals(n, "Last-Modified") && !lm_hdr) lm_hdr = h.value.view(resp_base);
                else if (ascii_iequals(n, "Surrogate-Key")) surr_key_vals.push_back(h.value.view(resp_base));
                break;
            case 17:
                if (ascii_iequals(n, "CDN-Cache-Control")) cdn_cc_vals.push_back(h.value.view(resp_base));
                else if (ascii_iequals(n, "Surrogate-Control")) surr_cc_vals.push_back(h.value.view(resp_base));
                break;
            default:
                break;
        }
    }

    const auto req_cc = http::parse_cache_control(req_cc_vals.span());
    const EffectiveControl eff =
        resolve_effective_control(cdn_cc_vals.span(), surr_cc_vals.span(), resp_cc_vals.span());
    const http::CacheControl& active_cc = eff.active_cc;

    // 5 & 6. Request or Response no-store (conservative on targeted CDN/Surrogate no-store)
    if (req_cc.no_store || eff.targeted_no_store || active_cc.no_store) {
        out.should_mark_hit_for_miss = eff.targeted_no_store || active_cc.no_store;
        return out;
    }
    // 7. Response private (targeted or unqualified Cache-Control when not overridden)
    if (active_cc.is_private) {
        out.should_mark_hit_for_miss = true;
        return out;
    }

    // 8. Vary: * or too many Vary fields (or Vary field stripped by client Connection header!)
    const auto parsed_vary = http::parse_vary_header(resp_vary_vals.span());
    if (parsed_vary.is_star || parsed_vary.fields.size() > cfg.max_vary_fields) {
        out.should_mark_hit_for_miss = true;
        return out;
    }
    if (!parsed_vary.fields.empty()) {
        // SEC2-MED-01: Never cache when a Vary field was stripped or rewritten by the proxy
        // (either via client Connection nomination or proxy forwarding-header sanitization).
        for (const auto& vf : parsed_vary.fields) {
            if (http::is_proxy_rewritten_header(vf, peer_is_trusted)) {
                return out;
            }
        }
        if (req.has_flag(http::kHdrConnection)) {
            const auto req_nominated = http::collect_connection_nominated(req, req_base);
            for (const auto& vf : parsed_vary.fields) {
                for (const auto& nom : req_nominated) {
                    if (ascii_iequals(vf, nom)) {
                        return out;
                    }
                }
            }
        }
    }

    // 9. Set-Cookie safety policy
    if (has_set_cookie) {
        if (cfg.set_cookie_policy == config::SetCookiePolicy::NoStore) {
            out.should_mark_hit_for_miss = true;
            return out;
        }
        if (cfg.set_cookie_policy == config::SetCookiePolicy::StripAndStore) {
            out.strip_set_cookie = true;
        }
    }

    // 10. Authorization gating (RFC 9111 §3.5): max-age alone is NOT sufficient!
    if (req_has_auth) {
        if (!active_cc.s_maxage.has_value() && !active_cc.is_public && !active_cc.must_revalidate) {
            return out;
        }
    }

    // Freshness lifetime precedence (RFC 9213 + RFC 9111 §4.2.1):
    // CDN-Cache-Control > Surrogate-Control > Cache-Control > Expires > Route default_ttl > Heuristic
    const auto date_epoch = date_hdr ? http::parse_http_date(*date_hdr) : std::nullopt;
    const int64_t date_ref = date_epoch.value_or(resp_wall_s);

    const bool has_explicit_freshness =
        active_cc.s_maxage.has_value() || active_cc.max_age.has_value() || !expires_vals.empty();

    // LOW-13 + v2.1.0 WCD guard: Do not synthesize fresh TTL via RouteTtlOverrides::{default_ttl_s,
    // min_ttl_s} for Authorization responses unless public or s-maxage is explicitly set, nor for
    // Cookie-bearing requests unless route.allow_ttl_synthesis_with_cookie is explicitly true.
    const bool allow_route_ttl_synthesis =
        (!req_has_auth || active_cc.is_public || active_cc.s_maxage.has_value()) &&
        (!req_has_cookie || route_ttl.allow_ttl_synthesis_with_cookie);

    int64_t freshness_s = 0;
    bool used_route_default = false;
    bool used_heuristic = false;

    if (active_cc.s_maxage.has_value()) {
        freshness_s = *active_cc.s_maxage;
    } else if (active_cc.max_age.has_value()) {
        freshness_s = *active_cc.max_age;
    } else if (!expires_vals.empty()) {
        // SEC2-LOW-03: Fail-closed across duplicate Expires headers (take minimum freshness).
        int64_t min_exp_s = http::kMaxDeltaSeconds;
        for (const auto ev : expires_vals.span()) {
            if (const auto exp_s = http::parse_http_date(ev)) {
                const int64_t cand = (*exp_s > date_ref) ? (*exp_s - date_ref) : 0;
                min_exp_s = std::min(min_exp_s, cand);
            } else {
                min_exp_s = 0; // Invalid Expires date (e.g. "0", "-1") -> already expired
                break;
            }
        }
        freshness_s = min_exp_s;
    } else if (!active_cc.no_cache && allow_route_ttl_synthesis &&
               route_ttl.default_ttl_s.has_value()) {
        freshness_s = std::max<int64_t>(0, *route_ttl.default_ttl_s);
        used_route_default = true;
    } else if (cfg.heuristic_freshness_enabled && is_heuristically_cacheable_status(st) &&
               !req_has_cookie && !req_has_auth) {
        if (lm_hdr) {
            if (const auto lm_s = http::parse_http_date(*lm_hdr); lm_s && *lm_s <= date_ref) {
                const int64_t heur = (date_ref - *lm_s) / 10;
                const int64_t cap = cfg.heuristic_max_ttl.count() / 1000;
                freshness_s = std::min(cap, heur);
                used_heuristic = (freshness_s > 0);
            }
        }
    }

    const bool has_validators = has_etag || lm_hdr.has_value();

    // 11. Response Cache-Control: no-cache -> store only if validators exist (route TTLs do not bypass)
    if (active_cc.no_cache) {
        if (!has_validators ||
            !(has_explicit_freshness || active_cc.is_public || is_heuristically_cacheable_status(st))) {
            return out;
        }
        out.requires_revalidation = true;
    } else if (has_explicit_freshness || active_cc.is_public || used_route_default ||
               used_heuristic) {
        // Apply per-route min_ttl_s / max_ttl_s clamping (still respecting no-store/private/no-cache).
        if (allow_route_ttl_synthesis && route_ttl.min_ttl_s.has_value()) {
            freshness_s = std::max(freshness_s, std::max<int64_t>(0, *route_ttl.min_ttl_s));
        }
        if (route_ttl.max_ttl_s.has_value()) {
            freshness_s = std::min(freshness_s, std::max<int64_t>(0, *route_ttl.max_ttl_s));
        }
        // 12. Explicit freshness / public / route default / heuristic: skip storing if lifetime==0 and no validators
        if (freshness_s <= 0 && !has_validators) {
            return out;
        }
    } else {
        // 14. Not storable by default
        return out;
    }

    out.should_store = true;
    out.freshness_lifetime_s = std::clamp<int64_t>(freshness_s, 0, http::kMaxDeltaSeconds);
    out.corrected_initial_age_s =
        compute_corrected_initial_age(resp, resp_base, req_mono_ns, resp_mono_ns, resp_wall_s);
    out.forbid_stale = active_cc.must_revalidate || active_cc.proxy_revalidate ||
                       active_cc.s_maxage.has_value() || active_cc.no_cache;
    out.stale_while_revalidate_s = eff.stale_while_revalidate_s;
    out.stale_if_error_s = eff.stale_if_error_s;
    if (!surr_key_vals.empty()) {
        out.surrogate_keys = http::parse_surrogate_keys(
            surr_key_vals.span(), cfg.max_tags_per_object, cfg.max_tag_length);
    }
    out.vary = VaryRule::extract(parsed_vary.fields, req, req_base);
    return out;
}

std::shared_ptr<const StoredResponse> build_stored_response(const http::ParsedHead& resp,
                                                            std::string_view resp_base,
                                                            std::span<const std::byte> body,
                                                            const StoreDecision& decision,
                                                            MonotonicNs resp_mono_ns,
                                                            int64_t resp_wall_s,
                                                            bool is_head_request) {
    auto entry = std::make_shared<StoredResponse>();
    entry->status_code = resp.status_code;
    entry->reason_phrase =
        resp.reason.empty()
            ? std::string(http::default_reason_phrase(resp.status_code))
            : std::string(resp.reason.view(resp_base));

    // PERF4-H3: Extract only validator/Via metadata without copying every header into a heap vector;
    // serialize_static_response_headers() builds the canonical wire header block in one pass.
    for (const auto& h : resp.headers) {
        const std::string_view name = h.name.view(resp_base);
        const std::string_view val = h.value.view(resp_base);
        if (name.size() == 3 && ascii_iequals(name, "Via")) {
            if (!val.empty()) {
                if (!entry->upstream_via.empty()) entry->upstream_via += ", ";
                entry->upstream_via.append(val);
            }
        } else if (name.size() == 4 && ascii_iequals(name, "ETag") && entry->etag.empty()) {
            entry->etag = std::string(val);
        } else if (name.size() == 13 && ascii_iequals(name, "Last-Modified") &&
                   entry->last_modified.empty()) {
            entry->last_modified = std::string(val);
            entry->last_modified_epoch_s = http::parse_http_date(val);
        } else if (name.size() == 17) {
            if (ascii_iequals(name, "CDN-Cache-Control")) {
                if (!val.empty()) {
                    if (!entry->cdn_cache_control.empty()) entry->cdn_cache_control += ", ";
                    entry->cdn_cache_control.append(val);
                }
            } else if (ascii_iequals(name, "Surrogate-Control")) {
                if (!val.empty()) {
                    if (!entry->surrogate_control.empty()) entry->surrogate_control += ", ";
                    entry->surrogate_control.append(val);
                }
            }
        }
    }

    entry->vary = decision.vary;
    entry->freshness_lifetime_s = decision.freshness_lifetime_s;
    entry->corrected_initial_age_s = decision.corrected_initial_age_s;
    entry->response_mono_ns = resp_mono_ns;
    entry->stored_at_wall_s = resp_wall_s;
    const int64_t rem_ttl =
        decision.freshness_lifetime_s > decision.corrected_initial_age_s
            ? (decision.freshness_lifetime_s - decision.corrected_initial_age_s)
            : 0;
    entry->expires_at_wall_s = resp_wall_s + rem_ttl;
    entry->requires_revalidation = decision.requires_revalidation;
    entry->forbid_stale = decision.forbid_stale;
    entry->stale_while_revalidate_s = decision.stale_while_revalidate_s;
    entry->stale_if_error_s = decision.stale_if_error_s;
    entry->surrogate_keys = decision.surrogate_keys;
    entry->update_fresh_until();

    // For HEAD stored responses without body: preserve origin Content-Length if present,
    // and omit Content-Length (never synthesize Content-Length: 0) when origin sent none (RFC 9110 §9.3.2).
    std::optional<uint64_t> cl_for_wire;
    if (is_head_request && body.empty() && !resp.has_content_length) {
        entry->wire_content_length = StoredResponse::kNoWireContentLength;
    } else {
        const uint64_t cl =
            (body.empty() && resp.has_content_length) ? resp.content_length : body.size();
        entry->wire_content_length = cl;
        cl_for_wire = cl;
    }
    const std::string static_hdrs = http::serialize_static_response_headers(
        resp, resp_base, cl_for_wire, decision.strip_set_cookie, resp.status_code);
    entry->pack_storage(static_hdrs, body);
    return entry;
}

ReuseAction evaluate_reuse(const http::ParsedHead& req,
                           std::string_view req_base,
                           int64_t freshness_lifetime_s,
                           int64_t current_age_s,
                           bool requires_revalidation,
                           bool forbid_stale,
                           const config::CacheConfig& cfg,
                           int64_t stale_while_revalidate_s) {
    auto within_swr_window = [&]() noexcept -> bool {
        if (!cfg.stale_while_revalidate_enabled || forbid_stale || requires_revalidation ||
            stale_while_revalidate_s <= 0 || current_age_s < freshness_lifetime_s) {
            return false;
        }
        const int64_t stale_by = current_age_s - freshness_lifetime_s;
        return stale_by < stale_while_revalidate_s;
    };

    // Fast path: when request carries neither Cache-Control nor Pragma (99% of requests).
    if (!req.has_flag(http::kHdrCacheControl | http::kHdrPragma)) {
        if (requires_revalidation) {
            return ReuseAction::Revalidate;
        }
        if (freshness_lifetime_s > current_age_s) {
            return ReuseAction::ServeFresh;
        }
        return within_swr_window() ? ReuseAction::ServeStaleWhileRevalidate
                                   : ReuseAction::Revalidate;
    }

    SmallSvVec cc_hdrs;
    if (req.has_flag(http::kHdrCacheControl)) {
        collect_headers_small(req, req_base, "Cache-Control", cc_hdrs);
    }
    const auto req_cc = http::parse_cache_control(cc_hdrs.span());

    if (req_cc.no_store) {
        return ReuseAction::Bypass;
    }

    const bool only_if_cached = cfg.respect_client_cache_control && req_cc.only_if_cached;

    if (cfg.respect_client_cache_control) {
        // Client no-cache (or Pragma: no-cache ONLY when Cache-Control is absent)
        if (req_cc.no_cache) {
            return only_if_cached ? ReuseAction::OnlyIfCachedMiss : ReuseAction::Revalidate;
        }
        if (cc_hdrs.empty() && request_has_pragma_no_cache(req, req_base)) {
            return only_if_cached ? ReuseAction::OnlyIfCachedMiss : ReuseAction::Revalidate;
        }
    }

    if (requires_revalidation) {
        return only_if_cached ? ReuseAction::OnlyIfCachedMiss : ReuseAction::Revalidate;
    }

    // Strict inequality: lifetime == 0 at age == 0 is stale!
    const bool fresh = freshness_lifetime_s > current_age_s;

    if (!cfg.respect_client_cache_control) {
        if (fresh) {
            return ReuseAction::ServeFresh;
        }
        return within_swr_window() ? ReuseAction::ServeStaleWhileRevalidate
                                   : ReuseAction::Revalidate;
    }

    // Client max-age=N: require current_age < N (so max-age=0 ALWAYS revalidates!)
    if (req_cc.max_age.has_value()) {
        if (current_age_s >= *req_cc.max_age) {
            // Unless max-stale permits staleness (within explicit max-stale=M cap) and response allows stale.
            bool allowed_by_max_stale = req_cc.has_max_stale && !forbid_stale;
            if (allowed_by_max_stale && req_cc.max_stale.has_value()) {
                const int64_t excess = current_age_s - *req_cc.max_age;
                allowed_by_max_stale = (excess <= *req_cc.max_stale);
            }
            if (!allowed_by_max_stale) {
                return only_if_cached ? ReuseAction::OnlyIfCachedMiss : ReuseAction::Revalidate;
            }
        }
    }

    // Client min-fresh=N: require remaining freshness > N
    if (req_cc.min_fresh.has_value()) {
        const int64_t remaining = freshness_lifetime_s - current_age_s;
        if (remaining <= *req_cc.min_fresh) {
            return only_if_cached ? ReuseAction::OnlyIfCachedMiss : ReuseAction::Revalidate;
        }
    }

    if (fresh) {
        return ReuseAction::ServeFresh;
    }

    // Entry is stale: check client max-stale (ONLY if response doesn't forbid stale)
    if (req_cc.has_max_stale && !forbid_stale) {
        if (!req_cc.max_stale.has_value()) {
            return ReuseAction::ServeFresh; // Unbounded max-stale accepted
        }
        const int64_t stale_by = current_age_s - freshness_lifetime_s;
        if (stale_by <= *req_cc.max_stale) {
            return ReuseAction::ServeFresh;
        }
    }

    // MED-10: RFC 9111 §5.2.1.7 only-if-cached must NEVER trigger background origin contact (SWR).
    if (only_if_cached) {
        return ReuseAction::OnlyIfCachedMiss;
    }

    if (within_swr_window()) {
        return ReuseAction::ServeStaleWhileRevalidate;
    }

    return ReuseAction::Revalidate;
}

bool evaluate_stale_if_error(const StoredResponse& entry,
                             const http::ParsedHead& req,
                             std::string_view req_base,
                             int64_t current_age_s,
                             const config::CacheConfig& cfg) {
    if (!cfg.stale_if_error_enabled || entry.forbid_stale || entry.requires_revalidation ||
        entry.stale_if_error_s <= 0) {
        return false;
    }
    const int64_t stale_by = (current_age_s > entry.freshness_lifetime_s)
                                 ? (current_age_s - entry.freshness_lifetime_s)
                                 : 0;
    if (stale_by >= entry.stale_if_error_s) {
        return false;
    }

    if (!req.has_flag(http::kHdrCacheControl | http::kHdrPragma)) {
        return true;
    }

    SmallSvVec cc_hdrs;
    if (req.has_flag(http::kHdrCacheControl)) {
        collect_headers_small(req, req_base, "Cache-Control", cc_hdrs);
    }
    const auto req_cc = http::parse_cache_control(cc_hdrs.span());
    if (req_cc.no_store) {
        return false;
    }
    if (cfg.respect_client_cache_control) {
        if (req_cc.no_cache) {
            return false;
        }
        if (cc_hdrs.empty() && request_has_pragma_no_cache(req, req_base)) {
            return false;
        }
        // MED-09: Enforce client max-age=N (unless permitted by max-stale when !forbid_stale)
        // and min-fresh=N identically to evaluate_reuse().
        if (req_cc.max_age.has_value() && current_age_s >= *req_cc.max_age) {
            bool allowed_by_max_stale = req_cc.has_max_stale && !entry.forbid_stale;
            if (allowed_by_max_stale && req_cc.max_stale.has_value()) {
                const int64_t excess = current_age_s - *req_cc.max_age;
                allowed_by_max_stale = (excess <= *req_cc.max_stale);
            }
            if (!allowed_by_max_stale) {
                return false;
            }
        }
        if (req_cc.min_fresh.has_value()) {
            const int64_t remaining = entry.freshness_lifetime_s - current_age_s;
            if (remaining <= *req_cc.min_fresh) {
                return false;
            }
        }
    }
    return true;
}

ClientConditionalAction evaluate_client_conditionals(
    const http::ParsedHead& req,
    std::string_view req_base,
    uint16_t stored_status,
    std::string_view stored_etag,
    std::optional<int64_t> stored_last_modified_s) {
    // Only evaluate client preconditions against a stored 200 representation.
    if (stored_status != 200) {
        return ClientConditionalAction::ServeFull;
    }
    // Fast path: no conditional headers present (99%+ of requests).
    if (!req.has_flag(http::kHdrIfMatch | http::kHdrIfUnmodifiedSince | http::kHdrIfNoneMatch |
                      http::kHdrIfModifiedSince)) {
        return ClientConditionalAction::ServeFull;
    }

    // Step 1: If-Match (strong comparison; sole '*' matches any representation even without ETag,
    // mixed '*' + entity-tag rejected by if_match_matches() per RFC 9110 §13.1.1).
    SmallSvVec if_match;
    if (req.has_flag(http::kHdrIfMatch)) {
        collect_headers_small(req, req_base, "If-Match", if_match);
    }
    if (!if_match.empty()) {
        if (!http::if_match_matches(if_match.span(), stored_etag)) {
            return ClientConditionalAction::Return412;
        }
    } else if (req.has_flag(http::kHdrIfUnmodifiedSince)) {
        // Step 2: If-Unmodified-Since (only when If-Match absent)
        if (const auto ius = req.find_header(req_base, "If-Unmodified-Since")) {
            if (const auto ius_s = http::parse_http_date(*ius);
                ius_s && stored_last_modified_s && *stored_last_modified_s > *ius_s) {
                return ClientConditionalAction::Return412;
            }
        }
    }

    // Step 3: If-None-Match (weak comparison; sole '*' matches any representation even without ETag)
    SmallSvVec if_none_match;
    if (req.has_flag(http::kHdrIfNoneMatch)) {
        collect_headers_small(req, req_base, "If-None-Match", if_none_match);
    }
    if (!if_none_match.empty()) {
        if (http::if_none_match_matches(if_none_match.span(), stored_etag)) {
            return http::is_cacheable_method(req.method) ? ClientConditionalAction::Return304
                                                         : ClientConditionalAction::Return412;
        }
        return ClientConditionalAction::ServeFull;
    }

    // Step 4: If-Modified-Since (only when If-None-Match absent and method is GET/HEAD)
    if (http::is_cacheable_method(req.method) && req.has_flag(http::kHdrIfModifiedSince)) {
        if (const auto ims = req.find_header(req_base, "If-Modified-Since")) {
            if (const auto ims_s = http::parse_http_date(*ims);
                ims_s && stored_last_modified_s && *stored_last_modified_s <= *ims_s) {
                return ClientConditionalAction::Return304;
            }
        }
    }

    return ClientConditionalAction::ServeFull;
}

std::string format_cached_304_response(std::span<const http::OwnedHeader> stored_headers,
                                       int64_t current_age_s,
                                       std::string_view via_value,
                                       std::string_view cache_status_value,
                                       bool keep_alive,
                                       uint8_t client_minor_version) {
    std::string out =
        (client_minor_version == 0) ? "HTTP/1.0 304 Not Modified\r\n" : "HTTP/1.1 304 Not Modified\r\n";
    out += std::format("Age: {}\r\n", current_age_s);
    if (!via_value.empty()) {
        out += std::format("Via: {}\r\n", via_value);
    }
    if (!cache_status_value.empty()) {
        out += std::format("Cache-Status: {}\r\n", cache_status_value);
    }
    for (const auto& h : stored_headers) {
        if (is_304_preserved_header(h.name)) {
            out += h.name;
            out += ": ";
            out += h.value;
            out += "\r\n";
        }
    }
    out += keep_alive ? "Connection: keep-alive\r\n\r\n" : "Connection: close\r\n\r\n";
    return out;
}

std::string format_cached_304_response(std::span<const std::byte> static_headers_wire,
                                       int64_t current_age_s,
                                       std::string_view via_value,
                                       std::string_view cache_status_value,
                                       bool keep_alive,
                                       uint8_t client_minor_version) {
    std::string out =
        (client_minor_version == 0) ? "HTTP/1.0 304 Not Modified\r\n" : "HTTP/1.1 304 Not Modified\r\n";
    out += std::format("Age: {}\r\n", current_age_s);
    if (!via_value.empty()) {
        out += std::format("Via: {}\r\n", via_value);
    }
    if (!cache_status_value.empty()) {
        out += std::format("Cache-Status: {}\r\n", cache_status_value);
    }
    const std::string_view wire(reinterpret_cast<const char*>(static_headers_wire.data()),
                                static_headers_wire.size());
    size_t pos = 0;
    while (pos < wire.size()) {
        const size_t eol = wire.find("\r\n", pos);
        if (eol == std::string_view::npos) break;
        const std::string_view line = wire.substr(pos, eol - pos);
        pos = eol + 2;
        if (line.empty()) break;
        const size_t colon = line.find(':');
        if (colon == std::string_view::npos) continue;
        const std::string_view name = line.substr(0, colon);
        if (is_304_preserved_header(name)) {
            out.append(line);
            out.append("\r\n");
        }
    }
    out += keep_alive ? "Connection: keep-alive\r\n\r\n" : "Connection: close\r\n\r\n";
    return out;
}

Merge304Result merge_304_response(const StoredResponse& existing,
                                  const http::ParsedHead& req,
                                  std::string_view req_base,
                                  const http::ParsedHead& resp304,
                                  std::string_view resp304_base,
                                  MonotonicNs req_mono_ns,
                                  MonotonicNs resp_mono_ns,
                                  int64_t resp_wall_s,
                                  const config::CacheConfig& cfg,
                                  bool peer_is_trusted,
                                  const RouteTtlOverrides& route_ttl) {
    Merge304Result res;

    // 1. Validate ETag consistency per RFC 9111 §4.3.4 (GAP-HIGH-10):
    //    - Reject multiple distinct ETags on 304.
    //    - Strong 304 ETag requires an existing strong-matching ETag (forbids weak->strong & absent->strong!).
    //    - Weak 304 ETag requires an existing weak-matching ETag.
    std::optional<std::string_view> resp304_etag;
    for (const auto& h : resp304.headers) {
        if (ascii_iequals(h.name.view(resp304_base), "ETag")) {
            const std::string_view ev = trim_ows(h.value.view(resp304_base));
            if (resp304_etag && *resp304_etag != ev) {
                res.etag_mismatch = true;
                res.should_evict = true;
                return res;
            }
            resp304_etag = ev;
        }
    }
    if (resp304_etag) {
        const bool is_weak_304 = resp304_etag->starts_with("W/");
        const bool ok =
            !existing.etag.empty() &&
            (is_weak_304 ? http::etag_weak_match(*resp304_etag, existing.etag)
                         : http::etag_strong_match(*resp304_etag, existing.etag));
        if (!ok) {
            res.etag_mismatch = true;
            res.should_evict = true;
            return res;
        }
    }

    // Collect non-hop-by-hop headers present in 304 (CRITICAL: ignore Content-Length on 304!)
    const auto nominated = http::collect_connection_nominated(resp304, resp304_base);
    auto is_nominated = [&](std::string_view name) {
        for (const auto& n : nominated) {
            if (ascii_iequals(n, name)) return true;
        }
        return false;
    };

    std::vector<http::OwnedHeader> incoming;
    std::string new_via;
    for (const auto& h : resp304.headers) {
        const std::string_view name = h.name.view(resp304_base);
        const std::string_view val = h.value.view(resp304_base);
        if (http::is_fixed_hop_by_hop(name) || is_nominated(name) ||
            ascii_iequals(name, "Content-Length") || ascii_iequals(name, "Age")) {
            continue;
        }
        if (ascii_iequals(name, "Via")) {
            if (!val.empty()) {
                if (!new_via.empty()) new_via += ", ";
                new_via.append(val);
            }
            continue;
        }
        incoming.push_back(http::OwnedHeader{.name = std::string(name), .value = std::string(val)});
    }

    auto present_in_incoming = [&](std::string_view name) {
        for (const auto& h : incoming) {
            if (ascii_iequals(h.name, name)) return true;
        }
        return false;
    };

    // PERF4-H3: Parse existing static_headers_only() wire block on demand during cold 304 merge,
    // keeping old headers not replaced by 304 (skipping Content-Length which is re-emitted below).
    std::vector<http::OwnedHeader> merged;
    merged.reserve(16 + incoming.size());
    const auto existing_wire_bytes = existing.static_headers_only();
    const std::string_view existing_wire(
        reinterpret_cast<const char*>(existing_wire_bytes.data()), existing_wire_bytes.size());
    size_t wire_pos = 0;
    while (wire_pos < existing_wire.size()) {
        const size_t eol = existing_wire.find("\r\n", wire_pos);
        if (eol == std::string_view::npos) break;
        const std::string_view line = existing_wire.substr(wire_pos, eol - wire_pos);
        wire_pos = eol + 2;
        if (line.empty()) break;
        const size_t colon = line.find(':');
        if (colon == std::string_view::npos) continue;
        const std::string_view name = line.substr(0, colon);
        if (ascii_iequals(name, "Content-Length") || present_in_incoming(name)) {
            continue;
        }
        const std::string_view val = trim_ows(line.substr(colon + 1));
        merged.push_back(http::OwnedHeader{.name = std::string(name), .value = std::string(val)});
    }
    for (const auto& h : incoming) {
        merged.push_back(h);
    }

    // Re-evaluate merged headers for storability / eviction & refreshed freshness lifetime
    SmallSvVec cc_vals;
    SmallSvVec cdn_cc_vals;
    SmallSvVec surr_cc_vals;
    SmallSvVec vary_vals;
    SmallSvVec expires_vals;
    std::optional<std::string_view> lm_val;
    std::string etag_val;
    bool has_set_cookie = false;

    for (const auto& h : merged) {
        if (ascii_iequals(h.name, "Cache-Control")) cc_vals.push_back(h.value);
        else if (ascii_iequals(h.name, "CDN-Cache-Control")) cdn_cc_vals.push_back(h.value);
        else if (ascii_iequals(h.name, "Surrogate-Control")) surr_cc_vals.push_back(h.value);
        else if (ascii_iequals(h.name, "Vary")) vary_vals.push_back(h.value);
        else if (ascii_iequals(h.name, "Expires")) expires_vals.push_back(h.value);
        else if (ascii_iequals(h.name, "Last-Modified") && !lm_val) lm_val = h.value;
        else if (ascii_iequals(h.name, "ETag") && etag_val.empty()) etag_val = h.value;
        else if (ascii_iequals(h.name, "Set-Cookie")) has_set_cookie = true;
    }

    // HIGH-04 + RFC 9213 §2.2: Preserve stored CDN-Cache-Control and Surrogate-Control across
    // 304 merges unless resp304 supplies valid replacement headers (ignore empty/malformed CDN-CC).
    const bool resp304_has_cdn_cc =
        has_non_empty_header_val(cdn_cc_vals.span()) &&
        http::parse_cdn_cache_control(cdn_cc_vals.span()).has_value();
    const bool resp304_has_surr_cc = has_non_empty_header_val(surr_cc_vals.span());
    if (!resp304_has_cdn_cc) {
        cdn_cc_vals = SmallSvVec{};
        if (!existing.cdn_cache_control.empty()) {
            cdn_cc_vals.push_back(existing.cdn_cache_control);
        }
    }
    if (!resp304_has_surr_cc) {
        surr_cc_vals = SmallSvVec{};
        if (!existing.surrogate_control.empty()) {
            surr_cc_vals.push_back(existing.surrogate_control);
        }
    }

    SmallSvVec resp304_surr_key_vals;
    for (const auto& h : incoming) {
        if (ascii_iequals(h.name, "Surrogate-Key")) {
            resp304_surr_key_vals.push_back(h.value);
        }
    }

    const EffectiveControl eff =
        resolve_effective_control(cdn_cc_vals.span(), surr_cc_vals.span(), cc_vals.span());
    const http::CacheControl& active_cc = eff.active_cc;
    const auto merged_vary = http::parse_vary_header(vary_vals.span());
    const bool strip_sc =
        has_set_cookie && (cfg.set_cookie_policy == config::SetCookiePolicy::StripAndStore);

    if (eff.targeted_no_store || active_cc.no_store || active_cc.is_private ||
        merged_vary.is_star || merged_vary.fields.size() > cfg.max_vary_fields ||
        (has_set_cookie && cfg.set_cookie_policy == config::SetCookiePolicy::NoStore)) {
        res.should_evict = true;
    }
    // SEC2-MED-01: Apply same stripped/rewritten Vary guard on 304 merge as evaluate_storability.
    if (!res.should_evict && !merged_vary.fields.empty()) {
        for (const auto& vf : merged_vary.fields) {
            if (http::is_proxy_rewritten_header(vf, peer_is_trusted)) {
                res.should_evict = true;
                break;
            }
        }
        if (!res.should_evict && req.has_flag(http::kHdrConnection)) {
            const auto req_nominated = http::collect_connection_nominated(req, req_base);
            for (const auto& vf : merged_vary.fields) {
                for (const auto& nom : req_nominated) {
                    if (ascii_iequals(vf, nom)) {
                        res.should_evict = true;
                        break;
                    }
                }
                if (res.should_evict) break;
            }
        }
    }
    // RFC 9111 §3.5: revalidated Authorization requests still require public/s-maxage/must-revalidate.
    const bool req_has_auth =
        req.has_flag(http::kHdrAuthorization) && req.has_header(req_base, "Authorization");
    if (req_has_auth) {
        if (!active_cc.s_maxage.has_value() && !active_cc.is_public && !active_cc.must_revalidate) {
            res.should_evict = true;
        }
    }
    // V1610-HIGH-01: Do NOT std::erase_if(merged, ...) here — expires_vals and lm_val hold
    // std::string_view references into merged[i].value until line 891. serialize_static_response_headers()
    // already strips Set-Cookie when strip_sc is true.

    // Compute refreshed freshness lifetime
    // GAP-HIGH-09: Derive date_ref strictly from resp304's own Date header (or resp_wall_s),
    // NEVER from existing's inherited stale Date header (prevents Expires freshness inflation!).
    const auto resp304_date = resp304.find_header(resp304_base, "Date");
    const auto date_s = resp304_date ? http::parse_http_date(*resp304_date) : std::nullopt;
    const int64_t date_ref = date_s.value_or(resp_wall_s);
    const bool has_explicit_freshness =
        active_cc.s_maxage.has_value() || active_cc.max_age.has_value() || !expires_vals.empty();
    const bool req_has_cookie =
        req.has_flag(http::kHdrCookie) && req.has_header(req_base, "Cookie");
    const bool allow_route_ttl_synthesis =
        (!req_has_auth || active_cc.is_public || active_cc.s_maxage.has_value()) &&
        (!req_has_cookie || route_ttl.allow_ttl_synthesis_with_cookie);
    int64_t freshness_s = 0;
    bool used_route_default = false;
    bool used_heuristic = false;
    if (active_cc.s_maxage.has_value()) {
        freshness_s = *active_cc.s_maxage;
    } else if (active_cc.max_age.has_value()) {
        freshness_s = *active_cc.max_age;
    } else if (!expires_vals.empty()) {
        int64_t min_exp_s = http::kMaxDeltaSeconds;
        for (const auto ev : expires_vals.span()) {
            if (const auto exp_s = http::parse_http_date(ev)) {
                const int64_t cand = (*exp_s > date_ref) ? (*exp_s - date_ref) : 0;
                min_exp_s = std::min(min_exp_s, cand);
            } else {
                min_exp_s = 0;
                break;
            }
        }
        freshness_s = min_exp_s;
    } else if (!active_cc.no_cache && allow_route_ttl_synthesis &&
               route_ttl.default_ttl_s.has_value()) {
        freshness_s = std::max<int64_t>(0, *route_ttl.default_ttl_s);
        used_route_default = true;
    } else if (cfg.heuristic_freshness_enabled &&
               is_heuristically_cacheable_status(existing.status_code) &&
               !req_has_cookie && !req_has_auth) {
        // GAP-LOW-15: Preserve heuristic freshness fallback on 304 when enabled.
        const auto lm_epoch = lm_val ? http::parse_http_date(*lm_val) : existing.last_modified_epoch_s;
        if (lm_epoch && *lm_epoch <= date_ref) {
            const int64_t heur = (date_ref - *lm_epoch) / 10;
            const int64_t cap = cfg.heuristic_max_ttl.count() / 1000;
            freshness_s = std::min(cap, heur);
            used_heuristic = (freshness_s > 0);
        }
    }

    const bool has_validators = !etag_val.empty() || !existing.etag.empty() ||
                                lm_val.has_value() || !existing.last_modified.empty();
    bool storable_after_304 = true;
    if (active_cc.no_cache) {
        if (!has_validators ||
            !(has_explicit_freshness || active_cc.is_public ||
              is_heuristically_cacheable_status(existing.status_code))) {
            storable_after_304 = false;
        }
    } else if (has_explicit_freshness || active_cc.is_public || used_route_default ||
               used_heuristic) {
        if (allow_route_ttl_synthesis && route_ttl.min_ttl_s.has_value()) {
            freshness_s = std::max(freshness_s, std::max<int64_t>(0, *route_ttl.min_ttl_s));
        }
        if (route_ttl.max_ttl_s.has_value()) {
            freshness_s = std::min(freshness_s, std::max<int64_t>(0, *route_ttl.max_ttl_s));
        }
        if (freshness_s <= 0 && !has_validators) {
            storable_after_304 = false;
        }
    } else {
        storable_after_304 = false;
    }
    if (!storable_after_304) {
        res.should_evict = true;
    }

    auto updated = std::make_shared<StoredResponse>();
    updated->status_code = existing.status_code;
    updated->reason_phrase = existing.reason_phrase;
    updated->etag = etag_val.empty() ? existing.etag : etag_val;
    if (lm_val) {
        updated->last_modified = std::string(*lm_val);
        updated->last_modified_epoch_s = http::parse_http_date(*lm_val);
    } else {
        updated->last_modified = existing.last_modified;
        updated->last_modified_epoch_s = existing.last_modified_epoch_s;
    }
    updated->upstream_via = new_via.empty() ? existing.upstream_via : std::move(new_via);
    updated->vary = merged_vary.is_star
                        ? existing.vary
                        : VaryRule::extract(merged_vary.fields, req, req_base);

    updated->freshness_lifetime_s = std::clamp<int64_t>(freshness_s, 0, http::kMaxDeltaSeconds);
    updated->corrected_initial_age_s =
        compute_corrected_initial_age(resp304, resp304_base, req_mono_ns, resp_mono_ns, resp_wall_s);
    updated->response_mono_ns = resp_mono_ns;
    updated->stored_at_wall_s = resp_wall_s;
    const int64_t rem =
        updated->freshness_lifetime_s > updated->corrected_initial_age_s
            ? (updated->freshness_lifetime_s - updated->corrected_initial_age_s)
            : 0;
    updated->expires_at_wall_s = resp_wall_s + rem;
    updated->requires_revalidation = active_cc.no_cache;
    updated->forbid_stale = active_cc.must_revalidate || active_cc.proxy_revalidate ||
                            active_cc.s_maxage.has_value() || active_cc.no_cache;
    updated->stale_while_revalidate_s = res.should_evict ? 0 : eff.stale_while_revalidate_s;
    updated->stale_if_error_s = res.should_evict ? 0 : eff.stale_if_error_s;
    if (resp304_has_cdn_cc) {
        for (const auto v : cdn_cc_vals.span()) {
            if (!v.empty()) {
                if (!updated->cdn_cache_control.empty()) updated->cdn_cache_control += ", ";
                updated->cdn_cache_control.append(v);
            }
        }
    } else {
        updated->cdn_cache_control = existing.cdn_cache_control;
    }
    if (resp304_has_surr_cc) {
        for (const auto v : surr_cc_vals.span()) {
            if (!v.empty()) {
                if (!updated->surrogate_control.empty()) updated->surrogate_control += ", ";
                updated->surrogate_control.append(v);
            }
        }
    } else {
        updated->surrogate_control = existing.surrogate_control;
    }
    if (!resp304_surr_key_vals.empty()) {
        updated->surrogate_keys = http::parse_surrogate_keys(
            resp304_surr_key_vals.span(), cfg.max_tags_per_object, cfg.max_tag_length);
    } else {
        updated->surrogate_keys = existing.surrogate_keys;
    }
    updated->update_fresh_until();

    // Preserve original stored body and original wire Content-Length (including unsized HEAD!).
    std::optional<uint64_t> cl_for_wire;
    if (existing.body_len == 0 && existing.wire_content_length == StoredResponse::kNoWireContentLength) {
        updated->wire_content_length = StoredResponse::kNoWireContentLength;
    } else {
        const uint64_t cl =
            (existing.body_len == 0 && existing.wire_content_length > 0)
                ? existing.wire_content_length
                : existing.body_len;
        updated->wire_content_length = cl;
        cl_for_wire = cl;
    }
    const std::string static_hdrs = http::serialize_static_response_headers(
        merged, cl_for_wire, strip_sc, existing.status_code);
    updated->pack_storage(static_hdrs, existing.body_bytes());

    res.updated = std::move(updated);
    return res;
}

std::vector<PrimaryKey> collect_invalidation_keys(http::Method req_method,
                                                  uint16_t resp_status,
                                                  const NormalizedTarget& target,
                                                  const http::ParsedHead& resp,
                                                  std::string_view resp_base,
                                                  bool include_head,
                                                  std::string_view stripped_prefix) {
    std::vector<PrimaryKey> keys;
    // RFC 9111 §4.4: only unsafe methods with non-error status (200..399) invalidate.
    if (http::is_safe_method(req_method) || resp_status < 200 || resp_status > 399) {
        return keys;
    }

    keys.reserve(include_head ? 2u : 1u);
    auto add_uri = [&](std::string_view uri) {
        auto add_one = [&](http::Method m) {
            PrimaryKey k = build_primary_key(m, target.scheme, target.normalized_authority, uri);
            if (std::find(keys.begin(), keys.end(), k) == keys.end()) {
                keys.push_back(std::move(k));
            }
        };
        add_one(http::Method::Get);
        if (include_head) {
            add_one(http::Method::Head);
        }
    };

    auto add_resolved_header_uri = [&](std::string_view hdr_val) {
        if (const auto resolved = resolve_same_origin_target(
                target.scheme, target.normalized_authority, target.target_uri, hdr_val)) {
            add_uri(*resolved);
            // SEC2-LOW-02 + SEC3-LOW-01: If route used strip_prefix, enforce segment boundary
            // before skipping prefixing (e.g. Location: /api-docs/1 on prefix="/api" must still
            // invalidate /api/api-docs/1, and Location: / invalidates both /api and /api/).
            std::string_view pfx = stripped_prefix;
            while (pfx.size() > 1 && pfx.back() == '/') {
                pfx.remove_suffix(1);
            }
            if (!pfx.empty() && pfx != "/") {
                const bool already_has_pfx =
                    resolved->starts_with(pfx) &&
                    (resolved->size() == pfx.size() || (*resolved)[pfx.size()] == '/' ||
                     (*resolved)[pfx.size()] == '?');
                if (!already_has_pfx) {
                    std::string prefixed;
                    prefixed.reserve(pfx.size() + resolved->size());
                    prefixed.append(pfx);
                    prefixed.append(*resolved);
                    add_uri(prefixed);
                    if ((*resolved == "/" || resolved->starts_with("/?")) &&
                        stripped_prefix == pfx) {
                        add_uri(std::string(pfx) + resolved->substr(1));
                    }
                }
            }
        }
    };

    // Target 1: Effective Request URI
    add_uri(target.target_uri);

    // Target 2: Location (same-origin only; PERF2-15 O(1) HeaderFlag skip)
    if (resp.has_flag(http::kHdrLocation)) {
        if (const auto loc = resp.find_header(resp_base, "Location")) {
            add_resolved_header_uri(*loc);
        }
    }

    // Target 3: Content-Location (same-origin only; PERF2-15 O(1) HeaderFlag skip)
    if (resp.has_flag(http::kHdrContentLocation)) {
        if (const auto cloc = resp.find_header(resp_base, "Content-Location")) {
            add_resolved_header_uri(*cloc);
        }
    }

    return keys;
}

} // namespace httpccache::cache
