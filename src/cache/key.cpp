#include "cache/key.hpp"

#include "http/parser.hpp"
#include "util/hash.hpp"
#include "util/string_util.hpp"

#include <algorithm>
#include <functional>
#include <vector>

namespace httpccache::cache {

namespace {

bool peer_matches_trusted(std::string_view peer_ip,
                          const std::vector<config::CidrPrefix>& cidrs) noexcept {
    for (const auto& c : cidrs) {
        if (c.matches_ip(peer_ip)) {
            return true;
        }
    }
    return false;
}

bool is_rfc3986_unreserved(unsigned char ch) noexcept {
    return (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') ||
           ch == '-' || ch == '.' || ch == '_' || ch == '~';
}

bool is_rfc3986_scheme_char(char c, bool first) noexcept {
    const bool alpha = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
    if (first) return alpha;
    return alpha || (c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.';
}

void canonicalize_path_into(std::string& out, std::string_view path) {
    out.clear();
    if (path.empty()) {
        out.push_back('/');
        return;
    }
    if (path.find("//") == std::string_view::npos && path.find('%') == std::string_view::npos) {
        out.assign(path);
        return;
    }
    out.reserve(path.size());
    static constexpr char kUpperHex[] = "0123456789ABCDEF";
    for (size_t i = 0; i < path.size(); ++i) {
        char c = path[i];
        if (c == '%' && i + 2 < path.size()) {
            const auto hi = hex_value(path[i + 1]);
            const auto lo = hex_value(path[i + 2]);
            if (hi && lo) {
                const auto decoded = static_cast<unsigned char>((*hi << 4) | *lo);
                if (is_rfc3986_unreserved(decoded)) {
                    c = static_cast<char>(decoded);
                    i += 2;
                } else {
                    // SEC2-LOW-02: Normalize non-unreserved percent-escapes to uppercase hex.
                    out.push_back('%');
                    out.push_back(kUpperHex[*hi]);
                    out.push_back(kUpperHex[*lo]);
                    i += 2;
                    continue;
                }
            }
        }
        if (c == '/' && !out.empty() && out.back() == '/') {
            continue;
        }
        out.push_back(c);
    }
    if (out.empty()) {
        out.push_back('/');
    }
}

std::string remove_dot_segments(std::string_view input) {
    std::vector<std::string_view> stack;
    const bool leading_slash = !input.empty() && input.front() == '/';
    bool trailing_slash = input.size() > 1 && input.back() == '/';

    size_t pos = 0;
    while (pos < input.size()) {
        if (input[pos] == '/') {
            ++pos;
            continue;
        }
        const size_t next = input.find('/', pos);
        const bool is_last = (next == std::string_view::npos);
        const std::string_view seg = is_last ? input.substr(pos) : input.substr(pos, next - pos);
        if (seg == ".") {
            // RFC 3986 §5.2.4: terminal "/." preserves a trailing '/'.
            if (is_last) trailing_slash = true;
        } else if (seg == "..") {
            if (!stack.empty()) {
                stack.pop_back();
            }
            // RFC 3986 §5.2.4: terminal "/.." preserves a trailing '/'.
            if (is_last) trailing_slash = true;
        } else {
            stack.push_back(seg);
        }
        if (is_last) break;
        pos = next + 1;
    }

    std::string out;
    if (leading_slash) out.push_back('/');
    for (size_t i = 0; i < stack.size(); ++i) {
        if (i > 0) out.push_back('/');
        out.append(stack[i]);
    }
    if (trailing_slash && (out.empty() || out.back() != '/')) {
        out.push_back('/');
    }
    if (out.empty()) {
        out = "/";
    }
    return out;
}

void canonicalize_and_collapse_into(std::string& out, std::string_view raw_path) {
    // SEC2-LOW-02: Decode unreserved escapes (%2e -> '.') BEFORE collapsing dot-segments.
    std::string canon;
    canonicalize_path_into(canon, raw_path);
    const std::string collapsed = remove_dot_segments(canon);
    canonicalize_path_into(out, collapsed);
}

// Decode percent-escapes (%XX) in a query parameter key for StripList/AllowList matching so
// `?%75tm_source=` or `?utm%5Fsource=` cannot bypass `utm_source` stripping.
[[nodiscard]] std::string_view decode_query_key_pct(std::string_view raw_k,
                                                    char* stack_buf,
                                                    size_t stack_cap,
                                                    std::string& heap_buf) {
    if (raw_k.find('%') == std::string_view::npos) {
        return raw_k;
    }
    char* dst = stack_buf;
    if (raw_k.size() > stack_cap) {
        heap_buf.resize(raw_k.size());
        dst = heap_buf.data();
    }
    size_t out_len = 0;
    for (size_t i = 0; i < raw_k.size(); ++i) {
        char c = raw_k[i];
        if (c == '%' && i + 2 < raw_k.size()) {
            const auto hi = hex_value(raw_k[i + 1]);
            const auto lo = hex_value(raw_k[i + 2]);
            if (hi && lo) {
                c = static_cast<char>((*hi << 4) | *lo);
                i += 2;
            }
        }
        dst[out_len++] = c;
    }
    return std::string_view(dst, out_len);
}

struct QuerySeg {
    std::string_view key;
    std::string_view full;
};

struct SmallSegBuf {
    static constexpr size_t kInlineCap = 16;
    QuerySeg inline_buf[kInlineCap];
    size_t count{0};
    std::vector<QuerySeg> heap_buf;

    void push_back(QuerySeg s) {
        if (heap_buf.empty() && count < kInlineCap) {
            inline_buf[count++] = s;
            return;
        }
        if (heap_buf.empty()) {
            heap_buf.reserve(kInlineCap * 2);
            heap_buf.insert(heap_buf.end(), inline_buf, inline_buf + count);
        }
        heap_buf.push_back(s);
        ++count;
    }

    [[nodiscard]] bool empty() const noexcept { return count == 0; }
    [[nodiscard]] size_t size() const noexcept { return count; }
    [[nodiscard]] QuerySeg* begin() noexcept {
        return heap_buf.empty() ? inline_buf : heap_buf.data();
    }
    [[nodiscard]] QuerySeg* end() noexcept { return begin() + count; }
    [[nodiscard]] const QuerySeg& operator[](size_t i) const noexcept {
        return heap_buf.empty() ? inline_buf[i] : heap_buf[i];
    }
};

void append_normalized_target_uri_query(std::string& out,
                                        std::string_view target_uri,
                                        const QueryKeyPolicy& policy) {
    if (policy.is_identity()) {
        out.append(target_uri);
        return;
    }

    const bool is_raw = (policy.mode == config::QueryKeyMode::Raw);

    std::string_view fragment{};
    if (const size_t hash_pos = target_uri.find('#'); hash_pos != std::string_view::npos) {
        if (is_raw) {
            fragment = target_uri.substr(hash_pos);
        }
        target_uri = target_uri.substr(0, hash_pos);
    }

    const size_t q_pos = target_uri.find('?');
    if (q_pos == std::string_view::npos) {
        out.append(target_uri);
        out.append(fragment);
        return;
    }

    const std::string_view path = target_uri.substr(0, q_pos);
    const std::string_view query = target_uri.substr(q_pos + 1);

    if (policy.mode == config::QueryKeyMode::StripAll) {
        out.append(path);
        return;
    }
    if (query.empty()) {
        out.append(path);
        if (is_raw) {
            out.push_back('?');
            out.append(fragment);
        }
        return;
    }

    char dec_stack[128];
    std::string dec_heap;
    auto param_in_list = [&](std::string_view raw_k) -> bool {
        if (policy.params.empty()) {
            return false;
        }
        const std::string_view k = decode_query_key_pct(raw_k, dec_stack, sizeof(dec_stack), dec_heap);
        if (policy.params_sorted) {
            return std::binary_search(policy.params.begin(), policy.params.end(), k, std::less<>{});
        }
        for (const auto& entry : policy.params) {
            if (entry == k) {
                return true;
            }
        }
        return false;
    };

    SmallSegBuf kept;
    size_t pos = 0;
    while (pos < query.size()) {
        const size_t amp = query.find('&', pos);
        const std::string_view seg =
            (amp == std::string_view::npos) ? query.substr(pos) : query.substr(pos, amp - pos);
        if (!seg.empty()) {
            const size_t eq = seg.find('=');
            const std::string_view k = (eq == std::string_view::npos) ? seg : seg.substr(0, eq);
            bool keep = true;
            if (policy.mode == config::QueryKeyMode::StripList) {
                keep = !param_in_list(k);
            } else if (policy.mode == config::QueryKeyMode::AllowList) {
                keep = param_in_list(k);
            }
            if (keep) {
                kept.push_back(QuerySeg{.key = k, .full = seg});
            }
        }
        if (amp == std::string_view::npos) break;
        pos = amp + 1;
    }

    if (kept.empty()) {
        out.append(path);
        if (is_raw) {
            out.push_back('?');
            out.append(fragment);
        }
        return;
    }

    if (policy.sort_params && kept.size() > 1) {
        // Strict weak ordering on key ONLY so duplicate parameter values preserve relative order!
        std::stable_sort(kept.begin(), kept.end(), [](const QuerySeg& a, const QuerySeg& b) noexcept {
            return a.key < b.key;
        });
    }

    size_t add_len = path.size() + 1 + (kept.size() - 1) + fragment.size();
    for (size_t i = 0; i < kept.size(); ++i) {
        add_len += kept[i].full.size();
    }
    if (out.capacity() < out.size() + add_len) {
        out.reserve(out.size() + add_len);
    }
    out.append(path);
    out.push_back('?');
    for (size_t i = 0; i < kept.size(); ++i) {
        if (i > 0) out.push_back('&');
        out.append(kept[i].full);
    }
    out.append(fragment);
}

} // namespace

void normalize_target_uri_query_into(std::string& out,
                                     std::string_view target_uri,
                                     const QueryKeyPolicy& policy) {
    out.clear();
    append_normalized_target_uri_query(out, target_uri, policy);
}

std::string normalize_target_uri_query(std::string_view target_uri, const QueryKeyPolicy& policy) {
    std::string out;
    append_normalized_target_uri_query(out, target_uri, policy);
    return out;
}

bool primary_key_matches_prefix(std::string_view primary_key_raw,
                                std::string_view norm_scheme,
                                std::string_view norm_host,
                                std::string_view uri_prefix) noexcept {
    if (norm_scheme.empty() || norm_host.empty() || uri_prefix.empty()) {
        return false;
    }
    const size_t p1 = primary_key_raw.find('\0');
    if (p1 == std::string_view::npos) return false;
    const size_t p2 = primary_key_raw.find('\0', p1 + 1);
    if (p2 == std::string_view::npos) return false;
    if (primary_key_raw.substr(p1 + 1, p2 - (p1 + 1)) != norm_scheme) {
        return false;
    }
    const size_t p3 = primary_key_raw.find('\0', p2 + 1);
    if (p3 == std::string_view::npos) return false;
    if (primary_key_raw.substr(p2 + 1, p3 - (p2 + 1)) != norm_host) {
        return false;
    }
    return primary_key_raw.substr(p3 + 1).starts_with(uri_prefix);
}

void build_primary_key_into(PrimaryKey& dst,
                            http::Method method,
                            std::string_view scheme,
                            std::string_view normalized_authority,
                            std::string_view target_uri) {
    const std::string_view m_sv = http::to_string(method);
    const size_t total =
        m_sv.size() + scheme.size() + normalized_authority.size() + target_uri.size() + 3;
    // PERF3-H3: Single-pass resize_and_overwrite eliminates 7 std::string mutations.
    dst.raw.resize_and_overwrite(total, [&](char* p, size_t) noexcept -> size_t {
        if (!m_sv.empty()) {
            std::memcpy(p, m_sv.data(), m_sv.size());
            p += m_sv.size();
        }
        *p++ = '\0';
        if (!scheme.empty()) {
            std::memcpy(p, scheme.data(), scheme.size());
            p += scheme.size();
        }
        *p++ = '\0';
        if (!normalized_authority.empty()) {
            std::memcpy(p, normalized_authority.data(), normalized_authority.size());
            p += normalized_authority.size();
        }
        *p++ = '\0';
        if (!target_uri.empty()) {
            std::memcpy(p, target_uri.data(), target_uri.size());
        }
        return total;
    });
    dst.hash = hash64(dst.raw);
}

void build_primary_key_into(PrimaryKey& dst,
                            http::Method method,
                            std::string_view scheme,
                            std::string_view normalized_authority,
                            std::string_view target_uri,
                            const QueryKeyPolicy& query_policy) {
    if (query_policy.is_identity() ||
        (target_uri.find('?') == std::string_view::npos &&
         target_uri.find('#') == std::string_view::npos)) {
        build_primary_key_into(dst, method, scheme, normalized_authority, target_uri);
        return;
    }
    const std::string_view m_sv = http::to_string(method);
    const size_t prefix_len =
        m_sv.size() + scheme.size() + normalized_authority.size() + 3;
    dst.raw.clear();
    if (dst.raw.capacity() < prefix_len + target_uri.size()) {
        dst.raw.reserve(prefix_len + target_uri.size());
    }
    dst.raw.append(m_sv);
    dst.raw.push_back('\0');
    dst.raw.append(scheme);
    dst.raw.push_back('\0');
    dst.raw.append(normalized_authority);
    dst.raw.push_back('\0');
    append_normalized_target_uri_query(dst.raw, target_uri, query_policy);
    dst.hash = hash64(dst.raw);
}

PrimaryKey build_primary_key(http::Method method,
                             std::string_view scheme,
                             std::string_view normalized_authority,
                             std::string_view target_uri) {
    PrimaryKey key;
    build_primary_key_into(key, method, scheme, normalized_authority, target_uri);
    return key;
}

PrimaryKey build_primary_key(http::Method method,
                             std::string_view scheme,
                             std::string_view normalized_authority,
                             std::string_view target_uri,
                             const QueryKeyPolicy& query_policy) {
    PrimaryKey key;
    build_primary_key_into(key, method, scheme, normalized_authority, target_uri, query_policy);
    return key;
}

VoidResult normalize_request_target_into(NormalizedTarget& dst,
                                         const http::ParsedHead& req,
                                         std::string_view req_base,
                                         std::string_view peer_ip,
                                         const config::ServerConfig& server_cfg,
                                         const TargetNormHints& hints) {
    const bool trusted = hints.peer_is_trusted.has_value()
                             ? *hints.peer_is_trusted
                             : peer_matches_trusted(peer_ip, server_cfg.trusted_proxies);

    dst.scheme.assign(server_cfg.default_scheme);
    if (trusted) {
        // PERF-V1612: Zero-allocation scan for X-Forwarded-Proto using string_view literals.
        std::string_view chosen;
        for (const auto& h : req.headers) {
            const std::string_view hn = h.name.view(req_base);
            if (hn.size() != 17 || !ascii_iequals(hn, "X-Forwarded-Proto")) {
                continue;
            }
            const std::string_view raw_v = h.value.view(req_base);
            size_t pos = 0;
            while (pos < raw_v.size()) {
                const size_t comma = raw_v.find(',', pos);
                const std::string_view tok = trim_ows(
                    comma == std::string_view::npos ? raw_v.substr(pos)
                                                    : raw_v.substr(pos, comma - pos));
                if (!tok.empty()) {
                    std::string_view canon;
                    if (ascii_iequals(tok, "http")) {
                        canon = "http";
                    } else if (ascii_iequals(tok, "https")) {
                        canon = "https";
                    } else {
                        return std::unexpected(
                            Error::make(ErrorCode::ProtocolError, "invalid X-Forwarded-Proto"));
                    }
                    if (!chosen.empty() && chosen != canon) {
                        return std::unexpected(Error::make(
                            ErrorCode::ProtocolError, "conflicting X-Forwarded-Proto values"));
                    }
                    chosen = canon;
                }
                if (comma == std::string_view::npos) break;
                pos = comma + 1;
            }
        }
        if (!chosen.empty()) {
            dst.scheme.assign(chosen);
        }
    }

    // Security (SEC-07): never allow untrusted absolute-form URI to override transport scheme.
    if (req.target_form == http::TargetForm::Absolute) {
        const std::string_view abs_scheme = req.absolute_scheme.view(req_base);
        if (!ascii_iequals(abs_scheme, dst.scheme)) {
            return std::unexpected(Error::make(
                ErrorCode::ProtocolError, "absolute-form URI scheme mismatches transport scheme"));
        }
    }

    // Fast path: reuse Host already validated & normalized by HttpParser::finalize_headers().
    if (!req.normalized_host.empty() && req.normalized_host_scheme == dst.scheme) {
        dst.normalized_authority.assign(req.normalized_host);
    } else {
        const std::string_view raw_host =
            !req.host.empty() ? req.host.view(req_base) : req.absolute_authority.view(req_base);
        if (!http::HttpParser::validate_and_normalize_host(raw_host, dst.scheme,
                                                           dst.normalized_authority)) {
            return std::unexpected(Error::make(ErrorCode::ProtocolError, "invalid Host authority"));
        }
    }

    // Security (SEC-16 + CONF-MED-09): exact normalized authority match or explicit *.domain
    // subdomain wildcard match (matching RouteTable::match() semantics).
    // PERF2-12: use pre-normalized RuntimeSnapshot allowlist when provided (0 per-req work).
    if (!server_cfg.allowed_hosts.empty()) {
        auto wildcard_matches = [](std::string_view pattern,
                                   std::string_view normalized_auth) noexcept -> bool {
            if (!pattern.starts_with("*.") || pattern.size() <= 2) return false;
            if (normalized_auth.empty() || normalized_auth.front() == '[') return false;
            const size_t colon = normalized_auth.find(':');
            const std::string_view host_only =
                (colon != std::string_view::npos) ? normalized_auth.substr(0, colon) : normalized_auth;
            std::string_view suffix = pattern.substr(1); // ".domain"
            if (suffix.size() > 2 && suffix.back() == '.') {
                suffix.remove_suffix(1);
            }
            return host_only.size() > suffix.size() && host_only.ends_with(suffix);
        };

        bool allowed = false;
        const std::vector<std::string>* prenorm =
            (dst.scheme == "https") ? hints.prenormalized_allowed_https
                                    : hints.prenormalized_allowed_http;
        if (prenorm != nullptr) {
            for (const auto& ah : *prenorm) {
                if (ah == dst.normalized_authority ||
                    wildcard_matches(ah, dst.normalized_authority)) {
                    allowed = true;
                    break;
                }
            }
        } else {
            std::string norm_ah;
            for (const auto& ah : server_cfg.allowed_hosts) {
                if (ah.starts_with("*.") && ah.size() > 2) {
                    std::string lowered = ascii_to_lower(ah);
                    if (wildcard_matches(lowered, dst.normalized_authority)) {
                        allowed = true;
                        break;
                    }
                    continue;
                }
                if (ah == dst.normalized_authority) {
                    allowed = true;
                    break;
                }
                if (http::HttpParser::validate_and_normalize_host(ah, dst.scheme, norm_ah) &&
                    norm_ah == dst.normalized_authority) {
                    allowed = true;
                    break;
                }
            }
        }
        if (!allowed) {
            return std::unexpected(
                Error::make(ErrorCode::LimitExceeded, "Host not in allowed_hosts"));
        }
    }

    dst.target_uri.clear();
    if (req.target_form == http::TargetForm::Asterisk) {
        dst.target_uri.assign("*");
    } else if (req.target_form == http::TargetForm::Origin) {
        const std::string_view raw_t = req.raw_target.view(req_base);
        // PERF2-11: Fast path when single-pass parser verified no '%', '//', or dot-collapse.
        if (req.flags_populated && !req.target_has_pct && !req.target_has_double_slash &&
            (!hints.collapse_dot_segments || !req.target_has_dot)) {
            dst.target_uri.assign(raw_t);
        } else {
            const std::string_view raw_path = req.path.view(req_base);
            if (hints.collapse_dot_segments &&
                (!req.flags_populated || req.target_has_dot || req.target_has_pct)) {
                canonicalize_and_collapse_into(dst.target_uri, raw_path);
            } else {
                canonicalize_path_into(dst.target_uri, raw_path);
            }
            if (!req.query.empty() || raw_t.size() > raw_path.size()) {
                dst.target_uri.append(raw_t.substr(raw_path.size()));
            }
        }
    } else {
        const std::string_view path = req.path.empty() ? "/" : req.path.view(req_base);
        if (hints.collapse_dot_segments) {
            canonicalize_and_collapse_into(dst.target_uri, path);
        } else {
            canonicalize_path_into(dst.target_uri, path);
        }
        if (!req.query.empty() ||
            req.raw_target.view(req_base).find('?') != std::string_view::npos) {
            dst.target_uri.push_back('?');
            dst.target_uri.append(req.query.view(req_base));
        }
    }

    dst.peer_is_trusted = trusted;
    return {};
}

Result<NormalizedTarget> normalize_request_target(const http::ParsedHead& req,
                                                  std::string_view req_base,
                                                  std::string_view peer_ip,
                                                  const config::ServerConfig& server_cfg) {
    NormalizedTarget out;
    if (auto r = normalize_request_target_into(out, req, req_base, peer_ip, server_cfg); !r) {
        return std::unexpected(r.error());
    }
    return out;
}

std::optional<std::string> resolve_same_origin_target(std::string_view req_scheme,
                                                      std::string_view req_authority,
                                                      std::string_view req_target_uri,
                                                      std::string_view header_uri) {
    header_uri = trim_ows(header_uri);
    if (header_uri.empty()) {
        return std::nullopt;
    }

    if (const size_t hash_pos = header_uri.find('#'); hash_pos != std::string_view::npos) {
        header_uri = header_uri.substr(0, hash_pos);
    }
    if (header_uri.empty()) {
        return std::string(req_target_uri);
    }

    // 1. Absolute URI: scheme ':' MUST precede '/', '?', '#' per RFC 3986 §3.1 (SEC-19).
    const size_t first_delim = header_uri.find_first_of(":/?#");
    if (first_delim != std::string_view::npos && first_delim > 0 && header_uri[first_delim] == ':') {
        bool valid_scheme = true;
        for (size_t i = 0; i < first_delim; ++i) {
            if (!is_rfc3986_scheme_char(header_uri[i], i == 0)) {
                valid_scheme = false;
                break;
            }
        }
        if (valid_scheme) {
            if (first_delim + 3 > header_uri.size() ||
                header_uri.substr(first_delim, 3) != "://") {
                return std::nullopt;
            }
            const std::string_view sc = header_uri.substr(0, first_delim);
            if (!ascii_iequals(sc, req_scheme)) {
                return std::nullopt;
            }
            const size_t auth_start = first_delim + 3;
            const size_t path_pos = header_uri.find('/', auth_start);
            const size_t query_pos = header_uri.find('?', auth_start);
            size_t auth_end = header_uri.size();
            if (path_pos != std::string_view::npos) auth_end = std::min(auth_end, path_pos);
            if (query_pos != std::string_view::npos) auth_end = std::min(auth_end, query_pos);

            std::string norm_auth;
            if (!http::HttpParser::validate_and_normalize_host(
                    header_uri.substr(auth_start, auth_end - auth_start), req_scheme, norm_auth)) {
                return std::nullopt;
            }
            if (norm_auth != req_authority) {
                return std::nullopt;
            }

            std::string_view raw_path = "/";
            std::string_view raw_query;
            bool has_query = false;
            if (path_pos != std::string_view::npos &&
                (query_pos == std::string_view::npos || path_pos < query_pos)) {
                const size_t path_end =
                    (query_pos == std::string_view::npos) ? header_uri.size() : query_pos;
                raw_path = header_uri.substr(path_pos, path_end - path_pos);
            }
            if (query_pos != std::string_view::npos) {
                has_query = true;
                raw_query = header_uri.substr(query_pos + 1);
            }

            std::string resolved;
            canonicalize_and_collapse_into(resolved, raw_path);
            if (has_query) {
                resolved.push_back('?');
                resolved.append(raw_query);
            }
            return resolved;
        }
    }

    // 2. Network-path reference: "//authority/path"
    if (header_uri.starts_with("//")) {
        const size_t auth_start = 2;
        const size_t path_pos = header_uri.find('/', auth_start);
        const size_t query_pos = header_uri.find('?', auth_start);
        size_t auth_end = header_uri.size();
        if (path_pos != std::string_view::npos) auth_end = std::min(auth_end, path_pos);
        if (query_pos != std::string_view::npos) auth_end = std::min(auth_end, query_pos);

        std::string norm_auth;
        if (!http::HttpParser::validate_and_normalize_host(
                header_uri.substr(auth_start, auth_end - auth_start), req_scheme, norm_auth)) {
            return std::nullopt;
        }
        if (norm_auth != req_authority) {
            return std::nullopt;
        }
        std::string_view rest = (auth_end < header_uri.size()) ? header_uri.substr(auth_end) : "/";
        if (rest.front() == '?') {
            return std::string("/") + std::string(rest);
        }
        const size_t q = rest.find('?');
        std::string out;
        canonicalize_and_collapse_into(
            out, q == std::string_view::npos ? rest : rest.substr(0, q));
        if (q != std::string_view::npos) {
            out.append(rest.substr(q));
        }
        return out;
    }

    // 3. Origin-relative path: "/path[?query]"
    if (header_uri.front() == '/') {
        const size_t q = header_uri.find('?');
        std::string out;
        canonicalize_and_collapse_into(
            out, q == std::string_view::npos ? header_uri : header_uri.substr(0, q));
        if (q != std::string_view::npos) {
            out.append(header_uri.substr(q));
        }
        return out;
    }

    // 4. Query-only relative reference: "?query"
    const size_t base_q = req_target_uri.find('?');
    const std::string_view base_path =
        (base_q == std::string_view::npos) ? req_target_uri : req_target_uri.substr(0, base_q);

    if (header_uri.front() == '?') {
        std::string out(base_path);
        out.append(header_uri);
        return out;
    }

    // 5. Path-relative reference: "sibling/file"
    const size_t last_slash = base_path.rfind('/');
    std::string merged =
        (last_slash == std::string_view::npos)
            ? std::string("/")
            : std::string(base_path.substr(0, last_slash + 1));

    const size_t q = header_uri.find('?');
    merged.append(q == std::string_view::npos ? header_uri : header_uri.substr(0, q));
    std::string out;
    canonicalize_and_collapse_into(out, merged);
    if (q != std::string_view::npos) {
        out.append(header_uri.substr(q));
    }
    return out;
}

} // namespace httpccache::cache
