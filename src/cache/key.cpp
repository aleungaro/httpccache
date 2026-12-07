#include "cache/key.hpp"

#include "http/parser.hpp"
#include "util/hash.hpp"
#include "util/string_util.hpp"

#include <algorithm>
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

std::string remove_dot_segments(std::string_view input) {
    std::vector<std::string_view> stack;
    const bool leading_slash = !input.empty() && input.front() == '/';
    const bool trailing_slash = input.size() > 1 && input.back() == '/';

    size_t pos = 0;
    while (pos < input.size()) {
        if (input[pos] == '/') {
            ++pos;
            continue;
        }
        const size_t next = input.find('/', pos);
        const std::string_view seg =
            (next == std::string_view::npos) ? input.substr(pos) : input.substr(pos, next - pos);
        if (seg == ".") {
            // drop
        } else if (seg == "..") {
            if (!stack.empty()) {
                stack.pop_back();
            }
        } else {
            stack.push_back(seg);
        }
        if (next == std::string_view::npos) break;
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

} // namespace

PrimaryKey build_primary_key(http::Method method,
                             std::string_view scheme,
                             std::string_view normalized_authority,
                             std::string_view target_uri) {
    const std::string_view m_sv = http::to_string(method);
    std::string raw;
    raw.reserve(m_sv.size() + scheme.size() + normalized_authority.size() + target_uri.size() + 3);
    raw.append(m_sv);
    raw.push_back('\0');
    raw.append(scheme);
    raw.push_back('\0');
    raw.append(normalized_authority);
    raw.push_back('\0');
    raw.append(target_uri);

    const uint64_t h = hash64(raw);
    return PrimaryKey{.raw = std::move(raw), .hash = h};
}

Result<NormalizedTarget> normalize_request_target(const http::ParsedHead& req,
                                                  std::string_view req_base,
                                                  std::string_view peer_ip,
                                                  const config::ServerConfig& server_cfg) {
    const bool trusted = peer_matches_trusted(peer_ip, server_cfg.trusted_proxies);

    std::string scheme = server_cfg.default_scheme;
    if (trusted) {
        const auto xfp_vals = req.all_headers(req_base, "X-Forwarded-Proto");
        if (!xfp_vals.empty()) {
            std::string chosen;
            for (std::string_view raw_v : xfp_vals) {
                size_t pos = 0;
                while (pos < raw_v.size()) {
                    const size_t comma = raw_v.find(',', pos);
                    const std::string_view tok = trim_ows(
                        comma == std::string_view::npos ? raw_v.substr(pos)
                                                        : raw_v.substr(pos, comma - pos));
                    if (!tok.empty()) {
                        if (!ascii_iequals(tok, "http") && !ascii_iequals(tok, "https")) {
                            return std::unexpected(
                                Error::make(ErrorCode::ProtocolError, "invalid X-Forwarded-Proto"));
                        }
                        std::string lower = ascii_to_lower(tok);
                        if (!chosen.empty() && chosen != lower) {
                            return std::unexpected(Error::make(
                                ErrorCode::ProtocolError, "conflicting X-Forwarded-Proto values"));
                        }
                        chosen = std::move(lower);
                    }
                    if (comma == std::string_view::npos) break;
                    pos = comma + 1;
                }
            }
            if (!chosen.empty()) {
                scheme = std::move(chosen);
            }
        }
    }

    if (req.target_form == http::TargetForm::Absolute) {
        const std::string_view abs_scheme = req.absolute_scheme.view(req_base);
        scheme = ascii_to_lower(abs_scheme);
    }

    std::string norm_authority;
    const std::string_view raw_host =
        !req.host.empty() ? req.host.view(req_base) : req.absolute_authority.view(req_base);
    if (!http::HttpParser::validate_and_normalize_host(raw_host, scheme, norm_authority)) {
        return std::unexpected(Error::make(ErrorCode::ProtocolError, "invalid Host authority"));
    }

    if (!server_cfg.allowed_hosts.empty()) {
        // Compare hostname (with or without explicit port) against allowlist
        const size_t colon =
            norm_authority.front() == '[' ? norm_authority.find("]:") : norm_authority.find(':');
        const std::string_view host_only =
            (colon == std::string::npos)
                ? std::string_view(norm_authority)
                : std::string_view(norm_authority).substr(
                      0, norm_authority.front() == '[' ? colon + 1 : colon);
        bool allowed = false;
        for (const auto& ah : server_cfg.allowed_hosts) {
            if (ah == norm_authority || ah == host_only) {
                allowed = true;
                break;
            }
        }
        if (!allowed) {
            return std::unexpected(
                Error::make(ErrorCode::LimitExceeded, "Host not in allowed_hosts"));
        }
    }

    std::string target_uri;
    if (req.target_form == http::TargetForm::Asterisk) {
        target_uri = "*";
    } else if (req.target_form == http::TargetForm::Origin) {
        target_uri = std::string(req.raw_target.view(req_base));
    } else {
        // Convert absolute-form into canonical origin-form
        const std::string_view path = req.path.empty() ? "/" : req.path.view(req_base);
        target_uri = std::string(path);
        if (!req.query.empty() ||
            req.raw_target.view(req_base).find('?') != std::string_view::npos) {
            target_uri.push_back('?');
            target_uri.append(req.query.view(req_base));
        }
    }

    return NormalizedTarget{
        .scheme = std::move(scheme),
        .normalized_authority = std::move(norm_authority),
        .target_uri = std::move(target_uri),
        .peer_is_trusted = trusted,
    };
}

std::optional<std::string> resolve_same_origin_target(std::string_view req_scheme,
                                                      std::string_view req_authority,
                                                      std::string_view req_target_uri,
                                                      std::string_view header_uri) {
    header_uri = trim_ows(header_uri);
    if (header_uri.empty()) {
        return std::nullopt;
    }

    // Strip fragment '#...'
    if (const size_t hash_pos = header_uri.find('#'); hash_pos != std::string_view::npos) {
        header_uri = header_uri.substr(0, hash_pos);
    }
    if (header_uri.empty()) {
        return std::string(req_target_uri);
    }

    // 1. Absolute URI: "http://..." or "https://..."
    if (const size_t scheme_sep = header_uri.find("://"); scheme_sep != std::string_view::npos) {
        const std::string_view sc = header_uri.substr(0, scheme_sep);
        if (!ascii_iequals(sc, req_scheme)) {
            return std::nullopt; // Cross-scheme
        }
        const size_t auth_start = scheme_sep + 3;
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
            return std::nullopt; // Cross-origin
        }

        std::string_view raw_path = "/";
        std::string_view raw_query;
        bool has_query = false;
        if (path_pos != std::string_view::npos &&
            (query_pos == std::string_view::npos || path_pos < query_pos)) {
            const size_t path_end = (query_pos == std::string_view::npos) ? header_uri.size() : query_pos;
            raw_path = header_uri.substr(path_pos, path_end - path_pos);
        }
        if (query_pos != std::string_view::npos) {
            has_query = true;
            raw_query = header_uri.substr(query_pos + 1);
        }

        std::string resolved = remove_dot_segments(raw_path);
        if (has_query) {
            resolved.push_back('?');
            resolved.append(raw_query);
        }
        return resolved;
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
        std::string out = remove_dot_segments(q == std::string_view::npos ? rest : rest.substr(0, q));
        if (q != std::string_view::npos) {
            out.append(rest.substr(q));
        }
        return out;
    }

    // 3. Origin-relative path: "/path[?query]"
    if (header_uri.front() == '/') {
        const size_t q = header_uri.find('?');
        std::string out =
            remove_dot_segments(q == std::string_view::npos ? header_uri : header_uri.substr(0, q));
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
    std::string out = remove_dot_segments(merged);
    if (q != std::string_view::npos) {
        out.append(header_uri.substr(q));
    }
    return out;
}

} // namespace httpccache::cache
