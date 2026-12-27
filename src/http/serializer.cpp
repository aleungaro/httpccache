#include "http/serializer.hpp"

#include "util/string_util.hpp"

#include <algorithm>
#include <charconv>
#include <format>

namespace httpccache::http {

namespace {

template <typename Int>
void append_int(std::string& out, Int v) {
    char buf[32];
    auto [ptr, ec] = std::to_chars(buf, buf + sizeof(buf), v);
    if (ec == std::errc{}) {
        out.append(buf, ptr);
    }
}

bool is_in_list_lower(const std::vector<std::string>& list, std::string_view name) noexcept {
    for (const auto& item : list) {
        if (ascii_iequals(item, name)) {
            return true;
        }
    }
    return false;
}

bool is_client_conditional(std::string_view name) noexcept {
    return ascii_iequals(name, "If-None-Match") || ascii_iequals(name, "If-Modified-Since") ||
           ascii_iequals(name, "If-Match") || ascii_iequals(name, "If-Unmodified-Since") ||
           ascii_iequals(name, "If-Range");
}

bool is_proxy_internal_response_header(std::string_view name) noexcept {
    switch (name.size()) {
        case 13: return ascii_iequals(name, "Surrogate-Key");
        case 17: return ascii_iequals(name, "CDN-Cache-Control") ||
                        ascii_iequals(name, "Surrogate-Control");
        default: return false;
    }
}

} // namespace

bool is_fixed_hop_by_hop(std::string_view name) noexcept {
    // PERF3-M4 + GAP-MED-01: Length-switched dispatch (includes HTTP2-Settings per RFC 9113).
    switch (name.size()) {
        case 2:  return ascii_iequals(name, "TE");
        case 7:  return ascii_iequals(name, "Trailer") || ascii_iequals(name, "Upgrade");
        case 10: return ascii_iequals(name, "Connection") || ascii_iequals(name, "Keep-Alive");
        case 14: return ascii_iequals(name, "HTTP2-Settings");
        case 16: return ascii_iequals(name, "Proxy-Connection");
        case 17: return ascii_iequals(name, "Transfer-Encoding");
        case 18: return ascii_iequals(name, "Proxy-Authenticate");
        case 19: return ascii_iequals(name, "Proxy-Authorization");
        default: return false;
    }
}

bool is_untrusted_client_ip_header(std::string_view name) noexcept {
    // GAP-MED-01: CDN / reverse-proxy client-IP headers stripped when !peer_is_trusted.
    switch (name.size()) {
        case 9:  return ascii_iequals(name, "Client-IP");
        case 11: return ascii_iequals(name, "X-Client-IP");
        case 14: return ascii_iequals(name, "True-Client-IP") || ascii_iequals(name, "X-Forwarded-By");
        case 16: return ascii_iequals(name, "CF-Connecting-IP") || ascii_iequals(name, "Fastly-Client-IP");
        case 19: return ascii_iequals(name, "X-Cluster-Client-IP");
        default: return false;
    }
}

bool is_untrusted_proxy_header(std::string_view name) noexcept {
    // SEC2-MED-01 + PERF3-M4: Length-switched dispatch for all unkeyed forwarding / rewrite headers.
    switch (name.size()) {
        case 6:  return ascii_iequals(name, "X-Host");
        case 9:  return ascii_iequals(name, "Forwarded");
        case 12: return ascii_iequals(name, "X-Url-Scheme");
        case 13: return ascii_iequals(name, "X-Rewrite-URL") || ascii_iequals(name, "X-HTTP-Method");
        case 14: return ascii_iequals(name, "X-Original-URL") || ascii_iequals(name, "X-Original-Uri");
        case 15: return ascii_iequals(name, "X-Forwarded-Ssl") ||
                        ascii_iequals(name, "Front-End-Https") ||
                        ascii_iequals(name, "X-Original-Host") ||
                        ascii_iequals(name, "X-Forwarded-Uri");
        case 16: return ascii_iequals(name, "X-Forwarded-Host");
        case 17: return ascii_iequals(name, "X-Method-Override");
        case 18: return ascii_iequals(name, "X-Forwarded-Server") ||
                        ascii_iequals(name, "X-Forwarded-Scheme") ||
                        ascii_iequals(name, "X-Forwarded-Prefix");
        case 20: return ascii_iequals(name, "X-HTTP-Host-Override");
        case 22: return ascii_iequals(name, "X-HTTP-Method-Override");
        default: return false;
    }
}

bool is_proxy_rewritten_header(std::string_view name, bool peer_is_trusted) noexcept {
    // SEC3-MED-03: Always reject fixed hop-by-hop headers, X-Forwarded-For, and CDN client-IP
    // headers unconditionally so mixed trusted+untrusted deployments cannot spoof Vary on them.
    if (is_fixed_hop_by_hop(name) || is_untrusted_proxy_header(name) ||
        is_untrusted_client_ip_header(name) || ascii_iequals(name, "X-Forwarded-For") ||
        ascii_iequals(name, "X-Real-IP") || ascii_iequals(name, "X-Forwarded-Port") ||
        ascii_iequals(name, "Via")) {
        return true;
    }
    if (!peer_is_trusted && ascii_iequals(name, "X-Forwarded-Proto")) {
        return true;
    }
    return false;
}

bool is_protected_end_to_end_header(std::string_view name) noexcept {
    // Prevent Connection-nominated stripping from erasing security, representation, forwarding,
    // targeted cache-control, or Vary headers (GAP-LOW-03, MED-07, PERF-03).
    switch (name.size()) {
        case 3:
            return ascii_iequals(name, "Via");
        case 4:
            return ascii_iequals(name, "Host") || ascii_iequals(name, "Date") ||
                   ascii_iequals(name, "Vary") || ascii_iequals(name, "ETag");
        case 5:
            return ascii_iequals(name, "Range");
        case 6:
            return ascii_iequals(name, "Cookie") || ascii_iequals(name, "Pragma") ||
                   ascii_iequals(name, "Accept") || ascii_iequals(name, "Origin");
        case 7:
            return ascii_iequals(name, "Expires");
        case 8:
            return ascii_iequals(name, "Location") || ascii_iequals(name, "If-Range") ||
                   ascii_iequals(name, "If-Match");
        case 10:
            return ascii_iequals(name, "Set-Cookie");
        case 12:
            return ascii_iequals(name, "Content-Type");
        case 13:
            return ascii_iequals(name, "Authorization") || ascii_iequals(name, "Cache-Control") ||
                   ascii_iequals(name, "Last-Modified") || ascii_iequals(name, "If-None-Match") ||
                   ascii_iequals(name, "Surrogate-Key") || ascii_iequals(name, "Content-Range");
        case 14:
            return ascii_iequals(name, "Content-Length");
        case 15:
            return ascii_iequals(name, "X-Frame-Options") ||
                   ascii_iequals(name, "Referrer-Policy") ||
                   ascii_iequals(name, "X-Forwarded-For") ||
                   ascii_iequals(name, "Accept-Encoding") ||
                   ascii_iequals(name, "Accept-Language") ||
                   ascii_iequals(name, "Clear-Site-Data");
        case 16:
            return ascii_iequals(name, "Content-Encoding") ||
                   ascii_iequals(name, "Content-Location") ||
                   ascii_iequals(name, "WWW-Authenticate");
        case 17:
            return ascii_iequals(name, "X-Forwarded-Proto") ||
                   ascii_iequals(name, "If-Modified-Since") ||
                   ascii_iequals(name, "CDN-Cache-Control") ||
                   ascii_iequals(name, "Surrogate-Control");
        case 18:
            return ascii_iequals(name, "Permissions-Policy");
        case 19:
            return ascii_iequals(name, "Content-Disposition") ||
                   ascii_iequals(name, "If-Unmodified-Since");
        case 22:
            return ascii_iequals(name, "X-Content-Type-Options") ||
                   ascii_iequals(name, "Access-Control-Max-Age");
        case 23:
            return ascii_iequals(name, "Content-Security-Policy");
        case 25:
            return ascii_iequals(name, "Strict-Transport-Security");
        case 26:
            return ascii_iequals(name, "Cross-Origin-Opener-Policy");
        case 27:
            return ascii_iequals(name, "Access-Control-Allow-Origin");
        case 28:
            return ascii_iequals(name, "Cross-Origin-Embedder-Policy") ||
                   ascii_iequals(name, "Cross-Origin-Resource-Policy") ||
                   ascii_iequals(name, "Access-Control-Allow-Methods") ||
                   ascii_iequals(name, "Access-Control-Allow-Headers");
        case 29:
            return ascii_iequals(name, "Access-Control-Expose-Headers");
        case 32:
            return ascii_iequals(name, "Access-Control-Allow-Credentials");
        case 35:
            return ascii_iequals(name, "Content-Security-Policy-Report-Only");
        default:
            return false;
    }
}

std::vector<std::string> collect_connection_nominated(const ParsedHead& head,
                                                      std::string_view base) {
    std::vector<std::string> nominated;
    if (!head.has_flag(kHdrConnection) ||
        (head.flags_populated && !head.has_connection_nominated)) {
        return nominated;
    }
    for (const auto& h : head.headers) {
        if (!ascii_iequals(h.name.view(base), "Connection")) {
            continue;
        }
        const std::string_view val = h.value.view(base);
        size_t pos = 0;
        while (pos < val.size()) {
            const size_t comma = val.find(',', pos);
            const std::string_view tok = trim_ows(
                comma == std::string_view::npos ? val.substr(pos) : val.substr(pos, comma - pos));
            if (!tok.empty() && !ascii_iequals(tok, "close") &&
                !ascii_iequals(tok, "keep-alive") && !is_protected_end_to_end_header(tok)) {
                nominated.push_back(ascii_to_lower(tok));
            }
            if (comma == std::string_view::npos) break;
            pos = comma + 1;
        }
    }
    return nominated;
}

bool check_via_loop(const ParsedHead& head,
                    std::string_view base,
                    std::string_view own_pseudonym,
                    uint32_t max_hops) noexcept {
    if (!head.has_flag(kHdrVia)) {
        return false;
    }
    uint32_t hops = 0;
    for (const auto& h : head.headers) {
        if (!ascii_iequals(h.name.view(base), "Via")) {
            continue;
        }
        const std::string_view val = h.value.view(base);
        size_t pos = 0;
        while (pos < val.size()) {
            // GAP-LOW-01: Split on ',' only outside RFC 9110 §5.6.5 parenthesized comments.
            size_t comma = std::string_view::npos;
            int comment_depth = 0;
            for (size_t i = pos; i < val.size(); ++i) {
                const char c = val[i];
                if (comment_depth > 0) {
                    if (c == '\\' && i + 1 < val.size()) {
                        ++i;
                    } else if (c == '(') {
                        ++comment_depth;
                    } else if (c == ')') {
                        --comment_depth;
                    }
                } else {
                    if (c == '(') {
                        ++comment_depth;
                    } else if (c == ',') {
                        comma = i;
                        break;
                    }
                }
            }
            if (comment_depth != 0) {
                // Fail closed on unclosed RFC 9110 §5.6.5 Via comments so an attacker cannot
                // swallow appended ", 1.1 <pseudonym>" hops and defeat loop/max_via_hops detection.
                return true;
            }
            const std::string_view entry = trim_ows(
                comma == std::string_view::npos ? val.substr(pos) : val.substr(pos, comma - pos));
            if (!entry.empty()) {
                ++hops;
                if (hops > max_hops) {
                    return true;
                }
                // Via entry syntax: "<received-protocol> <received-by> [comment]"
                const size_t sp1 = entry.find_first_of(" \t");
                if (sp1 != std::string_view::npos) {
                    size_t by_start = sp1;
                    while (by_start < entry.size() && is_ows(entry[by_start])) ++by_start;
                    const size_t by_end = entry.find_first_of(" \t(", by_start);
                    const std::string_view received_by =
                        (by_end == std::string_view::npos)
                            ? entry.substr(by_start)
                            : entry.substr(by_start, by_end - by_start);
                    if (ascii_iequals(received_by, own_pseudonym)) {
                        return true;
                    }
                }
            }
            if (comma == std::string_view::npos) break;
            pos = comma + 1;
        }
    }
    return false;
}

void serialize_upstream_request_head_into(std::string& out,
                                          const ParsedHead& req,
                                          std::string_view req_base,
                                          const UpstreamRequestOptions& opts,
                                          bool forward_websocket_upgrade) {
    const bool do_ws_upgrade = forward_websocket_upgrade || opts.forward_websocket_upgrade;

    // Collect client Connection-nominated headers FIRST so stripping happens strictly
    // before we emit proxy-owned Host, Via, X-Forwarded-For, and X-Forwarded-Proto.
    const auto nominated = collect_connection_nominated(req, req_base);

    out.clear();
    if (out.capacity() < 512) out.reserve(512);
    // PERF2-08: Zero std::format temporary allocations.
    out.append(opts.method);
    out.push_back(' ');
    out.append(opts.target_uri);
    out.append(" HTTP/1.1\r\nHost: ");
    out.append(opts.normalized_host);
    out.append("\r\n");

    std::string existing_xff;
    std::string existing_via;

    for (const auto& h : req.headers) {
        const std::string_view name = h.name.view(req_base);
        const std::string_view value = h.value.view(req_base);

        const bool is_ws_hdr = ascii_istarts_with(name, "Sec-WebSocket-");
        if (is_ws_hdr && !do_ws_upgrade) {
            continue;
        }
        if (ascii_iequals(name, "Host") || ascii_iequals(name, "Content-Length") ||
            is_fixed_hop_by_hop(name) ||
            (!is_ws_hdr && !nominated.empty() && is_in_list_lower(nominated, name)) ||
            is_untrusted_proxy_header(name) ||
            (!opts.peer_is_trusted && is_untrusted_client_ip_header(name))) {
            continue;
        }
        if (opts.strip_client_conditionals && is_client_conditional(name)) {
            continue;
        }
        if (opts.strip_expect && ascii_iequals(name, "Expect")) {
            continue;
        }

        if (ascii_iequals(name, "X-Forwarded-For")) {
            if (opts.peer_is_trusted && !value.empty()) {
                if (!existing_xff.empty()) existing_xff.append(", ");
                existing_xff.append(value);
            }
            continue;
        }
        if (ascii_iequals(name, "X-Forwarded-Proto") || ascii_iequals(name, "X-Real-IP") ||
            ascii_iequals(name, "X-Forwarded-Port")) {
            continue;
        }
        if (ascii_iequals(name, "Via")) {
            if (!value.empty()) {
                if (!existing_via.empty()) existing_via.append(", ");
                existing_via.append(value);
            }
            continue;
        }

        out.append(name);
        out.append(": ");
        out.append(value);
        out.append("\r\n");
    }

    // Revalidation conditionals (when revalidating a cached entry)
    if (opts.if_none_match && !opts.if_none_match->empty()) {
        out.append("If-None-Match: ");
        out.append(*opts.if_none_match);
        out.append("\r\n");
    }
    if (opts.if_modified_since && !opts.if_modified_since->empty()) {
        out.append("If-Modified-Since: ");
        out.append(*opts.if_modified_since);
        out.append("\r\n");
    }

    // Proxy-injected forwarding headers (safe from Connection-nominated stripping)
    if (!opts.peer_ip.empty()) {
        out.append("X-Forwarded-For: ");
        if (!existing_xff.empty()) {
            out.append(existing_xff);
            out.append(", ");
        }
        out.append(opts.peer_ip);
        out.append("\r\n");
    }
    if (!opts.scheme.empty()) {
        out.append("X-Forwarded-Proto: ");
        out.append(opts.scheme);
        out.append("\r\n");
    }

    const std::string_view req_ver = (req.minor_version == 0) ? "1.0" : "1.1";
    out.append("Via: ");
    if (!existing_via.empty()) {
        out.append(existing_via);
        out.append(", ");
    }
    out.append(req_ver);
    out.push_back(' ');
    out.append(opts.via_pseudonym);
    out.append("\r\n");

    // Canonical framing (never both CL and TE)
    if (req.framing == BodyFraming::Chunked) {
        out.append("Transfer-Encoding: chunked\r\n");
    } else if (req.framing == BodyFraming::ContentLength) {
        out.append("Content-Length: ");
        char cl_buf[24];
        const auto [ptr, ec] = std::to_chars(cl_buf, cl_buf + sizeof(cl_buf), req.content_length);
        if (ec == std::errc{}) {
            out.append(cl_buf, static_cast<size_t>(ptr - cl_buf));
        }
        out.append("\r\n");
    }

    if (do_ws_upgrade) {
        out.append("Upgrade: websocket\r\nConnection: Upgrade\r\n\r\n");
    } else {
        out.append(opts.keep_alive ? "Connection: keep-alive\r\n\r\n" : "Connection: close\r\n\r\n");
    }
}

std::string serialize_upstream_request_head(const ParsedHead& req,
                                            std::string_view req_base,
                                            const UpstreamRequestOptions& opts,
                                            bool forward_websocket_upgrade) {
    std::string out;
    serialize_upstream_request_head_into(out, req, req_base, opts, forward_websocket_upgrade);
    return out;
}

std::string serialize_static_response_headers(const ParsedHead& resp,
                                              std::string_view resp_base,
                                              std::optional<uint64_t> final_body_len,
                                              bool strip_set_cookie,
                                              uint16_t status_code) {
    const auto nominated = collect_connection_nominated(resp, resp_base);

    std::string out;
    out.reserve(512);
    const bool suppress_cl =
        (status_code == 204 || (status_code >= 100 && status_code <= 199));
    if (!suppress_cl && final_body_len.has_value()) {
        out.append("Content-Length: ");
        append_int(out, *final_body_len);
        out.append("\r\n");
    }

    for (const auto& h : resp.headers) {
        const std::string_view name = h.name.view(resp_base);
        const std::string_view value = h.value.view(resp_base);

        if (is_fixed_hop_by_hop(name) || is_in_list_lower(nominated, name) ||
            is_proxy_internal_response_header(name) ||
            ascii_iequals(name, "Content-Length") || ascii_iequals(name, "Age") ||
            ascii_iequals(name, "Via") || ascii_iequals(name, "X-Request-Id")) {
            continue;
        }
        if (strip_set_cookie && ascii_iequals(name, "Set-Cookie")) {
            continue;
        }
        out += name;
        out += ": ";
        out += value;
        out += "\r\n";
    }
    out += "\r\n";
    return out;
}

std::string serialize_static_response_headers(std::span<const OwnedHeader> headers,
                                              std::optional<uint64_t> final_body_len,
                                              bool strip_set_cookie,
                                              uint16_t status_code) {
    std::string out;
    out.reserve(512);
    const bool suppress_cl =
        (status_code == 204 || (status_code >= 100 && status_code <= 199));
    if (!suppress_cl && final_body_len.has_value()) {
        out.append("Content-Length: ");
        append_int(out, *final_body_len);
        out.append("\r\n");
    }

    for (const auto& h : headers) {
        if (is_fixed_hop_by_hop(h.name) || is_proxy_internal_response_header(h.name) ||
            ascii_iequals(h.name, "Content-Length") ||
            ascii_iequals(h.name, "Age") || ascii_iequals(h.name, "Via") ||
            ascii_iequals(h.name, "X-Request-Id")) {
            continue;
        }
        if (strip_set_cookie && ascii_iequals(h.name, "Set-Cookie")) {
            continue;
        }
        out += h.name;
        out += ": ";
        out += h.value;
        out += "\r\n";
    }
    out += "\r\n";
    return out;
}

void format_dynamic_response_prefix_into(std::string& out, const DynamicPrefixOptions& opts) {
    const std::string_view reason =
        opts.reason.empty() ? default_reason_phrase(opts.status_code) : opts.reason;
    out.clear();
    if (out.capacity() < 256) {
        out.reserve(256);
    }
    out.append(opts.client_minor_version == 0 ? "HTTP/1.0 " : "HTTP/1.1 ");
    append_int(out, opts.status_code);
    out.push_back(' ');
    out.append(reason);
    out.append("\r\n");
    if (opts.age_s) {
        out.append("Age: ");
        append_int(out, *opts.age_s);
        out.append("\r\n");
    }
    if (!opts.via_value.empty()) {
        out.append("Via: ");
        out.append(opts.via_value);
        out.append("\r\n");
    }
    if (!opts.cache_status_value.empty()) {
        out.append("Cache-Status: ");
        out.append(opts.cache_status_value);
        out.append("\r\n");
    }
    out.append(opts.keep_alive ? "Connection: keep-alive\r\n" : "Connection: close\r\n");
}

std::string format_dynamic_response_prefix(const DynamicPrefixOptions& opts) {
    std::string out;
    format_dynamic_response_prefix_into(out, opts);
    return out;
}

std::string format_local_response(uint16_t status_code,
                                  std::string_view body,
                                  bool keep_alive,
                                  std::string_view cache_status,
                                  bool head_only) {
    const std::string_view reason = default_reason_phrase(status_code);
    std::string out;
    out.reserve(256 + (head_only ? 0 : body.size()));
    out.append("HTTP/1.1 ");
    append_int(out, status_code);
    out.push_back(' ');
    out.append(reason);
    out.append("\r\n");
    const bool suppress_cl =
        (status_code == 204 || (status_code >= 100 && status_code <= 199));
    if (!body.empty() && !suppress_cl) {
        out.append("Content-Type: text/plain; charset=utf-8\r\n");
    }
    if (!suppress_cl) {
        out.append("Content-Length: ");
        append_int(out, body.size());
        out.append("\r\n");
    }
    if (!cache_status.empty()) {
        out.append("Cache-Status: ");
        out.append(cache_status);
        out.append("\r\n");
    }
    out.append(keep_alive ? "Connection: keep-alive\r\n\r\n" : "Connection: close\r\n\r\n");
    if (!head_only && !suppress_cl) {
        out.append(body);
    }
    return out;
}

std::string_view default_reason_phrase(uint16_t status_code) noexcept {
    switch (status_code) {
        case 100: return "Continue";
        case 101: return "Switching Protocols";
        case 200: return "OK";
        case 201: return "Created";
        case 204: return "No Content";
        case 206: return "Partial Content";
        case 301: return "Moved Permanently";
        case 302: return "Found";
        case 304: return "Not Modified";
        case 307: return "Temporary Redirect";
        case 308: return "Permanent Redirect";
        case 400: return "Bad Request";
        case 403: return "Forbidden";
        case 404: return "Not Found";
        case 405: return "Method Not Allowed";
        case 408: return "Request Timeout";
        case 412: return "Precondition Failed";
        case 413: return "Content Too Large";
        case 414: return "URI Too Long";
        case 416: return "Range Not Satisfiable";
        case 417: return "Expectation Failed";
        case 421: return "Misdirected Request";
        case 431: return "Request Header Fields Too Large";
        case 500: return "Internal Server Error";
        case 501: return "Not Implemented";
        case 502: return "Bad Gateway";
        case 503: return "Service Unavailable";
        case 504: return "Gateway Timeout";
        case 505: return "HTTP Version Not Supported";
        case 508: return "Loop Detected";
        default:  return "Status";
    }
}

size_t format_chunk_header_into(char (&buf)[24], size_t chunk_len) noexcept {
    const auto [ptr, ec] = std::to_chars(buf, buf + 20, chunk_len, 16);
    if (ec != std::errc{}) return 0;
    ptr[0] = '\r';
    ptr[1] = '\n';
    return static_cast<size_t>((ptr + 2) - buf);
}

std::string format_chunk(std::span<const std::byte> data) {
    if (data.empty()) {
        return {};
    }
    char hdr[24];
    const size_t hlen = format_chunk_header_into(hdr, data.size());
    std::string out;
    out.reserve(hlen + data.size() + 2);
    out.append(hdr, hlen);
    out.append(reinterpret_cast<const char*>(data.data()), data.size());
    out.append("\r\n");
    return out;
}

} // namespace httpccache::http
