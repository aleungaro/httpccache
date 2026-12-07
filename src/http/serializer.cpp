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

} // namespace

bool is_fixed_hop_by_hop(std::string_view name) noexcept {
    return ascii_iequals(name, "Connection") || ascii_iequals(name, "Keep-Alive") ||
           ascii_iequals(name, "Proxy-Connection") || ascii_iequals(name, "Proxy-Authenticate") ||
           ascii_iequals(name, "Proxy-Authorization") || ascii_iequals(name, "TE") ||
           ascii_iequals(name, "Trailer") || ascii_iequals(name, "Transfer-Encoding") ||
           ascii_iequals(name, "Upgrade");
}

bool is_untrusted_proxy_header(std::string_view name) noexcept {
    return ascii_iequals(name, "X-Forwarded-Host") || ascii_iequals(name, "X-Host") ||
           ascii_iequals(name, "X-Forwarded-Server") || ascii_iequals(name, "Forwarded") ||
           ascii_iequals(name, "X-Original-URL") || ascii_iequals(name, "X-Rewrite-URL") ||
           ascii_iequals(name, "X-Forwarded-Scheme") ||
           ascii_iequals(name, "X-HTTP-Method-Override") ||
           ascii_iequals(name, "X-Method-Override") || ascii_iequals(name, "X-HTTP-Method");
}

bool is_protected_end_to_end_header(std::string_view name) noexcept {
    // Prevent Connection-nominated stripping from erasing security, forwarding, or Vary headers.
    return ascii_iequals(name, "Host") || ascii_iequals(name, "Content-Length") ||
           ascii_iequals(name, "Via") || ascii_iequals(name, "X-Forwarded-For") ||
           ascii_iequals(name, "X-Forwarded-Proto") || ascii_iequals(name, "Authorization") ||
           ascii_iequals(name, "Cookie") || ascii_iequals(name, "Set-Cookie") ||
           ascii_iequals(name, "Cache-Control") || ascii_iequals(name, "Pragma") ||
           ascii_iequals(name, "Vary") || ascii_iequals(name, "ETag") ||
           ascii_iequals(name, "Last-Modified") || ascii_iequals(name, "Expires") ||
           ascii_iequals(name, "Accept") || ascii_iequals(name, "Accept-Encoding") ||
           ascii_iequals(name, "Accept-Language") || ascii_iequals(name, "Origin") ||
           ascii_iequals(name, "Range") || ascii_iequals(name, "If-Range") ||
           ascii_iequals(name, "If-Match") || ascii_iequals(name, "If-None-Match") ||
           ascii_iequals(name, "If-Modified-Since") || ascii_iequals(name, "If-Unmodified-Since");
}

std::vector<std::string> collect_connection_nominated(const ParsedHead& head,
                                                      std::string_view base) {
    std::vector<std::string> nominated;
    if (!head.has_flag(kHdrConnection)) {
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
            const size_t comma = val.find(',', pos);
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

std::string serialize_upstream_request_head(const ParsedHead& req,
                                            std::string_view req_base,
                                            const UpstreamRequestOptions& opts) {
    // Collect client Connection-nominated headers FIRST so stripping happens strictly
    // before we emit proxy-owned Host, Via, X-Forwarded-For, and X-Forwarded-Proto.
    const auto nominated = collect_connection_nominated(req, req_base);

    std::string out;
    out.reserve(512);
    out += std::format("{} {} HTTP/1.1\r\n", opts.method, opts.target_uri);
    out += std::format("Host: {}\r\n", opts.normalized_host);

    std::string existing_xff;
    std::string existing_via;

    for (const auto& h : req.headers) {
        const std::string_view name = h.name.view(req_base);
        const std::string_view value = h.value.view(req_base);

        if (ascii_iequals(name, "Host") || ascii_iequals(name, "Content-Length") ||
            is_fixed_hop_by_hop(name) || is_in_list_lower(nominated, name) ||
            is_untrusted_proxy_header(name)) {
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
                if (!existing_xff.empty()) existing_xff += ", ";
                existing_xff += value;
            }
            continue;
        }
        if (ascii_iequals(name, "X-Forwarded-Proto") || ascii_iequals(name, "X-Real-IP") ||
            ascii_iequals(name, "X-Forwarded-Port")) {
            continue;
        }
        if (ascii_iequals(name, "Via")) {
            if (!value.empty()) {
                if (!existing_via.empty()) existing_via += ", ";
                existing_via += value;
            }
            continue;
        }

        out += name;
        out += ": ";
        out += value;
        out += "\r\n";
    }

    // Revalidation conditionals (when revalidating a cached entry)
    if (opts.if_none_match && !opts.if_none_match->empty()) {
        out += std::format("If-None-Match: {}\r\n", *opts.if_none_match);
    }
    if (opts.if_modified_since && !opts.if_modified_since->empty()) {
        out += std::format("If-Modified-Since: {}\r\n", *opts.if_modified_since);
    }

    // Proxy-injected forwarding headers (safe from Connection-nominated stripping)
    if (!opts.peer_ip.empty()) {
        if (!existing_xff.empty()) {
            out += std::format("X-Forwarded-For: {}, {}\r\n", existing_xff, opts.peer_ip);
        } else {
            out += std::format("X-Forwarded-For: {}\r\n", opts.peer_ip);
        }
    }
    if (!opts.scheme.empty()) {
        out += std::format("X-Forwarded-Proto: {}\r\n", opts.scheme);
    }

    const std::string_view req_ver = (req.minor_version == 0) ? "1.0" : "1.1";
    if (!existing_via.empty()) {
        out += std::format("Via: {}, {} {}\r\n", existing_via, req_ver, opts.via_pseudonym);
    } else {
        out += std::format("Via: {} {}\r\n", req_ver, opts.via_pseudonym);
    }

    // Canonical framing (never both CL and TE)
    if (req.framing == BodyFraming::Chunked) {
        out += "Transfer-Encoding: chunked\r\n";
    } else if (req.framing == BodyFraming::ContentLength) {
        out += std::format("Content-Length: {}\r\n", req.content_length);
    }

    out += opts.keep_alive ? "Connection: keep-alive\r\n\r\n" : "Connection: close\r\n\r\n";
    return out;
}

std::string serialize_static_response_headers(const ParsedHead& resp,
                                              std::string_view resp_base,
                                              uint64_t final_body_len,
                                              bool strip_set_cookie,
                                              uint16_t status_code) {
    const auto nominated = collect_connection_nominated(resp, resp_base);

    std::string out;
    out.reserve(512);
    const bool suppress_cl =
        (status_code == 204 || (status_code >= 100 && status_code <= 199));
    if (!suppress_cl) {
        out.append("Content-Length: ");
        append_int(out, final_body_len);
        out.append("\r\n");
    }

    for (const auto& h : resp.headers) {
        const std::string_view name = h.name.view(resp_base);
        const std::string_view value = h.value.view(resp_base);

        if (is_fixed_hop_by_hop(name) || is_in_list_lower(nominated, name) ||
            ascii_iequals(name, "Content-Length") || ascii_iequals(name, "Age") ||
            ascii_iequals(name, "Via")) {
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
                                              uint64_t final_body_len,
                                              bool strip_set_cookie,
                                              uint16_t status_code) {
    std::string out;
    out.reserve(512);
    const bool suppress_cl =
        (status_code == 204 || (status_code >= 100 && status_code <= 199));
    if (!suppress_cl) {
        out.append("Content-Length: ");
        append_int(out, final_body_len);
        out.append("\r\n");
    }

    for (const auto& h : headers) {
        if (is_fixed_hop_by_hop(h.name) || ascii_iequals(h.name, "Content-Length") ||
            ascii_iequals(h.name, "Age") || ascii_iequals(h.name, "Via")) {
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
                                  std::string_view cache_status) {
    const std::string_view reason = default_reason_phrase(status_code);
    std::string out;
    out.reserve(256 + body.size());
    out += std::format("HTTP/1.1 {} {}\r\n", status_code, reason);
    if (!body.empty()) {
        out += "Content-Type: text/plain; charset=utf-8\r\n";
    }
    out += std::format("Content-Length: {}\r\n", body.size());
    if (!cache_status.empty()) {
        out += std::format("Cache-Status: {}\r\n", cache_status);
    }
    out += keep_alive ? "Connection: keep-alive\r\n\r\n" : "Connection: close\r\n\r\n";
    out += body;
    return out;
}

std::string_view default_reason_phrase(uint16_t status_code) noexcept {
    switch (status_code) {
        case 100: return "Continue";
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

std::string format_chunk(std::span<const std::byte> data) {
    if (data.empty()) {
        return {};
    }
    std::string out = std::format("{:x}\r\n", data.size());
    out.append(reinterpret_cast<const char*>(data.data()), data.size());
    out += "\r\n";
    return out;
}

} // namespace httpccache::http
