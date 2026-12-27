#include "http/parser.hpp"

#include "util/string_util.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <bit>
#include <charconv>
#include <cstring>

namespace httpccache::http {

namespace {

consteval std::array<uint8_t, 256> make_field_value_table() noexcept {
    std::array<uint8_t, 256> t{};
    // Allow HTAB (0x09), SP (0x20), VCHAR (0x21..0x7E), obs-text (0x80..0xFF).
    t[0x09] = 1;
    for (size_t i = 0x20; i <= 0x7E; ++i) t[i] = 1;
    for (size_t i = 0x80; i <= 0xFF; ++i) t[i] = 1;
    return t;
}

inline constexpr auto kFieldValueTable = make_field_value_table();

inline bool is_valid_field_value_byte(char c) noexcept {
    return kFieldValueTable[static_cast<unsigned char>(c)] != 0;
}

bool is_valid_uri_char(char c) noexcept {
    const auto u = static_cast<unsigned char>(c);
    // Strictly reject CTLs, SP, non-ASCII, '#' fragment, and backslash.
    return u >= 0x21 && u <= 0x7E && c != '#' && c != '\\';
}

enum class PathHazard : uint8_t {
    None = 0,
    Unconditional, // %00, %2f, %5c, /..;/, /.;/ (always rejected even when reject_dot_segments=false)
    PlainDot,      // Plain . or .. segment (rejected when reject_dot_segments=true, else collapsed)
};

// GAP-HIGH-05: Separate unconditional traversal/smuggling hazards (%00, %2f, %5c, /..;/, /.;/)
// from plain RFC 3986 dot-segments so reject_dot_segments=false never disables hazard checks!
PathHazard inspect_path_hazards(std::string_view path) noexcept {
    bool saw_plain_dot = false;
    size_t pos = 0;
    while (pos < path.size()) {
        if (path[pos] == '/') {
            ++pos;
            continue;
        }
        const size_t next = path.find('/', pos);
        const std::string_view seg =
            (next == std::string_view::npos) ? path.substr(pos) : path.substr(pos, next - pos);

        size_t dot_count = 0;
        bool all_dots = true;
        bool in_matrix = false;
        for (size_t i = 0; i < seg.size(); ++i) {
            unsigned char ch = static_cast<unsigned char>(seg[i]);
            if (ch == '%' && i + 2 < seg.size()) {
                const auto hi = hex_value(seg[i + 1]);
                const auto lo = hex_value(seg[i + 2]);
                if (hi && lo) {
                    ch = static_cast<unsigned char>((*hi << 4) | *lo);
                    i += 2;
                    if (ch == 0x00 || ch == '/' || ch == '\\') {
                        return PathHazard::Unconditional;
                    }
                }
            }
            if (!in_matrix) {
                if (ch == ';') {
                    in_matrix = true;
                    continue;
                }
                if (ch == '.') {
                    ++dot_count;
                } else {
                    all_dots = false;
                }
            }
        }
        if (all_dots && (dot_count == 1 || dot_count == 2)) {
            if (in_matrix) {
                return PathHazard::Unconditional; // /..;/ or /.;/ (Tomcat/Spring/Jetty bypass)
            }
            saw_plain_dot = true;
        }

        if (next == std::string_view::npos) {
            break;
        }
        pos = next + 1;
    }
    return saw_plain_dot ? PathHazard::PlainDot : PathHazard::None;
}

// GAP-LOW-04: Validate RFC 9112 §7.1.1 chunk-ext = *( BWS ";" BWS chunk-ext-name [ BWS "=" BWS ( token / quoted-string ) ] )
bool validate_chunk_extensions(std::string_view ext_after_first_semi) noexcept {
    size_t pos = 0;
    const size_t n = ext_after_first_semi.size();
    while (true) {
        while (pos < n && is_ows(ext_after_first_semi[pos])) ++pos;
        const size_t name_start = pos;
        while (pos < n && is_tchar(ext_after_first_semi[pos])) ++pos;
        if (pos == name_start) return false; // Empty or invalid chunk-ext-name
        const size_t name_end = pos;
        while (pos < n && is_ows(ext_after_first_semi[pos])) ++pos;
        if (pos == n) {
            // Strict RFC 9112 §7.1.1: disallow trailing OWS after chunk-ext-name before CRLF.
            return pos == name_end;
        }
        if (ext_after_first_semi[pos] == '=') {
            ++pos;
            while (pos < n && is_ows(ext_after_first_semi[pos])) ++pos;
            if (pos >= n) return false;
            if (ext_after_first_semi[pos] == '"') {
                ++pos;
                bool closed = false;
                while (pos < n) {
                    const char c = ext_after_first_semi[pos++];
                    if (c == '"') {
                        closed = true;
                        break;
                    }
                    if (c == '\\') {
                        if (pos >= n) return false;
                        const auto ec = static_cast<unsigned char>(ext_after_first_semi[pos++]);
                        if (!(ec == '\t' || (ec >= 0x20 && ec <= 0x7E) || ec >= 0x80)) {
                            return false;
                        }
                    } else {
                        const auto uc = static_cast<unsigned char>(c);
                        if (!(uc == '\t' || (uc >= 0x20 && uc <= 0x7E) || uc >= 0x80)) {
                            return false;
                        }
                    }
                }
                if (!closed) return false;
            } else {
                const size_t val_start = pos;
                while (pos < n && is_tchar(ext_after_first_semi[pos])) ++pos;
                if (pos == val_start) return false;
            }
            const size_t val_end = pos;
            while (pos < n && is_ows(ext_after_first_semi[pos])) ++pos;
            if (pos == n) {
                // Strict RFC 9112 §7.1.1: disallow trailing OWS after chunk-ext-val before CRLF.
                return pos == val_end;
            }
        }
        if (ext_after_first_semi[pos] != ';') return false;
        ++pos;
    }
}

bool validate_percent_escapes(std::string_view s) noexcept {
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '%') {
            if (i + 2 >= s.size() || !hex_value(s[i + 1]).has_value() ||
                !hex_value(s[i + 2]).has_value()) {
                return false;
            }
            i += 2;
        }
    }
    return true;
}

bool is_valid_reg_name_char(char c) noexcept {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
           c == '-' || c == '.' || c == '_' || c == '~';
}

bool is_valid_ipv6_char(char c) noexcept {
    return hex_value(c).has_value() || c == ':' || c == '.';
}

} // namespace

HttpParser::HttpParser(Mode mode, ParserLimits limits, bool request_was_head)
    : mode_(mode), limits_(limits), request_was_head_(request_was_head) {
    head_.headers.reserve(16);
}

void HttpParser::reset(Mode mode, bool request_was_head) {
    mode_ = mode;
    request_was_head_ = request_was_head;
    allow_101_ = false;
    state_ = State::StartLine;
    last_error_ = ParseError::None;
    head_buf_.clear();
    active_head_view_ = {};
    scan_pos_ = 0;
    header_block_start_ = 0;
    head_.reset_for_reuse();
    body_remaining_ = 0;
    chunk_line_buf_.clear();
    crlf_seen_ = 0;
    trailer_bytes_ = 0;
}

HttpParser::StepResult HttpParser::fail(ParseError err, std::string_view detail) noexcept {
    state_ = State::Error;
    last_error_ = err;
    return StepResult{.status = StepStatus::Error, .consumed = 0, .error = err, .detail = detail};
}

bool HttpParser::validate_and_normalize_host(std::string_view raw,
                                             std::string_view scheme,
                                             std::string& normalized_out) {
    if (raw.empty() || raw.size() > 255) {
        return false;
    }

    std::string_view host_part;
    std::string_view port_part;
    bool has_port = false;

    std::string canon_ipv6;
    if (raw.front() == '[') {
        const size_t close = raw.find(']');
        if (close == std::string_view::npos || close <= 1) {
            return false;
        }
        const std::string_view inner = raw.substr(1, close - 1);
        if (inner.size() >= INET6_ADDRSTRLEN) {
            return false;
        }
        for (char c : inner) {
            if (!is_valid_ipv6_char(c)) {
                return false;
            }
        }
        char in_buf[INET6_ADDRSTRLEN]{};
        std::memcpy(in_buf, inner.data(), inner.size());
        in6_addr addr6{};
        if (::inet_pton(AF_INET6, in_buf, &addr6) != 1) {
            return false;
        }
        char out_buf[INET6_ADDRSTRLEN]{};
        if (::inet_ntop(AF_INET6, &addr6, out_buf, sizeof(out_buf)) == nullptr) {
            return false;
        }
        canon_ipv6.reserve(std::strlen(out_buf) + 2);
        canon_ipv6.push_back('[');
        canon_ipv6.append(out_buf);
        canon_ipv6.push_back(']');
        host_part = canon_ipv6;

        if (close + 1 < raw.size()) {
            if (raw[close + 1] != ':') {
                return false;
            }
            has_port = true;
            port_part = raw.substr(close + 2);
        }
    } else {
        const size_t colon = raw.find(':');
        if (colon != std::string_view::npos) {
            if (raw.find(':', colon + 1) != std::string_view::npos) {
                return false;
            }
            host_part = raw.substr(0, colon);
            port_part = raw.substr(colon + 1);
            has_port = true;
        } else {
            host_part = raw;
        }
        if (host_part.empty()) {
            return false;
        }
        // GAP-HIGH-06: Reject leading dot, empty labels (".."), and bare "."; strip a single
        // trailing FQDN dot (e.g. "example.com." -> "example.com") so RouteTable, PrimaryKey,
        // invalidation, and upstream Host remain 100% consistent!
        if (host_part.front() == '.' || host_part.find("..") != std::string_view::npos) {
            return false;
        }
        if (host_part.back() == '.') {
            host_part.remove_suffix(1);
            if (host_part.empty()) {
                return false;
            }
        }
        for (char c : host_part) {
            if (!is_valid_reg_name_char(c)) {
                return false;
            }
        }
    }

    uint16_t port = 0;
    if (has_port) {
        // Reject leading-zero ports (e.g. :08080) to prevent route/cache authority splitting.
        if (port_part.empty() || (port_part.size() > 1 && port_part[0] == '0')) {
            return false;
        }
        const auto parsed_port = parse_uint64_strict(port_part);
        if (!parsed_port || *parsed_port == 0 || *parsed_port > 65535ULL) {
            return false;
        }
        port = static_cast<uint16_t>(*parsed_port);
    }

    normalized_out.clear();
    normalized_out.reserve(host_part.size() + (has_port ? 6 : 0));
    for (char c : host_part) {
        normalized_out.push_back(ascii_lower(c));
    }
    const bool is_default_port =
        (has_port && ((scheme == "http" && port == 80) || (scheme == "https" && port == 443)));
    if (has_port && !is_default_port) {
        normalized_out.push_back(':');
        char pbuf[8];
        auto [ptr, ec] = std::to_chars(pbuf, pbuf + sizeof(pbuf), port);
        if (ec == std::errc{}) {
            normalized_out.append(pbuf, ptr);
        }
    }
    return true;
}

HttpParser::StepResult HttpParser::consume_head_zero_copy(std::span<const std::byte> in,
                                                          HostMemoHint* host_memo) {
    if (state_ == State::Error) {
        return StepResult::err(last_error_);
    }
    if (state_ != State::StartLine && state_ != State::Headers) {
        return StepResult::head_complete(0);
    }

    // Fast path: head_buf_ is empty and we're at StartLine -> parse directly over `in` (0 copies!).
    // If headers don't finish within `in` (fragmented packet), copy the partial prefix into
    // head_buf_ once at exit so subsequent calls seamlessly use the buffered path.
    if (head_buf_.empty() && state_ == State::StartLine && !in.empty()) {
        const size_t max_total = limits_.max_request_line_bytes + limits_.max_header_bytes;
        const char* base_ptr = reinterpret_cast<const char*>(in.data());
        active_head_view_ = std::string_view(base_ptr, in.size());
        // V165-LOW-05: Clear active_head_view_ and transition to Error if std::bad_alloc escapes
        // so the parser never retains a dangling view into the caller's transient span `in`.
        struct ZeroCopyGuard {
            HttpParser& p;
            bool armed{true};
            ~ZeroCopyGuard() noexcept {
                if (armed) {
                    p.active_head_view_ = {};
                    if (p.state_ != State::Error) {
                        p.state_ = State::Error;
                        p.last_error_ = p.mode_error();
                    }
                }
            }
        } zc_guard{*this};
        size_t consumed = 0;

        while (consumed < in.size()) {
            const size_t avail = in.size() - consumed;
            const size_t budget = (consumed < max_total) ? (max_total - consumed) : 0;
            if (budget == 0) {
                active_head_view_ = {};
                return fail(mode_error(state_ == State::StartLine
                                           ? ParseError::UriTooLong
                                           : ParseError::HeaderFieldsTooLarge),
                            "header section exceeds limit");
            }
            const size_t scan_len = std::min(avail, budget);
            const char* cur = base_ptr + consumed;
            const void* lf_ptr = std::memchr(cur, '\n', scan_len);
            if (!lf_ptr) {
                const void* cr_ptr = std::memchr(cur, '\r', scan_len);
                if (cr_ptr != nullptr &&
                    static_cast<size_t>(static_cast<const char*>(cr_ptr) - cur) + 1 < scan_len) {
                    active_head_view_ = {};
                    return fail(mode_error(), "bare CR without LF");
                }
                consumed += scan_len;
                // SEC4-MED-01: If unread bytes remain in `in` after hitting `budget`, loop once
                // more so budget==0 triggers immediate 414/431 instead of returning NeedMore.
                if (consumed < in.size()) {
                    continue;
                }
                break;
            }
            const size_t seg_len = static_cast<size_t>(static_cast<const char*>(lf_ptr) - cur) + 1;
            const size_t pre_lf = seg_len - 1;
            if (pre_lf == 0 || cur[pre_lf - 1] != '\r') {
                active_head_view_ = {};
                return fail(mode_error(), "bare LF without CR");
            }
            if (pre_lf > 1 && std::memchr(cur, '\r', pre_lf - 1) != nullptr) {
                active_head_view_ = {};
                return fail(mode_error(), "bare CR without LF");
            }

            const size_t line_start = consumed;
            consumed += seg_len;
            const size_t line_end = consumed - 2;
            scan_pos_ = consumed;

            if (state_ == State::StartLine) {
                if (line_end - line_start > limits_.max_request_line_bytes) {
                    active_head_view_ = {};
                    return fail(mode_error(ParseError::UriTooLong), "start line exceeds limit");
                }
                auto r = parse_start_line(line_start, line_end);
                if (r.status == StepStatus::Error) {
                    active_head_view_ = {};
                    r.consumed = consumed;
                    return r;
                }
                header_block_start_ = scan_pos_;
                state_ = State::Headers;
            } else {
                if (scan_pos_ - header_block_start_ > limits_.max_header_bytes) {
                    active_head_view_ = {};
                    return fail(mode_error(ParseError::HeaderFieldsTooLarge),
                                "total headers exceed limit");
                }
                if (line_end == line_start) {
                    active_head_view_ = std::string_view(base_ptr, consumed);
                    auto r = finalize_headers(host_memo);
                    if (r.status == StepStatus::Error) {
                        // SEC4-LOW-02: Never retain dangling active_head_view_ into caller span.
                        active_head_view_ = {};
                    }
                    zc_guard.armed = false;
                    r.consumed = consumed;
                    return r;
                }
                auto r = parse_header_line(line_start, line_end);
                if (r.status == StepStatus::Error) {
                    active_head_view_ = {};
                    r.consumed = consumed;
                    return r;
                }
            }
        }

        // Fragmented head: materialize partial prefix into owned head_buf_.
        head_buf_.assign(base_ptr, consumed);
        active_head_view_ = head_buf_;
        zc_guard.armed = false;
        const size_t sl_extra = (!head_buf_.empty() && head_buf_.back() == '\r') ? 1u : 0u;
        if (state_ == State::StartLine &&
            (head_buf_.size() - scan_pos_) > limits_.max_request_line_bytes + sl_extra) {
            return fail(mode_error(ParseError::UriTooLong), "start line exceeds limit");
        }
        if (state_ == State::Headers && (head_buf_.size() - header_block_start_) > limits_.max_header_bytes) {
            return fail(mode_error(ParseError::HeaderFieldsTooLarge), "total headers exceed limit");
        }
        return StepResult::need_more(consumed);
    }

    return consume_head(in, host_memo);
}

HttpParser::StepResult HttpParser::consume_head(std::span<const std::byte> in,
                                                HostMemoHint* host_memo) {
    if (state_ == State::Error) {
        return StepResult::err(last_error_);
    }
    if (state_ != State::StartLine && state_ != State::Headers) {
        return StepResult::head_complete(0);
    }

    const size_t max_total = limits_.max_request_line_bytes + limits_.max_header_bytes;
    size_t consumed = 0;
    const char* base_ptr = reinterpret_cast<const char*>(in.data());

    while (consumed < in.size()) {
        const size_t avail = in.size() - consumed;
        const size_t budget = (head_buf_.size() < max_total) ? (max_total - head_buf_.size()) : 0;
        if (budget == 0) {
            return fail(mode_error(state_ == State::StartLine
                                       ? ParseError::UriTooLong
                                       : ParseError::HeaderFieldsTooLarge),
                        "header section exceeds limit");
        }

        const size_t scan_len = std::min(avail, budget);
        const char* cur = base_ptr + consumed;
        const void* lf_ptr = std::memchr(cur, '\n', scan_len);

        if (!lf_ptr) {
            // No LF in this chunk. Verify no bare CR (except possibly trailing CR awaiting LF).
            if (!head_buf_.empty() && head_buf_.back() == '\r') {
                return fail(mode_error(), "bare CR without LF");
            }
            const void* cr_ptr = std::memchr(cur, '\r', scan_len);
            if (cr_ptr != nullptr &&
                static_cast<size_t>(static_cast<const char*>(cr_ptr) - cur) + 1 < scan_len) {
                return fail(mode_error(), "bare CR without LF");
            }
            head_buf_.append(cur, scan_len);
            active_head_view_ = head_buf_;
            consumed += scan_len;
            continue;
        }

        const size_t seg_len = static_cast<size_t>(static_cast<const char*>(lf_ptr) - cur) + 1;
        // Check boundary CR from previous partial chunk.
        if (!head_buf_.empty() && head_buf_.back() == '\r') {
            if (seg_len != 1) {
                return fail(mode_error(), "bare CR without LF");
            }
        }
        // Validate strict CRLF and no embedded bare CR before the terminating '\r\n'.
        const size_t pre_lf = seg_len - 1;
        if (pre_lf == 0) {
            if (head_buf_.empty() || head_buf_.back() != '\r') {
                return fail(mode_error(), "bare LF without CR");
            }
        } else {
            if (cur[pre_lf - 1] != '\r') {
                return fail(mode_error(), "bare LF without CR");
            }
            if (pre_lf > 1 && std::memchr(cur, '\r', pre_lf - 1) != nullptr) {
                return fail(mode_error(), "bare CR without LF");
            }
        }

        head_buf_.append(cur, seg_len);
        active_head_view_ = head_buf_;
        consumed += seg_len;

        const size_t line_end = head_buf_.size() - 2;
        const size_t line_start = scan_pos_;
        scan_pos_ = head_buf_.size();

        if (state_ == State::StartLine) {
            if (line_end - line_start > limits_.max_request_line_bytes) {
                return fail(mode_error(ParseError::UriTooLong), "start line exceeds limit");
            }
            auto r = parse_start_line(line_start, line_end);
            if (r.status == StepStatus::Error) {
                r.consumed = consumed;
                return r;
            }
            header_block_start_ = scan_pos_;
            state_ = State::Headers;
        } else {
            if (scan_pos_ - header_block_start_ > limits_.max_header_bytes) {
                return fail(mode_error(ParseError::HeaderFieldsTooLarge),
                            "total headers exceed limit");
            }
            if (line_end == line_start) {
                auto r = finalize_headers(host_memo);
                r.consumed = consumed;
                return r;
            }
            auto r = parse_header_line(line_start, line_end);
            if (r.status == StepStatus::Error) {
                r.consumed = consumed;
                return r;
            }
        }
    }

    const size_t sl_extra = (!head_buf_.empty() && head_buf_.back() == '\r') ? 1u : 0u;
    if (state_ == State::StartLine &&
        (head_buf_.size() - scan_pos_) > limits_.max_request_line_bytes + sl_extra) {
        return fail(mode_error(ParseError::UriTooLong), "start line exceeds limit");
    }
    if (state_ == State::Headers && (head_buf_.size() - header_block_start_) > limits_.max_header_bytes) {
        return fail(mode_error(ParseError::HeaderFieldsTooLarge), "total headers exceed limit");
    }

    return StepResult::need_more(consumed);
}

HttpParser::StepResult HttpParser::parse_start_line(size_t line_start, size_t line_end) {
    return mode_ == Mode::Request ? parse_request_line(line_start, line_end)
                                  : parse_response_line(line_start, line_end);
}

HttpParser::StepResult HttpParser::parse_request_line(size_t line_start, size_t line_end) {
    const std::string_view line(active_head_view_.data() + line_start, line_end - line_start);
    if (line.empty()) {
        return fail(ParseError::BadRequest, "empty request line");
    }

    const size_t sp1 = line.find(' ');
    if (sp1 == std::string_view::npos || sp1 == 0) {
        return fail(ParseError::BadRequest, "malformed request line");
    }
    const size_t sp2 = line.find(' ', sp1 + 1);
    if (sp2 == std::string_view::npos || sp2 == sp1 + 1) {
        return fail(ParseError::BadRequest, "missing HTTP version in request line");
    }
    // Reject extra spaces in request line (smuggling defense).
    if (line.find(' ', sp2 + 1) != std::string_view::npos) {
        return fail(ParseError::BadRequest, "unexpected space in request line");
    }

    const std::string_view method_sv = line.substr(0, sp1);
    for (char c : method_sv) {
        if (!is_tchar(c)) {
            return fail(ParseError::BadRequest, "invalid character in method");
        }
    }
    head_.method_raw = Slice{static_cast<uint32_t>(line_start), static_cast<uint32_t>(sp1)};
    head_.method = parse_method(method_sv);

    // Reject TRACE and CONNECT per v1 security policy.
    if (head_.method == Method::Trace || head_.method == Method::Connect) {
        return fail(ParseError::MethodNotAllowed, "TRACE/CONNECT not allowed");
    }

    const std::string_view ver_sv = line.substr(sp2 + 1);
    if (ver_sv == "HTTP/1.1") {
        head_.minor_version = 1;
    } else if (ver_sv == "HTTP/1.0") {
        head_.minor_version = 0;
    } else if (ver_sv.size() == 8 && ver_sv.starts_with("HTTP/") &&
               ver_sv[5] >= '0' && ver_sv[5] <= '9' && ver_sv[6] == '.' &&
               ver_sv[7] >= '0' && ver_sv[7] <= '9') {
        // GAP-LOW-05: Per RFC 9112 §2.3, return 505 only for valid HTTP/DIGIT.DIGIT syntax.
        return fail(ParseError::VersionNotSupported, "unsupported HTTP version");
    } else {
        return fail(ParseError::BadRequest, "invalid HTTP version token");
    }

    const Slice target{
        static_cast<uint32_t>(line_start + sp1 + 1),
        static_cast<uint32_t>(sp2 - (sp1 + 1)),
    };
    return validate_uri_and_extract(target);
}

HttpParser::StepResult HttpParser::validate_uri_and_extract(Slice target) {
    const std::string_view sv = target.view(active_head_view_);
    if (sv.empty()) {
        return fail(ParseError::BadRequest, "empty request target");
    }

    // PERF2-11: Single-pass URI character validation + flag/query extraction.
    bool has_pct = false;
    bool has_dot = false;
    bool has_double_slash = false;
    size_t first_q = std::string_view::npos;
    char prev = '\0';
    for (size_t i = 0; i < sv.size(); ++i) {
        const char c = sv[i];
        if (!is_valid_uri_char(c)) {
            return fail(ParseError::BadRequest, "invalid character in request target");
        }
        if (c == '%') {
            has_pct = true;
        } else if (c == '.') {
            has_dot = true;
        } else if (c == '/' && prev == '/') {
            has_double_slash = true;
        } else if (c == '?' && first_q == std::string_view::npos) {
            first_q = i;
        }
        prev = c;
    }
    if (has_pct && !validate_percent_escapes(sv)) {
        return fail(ParseError::BadRequest, "malformed percent-encoding in request target");
    }

    head_.raw_target = target;
    head_.target_has_pct = has_pct;
    head_.target_has_dot = has_dot;
    head_.target_has_double_slash = has_double_slash;

    if (sv == "*") {
        if (head_.method != Method::Options) {
            return fail(ParseError::BadRequest, "asterisk-form only allowed for OPTIONS");
        }
        head_.target_form = TargetForm::Asterisk;
        head_.path = target;
        return {};
    }

    if (sv.front() == '/') {
        head_.target_form = TargetForm::Origin;
        if (first_q == std::string_view::npos) {
            head_.path = target;
            head_.query = Slice{target.off + target.len, 0};
        } else {
            head_.path = Slice{target.off, static_cast<uint32_t>(first_q)};
            head_.query = Slice{
                static_cast<uint32_t>(target.off + first_q + 1),
                static_cast<uint32_t>(sv.size() - first_q - 1),
            };
        }
        if (has_dot || has_pct) {
            const PathHazard hz = inspect_path_hazards(head_.path.view(active_head_view_));
            if (hz == PathHazard::Unconditional ||
                (limits_.reject_dot_segments && hz == PathHazard::PlainDot)) {
                return fail(ParseError::BadRequest, "path traversal hazard or dot-segment rejected");
            }
        }
        return {};
    }

    // absolute-form: http://authority[/path][?query] or https://...
    const size_t scheme_end = sv.find("://");
    if (scheme_end == std::string_view::npos) {
        return fail(ParseError::BadRequest, "unsupported request-target form");
    }
    const std::string_view scheme = sv.substr(0, scheme_end);
    if (!ascii_iequals(scheme, "http") && !ascii_iequals(scheme, "https")) {
        return fail(ParseError::BadRequest, "unsupported URI scheme");
    }

    head_.target_form = TargetForm::Absolute;
    head_.absolute_scheme = Slice{target.off, static_cast<uint32_t>(scheme_end)};

    const size_t auth_start = scheme_end + 3;
    const size_t path_pos = sv.find('/', auth_start);
    const size_t query_pos = sv.find('?', auth_start);
    size_t auth_end = sv.size();
    if (path_pos != std::string_view::npos) auth_end = std::min(auth_end, path_pos);
    if (query_pos != std::string_view::npos) auth_end = std::min(auth_end, query_pos);

    const std::string_view auth_sv = sv.substr(auth_start, auth_end - auth_start);
    if (auth_sv.empty() || auth_sv.find('@') != std::string_view::npos) {
        return fail(ParseError::BadRequest, "invalid authority in absolute-form URI");
    }
    head_.absolute_authority = Slice{
        static_cast<uint32_t>(target.off + auth_start),
        static_cast<uint32_t>(auth_end - auth_start),
    };

    if (path_pos != std::string_view::npos &&
        (query_pos == std::string_view::npos || path_pos < query_pos)) {
        const size_t path_end = (query_pos == std::string_view::npos) ? sv.size() : query_pos;
        head_.path = Slice{
            static_cast<uint32_t>(target.off + path_pos),
            static_cast<uint32_t>(path_end - path_pos),
        };
        if (query_pos != std::string_view::npos) {
            head_.query = Slice{
                static_cast<uint32_t>(target.off + query_pos + 1),
                static_cast<uint32_t>(sv.size() - query_pos - 1),
            };
        }
    } else if (query_pos != std::string_view::npos) {
        head_.path = Slice{0, 0}; // callers treat empty absolute path as "/"
        head_.query = Slice{
            static_cast<uint32_t>(target.off + query_pos + 1),
            static_cast<uint32_t>(sv.size() - query_pos - 1),
        };
    }

    if (!head_.path.empty()) {
        const PathHazard hz = inspect_path_hazards(head_.path.view(active_head_view_));
        if (hz == PathHazard::Unconditional ||
            (limits_.reject_dot_segments && hz == PathHazard::PlainDot)) {
            return fail(ParseError::BadRequest, "path traversal hazard or dot-segment rejected");
        }
    }
    return {};
}

HttpParser::StepResult HttpParser::parse_response_line(size_t line_start, size_t line_end) {
    const std::string_view line(active_head_view_.data() + line_start, line_end - line_start);
    // Minimum: "HTTP/1.1 200" (12 chars) or "HTTP/1.1 200 " (13 chars)
    if (line.size() < 12) {
        return fail(ParseError::BadGateway, "truncated upstream status line");
    }
    if (line.substr(0, 8) == "HTTP/1.1") {
        head_.minor_version = 1;
    } else if (line.substr(0, 8) == "HTTP/1.0") {
        head_.minor_version = 0;
    } else {
        return fail(ParseError::BadGateway, "invalid upstream HTTP version");
    }
    if (line[8] != ' ') {
        return fail(ParseError::BadGateway, "missing space after upstream HTTP version");
    }

    const std::string_view code_sv = line.substr(9, 3);
    if (!is_ascii_digit(code_sv[0]) || !is_ascii_digit(code_sv[1]) || !is_ascii_digit(code_sv[2])) {
        return fail(ParseError::BadGateway, "invalid upstream status code");
    }
    const auto code = parse_uint64_strict(code_sv);
    if (!code || *code < 100 || *code > 599) {
        return fail(ParseError::BadGateway, "upstream status code out of range");
    }
    head_.status_code = static_cast<uint16_t>(*code);

    if (line.size() > 12) {
        if (line[12] != ' ') {
            return fail(ParseError::BadGateway, "expected space after status code");
        }
        const std::string_view reason_sv = line.substr(13);
        for (char c : reason_sv) {
            if (!is_valid_field_value_byte(c)) {
                return fail(ParseError::BadGateway, "invalid char in reason phrase");
            }
        }
        head_.reason = Slice{
            static_cast<uint32_t>(line_start + 13),
            static_cast<uint32_t>(reason_sv.size()),
        };
    }
    return {};
}

HttpParser::StepResult HttpParser::parse_header_line(size_t line_start, size_t line_end) {
    const std::string_view line(active_head_view_.data() + line_start, line_end - line_start);
    if (line.size() > limits_.max_single_header_bytes) {
        return fail(mode_error(ParseError::HeaderFieldsTooLarge), "single header exceeds limit");
    }
    if (head_.headers.size() >= limits_.max_headers_count) {
        return fail(mode_error(ParseError::HeaderFieldsTooLarge), "too many headers");
    }

    // Reject obs-fold (RFC 9112 §5.2).
    if (is_ows(line.front())) {
        return fail(mode_error(), "obs-fold continuation header rejected");
    }

    const size_t colon = line.find(':');
    if (colon == std::string_view::npos || colon == 0) {
        return fail(mode_error(), "malformed header line (missing colon)");
    }

    const std::string_view name_sv = line.substr(0, colon);
    for (char c : name_sv) {
        // Also catches any whitespace before ':' since SP/HTAB are not tchar.
        if (!is_tchar(c)) {
            return fail(mode_error(), "invalid character in header name");
        }
    }

    // Validate all raw value bytes before trimming OWS.
    const std::string_view raw_val = line.substr(colon + 1);
    for (char c : raw_val) {
        if (!is_valid_field_value_byte(c)) {
            return fail(mode_error(), "invalid control character in header value");
        }
    }

    size_t val_start = colon + 1;
    size_t val_end = line.size();
    while (val_start < val_end && is_ows(line[val_start])) {
        ++val_start;
    }
    while (val_end > val_start && is_ows(line[val_end - 1])) {
        --val_end;
    }

    const Slice name_sl{static_cast<uint32_t>(line_start), static_cast<uint32_t>(colon)};
    const Slice val_sl{
        static_cast<uint32_t>(line_start + val_start),
        static_cast<uint32_t>(val_end - val_start),
    };
    head_.headers.push_back(HeaderField{.name = name_sl, .value = val_sl});

    const std::string_view val_sv = val_sl.view(active_head_view_);

    // PERF2-11: Length-switched header dispatch (1-2 comparisons instead of 16 linear scans).
    switch (name_sv.size()) {
        case 3:
            if (ascii_iequals(name_sv, "Via")) {
                head_.header_flags |= kHdrVia;
            }
            break;
        case 4:
            if (mode_ == Mode::Request && ascii_iequals(name_sv, "Host")) {
                if (!head_.host.empty()) {
                    return fail(ParseError::BadRequest, "duplicate Host header");
                }
                if (val_sv.empty()) {
                    return fail(ParseError::BadRequest, "empty Host header");
                }
                head_.host = val_sl;
            }
            break;
        case 5:
            if (ascii_iequals(name_sv, "Range")) {
                head_.header_flags |= kHdrRange;
            }
            break;
        case 6:
            if (ascii_iequals(name_sv, "Cookie")) {
                head_.header_flags |= kHdrCookie;
            } else if (ascii_iequals(name_sv, "Pragma")) {
                head_.header_flags |= kHdrPragma;
            } else if (mode_ == Mode::Request && ascii_iequals(name_sv, "Expect")) {
                head_.header_flags |= kHdrExpect;
                if (ascii_iequals(val_sv, "100-continue")) {
                    head_.expect_100_continue = true;
                } else {
                    return fail(ParseError::ExpectationFailed, "unsupported Expect header");
                }
            }
            break;
        case 7:
            if (ascii_iequals(name_sv, "Upgrade")) {
                head_.header_flags |= kHdrUpgrade;
            }
            break;
        case 8:
            if (ascii_iequals(name_sv, "Location")) {
                head_.header_flags |= kHdrLocation;
            } else if (ascii_iequals(name_sv, "If-Range")) {
                head_.header_flags |= kHdrIfRange;
            } else if (ascii_iequals(name_sv, "If-Match")) {
                head_.header_flags |= kHdrIfMatch;
            }
            break;
        case 10:
            if (ascii_iequals(name_sv, "Connection")) {
                head_.header_flags |= kHdrConnection;
                size_t pos = 0;
                while (pos < val_sv.size()) {
                    const size_t comma = val_sv.find(',', pos);
                    const std::string_view tok = trim_ows(
                        comma == std::string_view::npos ? val_sv.substr(pos)
                                                        : val_sv.substr(pos, comma - pos));
                    if (ascii_iequals(tok, "close")) {
                        head_.connection_close = true;
                    } else if (ascii_iequals(tok, "keep-alive")) {
                        head_.connection_keep_alive = true;
                    } else if (!tok.empty()) {
                        if (mode_ == Mode::Request &&
                            (ascii_iequals(tok, "Host") || ascii_iequals(tok, "Content-Length"))) {
                            return fail(ParseError::BadRequest,
                                        "Connection header cannot nominate Host or Content-Length");
                        }
                        head_.has_connection_nominated = true;
                    }
                    if (comma == std::string_view::npos) break;
                    pos = comma + 1;
                }
            }
            break;
        case 11:
            if (ascii_iequals(name_sv, "Traceparent")) {
                head_.header_flags |= kHdrTraceparent;
            }
            break;
        case 12:
            if (ascii_iequals(name_sv, "X-Request-Id")) {
                head_.header_flags |= kHdrRequestId;
            }
            break;
        case 13:
            if (ascii_iequals(name_sv, "Cache-Control")) {
                head_.header_flags |= kHdrCacheControl;
            } else if (ascii_iequals(name_sv, "Authorization")) {
                head_.header_flags |= kHdrAuthorization;
            } else if (ascii_iequals(name_sv, "If-None-Match")) {
                head_.header_flags |= kHdrIfNoneMatch;
            }
            break;
        case 14:
            if (ascii_iequals(name_sv, "Content-Length")) {
                if (head_.has_content_length) {
                    return fail(mode_error(), "duplicate Content-Length header");
                }
                const auto parsed_cl = parse_uint64_strict(val_sv);
                if (!parsed_cl) {
                    return fail(mode_error(), "invalid Content-Length value");
                }
                head_.has_content_length = true;
                head_.content_length = *parsed_cl;
            }
            break;
        case 16:
            if (ascii_iequals(name_sv, "Content-Location")) {
                head_.header_flags |= kHdrContentLocation;
            }
            break;
        case 17:
            if (ascii_iequals(name_sv, "Transfer-Encoding")) {
                if (head_.minor_version == 0) {
                    return fail(mode_error(), "Transfer-Encoding forbidden in HTTP/1.0");
                }
                if (head_.has_transfer_encoding) {
                    return fail(mode_error(), "duplicate Transfer-Encoding header");
                }
                if (!ascii_iequals(val_sv, "chunked")) {
                    return fail(mode_error(), "unsupported or obfuscated Transfer-Encoding");
                }
                head_.has_transfer_encoding = true;
            } else if (ascii_iequals(name_sv, "If-Modified-Since")) {
                head_.header_flags |= kHdrIfModifiedSince;
            }
            break;
        case 19:
            if (ascii_iequals(name_sv, "If-Unmodified-Since")) {
                head_.header_flags |= kHdrIfUnmodifiedSince;
            }
            break;
        default:
            break;
    }

    return {};
}

HttpParser::StepResult HttpParser::finalize_headers(HostMemoHint* host_memo) {
    head_.flags_populated = true;
    // Reject simultaneous Transfer-Encoding + Content-Length (RFC 9112 §6.3 smuggling defense).
    if (head_.has_transfer_encoding && head_.has_content_length) {
        return fail(mode_error(), "both Transfer-Encoding and Content-Length present");
    }

    // RFC 9112 §6.3 / §9.1 response framing validation.
    if (mode_ == Mode::Response) {
        if (head_.status_code == 101 && !allow_101_) {
            return fail(ParseError::BadGateway, "101 Switching Protocols not supported");
        }
        if ((head_.status_code >= 100 && head_.status_code <= 199) || head_.status_code == 204) {
            if (head_.has_content_length || head_.has_transfer_encoding) {
                return fail(ParseError::BadGateway,
                            "1xx/204 response must not include Content-Length or Transfer-Encoding");
            }
        }
        if (head_.status_code == 304 && head_.has_transfer_encoding) {
            return fail(ParseError::BadGateway, "304 response must not include Transfer-Encoding");
        }
    }

    // Request Host validation (RFC 9112 §3.2).
    if (mode_ == Mode::Request) {
        if (head_.minor_version == 1 && head_.host.empty()) {
            return fail(ParseError::BadRequest, "missing Host header in HTTP/1.1 request");
        }
        const std::string_view scheme =
            head_.target_form == TargetForm::Absolute
                ? (ascii_iequals(head_.absolute_scheme.view(active_head_view_), "https") ? "https" : "http")
                : "http";

        if (!head_.host.empty()) {
            const std::string_view raw_host = head_.host.view(active_head_view_);
            if (host_memo && !host_memo->raw.empty() && raw_host == host_memo->raw &&
                scheme == host_memo->scheme) [[likely]] {
                head_.normalized_host = host_memo->normalized;
                head_.normalized_host_scheme = host_memo->scheme;
            } else {
                if (!validate_and_normalize_host(raw_host, scheme, head_.normalized_host)) {
                    return fail(ParseError::BadRequest, "invalid Host header");
                }
                head_.normalized_host_scheme = scheme;
                if (host_memo) {
                    // V166-LOW-05: Commit raw + normalized atomically via locals so OOM cannot
                    // leave HostMemoHint torn across keep-alive reuse.
                    std::string new_raw(raw_host);
                    std::string new_norm(head_.normalized_host);
                    host_memo->raw = std::move(new_raw);
                    host_memo->scheme = scheme;
                    host_memo->normalized = std::move(new_norm);
                }
            }
        }
        if (head_.target_form == TargetForm::Absolute) {
            std::string norm_abs;
            if (!validate_and_normalize_host(
                    head_.absolute_authority.view(active_head_view_), scheme, norm_abs)) {
                return fail(ParseError::BadRequest, "invalid authority in absolute-form URI");
            }
            if (!head_.normalized_host.empty()) {
                if (head_.normalized_host != norm_abs) {
                    return fail(ParseError::BadRequest, "Host header mismatches absolute-form URI");
                }
            } else {
                // V1611-LOW-01: Populate normalized_host for HTTP/1.0 absolute-form omitting Host.
                head_.normalized_host = std::move(norm_abs);
                head_.normalized_host_scheme = scheme;
            }
        }
    }

    // Keep-alive determination (RFC 9112 §9.3).
    if (head_.connection_close) {
        head_.keep_alive = false;
    } else if (head_.minor_version == 1) {
        head_.keep_alive = true;
    } else {
        head_.keep_alive = head_.connection_keep_alive;
    }

    // Body framing determination (RFC 9112 §6.3).
    const bool bodyless_response =
        (mode_ == Mode::Response) &&
        (request_was_head_ || (head_.status_code >= 100 && head_.status_code <= 199) ||
         head_.status_code == 204 || head_.status_code == 304);

    if (bodyless_response) {
        head_.framing = BodyFraming::None;
        state_ = State::Complete;
    } else if (head_.has_transfer_encoding) {
        head_.framing = BodyFraming::Chunked;
        state_ = State::ChunkSizeLine;
    } else if (head_.has_content_length) {
        head_.framing = BodyFraming::ContentLength;
        body_remaining_ = head_.content_length;
        state_ = (body_remaining_ == 0) ? State::Complete : State::BodyFixed;
    } else if (mode_ == Mode::Response) {
        head_.framing = BodyFraming::CloseDelimited;
        head_.keep_alive = false;
        state_ = State::BodyFixed; // consumed via CloseDelimited branch until EOF
    } else {
        head_.framing = BodyFraming::None;
        state_ = State::Complete;
    }

    return StepResult::head_complete(0);
}

HttpParser::StepResult HttpParser::consume_chunked(std::span<const std::byte> in,
                                                   ChunkSinkRef sink) {
    size_t consumed = 0;

    while (consumed < in.size() && state_ != State::Complete) {
        switch (state_) {
            case State::ChunkSizeLine: {
                const char ch = static_cast<char>(in[consumed++]);
                if (chunk_line_buf_.size() > 16 + limits_.max_chunk_ext_bytes + 2) {
                    return fail(mode_error(), "chunk size line exceeds limit");
                }
                chunk_line_buf_.push_back(ch);

                if (ch == '\n') {
                    if (chunk_line_buf_.size() < 2 ||
                        chunk_line_buf_[chunk_line_buf_.size() - 2] != '\r') {
                        return fail(mode_error(), "bare LF in chunk size line");
                    }
                    const std::string_view line(chunk_line_buf_.data(), chunk_line_buf_.size() - 2);
                    const size_t semi = line.find(';');
                    const std::string_view size_sv =
                        (semi == std::string_view::npos) ? line : line.substr(0, semi);
                    if (semi != std::string_view::npos) {
                        const std::string_view ext = line.substr(semi + 1);
                        if (ext.size() > limits_.max_chunk_ext_bytes) {
                            return fail(mode_error(), "chunk extension exceeds limit");
                        }
                        if (!validate_chunk_extensions(ext)) {
                            return fail(mode_error(), "invalid chunk extension syntax");
                        }
                    }
                    const auto parsed_size = parse_hex_uint64_strict(size_sv);
                    if (!parsed_size) {
                        return fail(mode_error(), "invalid chunk size");
                    }
                    chunk_line_buf_.clear();
                    body_remaining_ = *parsed_size;
                    if (body_remaining_ == 0) {
                        state_ = State::ChunkTrailers;
                    } else {
                        state_ = State::ChunkData;
                    }
                } else if (chunk_line_buf_.size() >= 2 &&
                           chunk_line_buf_[chunk_line_buf_.size() - 2] == '\r') {
                    return fail(mode_error(), "bare CR in chunk size line");
                }
                break;
            }

            case State::ChunkData: {
                const size_t avail = in.size() - consumed;
                const size_t take = static_cast<size_t>(
                    std::min<uint64_t>(avail, body_remaining_));
                // SEC4-CRIT-01: Capture error before calling sink() because sink() may release
                // the owning UpstreamTxn synchronously when returning false.
                const ParseError abort_err = mode_error();
                if (take > 0 && !sink(in.subspan(consumed, take))) {
                    return StepResult::err(abort_err, "body sink aborted");
                }
                consumed += take;
                body_remaining_ -= take;
                if (body_remaining_ == 0) {
                    crlf_seen_ = 0;
                    state_ = State::ChunkDataCrLf;
                }
                break;
            }

            case State::ChunkDataCrLf: {
                const char ch = static_cast<char>(in[consumed++]);
                if (crlf_seen_ == 0) {
                    if (ch != '\r') {
                        return fail(mode_error(), "expected CR after chunk data");
                    }
                    crlf_seen_ = 1;
                } else {
                    if (ch != '\n') {
                        return fail(mode_error(), "expected LF after chunk data CR");
                    }
                    crlf_seen_ = 0;
                    state_ = State::ChunkSizeLine;
                }
                break;
            }

            case State::ChunkTrailers: {
                const char ch = static_cast<char>(in[consumed++]);
                ++trailer_bytes_;
                if (trailer_bytes_ > limits_.max_trailer_bytes) {
                    return fail(mode_error(ParseError::HeaderFieldsTooLarge),
                                "chunk trailers exceed limit");
                }
                chunk_line_buf_.push_back(ch);
                if (ch == '\n') {
                    if (chunk_line_buf_.size() < 2 ||
                        chunk_line_buf_[chunk_line_buf_.size() - 2] != '\r') {
                        return fail(mode_error(), "bare LF in chunk trailers");
                    }
                    const std::string_view line(chunk_line_buf_.data(), chunk_line_buf_.size() - 2);
                    if (line.empty()) {
                        chunk_line_buf_.clear();
                        state_ = State::Complete;
                        return StepResult::body_complete(consumed);
                    }
                    // Validate trailer header syntax strictly.
                    if (is_ows(line.front())) {
                        return fail(mode_error(), "obs-fold in chunk trailer");
                    }
                    const size_t colon = line.find(':');
                    if (colon == std::string_view::npos || colon == 0) {
                        return fail(mode_error(), "malformed chunk trailer");
                    }
                    for (char c : line.substr(0, colon)) {
                        if (!is_tchar(c)) {
                            return fail(mode_error(), "invalid char in trailer name");
                        }
                    }
                    for (char c : line.substr(colon + 1)) {
                        if (!is_valid_field_value_byte(c)) {
                            return fail(mode_error(), "invalid char in trailer value");
                        }
                    }
                    chunk_line_buf_.clear();
                } else if (chunk_line_buf_.size() >= 2 &&
                           chunk_line_buf_[chunk_line_buf_.size() - 2] == '\r') {
                    return fail(mode_error(), "bare CR in chunk trailers");
                }
                break;
            }

            case State::StartLine:
            case State::Headers:
            case State::BodyFixed:
            case State::Complete:
            case State::Error:
            default:
                return fail(mode_error(), "invalid chunked parser state");
        }
    }

    if (state_ == State::Complete) {
        return StepResult::body_complete(consumed);
    }
    return StepResult::need_more(consumed);
}

HttpParser::StepResult HttpParser::finish_close_delimited() noexcept {
    if (head_.framing != BodyFraming::CloseDelimited || state_ == State::Error) {
        return fail(mode_error(), "not a close-delimited response");
    }
    state_ = State::Complete;
    return StepResult::body_complete(0);
}

bool is_valid_websocket_key(std::string_view key) noexcept {
    // RFC 6455 §4.1: Base64 encoding of a 16-byte nonce is strictly 24 chars:
    // 22 Base64 data characters followed by "==", with the 4 trailing padding bits
    // of char[21] equal to zero (i.e., char[21] in {'A', 'Q', 'g', 'w'}).
    if (key.size() != 24u || key[22] != '=' || key[23] != '=') {
        return false;
    }
    auto is_b64_data_char = [](char c) noexcept -> bool {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
               (c >= '0' && c <= '9') || c == '+' || c == '/';
    };
    for (size_t i = 0; i < 21u; ++i) {
        if (!is_b64_data_char(key[i])) {
            return false;
        }
    }
    const char last = key[21];
    return last == 'A' || last == 'Q' || last == 'g' || last == 'w';
}

bool is_valid_websocket_upgrade_request(const ParsedHead& req, std::string_view base) noexcept {
    if (req.method != Method::Get || req.minor_version != 1) {
        return false;
    }
    if (req.has_content_length || req.has_transfer_encoding || req.framing != BodyFraming::None) {
        return false;
    }
    if (!req.has_flag(kHdrUpgrade) || !req.has_flag(kHdrConnection)) {
        return false;
    }

    bool has_conn_upgrade = false;
    uint32_t upgrade_count = 0;
    bool upgrade_is_ws = false;
    uint32_t ws_key_count = 0;
    bool ws_key_valid = false;
    uint32_t ws_ver_count = 0;
    bool ws_ver_is_13 = false;

    for (const auto& h : req.headers) {
        const std::string_view name = h.name.view(base);
        const std::string_view val = trim_ows(h.value.view(base));
        switch (name.size()) {
            case 7:
                if (ascii_iequals(name, "Upgrade")) {
                    ++upgrade_count;
                    if (ascii_iequals(val, "websocket")) {
                        upgrade_is_ws = true;
                    } else {
                        return false;
                    }
                }
                break;
            case 10:
                if (ascii_iequals(name, "Connection")) {
                    size_t pos = 0;
                    while (pos < val.size()) {
                        const size_t comma = val.find(',', pos);
                        const std::string_view tok = trim_ows(
                            comma == std::string_view::npos ? val.substr(pos)
                                                            : val.substr(pos, comma - pos));
                        if (ascii_iequals(tok, "upgrade")) {
                            has_conn_upgrade = true;
                        }
                        if (comma == std::string_view::npos) break;
                        pos = comma + 1;
                    }
                }
                break;
            case 17:
                if (ascii_iequals(name, "Sec-WebSocket-Key")) {
                    ++ws_key_count;
                    ws_key_valid = is_valid_websocket_key(val);
                    if (!ws_key_valid) {
                        return false;
                    }
                }
                break;
            case 21:
                if (ascii_iequals(name, "Sec-WebSocket-Version")) {
                    ++ws_ver_count;
                    ws_ver_is_13 = (val == "13");
                }
                break;
            default:
                break;
        }
    }

    return has_conn_upgrade && upgrade_count == 1 && upgrade_is_ws &&
           ws_key_count == 1 && ws_key_valid &&
           ws_ver_count == 1 && ws_ver_is_13;
}

std::string compute_websocket_accept(std::string_view key) {
    // Pure zero-dep FIPS 180-4 SHA-1 + RFC 4648 Base64 for RFC 6455 §1.3 / §4.2.2.
    static constexpr std::string_view kWsGuid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    static constexpr char kBase64[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    struct Sha1 {
        uint32_t h[5]{
            0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u,
        };
        std::array<uint8_t, 64> block{};
        size_t block_len{0};
        uint64_t total_bytes{0};

        void process_block(const uint8_t blk[64]) noexcept {
            uint32_t w[80];
            for (size_t i = 0; i < 16u; ++i) {
                w[i] = (static_cast<uint32_t>(blk[i * 4u]) << 24u) |
                       (static_cast<uint32_t>(blk[i * 4u + 1u]) << 16u) |
                       (static_cast<uint32_t>(blk[i * 4u + 2u]) << 8u) |
                       static_cast<uint32_t>(blk[i * 4u + 3u]);
            }
            for (size_t i = 16u; i < 80u; ++i) {
                w[i] = std::rotl(w[i - 3u] ^ w[i - 8u] ^ w[i - 14u] ^ w[i - 16u], 1);
            }
            uint32_t a = h[0];
            uint32_t b = h[1];
            uint32_t c = h[2];
            uint32_t d = h[3];
            uint32_t e = h[4];
            for (size_t i = 0; i < 80u; ++i) {
                uint32_t f = 0;
                uint32_t k = 0;
                if (i < 20u) {
                    f = (b & c) | ((~b) & d);
                    k = 0x5A827999u;
                } else if (i < 40u) {
                    f = b ^ c ^ d;
                    k = 0x6ED9EBA1u;
                } else if (i < 60u) {
                    f = (b & c) | (b & d) | (c & d);
                    k = 0x8F1BBCDCu;
                } else {
                    f = b ^ c ^ d;
                    k = 0xCA62C1D6u;
                }
                const uint32_t temp = std::rotl(a, 5) + f + e + k + w[i];
                e = d;
                d = c;
                c = std::rotl(b, 30);
                b = a;
                a = temp;
            }
            h[0] += a;
            h[1] += b;
            h[2] += c;
            h[3] += d;
            h[4] += e;
        }

        void update(std::string_view sv) noexcept {
            const auto* data = reinterpret_cast<const uint8_t*>(sv.data());
            size_t len = sv.size();
            total_bytes += static_cast<uint64_t>(len);
            while (len > 0u) {
                const size_t take = std::min(len, block.size() - block_len);
                std::memcpy(block.data() + block_len, data, take);
                block_len += take;
                data += take;
                len -= take;
                if (block_len == block.size()) {
                    process_block(block.data());
                    block_len = 0u;
                }
            }
        }

        void finalize(std::array<uint8_t, 20>& digest) noexcept {
            const uint64_t total_bits = total_bytes * 8ULL;
            block[block_len++] = 0x80u;
            if (block_len > 56u) {
                std::memset(block.data() + block_len, 0, block.size() - block_len);
                process_block(block.data());
                block_len = 0u;
            }
            std::memset(block.data() + block_len, 0, 56u - block_len);
            for (size_t i = 0; i < 8u; ++i) {
                block[56u + i] = static_cast<uint8_t>((total_bits >> (56u - i * 8u)) & 0xFFu);
            }
            process_block(block.data());
            for (size_t i = 0; i < 5u; ++i) {
                digest[i * 4u] = static_cast<uint8_t>((h[i] >> 24u) & 0xFFu);
                digest[i * 4u + 1u] = static_cast<uint8_t>((h[i] >> 16u) & 0xFFu);
                digest[i * 4u + 2u] = static_cast<uint8_t>((h[i] >> 8u) & 0xFFu);
                digest[i * 4u + 3u] = static_cast<uint8_t>(h[i] & 0xFFu);
            }
        }
    };

    Sha1 sha;
    sha.update(key);
    sha.update(kWsGuid);
    std::array<uint8_t, 20> digest{};
    sha.finalize(digest);

    // Encode 20 bytes -> 28 Base64 chars (6 full 3-byte triplets + 1 final 2-byte pair + '=').
    std::string out(28u, '=');
    size_t dst = 0;
    for (size_t i = 0; i < 18u; i += 3u) {
        const uint32_t v = (static_cast<uint32_t>(digest[i]) << 16u) |
                           (static_cast<uint32_t>(digest[i + 1u]) << 8u) |
                           static_cast<uint32_t>(digest[i + 2u]);
        out[dst++] = kBase64[(v >> 18u) & 0x3Fu];
        out[dst++] = kBase64[(v >> 12u) & 0x3Fu];
        out[dst++] = kBase64[(v >> 6u) & 0x3Fu];
        out[dst++] = kBase64[v & 0x3Fu];
    }
    const uint32_t tail = (static_cast<uint32_t>(digest[18]) << 16u) |
                          (static_cast<uint32_t>(digest[19]) << 8u);
    out[dst++] = kBase64[(tail >> 18u) & 0x3Fu];
    out[dst++] = kBase64[(tail >> 12u) & 0x3Fu];
    out[dst++] = kBase64[(tail >> 6u) & 0x3Fu];
    out[dst++] = '=';
    return out;
}

} // namespace httpccache::http
