#include "http/parser.hpp"

#include "util/string_util.hpp"

#include <algorithm>

namespace httpccache::http {

namespace {

bool is_valid_field_value_byte(char c) noexcept {
    const auto u = static_cast<unsigned char>(c);
    // Allow HTAB (0x09), SP (0x20), VCHAR (0x21..0x7E), obs-text (0x80..0xFF).
    // Reject NUL, CR, LF, and all other CTLs (0x00..0x08, 0x0A..0x1F, 0x7F).
    return c == '\t' || (u >= 0x20 && u <= 0x7E) || u >= 0x80;
}

bool is_valid_uri_char(char c) noexcept {
    const auto u = static_cast<unsigned char>(c);
    // Strictly reject CTLs, SP, non-ASCII, '#' fragment, and backslash.
    return u >= 0x21 && u <= 0x7E && c != '#' && c != '\\';
}

bool has_dot_segment(std::string_view path) noexcept {
    size_t pos = 0;
    while (pos < path.size()) {
        if (path[pos] == '/') {
            ++pos;
            continue;
        }
        const size_t next = path.find('/', pos);
        const std::string_view seg =
            (next == std::string_view::npos) ? path.substr(pos) : path.substr(pos, next - pos);
        if (seg == "." || seg == "..") {
            return true;
        }
        if (next == std::string_view::npos) {
            break;
        }
        pos = next + 1;
    }
    return false;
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
    state_ = State::StartLine;
    last_error_ = ParseError::None;
    head_buf_.clear();
    scan_pos_ = 0;
    header_block_start_ = 0;
    head_ = ParsedHead{};
    head_.headers.reserve(16);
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

    if (raw.front() == '[') {
        const size_t close = raw.find(']');
        if (close == std::string_view::npos || close <= 1) {
            return false;
        }
        host_part = raw.substr(0, close + 1);
        for (size_t i = 1; i < close; ++i) {
            if (!is_valid_ipv6_char(raw[i])) {
                return false;
            }
        }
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
        for (char c : host_part) {
            if (!is_valid_reg_name_char(c)) {
                return false;
            }
        }
    }

    uint16_t port = 0;
    if (has_port) {
        const auto parsed_port = parse_uint64_strict(port_part);
        if (!parsed_port || *parsed_port == 0 || *parsed_port > 65535ULL) {
            return false;
        }
        port = static_cast<uint16_t>(*parsed_port);
    }

    normalized_out = ascii_to_lower(host_part);
    const bool is_default_port =
        (has_port && ((scheme == "http" && port == 80) || (scheme == "https" && port == 443)));
    if (has_port && !is_default_port) {
        normalized_out.push_back(':');
        normalized_out.append(port_part);
    }
    return true;
}

HttpParser::StepResult HttpParser::consume_head(std::span<const std::byte> in) {
    if (state_ == State::Error) {
        return StepResult::err(last_error_);
    }
    if (state_ != State::StartLine && state_ != State::Headers) {
        return StepResult::head_complete(0);
    }

    const size_t max_total = limits_.max_request_line_bytes + limits_.max_header_bytes;
    size_t consumed = 0;

    while (consumed < in.size()) {
        const char ch = static_cast<char>(in[consumed]);
        if (head_buf_.size() >= max_total) {
            return fail(mode_error(state_ == State::StartLine
                                       ? ParseError::UriTooLong
                                       : ParseError::HeaderFieldsTooLarge),
                        "header section exceeds limit");
        }
        head_buf_.push_back(ch);
        ++consumed;

        // Enforce strict CRLF: reject bare LF immediately.
        if (ch == '\n') {
            if (head_buf_.size() < 2 || head_buf_[head_buf_.size() - 2] != '\r') {
                return fail(mode_error(), "bare LF without CR");
            }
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
                    auto r = finalize_headers();
                    r.consumed = consumed;
                    return r;
                }
                auto r = parse_header_line(line_start, line_end);
                if (r.status == StepStatus::Error) {
                    r.consumed = consumed;
                    return r;
                }
            }
        } else if (head_buf_.size() >= 2 && head_buf_[head_buf_.size() - 2] == '\r') {
            // Bare CR followed by non-LF is a smuggling hazard.
            return fail(mode_error(), "bare CR without LF");
        }
    }

    if (state_ == State::StartLine && (head_buf_.size() - scan_pos_) > limits_.max_request_line_bytes) {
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
    const std::string_view line(head_buf_.data() + line_start, line_end - line_start);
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
    } else if (ver_sv.starts_with("HTTP/")) {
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
    const std::string_view sv = target.view(head_buf_);
    if (sv.empty()) {
        return fail(ParseError::BadRequest, "empty request target");
    }
    for (char c : sv) {
        if (!is_valid_uri_char(c)) {
            return fail(ParseError::BadRequest, "invalid character in request target");
        }
    }
    if (!validate_percent_escapes(sv)) {
        return fail(ParseError::BadRequest, "malformed percent-encoding in request target");
    }

    head_.raw_target = target;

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
        const size_t q = sv.find('?');
        if (q == std::string_view::npos) {
            head_.path = target;
            head_.query = Slice{target.off + target.len, 0};
        } else {
            head_.path = Slice{target.off, static_cast<uint32_t>(q)};
            head_.query = Slice{
                static_cast<uint32_t>(target.off + q + 1),
                static_cast<uint32_t>(sv.size() - q - 1),
            };
        }
        if (limits_.reject_dot_segments && has_dot_segment(head_.path.view(head_buf_))) {
            return fail(ParseError::BadRequest, "dot-segments in URI path rejected");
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

    if (limits_.reject_dot_segments && !head_.path.empty() &&
        has_dot_segment(head_.path.view(head_buf_))) {
        return fail(ParseError::BadRequest, "dot-segments in URI path rejected");
    }
    return {};
}

HttpParser::StepResult HttpParser::parse_response_line(size_t line_start, size_t line_end) {
    const std::string_view line(head_buf_.data() + line_start, line_end - line_start);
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
    const std::string_view line(head_buf_.data() + line_start, line_end - line_start);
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

    const std::string_view val_sv = val_sl.view(head_buf_);

    // Incremental semantic extraction for critical framing/routing headers.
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
    } else if (ascii_iequals(name_sv, "Transfer-Encoding")) {
        if (head_.has_transfer_encoding) {
            return fail(mode_error(), "duplicate Transfer-Encoding header");
        }
        if (!ascii_iequals(val_sv, "chunked")) {
            return fail(mode_error(), "unsupported or obfuscated Transfer-Encoding");
        }
        head_.has_transfer_encoding = true;
    } else if (mode_ == Mode::Request && ascii_iequals(name_sv, "Host")) {
        if (!head_.host.empty()) {
            return fail(ParseError::BadRequest, "duplicate Host header");
        }
        if (val_sv.empty()) {
            return fail(ParseError::BadRequest, "empty Host header");
        }
        head_.host = val_sl;
    } else if (ascii_iequals(name_sv, "Connection")) {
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
            } else if (mode_ == Mode::Request &&
                       (ascii_iequals(tok, "Host") || ascii_iequals(tok, "Content-Length"))) {
                return fail(ParseError::BadRequest,
                            "Connection header cannot nominate Host or Content-Length");
            }
            if (comma == std::string_view::npos) break;
            pos = comma + 1;
        }
    } else if (mode_ == Mode::Request && ascii_iequals(name_sv, "Expect")) {
        if (ascii_iequals(val_sv, "100-continue")) {
            head_.expect_100_continue = true;
        } else {
            return fail(ParseError::ExpectationFailed, "unsupported Expect header");
        }
    }

    return {};
}

HttpParser::StepResult HttpParser::finalize_headers() {
    // Reject simultaneous Transfer-Encoding + Content-Length (RFC 9112 §6.3 smuggling defense).
    if (head_.has_transfer_encoding && head_.has_content_length) {
        return fail(mode_error(), "both Transfer-Encoding and Content-Length present");
    }

    // Request Host validation (RFC 9112 §3.2).
    if (mode_ == Mode::Request) {
        if (head_.minor_version == 1 && head_.host.empty()) {
            return fail(ParseError::BadRequest, "missing Host header in HTTP/1.1 request");
        }
        const std::string_view scheme =
            head_.target_form == TargetForm::Absolute
                ? (ascii_iequals(head_.absolute_scheme.view(head_buf_), "https") ? "https" : "http")
                : "http";

        std::string norm_host;
        if (!head_.host.empty()) {
            if (!validate_and_normalize_host(head_.host.view(head_buf_), scheme, norm_host)) {
                return fail(ParseError::BadRequest, "invalid Host header");
            }
        }
        if (head_.target_form == TargetForm::Absolute) {
            std::string norm_abs;
            if (!validate_and_normalize_host(
                    head_.absolute_authority.view(head_buf_), scheme, norm_abs)) {
                return fail(ParseError::BadRequest, "invalid authority in absolute-form URI");
            }
            if (!norm_host.empty() && norm_host != norm_abs) {
                return fail(ParseError::BadRequest, "Host header mismatches absolute-form URI");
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
                        for (char c : ext) {
                            if (!is_valid_field_value_byte(c)) {
                                return fail(mode_error(), "invalid char in chunk extension");
                            }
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
                if (take > 0 && !sink(in.subspan(consumed, take))) {
                    return fail(mode_error(), "body sink aborted");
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

} // namespace httpccache::http
