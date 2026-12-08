#include "test_framework.hpp"

#include "http/parser.hpp"
#include "http/serializer.hpp"

#include <span>
#include <string>
#include <string_view>

using namespace httpccache::http;

namespace {

std::span<const std::byte> as_bytes_sv(std::string_view sv) noexcept {
    return std::as_bytes(std::span<const char>{sv.data(), sv.size()});
}

ParseError parse_request_error_copy(std::string_view raw, ParserLimits limits = {}) {
    HttpParser p(HttpParser::Mode::Request, limits);
    const auto r = p.consume_head(as_bytes_sv(raw));
    if (r.status == HttpParser::StepStatus::Error) {
        return r.error;
    }
    if (r.status == HttpParser::StepStatus::HeadComplete &&
        p.state() != HttpParser::State::Complete) {
        const auto rb = p.consume_body(as_bytes_sv(raw.substr(r.consumed)),
                                       [](std::span<const std::byte>) { return true; });
        if (rb.status == HttpParser::StepStatus::Error) {
            return rb.error;
        }
    }
    return ParseError::None;
}

ParseError parse_request_error_zc(std::string_view raw, ParserLimits limits = {}) {
    HttpParser p(HttpParser::Mode::Request, limits);
    const auto r = p.consume_head_zero_copy(as_bytes_sv(raw));
    if (r.status == HttpParser::StepStatus::Error) {
        return r.error;
    }
    if (r.status == HttpParser::StepStatus::HeadComplete &&
        p.state() != HttpParser::State::Complete) {
        const auto rb = p.consume_body(as_bytes_sv(raw.substr(r.consumed)),
                                       [](std::span<const std::byte>) { return true; });
        if (rb.status == HttpParser::StepStatus::Error) {
            return rb.error;
        }
    }
    return ParseError::None;
}

// VER-02: Run EVERY smuggling vector through BOTH consume_head() and consume_head_zero_copy()
// and verify identical decisions so zero-copy hot-path parser can never diverge!
ParseError parse_request_error(std::string_view raw, ParserLimits limits = {}) {
    const auto e1 = parse_request_error_copy(raw, limits);
    const auto e2 = parse_request_error_zc(raw, limits);
    if (e1 != e2) {
        return ParseError::BadGateway; // Request parser never returns 502; flags copy vs zero-copy divergence
    }
    return e1;
}

ParseError parse_response_error(std::string_view raw, ParserLimits limits = {}) {
    HttpParser p(HttpParser::Mode::Response, limits);
    const auto r = p.consume_head(as_bytes_sv(raw));
    if (r.status == HttpParser::StepStatus::Error) {
        return r.error;
    }
    if (r.status == HttpParser::StepStatus::HeadComplete &&
        p.state() != HttpParser::State::Complete) {
        const auto rb = p.consume_body(as_bytes_sv(raw.substr(r.consumed)),
                                       [](std::span<const std::byte>) { return true; });
        if (rb.status == HttpParser::StepStatus::Error) {
            return rb.error;
        }
    }
    return ParseError::None;
}

} // namespace

TEST(Smuggling, ContentLengthAndTransferEncodingConflicts) {
    // CL + TE coexistence
    EXPECT_EQ(parse_request_error(
                  "POST / HTTP/1.1\r\nHost: a.com\r\nContent-Length: 5\r\n"
                  "Transfer-Encoding: chunked\r\n\r\n"),
              ParseError::BadRequest);
    // TE + CL coexistence
    EXPECT_EQ(parse_request_error(
                  "POST / HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: chunked\r\n"
                  "Content-Length: 5\r\n\r\n"),
              ParseError::BadRequest);
    // Duplicate Content-Length (same or differing values)
    EXPECT_EQ(parse_request_error(
                  "POST / HTTP/1.1\r\nHost: a.com\r\nContent-Length: 5\r\n"
                  "Content-Length: 5\r\n\r\n"),
              ParseError::BadRequest);
    // Comma-separated / signed / spaced Content-Length
    EXPECT_EQ(parse_request_error(
                  "POST / HTTP/1.1\r\nHost: a.com\r\nContent-Length: 5, 5\r\n\r\n"),
              ParseError::BadRequest);
    EXPECT_EQ(parse_request_error(
                  "POST / HTTP/1.1\r\nHost: a.com\r\nContent-Length: +5\r\n\r\n"),
              ParseError::BadRequest);
    // Obfuscated / duplicate Transfer-Encoding
    EXPECT_EQ(parse_request_error(
                  "POST / HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: xchunked\r\n\r\n"),
              ParseError::BadRequest);
    EXPECT_EQ(parse_request_error(
                  "POST / HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: gzip, chunked\r\n\r\n"),
              ParseError::BadRequest);
    EXPECT_EQ(parse_request_error(
                  "POST / HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: chunked\r\n"
                  "Transfer-Encoding: chunked\r\n\r\n"),
              ParseError::BadRequest);

    // Same smuggling protections apply to upstream responses (yielding 502 Bad Gateway)
    EXPECT_EQ(parse_response_error(
                  "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n"),
              ParseError::BadGateway);
    EXPECT_EQ(parse_response_error(
                  "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nContent-Length: 4\r\n\r\n"),
              ParseError::BadGateway);
}

TEST(Smuggling, LineEndingsObsFoldWhitespaceAndControls) {
    // Bare LF in request line or header
    EXPECT_EQ(parse_request_error("GET / HTTP/1.1\nHost: a.com\r\n\r\n"),
              ParseError::BadRequest);
    EXPECT_EQ(parse_request_error("GET / HTTP/1.1\r\nHost: a.com\n\r\n"),
              ParseError::BadRequest);
    // Bare CR
    EXPECT_EQ(parse_request_error("GET / HTTP/1.1\rHost: a.com\r\n\r\n"),
              ParseError::BadRequest);
    // obs-fold continuation header
    EXPECT_EQ(parse_request_error("GET / HTTP/1.1\r\nHost: a.com\r\n folded: yes\r\n\r\n"),
              ParseError::BadRequest);
    // Whitespace before colon
    EXPECT_EQ(parse_request_error("GET / HTTP/1.1\r\nHost : a.com\r\n\r\n"),
              ParseError::BadRequest);
    // NUL byte in header value
    const std::string nul_req = std::string("GET / HTTP/1.1\r\nHost: a.com\r\nX-A: b") +
                                std::string(1, '\0') + "c\r\n\r\n";
    EXPECT_EQ(parse_request_error(nul_req), ParseError::BadRequest);
    // DEL control char in header value
    EXPECT_EQ(parse_request_error("GET / HTTP/1.1\r\nHost: a.com\r\nX-A: b\x7f\r\n\r\n"),
              ParseError::BadRequest);
}

TEST(Smuggling, HostUriMethodsAndProtectedConnection) {
    // Missing Host in HTTP/1.1
    EXPECT_EQ(parse_request_error("GET / HTTP/1.1\r\n\r\n"), ParseError::BadRequest);
    // Duplicate Host
    EXPECT_EQ(parse_request_error("GET / HTTP/1.1\r\nHost: a.com\r\nHost: b.com\r\n\r\n"),
              ParseError::BadRequest);
    // Authority mismatch between absolute-form and Host
    EXPECT_EQ(parse_request_error(
                  "GET http://a.com/x HTTP/1.1\r\nHost: b.com\r\n\r\n"),
              ParseError::BadRequest);
    // Userinfo in absolute-form
    EXPECT_EQ(parse_request_error(
                  "GET http://user@a.com/x HTTP/1.1\r\nHost: a.com\r\n\r\n"),
              ParseError::BadRequest);
    // Fragment '#' and bad percent-encoding
    EXPECT_EQ(parse_request_error("GET /a#frag HTTP/1.1\r\nHost: a.com\r\n\r\n"),
              ParseError::BadRequest);
    EXPECT_EQ(parse_request_error("GET /a%ZZ HTTP/1.1\r\nHost: a.com\r\n\r\n"),
              ParseError::BadRequest);
    // Dot-segment path traversal rejected by default
    EXPECT_EQ(parse_request_error("GET /static/../admin HTTP/1.1\r\nHost: a.com\r\n\r\n"),
              ParseError::BadRequest);
    // Connection nominating Host or Content-Length
    EXPECT_EQ(parse_request_error(
                  "GET / HTTP/1.1\r\nHost: a.com\r\nConnection: Host\r\n\r\n"),
              ParseError::BadRequest);
    EXPECT_EQ(parse_request_error(
                  "GET / HTTP/1.1\r\nHost: a.com\r\nConnection: Content-Length\r\n\r\n"),
              ParseError::BadRequest);
    // Disallowed methods TRACE & CONNECT -> 405
    EXPECT_EQ(parse_request_error("TRACE / HTTP/1.1\r\nHost: a.com\r\n\r\n"),
              ParseError::MethodNotAllowed);
    EXPECT_EQ(parse_request_error("CONNECT a.com:443 HTTP/1.1\r\nHost: a.com:443\r\n\r\n"),
              ParseError::MethodNotAllowed);
    // Unsupported HTTP versions -> 505
    EXPECT_EQ(parse_request_error("GET / HTTP/2.0\r\nHost: a.com\r\n\r\n"),
              ParseError::VersionNotSupported);
}

TEST(Smuggling, ResourceLimitsAndMalformedChunks) {
    ParserLimits tight{};
    tight.max_request_line_bytes = 32;
    tight.max_header_bytes = 64;
    tight.max_headers_count = 3;

    EXPECT_EQ(parse_request_error(
                  "GET /very-long-path-exceeding-32-bytes HTTP/1.1\r\nHost: a.com\r\n\r\n", tight),
              ParseError::UriTooLong);
    EXPECT_EQ(parse_request_error(
                  "GET / HTTP/1.1\r\nHost: a.com\r\nA: 1\r\nB: 2\r\nC: 3\r\n\r\n", tight),
              ParseError::HeaderFieldsTooLarge);

    // Malformed chunk size (leading space, sign, overflow, missing CRLF after chunk)
    EXPECT_EQ(parse_request_error(
                  "POST / HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: chunked\r\n\r\n"
                  " 5\r\nhello\r\n0\r\n\r\n"),
              ParseError::BadRequest);
    EXPECT_EQ(parse_request_error(
                  "POST / HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: chunked\r\n\r\n"
                  "10000000000000000\r\n"),
              ParseError::BadRequest);
    EXPECT_EQ(parse_request_error(
                  "POST / HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: chunked\r\n\r\n"
                  "5\r\nhelloXX0\r\n\r\n"),
              ParseError::BadRequest);
}

TEST(Smuggling, AuditHardeningEncodedTraversalPortsAndFraming) {
    // SEC-08: percent-encoded dot segments, encoded slash/backslash/NUL, and matrix params
    EXPECT_EQ(parse_request_error("GET /%2e%2e/admin HTTP/1.1\r\nHost: a.com\r\n\r\n"),
              ParseError::BadRequest);
    EXPECT_EQ(parse_request_error("GET /static/..;/admin HTTP/1.1\r\nHost: a.com\r\n\r\n"),
              ParseError::BadRequest);
    EXPECT_EQ(parse_request_error("GET /a%2fb HTTP/1.1\r\nHost: a.com\r\n\r\n"),
              ParseError::BadRequest);
    EXPECT_EQ(parse_request_error("GET /a%5cb HTTP/1.1\r\nHost: a.com\r\n\r\n"),
              ParseError::BadRequest);
    EXPECT_EQ(parse_request_error("GET /a%00b HTTP/1.1\r\nHost: a.com\r\n\r\n"),
              ParseError::BadRequest);

    // SEC-16: leading-zero port and malformed IPv6 authority rejected
    EXPECT_EQ(parse_request_error("GET / HTTP/1.1\r\nHost: a.com:08080\r\n\r\n"),
              ParseError::BadRequest);
    EXPECT_EQ(parse_request_error("GET / HTTP/1.1\r\nHost: [1:2:3:4:5:6:7:8:9]\r\n\r\n"),
              ParseError::BadRequest);

    // SEC-17: HTTP/1.0 Transfer-Encoding, 101 Switching Protocols, 204+CL, 304+TE
    EXPECT_EQ(parse_request_error(
                  "POST / HTTP/1.0\r\nHost: a.com\r\nTransfer-Encoding: chunked\r\n\r\n"),
              ParseError::BadRequest);
    EXPECT_EQ(parse_response_error("HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"),
              ParseError::BadGateway);
    EXPECT_EQ(parse_response_error("HTTP/1.1 101 Switching Protocols\r\n\r\n"),
              ParseError::BadGateway);
    EXPECT_EQ(parse_response_error("HTTP/1.1 204 No Content\r\nContent-Length: 5\r\n\r\n"),
              ParseError::BadGateway);
    EXPECT_EQ(parse_response_error("HTTP/1.1 304 Not Modified\r\nTransfer-Encoding: chunked\r\n\r\n"),
              ParseError::BadGateway);
}

TEST(Smuggling, V16GapHardeningPathsChunksHostsAndVersion) {
    // GAP-HIGH-05: Encoded NUL/slash/backslash and matrix dot segments rejected even when
    // reject_dot_segments = false!
    ParserLimits allow_dots{};
    allow_dots.reject_dot_segments = false;
    EXPECT_EQ(parse_request_error("GET /a%00b HTTP/1.1\r\nHost: a.com\r\n\r\n", allow_dots),
              ParseError::BadRequest);
    EXPECT_EQ(parse_request_error("GET /a%2fb HTTP/1.1\r\nHost: a.com\r\n\r\n", allow_dots),
              ParseError::BadRequest);
    EXPECT_EQ(parse_request_error("GET /a%5cb HTTP/1.1\r\nHost: a.com\r\n\r\n", allow_dots),
              ParseError::BadRequest);
    EXPECT_EQ(parse_request_error("GET /static/..;/admin HTTP/1.1\r\nHost: a.com\r\n\r\n", allow_dots),
              ParseError::BadRequest);
    // Plain dot segment IS allowed when reject_dot_segments = false (collapsed in key normalization)
    EXPECT_EQ(parse_request_error("GET /static/../ok HTTP/1.1\r\nHost: a.com\r\n\r\n", allow_dots),
              ParseError::None);

    // GAP-HIGH-06: Leading dot, double dot, bare dot rejected; single trailing FQDN dot normalized
    EXPECT_EQ(parse_request_error("GET / HTTP/1.1\r\nHost: .a.com\r\n\r\n"),
              ParseError::BadRequest);
    EXPECT_EQ(parse_request_error("GET / HTTP/1.1\r\nHost: a..com\r\n\r\n"),
              ParseError::BadRequest);
    EXPECT_EQ(parse_request_error("GET / HTTP/1.1\r\nHost: .\r\n\r\n"),
              ParseError::BadRequest);
    std::string norm_fqdn;
    EXPECT_TRUE(HttpParser::validate_and_normalize_host("Example.COM.", "http", norm_fqdn));
    EXPECT_EQ(norm_fqdn, "example.com");

    // GAP-MED-03: Malformed chunk extensions rejected (CTL, unclosed quote, bad token)
    EXPECT_EQ(parse_request_error(
                  "POST / HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: chunked\r\n\r\n"
                  "5;ext=\"unclosed\r\nhello\r\n0\r\n\r\n"),
              ParseError::BadRequest);
    EXPECT_EQ(parse_request_error(
                  "POST / HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: chunked\r\n\r\n"
                  "5;bad name=1\r\nhello\r\n0\r\n\r\n"),
              ParseError::BadRequest);
    EXPECT_EQ(parse_request_error(
                  "POST / HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: chunked\r\n\r\n"
                  "5;ext=\"ok\\\"\";flag\r\nhello\r\n0\r\n\r\n"),
              ParseError::None);

    // GAP-LOW-03: Malformed HTTP/version gets 400; strict HTTP/DIGIT.DIGIT != 1.0/1.1 gets 505
    EXPECT_EQ(parse_request_error("GET / HTTP/1.99\r\nHost: a.com\r\n\r\n"),
              ParseError::BadRequest);
    EXPECT_EQ(parse_request_error("GET / HTTP/2.0\r\nHost: a.com\r\n\r\n"),
              ParseError::VersionNotSupported);

    // GAP-LOW-01: Protected end-to-end headers nominated in Connection are NEVER stripped by serializer
    {
        const std::string raw =
            "GET / HTTP/1.1\r\nHost: a.com\r\nConnection: Content-Type, Location\r\n"
            "Content-Type: text/plain\r\nLocation: /next\r\n\r\n";
        HttpParser p(HttpParser::Mode::Request);
        ASSERT_EQ(p.consume_head(as_bytes_sv(raw)).status, HttpParser::StepStatus::HeadComplete);
        const auto nominated = collect_connection_nominated(p.head(), p.head_buf());
        EXPECT_TRUE(nominated.empty());
    }

    // GAP-LOW-02: Start-line CR/LF split at exact max_request_line_bytes boundary
    {
        ParserLimits lim{};
        lim.max_request_line_bytes = 16; // "GET / HTTP/1.1\r\n" is exactly 16 bytes
        HttpParser p(HttpParser::Mode::Request, lim);
        const std::string req = "GET / HTTP/1.1\r\nHost: a.com\r\n\r\n";
        for (size_t i = 0; i < req.size(); ++i) {
            const auto r = p.consume_head(as_bytes_sv(std::string_view(&req[i], 1)));
            EXPECT_NE(r.status, HttpParser::StepStatus::Error);
            if (r.status == HttpParser::StepStatus::HeadComplete) break;
        }
        EXPECT_EQ(p.state(), HttpParser::State::Complete);
    }
}
