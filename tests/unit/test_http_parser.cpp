#include "test_framework.hpp"

#include "http/cache_control.hpp"
#include "http/date.hpp"
#include "http/parser.hpp"
#include "http/serializer.hpp"

#include <array>
#include <memory>
#include <span>
#include <string>
#include <string_view>

using namespace httpccache;
using namespace httpccache::http;

namespace {

std::span<const std::byte> as_bytes_sv(std::string_view sv) noexcept {
    return std::as_bytes(std::span<const char>{sv.data(), sv.size()});
}

} // namespace

TEST(HttpParser, BasicGetAndAbsoluteForm) {
    HttpParser p(HttpParser::Mode::Request);
    constexpr std::string_view req =
        "GET /items/42?sort=asc HTTP/1.1\r\n"
        "Host: Example.COM:80\r\n"
        "Accept-Encoding: gzip, br\r\n"
        "\r\n";

    const auto r = p.consume_head(as_bytes_sv(req));
    ASSERT_EQ(r.status, HttpParser::StepStatus::HeadComplete);
    EXPECT_EQ(r.consumed, req.size());
    EXPECT_EQ(p.state(), HttpParser::State::Complete);
    EXPECT_EQ(p.head().method, Method::Get);
    EXPECT_EQ(p.head().path.view(p.head_buf()), "/items/42");
    EXPECT_EQ(p.head().query.view(p.head_buf()), "sort=asc");
    EXPECT_EQ(p.head().host.view(p.head_buf()), "Example.COM:80");
    EXPECT_TRUE(p.head().keep_alive);
    EXPECT_EQ(p.head().framing, BodyFraming::None);

    std::string norm_host;
    ASSERT_TRUE(HttpParser::validate_and_normalize_host("Example.COM:80", "http", norm_host));
    EXPECT_EQ(norm_host, "example.com");
    ASSERT_TRUE(HttpParser::validate_and_normalize_host("Example.COM:80", "https", norm_host));
    EXPECT_EQ(norm_host, "example.com:80");
    ASSERT_TRUE(HttpParser::validate_and_normalize_host("Example.COM:443", "https", norm_host));
    EXPECT_EQ(norm_host, "example.com");

    // absolute-form with matching Host
    p.reset(HttpParser::Mode::Request);
    constexpr std::string_view abs_req =
        "GET http://Example.COM:80/hello?x=1 HTTP/1.1\r\n"
        "Host: example.com\r\n"
        "\r\n";
    const auto r2 = p.consume_head(as_bytes_sv(abs_req));
    ASSERT_EQ(r2.status, HttpParser::StepStatus::HeadComplete);
    EXPECT_EQ(p.head().target_form, TargetForm::Absolute);
    EXPECT_EQ(p.head().path.view(p.head_buf()), "/hello");
    EXPECT_EQ(p.head().query.view(p.head_buf()), "x=1");
}

TEST(HttpParser, OneByteAtATimeChunkedWithExtensionsAndTrailers) {
    HttpParser p(HttpParser::Mode::Response);
    constexpr std::string_view resp =
        "HTTP/1.1 200 OK\r\n"
        "Transfer-Encoding: chunked\r\n"
        "Content-Type: text/plain\r\n"
        "\r\n"
        "5;ext=1\r\n"
        "hello\r\n"
        "6\r\n"
        " world\r\n"
        "0;last=yes\r\n"
        "X-Checksum: abc123\r\n"
        "\r\n";

    size_t pos = 0;
    bool head_done = false;
    while (pos < resp.size() && !head_done) {
        const auto r = p.consume_head(as_bytes_sv(resp.substr(pos, 1)));
        ASSERT_NE(r.status, HttpParser::StepStatus::Error);
        pos += r.consumed;
        if (r.status == HttpParser::StepStatus::HeadComplete) {
            head_done = true;
        }
    }
    ASSERT_TRUE(head_done);
    EXPECT_EQ(p.head().status_code, 200u);
    EXPECT_EQ(p.head().framing, BodyFraming::Chunked);

    std::string body;
    bool body_done = false;
    while (pos < resp.size() && !body_done) {
        const auto r = p.consume_body(as_bytes_sv(resp.substr(pos, 1)),
                                      [&](std::span<const std::byte> chunk) {
                                          body.append(reinterpret_cast<const char*>(chunk.data()),
                                                      chunk.size());
                                          return true;
                                      });
        ASSERT_NE(r.status, HttpParser::StepStatus::Error);
        pos += r.consumed;
        if (r.status == HttpParser::StepStatus::BodyComplete) {
            body_done = true;
        }
    }
    ASSERT_TRUE(body_done);
    EXPECT_EQ(pos, resp.size());
    EXPECT_EQ(body, "hello world");
    EXPECT_EQ(p.state(), HttpParser::State::Complete);
}

TEST(HttpParser, BodylessAndCloseDelimitedAndExpect) {
    // HEAD response with Content-Length: 5000 completes immediately with 0 body bytes
    HttpParser p(HttpParser::Mode::Response, {}, /*request_was_head=*/true);
    constexpr std::string_view head_resp =
        "HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n";
    auto r = p.consume_head(as_bytes_sv(head_resp));
    ASSERT_EQ(r.status, HttpParser::StepStatus::HeadComplete);
    EXPECT_EQ(p.head().framing, BodyFraming::None);
    EXPECT_EQ(p.state(), HttpParser::State::Complete);
    EXPECT_EQ(p.head().content_length, 5000ULL);

    // 304 Not Modified ignores Content-Length for body framing
    p.reset(HttpParser::Mode::Response, /*request_was_head=*/false);
    constexpr std::string_view resp304 =
        "HTTP/1.1 304 Not Modified\r\nContent-Length: 999\r\nETag: \"v1\"\r\n\r\n";
    r = p.consume_head(as_bytes_sv(resp304));
    ASSERT_EQ(r.status, HttpParser::StepStatus::HeadComplete);
    EXPECT_EQ(p.head().framing, BodyFraming::None);
    EXPECT_EQ(p.state(), HttpParser::State::Complete);

    // 204 No Content & 100 Continue
    p.reset(HttpParser::Mode::Response);
    ASSERT_EQ(p.consume_head(as_bytes_sv("HTTP/1.1 204 No Content\r\n\r\n")).status,
              HttpParser::StepStatus::HeadComplete);
    EXPECT_EQ(p.state(), HttpParser::State::Complete);

    p.reset(HttpParser::Mode::Response);
    ASSERT_EQ(p.consume_head(as_bytes_sv("HTTP/1.1 100 Continue\r\n\r\n")).status,
              HttpParser::StepStatus::HeadComplete);
    EXPECT_EQ(p.state(), HttpParser::State::Complete);

    // CloseDelimited response
    p.reset(HttpParser::Mode::Response);
    constexpr std::string_view close_resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nabc";
    r = p.consume_head(as_bytes_sv(close_resp));
    ASSERT_EQ(r.status, HttpParser::StepStatus::HeadComplete);
    EXPECT_EQ(p.head().framing, BodyFraming::CloseDelimited);
    EXPECT_FALSE(p.head().keep_alive);
    std::string body;
    auto rb = p.consume_body(as_bytes_sv(close_resp.substr(r.consumed)),
                             [&](std::span<const std::byte> c) {
                                 body.append(reinterpret_cast<const char*>(c.data()), c.size());
                                 return true;
                             });
    EXPECT_EQ(rb.status, HttpParser::StepStatus::NeedMore);
    EXPECT_EQ(p.finish_close_delimited().status, HttpParser::StepStatus::BodyComplete);
    EXPECT_EQ(body, "abc");

    // Expect: 100-continue accepted; unknown Expect -> 417
    p.reset(HttpParser::Mode::Request);
    r = p.consume_head(as_bytes_sv(
        "POST /upload HTTP/1.1\r\nHost: a.com\r\nExpect: 100-continue\r\nContent-Length: 4\r\n\r\n"));
    ASSERT_EQ(r.status, HttpParser::StepStatus::HeadComplete);
    EXPECT_TRUE(p.head().expect_100_continue);

    p.reset(HttpParser::Mode::Request);
    r = p.consume_head(as_bytes_sv(
        "POST /upload HTTP/1.1\r\nHost: a.com\r\nExpect: something-weird\r\n\r\n"));
    EXPECT_EQ(r.status, HttpParser::StepStatus::Error);
    EXPECT_EQ(r.error, ParseError::ExpectationFailed);
}

TEST(HttpDate, AllThreeRfcFormatsAndRoundTrip) {
    // Sun, 06 Nov 1994 08:49:37 GMT == 784111777
    constexpr int64_t kExpected = 784111777LL;
    EXPECT_EQ(parse_http_date("Sun, 06 Nov 1994 08:49:37 GMT"), kExpected);
    EXPECT_EQ(parse_http_date("Sunday, 06-Nov-94 08:49:37 GMT"), kExpected);
    EXPECT_EQ(parse_http_date("Sun Nov  6 08:49:37 1994"), kExpected);
    EXPECT_EQ(format_http_date(kExpected), "Sun, 06 Nov 1994 08:49:37 GMT");

    // Leap year check: 2024-02-29 valid; 2023-02-29 invalid
    EXPECT_TRUE(parse_http_date("Thu, 29 Feb 2024 12:00:00 GMT").has_value());
    EXPECT_FALSE(parse_http_date("Wed, 29 Feb 2023 12:00:00 GMT").has_value());

    // Invalid Expires values
    EXPECT_FALSE(parse_http_date("0").has_value());
    EXPECT_FALSE(parse_http_date("-1").has_value());
    EXPECT_FALSE(parse_http_date("not-a-date").has_value());
}

TEST(CacheControl, DirectivesETagVaryAndCacheStatus) {
    // Combine multiple headers, fail-closed min on duplicates, quoted values, clamp
    const std::array<std::string_view, 2> cc_vals = {
        "public, max-age=\"120\", s-maxage=60, unknown-dir=foo",
        "max-age=30, must-revalidate, private=\"X-Secret\"",
    };
    const CacheControl cc = parse_cache_control(cc_vals);
    EXPECT_TRUE(cc.is_public);
    EXPECT_TRUE(cc.is_private);
    EXPECT_TRUE(cc.must_revalidate);
    EXPECT_EQ(cc.max_age, 30LL);
    EXPECT_EQ(cc.s_maxage, 60LL);

    // Malformed max-age fails closed to 0; huge max-age clamps to 2147483647
    EXPECT_EQ(parse_cache_control("max-age=abc").max_age, 0LL);
    EXPECT_EQ(parse_cache_control("max-age=999999999999").max_age, kMaxDeltaSeconds);

    // ETag strong vs weak comparison
    EXPECT_TRUE(etag_strong_match("\"abc\"", "\"abc\""));
    EXPECT_FALSE(etag_strong_match("W/\"abc\"", "\"abc\""));
    EXPECT_TRUE(etag_weak_match("W/\"abc\"", "\"abc\""));
    EXPECT_FALSE(etag_weak_match("\"abc\"", "\"def\""));

    const std::array<std::string_view, 1> inm = {"\"x\", W/\"a,b\", \"y\""};
    EXPECT_TRUE(if_none_match_matches(inm, "\"a,b\""));
    EXPECT_FALSE(if_match_matches(inm, "\"a,b\""));
    const std::array<std::string_view, 1> star = {"*"};
    EXPECT_TRUE(if_match_matches(star, "\"anything\""));

    // Vary parsing & Accept-Encoding canonicalization (dropping q=0!)
    const std::array<std::string_view, 2> vary_hdrs = {"Accept-Encoding, Origin", "origin"};
    const ParsedVary pv = parse_vary_header(vary_hdrs);
    EXPECT_FALSE(pv.is_star);
    ASSERT_EQ(pv.fields.size(), 2u);
    EXPECT_EQ(pv.fields[0], "accept-encoding");
    EXPECT_EQ(pv.fields[1], "origin");

    const std::array<std::string_view, 1> vary_star = {"Accept-Encoding, *"};
    EXPECT_TRUE(parse_vary_header(vary_star).is_star);

    const std::array<std::string_view, 1> ae1 = {"gzip, br"};
    const std::array<std::string_view, 1> ae2 = {"BR, gzip;q=1.0"};
    const std::array<std::string_view, 1> ae3 = {"gzip, br;q=0"};
    EXPECT_EQ(canonicalize_vary_value("accept-encoding", ae1), "br, gzip");
    EXPECT_EQ(canonicalize_vary_value("accept-encoding", ae2), "br, gzip");
    EXPECT_EQ(canonicalize_vary_value("accept-encoding", ae3), "gzip");

    // RFC 9211 Cache-Status formatting
    EXPECT_EQ(format_cache_status({.proxy_name = "httpccache", .hit = true, .ttl_s = 42}),
              "httpccache; hit; ttl=42");
    EXPECT_EQ(format_cache_status({.proxy_name = "httpccache",
                                   .fwd = "miss",
                                   .stored = true,
                                   .collapsed = true}),
              "httpccache; fwd=miss; collapsed; stored");
    EXPECT_EQ(format_cache_status({.proxy_name = "httpccache",
                                   .hit = true,
                                   .ttl_s = 10,
                                   .detail = "l2-hit"}),
              "httpccache; hit; ttl=10; detail=\"l2-hit\"");
}

TEST(Serializer, HopByHopOrderingViaLoopAndDynamicPrefix) {
    // Client attempts Connection: X-Forwarded-For, X-Custom stripping attack
    HttpParser p(HttpParser::Mode::Request);
    constexpr std::string_view raw =
        "GET /api HTTP/1.1\r\n"
        "Host: Example.COM:80\r\n"
        "Connection: X-Forwarded-For, X-Custom, keep-alive\r\n"
        "X-Custom: drop-me\r\n"
        "X-Forwarded-Host: evil.com\r\n"
        "X-Original-URL: /admin\r\n"
        "X-Keep: ok\r\n"
        "\r\n";
    ASSERT_EQ(p.consume_head(as_bytes_sv(raw)).status, HttpParser::StepStatus::HeadComplete);
    EXPECT_FALSE(check_via_loop(p.head(), p.head_buf(), "httpccache", 16));

    const std::string out = serialize_upstream_request_head(
        p.head(), p.head_buf(),
        UpstreamRequestOptions{
            .method = "GET",
            .target_uri = "/api",
            .normalized_host = "example.com",
            .peer_ip = "203.0.113.5",
            .scheme = "http",
            .peer_is_trusted = false,
            .via_pseudonym = "httpccache",
            .keep_alive = true,
        });

    EXPECT_TRUE(out.find("Host: example.com\r\n") != std::string::npos);
    EXPECT_TRUE(out.find("X-Keep: ok\r\n") != std::string::npos);
    EXPECT_TRUE(out.find("X-Custom:") == std::string::npos);
    EXPECT_TRUE(out.find("X-Forwarded-Host:") == std::string::npos);
    EXPECT_TRUE(out.find("X-Original-URL:") == std::string::npos);
    // Proxy-injected X-Forwarded-For MUST survive Connection: X-Forwarded-For!
    EXPECT_TRUE(out.find("X-Forwarded-For: 203.0.113.5\r\n") != std::string::npos);
    EXPECT_TRUE(out.find("Via: 1.1 httpccache\r\n") != std::string::npos);

    // Via loop detection
    p.reset(HttpParser::Mode::Request);
    ASSERT_EQ(p.consume_head(as_bytes_sv(
        "GET / HTTP/1.1\r\nHost: a.com\r\nVia: 1.1 edge, 1.1 httpccache\r\n\r\n")).status,
        HttpParser::StepStatus::HeadComplete);
    EXPECT_TRUE(check_via_loop(p.head(), p.head_buf(), "httpccache", 16));

    // Dynamic prefix for 2-iovec writev
    const std::string prefix = format_dynamic_response_prefix({
        .status_code = 200,
        .reason = "OK",
        .age_s = 12,
        .via_value = "1.1 httpccache",
        .cache_status_value = "httpccache; hit; ttl=48",
        .keep_alive = true,
    });
    EXPECT_EQ(prefix,
              "HTTP/1.1 200 OK\r\n"
              "Age: 12\r\n"
              "Via: 1.1 httpccache\r\n"
              "Cache-Status: httpccache; hit; ttl=48\r\n"
              "Connection: keep-alive\r\n");

    // SEC4-HIGH-02: HEAD local error responses keep Content-Length but emit ZERO body bytes!
    const std::string head_412 =
        format_local_response(412, "Precondition Failed\n", true, "httpccache; hit", true);
    EXPECT_TRUE(head_412.find("HTTP/1.1 412 Precondition Failed\r\n") == 0);
    EXPECT_TRUE(head_412.find("Content-Length: 20\r\n") != std::string::npos);
    EXPECT_TRUE(head_412.ends_with("\r\n\r\n"));
    EXPECT_TRUE(head_412.find("\r\n\r\nPrecondition") == std::string::npos);
}

TEST(HttpParser, ConsumeBodySinkSelfDestructZeroUaf) {
    // SEC4-CRIT-01: Returning false from consume_body() sink after destroying the owning
    // HttpParser on the heap must NEVER touch `this` (would crash immediately under ASan!).
    // 1. BodyFixed
    {
        auto p = std::make_unique<HttpParser>(HttpParser::Mode::Response);
        constexpr std::string_view head = "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n";
        ASSERT_EQ(p->consume_head(as_bytes_sv(head)).status, HttpParser::StepStatus::HeadComplete);
        const auto res = p->consume_body(as_bytes_sv("0123456789"), [&](std::span<const std::byte>) {
            p.reset();
            return false;
        });
        EXPECT_EQ(res.status, HttpParser::StepStatus::Error);
        EXPECT_TRUE(p == nullptr);
    }
    // 2. Chunked
    {
        auto p = std::make_unique<HttpParser>(HttpParser::Mode::Response);
        constexpr std::string_view head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
        ASSERT_EQ(p->consume_head(as_bytes_sv(head)).status, HttpParser::StepStatus::HeadComplete);
        const auto res = p->consume_body(as_bytes_sv("5\r\nhello\r\n0\r\n\r\n"),
                                         [&](std::span<const std::byte>) {
                                             p.reset();
                                             return false;
                                         });
        EXPECT_EQ(res.status, HttpParser::StepStatus::Error);
        EXPECT_TRUE(p == nullptr);
    }
    // 3. CloseDelimited
    {
        auto p = std::make_unique<HttpParser>(HttpParser::Mode::Response);
        constexpr std::string_view head = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n";
        ASSERT_EQ(p->consume_head(as_bytes_sv(head)).status, HttpParser::StepStatus::HeadComplete);
        const auto res = p->consume_body(as_bytes_sv("streamed"), [&](std::span<const std::byte>) {
            p.reset();
            return false;
        });
        EXPECT_EQ(res.status, HttpParser::StepStatus::Error);
        EXPECT_TRUE(p == nullptr);
    }
}

TEST(HttpParser, ConsumeHeadZeroCopyOversized431AndErrorViewClear) {
    // SEC4-MED-01: Single-packet oversized header without trailing LF must fail immediately with
    // HeaderFieldsTooLarge instead of returning NeedMore and stalling until timeout!
    ParserLimits lim;
    lim.max_request_line_bytes = 64;
    lim.max_header_bytes = 128;
    HttpParser p(HttpParser::Mode::Request, lim);

    std::string oversized = "GET / HTTP/1.1\r\nHost: a.com\r\nX-Big: ";
    oversized.append(256, 'A'); // No \r\n at end, exceeds max_request_line + max_header + 4!
    const auto r = p.consume_head_zero_copy(as_bytes_sv(oversized));
    EXPECT_EQ(r.status, HttpParser::StepStatus::Error);
    EXPECT_EQ(r.error, ParseError::HeaderFieldsTooLarge);

    // SEC4-LOW-02: finalize_headers() failure in consume_head_zero_copy() must clear active view.
    p.reset(HttpParser::Mode::Request);
    constexpr std::string_view bad =
        "POST / HTTP/1.1\r\nHost: a.com\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n";
    const auto r2 = p.consume_head_zero_copy(as_bytes_sv(bad));
    EXPECT_EQ(r2.status, HttpParser::StepStatus::Error);
    EXPECT_TRUE(p.head_buf().empty());
}

TEST(HttpParser, ConfirmationAuditV161ViaCommentChunkExtAndClientIpVary) {
    // CONF-MED-01: Unclosed RFC 9110 §5.6.5 Via comment must fail closed (never swallow appended hops).
    {
        HttpParser p(HttpParser::Mode::Request);
        constexpr std::string_view raw =
            "GET / HTTP/1.1\r\nHost: a.com\r\nVia: 1.1 a (unclosed\r\n\r\n";
        ASSERT_EQ(p.consume_head(as_bytes_sv(raw)).status, HttpParser::StepStatus::HeadComplete);
        EXPECT_TRUE(check_via_loop(p.head(), p.head_buf(), "httpccache", 16));
    }
    {
        HttpParser p(HttpParser::Mode::Request);
        constexpr std::string_view raw =
            "GET / HTTP/1.1\r\nHost: a.com\r\nVia: 1.1 a (ok, closed)\r\n\r\n";
        ASSERT_EQ(p.consume_head(as_bytes_sv(raw)).status, HttpParser::StepStatus::HeadComplete);
        EXPECT_FALSE(check_via_loop(p.head(), p.head_buf(), "httpccache", 16));
    }

    // Strict RFC 9112 §7.1.1 chunk-ext: reject trailing OWS before CRLF, allow valid extensions.
    for (std::string_view bad_ext : {"5;a=1  \r\nhello\r\n0\r\n\r\n", "5;foo \r\nhello\r\n0\r\n\r\n"}) {
        HttpParser p(HttpParser::Mode::Request);
        constexpr std::string_view head =
            "POST / HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: chunked\r\n\r\n";
        ASSERT_EQ(p.consume_head(as_bytes_sv(head)).status, HttpParser::StepStatus::HeadComplete);
        const auto br = p.consume_body(as_bytes_sv(bad_ext), [](std::span<const std::byte>) { return true; });
        EXPECT_EQ(br.status, HttpParser::StepStatus::Error);
    }
    {
        HttpParser p(HttpParser::Mode::Request);
        constexpr std::string_view head =
            "POST / HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: chunked\r\n\r\n";
        ASSERT_EQ(p.consume_head(as_bytes_sv(head)).status, HttpParser::StepStatus::HeadComplete);
        const auto br = p.consume_body(
            as_bytes_sv("5;a=1;b=\"x\"\r\nhello\r\n0\r\n\r\n"),
            [](std::span<const std::byte>) { return true; });
        EXPECT_EQ(br.status, HttpParser::StepStatus::BodyComplete);
    }

    // CDN client-IP headers must be flagged unconditionally (even when peer_is_trusted == true).
    EXPECT_TRUE(is_proxy_rewritten_header("CF-Connecting-IP", /*peer_is_trusted=*/true));
    EXPECT_TRUE(is_proxy_rewritten_header("True-Client-IP", /*peer_is_trusted=*/true));
    EXPECT_TRUE(is_proxy_rewritten_header("Fastly-Client-IP", /*peer_is_trusted=*/true));

    // V1611-LOW-01: HTTP/1.0 absolute-form request omitting Host populates normalized_host.
    {
        HttpParser p(HttpParser::Mode::Request);
        const std::string_view raw = "GET http://Example.COM:80/foo HTTP/1.0\r\n\r\n";
        ASSERT_EQ(p.consume_head(as_bytes_sv(raw)).status, HttpParser::StepStatus::HeadComplete);
        EXPECT_EQ(p.head().normalized_host, "example.com");
        EXPECT_EQ(p.head().normalized_host_scheme, "http");
    }
}

TEST(Serializer, ProtectedSecurityAndCorsHeadersResistConnectionStripping) {
    constexpr std::array<std::string_view, 9> kProtectedHeaders = {
        "X-Frame-Options",
        "Referrer-Policy",
        "Permissions-Policy",
        "Cross-Origin-Opener-Policy",
        "Cross-Origin-Embedder-Policy",
        "Cross-Origin-Resource-Policy",
        "Access-Control-Allow-Credentials",
        "Access-Control-Allow-Methods",
        "Access-Control-Allow-Headers",
    };

    for (std::string_view hdr : kProtectedHeaders) {
        EXPECT_TRUE(is_protected_end_to_end_header(hdr));
    }
    EXPECT_TRUE(is_protected_end_to_end_header("x-frame-options"));
    EXPECT_TRUE(is_protected_end_to_end_header("CROSS-ORIGIN-OPENER-POLICY"));
    EXPECT_FALSE(is_protected_end_to_end_header("X-Hop-Only"));

    // Verify collect_connection_nominated() refuses to strip any of the 9 security/CORS headers,
    // while still nominating unprotected hop-by-hop custom headers.
    HttpParser p(HttpParser::Mode::Response);
    constexpr std::string_view resp =
        "HTTP/1.1 200 OK\r\n"
        "Content-Length: 2\r\n"
        "Connection: X-Frame-Options, referrer-policy, Permissions-Policy, "
        "Cross-Origin-Opener-Policy, Cross-Origin-Embedder-Policy, "
        "Cross-Origin-Resource-Policy, Access-Control-Allow-Credentials, "
        "Access-Control-Allow-Methods, Access-Control-Allow-Headers, X-Hop-Only\r\n"
        "X-Frame-Options: DENY\r\n"
        "Referrer-Policy: no-referrer\r\n"
        "Permissions-Policy: geolocation=()\r\n"
        "Cross-Origin-Opener-Policy: same-origin\r\n"
        "Cross-Origin-Embedder-Policy: require-corp\r\n"
        "Cross-Origin-Resource-Policy: same-origin\r\n"
        "Access-Control-Allow-Credentials: true\r\n"
        "Access-Control-Allow-Methods: GET, HEAD\r\n"
        "Access-Control-Allow-Headers: Content-Type\r\n"
        "X-Hop-Only: strip-me\r\n"
        "\r\n";

    ASSERT_EQ(p.consume_head(as_bytes_sv(resp)).status, HttpParser::StepStatus::HeadComplete);

    const auto nominated = collect_connection_nominated(p.head(), p.head_buf());
    ASSERT_EQ(nominated.size(), 1u);
    EXPECT_EQ(nominated[0], "x-hop-only");

    const std::string serialized =
        serialize_static_response_headers(p.head(), p.head_buf(), 2u, false, 200);
    EXPECT_TRUE(serialized.find("X-Frame-Options: DENY\r\n") != std::string::npos);
    EXPECT_TRUE(serialized.find("Referrer-Policy: no-referrer\r\n") != std::string::npos);
    EXPECT_TRUE(serialized.find("Permissions-Policy: geolocation=()\r\n") != std::string::npos);
    EXPECT_TRUE(serialized.find("Cross-Origin-Opener-Policy: same-origin\r\n") != std::string::npos);
    EXPECT_TRUE(serialized.find("Cross-Origin-Embedder-Policy: require-corp\r\n") !=
                std::string::npos);
    EXPECT_TRUE(serialized.find("Cross-Origin-Resource-Policy: same-origin\r\n") !=
                std::string::npos);
    EXPECT_TRUE(serialized.find("Access-Control-Allow-Credentials: true\r\n") != std::string::npos);
    EXPECT_TRUE(serialized.find("Access-Control-Allow-Methods: GET, HEAD\r\n") !=
                std::string::npos);
    EXPECT_TRUE(serialized.find("Access-Control-Allow-Headers: Content-Type\r\n") !=
                std::string::npos);
    EXPECT_TRUE(serialized.find("X-Hop-Only:") == std::string::npos);

    // MED-07: Newly added targeted cache-control, range, CORS, and security headers are protected
    constexpr std::array<std::string_view, 8> kMed07ProtectedHeaders = {
        "CDN-Cache-Control",
        "Surrogate-Control",
        "Surrogate-Key",
        "Clear-Site-Data",
        "Content-Range",
        "Access-Control-Expose-Headers",
        "Access-Control-Max-Age",
        "Content-Security-Policy-Report-Only",
    };
    for (std::string_view hdr : kMed07ProtectedHeaders) {
        EXPECT_TRUE(is_protected_end_to_end_header(hdr));
    }
    EXPECT_TRUE(is_protected_end_to_end_header("cdn-cache-control"));
    EXPECT_TRUE(is_protected_end_to_end_header("SURROGATE-CONTROL"));
    EXPECT_TRUE(is_protected_end_to_end_header("surrogate-key"));

    HttpParser p2(HttpParser::Mode::Response);
    constexpr std::string_view resp2 =
        "HTTP/1.1 304 Not Modified\r\n"
        "Connection: CDN-Cache-Control, Surrogate-Control, Surrogate-Key, Clear-Site-Data, "
        "Content-Range, Access-Control-Expose-Headers, Access-Control-Max-Age, "
        "Content-Security-Policy-Report-Only, X-Drop\r\n"
        "CDN-Cache-Control: no-store\r\n"
        "X-Drop: bye\r\n"
        "\r\n";
    ASSERT_EQ(p2.consume_head(as_bytes_sv(resp2)).status, HttpParser::StepStatus::HeadComplete);
    const auto nom2 = collect_connection_nominated(p2.head(), p2.head_buf());
    ASSERT_EQ(nom2.size(), 1u);
    EXPECT_EQ(nom2[0], "x-drop");
}

TEST(HttpParser, V221TraceHeaderFlagsAndStaticStripXRequestId) {
    // 1. Header flags kHdrRequestId & kHdrTraceparent set during parsing without extra scan.
    {
        HttpParser p(HttpParser::Mode::Request);
        constexpr std::string_view req_plain =
            "GET /plain HTTP/1.1\r\n"
            "Host: example.com\r\n"
            "User-Agent: test\r\n"
            "\r\n";
        ASSERT_EQ(p.consume_head(as_bytes_sv(req_plain)).status,
                  HttpParser::StepStatus::HeadComplete);
        EXPECT_TRUE(p.head().flags_populated);
        EXPECT_FALSE(p.head().has_flag(kHdrRequestId));
        EXPECT_FALSE(p.head().has_flag(kHdrTraceparent));
    }
    {
        HttpParser p(HttpParser::Mode::Request);
        constexpr std::string_view req_traced =
            "GET /traced HTTP/1.1\r\n"
            "Host: example.com\r\n"
            "x-request-id: req-12345\r\n"
            "Traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\r\n"
            "\r\n";
        ASSERT_EQ(p.consume_head(as_bytes_sv(req_traced)).status,
                  HttpParser::StepStatus::HeadComplete);
        EXPECT_TRUE(p.head().has_flag(kHdrRequestId));
        EXPECT_TRUE(p.head().has_flag(kHdrTraceparent));
    }

    // 2. Both serialize_static_response_headers() overloads strip origin-echoed X-Request-Id!
    {
        HttpParser p(HttpParser::Mode::Response);
        constexpr std::string_view resp =
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: text/plain\r\n"
            "X-Request-Id: client-A-secret-id\r\n"
            "x-request-id: client-A-dup\r\n"
            "X-Custom: keep-me\r\n"
            "Content-Length: 2\r\n"
            "\r\n";
        ASSERT_EQ(p.consume_head(as_bytes_sv(resp)).status, HttpParser::StepStatus::HeadComplete);
        const std::string s1 =
            serialize_static_response_headers(p.head(), p.head_buf(), 2u, false, 200);
        EXPECT_EQ(s1.find("X-Request-Id"), std::string::npos);
        EXPECT_EQ(s1.find("x-request-id"), std::string::npos);
        EXPECT_EQ(s1.find("client-A"), std::string::npos);
        EXPECT_NE(s1.find("X-Custom: keep-me\r\n"), std::string::npos);

        const std::vector<OwnedHeader> owned = {
            {"Content-Type", "text/plain"},
            {"X-Request-Id", "client-A-secret-id"},
            {"x-request-id", "client-A-dup"},
            {"X-Custom", "keep-me"},
        };
        const std::string s2 = serialize_static_response_headers(owned, 2u, false, 200);
        EXPECT_EQ(s2.find("X-Request-Id"), std::string::npos);
        EXPECT_EQ(s2.find("x-request-id"), std::string::npos);
        EXPECT_EQ(s2.find("client-A"), std::string::npos);
        EXPECT_NE(s2.find("X-Custom: keep-me\r\n"), std::string::npos);
    }
}
