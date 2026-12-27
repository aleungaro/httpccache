#include "test_framework.hpp"

#include "cache/key.hpp"
#include "cache/policy.hpp"
#include "http/date.hpp"
#include "http/parser.hpp"
#include "util/clock.hpp"

#include <chrono>
#include <span>
#include <string>
#include <string_view>

using namespace httpccache;
using namespace httpccache::cache;
using namespace httpccache::http;

namespace {

std::span<const std::byte> as_bytes_sv(std::string_view sv) noexcept {
    return std::as_bytes(std::span<const char>{sv.data(), sv.size()});
}

HttpParser parse_req(std::string_view raw) {
    HttpParser p(HttpParser::Mode::Request);
    const auto r = p.consume_head(as_bytes_sv(raw));
    (void)r;
    return p;
}

HttpParser parse_resp(std::string_view raw, bool was_head = false) {
    HttpParser p(HttpParser::Mode::Response, {}, was_head);
    const auto r = p.consume_head(as_bytes_sv(raw));
    (void)r;
    return p;
}

} // namespace

TEST(CacheKey, NormalizationTrustedProxyAndSameOriginResolution) {
    config::ServerConfig srv;
    srv.default_scheme = "http";
    auto cidr = config::parse_cidr("10.0.0.0/8");
    ASSERT_OK(cidr);
    srv.trusted_proxies.push_back(*cidr);

    // Trusted proxy X-Forwarded-Proto: https strips :443, keeps :80
    auto p1 = parse_req("GET /items?a=1 HTTP/1.1\r\nHost: Example.COM:443\r\n"
                        "X-Forwarded-Proto: https\r\n\r\n");
    auto t1 = normalize_request_target(p1.head(), p1.head_buf(), "10.1.2.3", srv);
    ASSERT_OK(t1);
    EXPECT_EQ(t1->scheme, "https");
    EXPECT_EQ(t1->normalized_authority, "example.com");
    EXPECT_EQ(t1->target_uri, "/items?a=1");
    EXPECT_TRUE(t1->peer_is_trusted);

    // Untrusted peer X-Forwarded-Proto is ignored -> default_scheme "http"
    auto t2 = normalize_request_target(p1.head(), p1.head_buf(), "203.0.113.9", srv);
    ASSERT_OK(t2);
    EXPECT_EQ(t2->scheme, "http");
    EXPECT_EQ(t2->normalized_authority, "example.com:443");
    EXPECT_FALSE(t2->peer_is_trusted);

    // Same-origin RFC 3986 resolution for §4.4 Location / Content-Location
    EXPECT_EQ(resolve_same_origin_target("http", "example.com", "/items/1", "/items/2#frag"),
              "/items/2");
    EXPECT_EQ(resolve_same_origin_target("http", "example.com", "/dir/sub/a", "../b?x=1"),
              "/dir/b?x=1");
    EXPECT_EQ(resolve_same_origin_target("http", "example.com", "/a", "http://Example.COM:80/c"),
              "/c");
    // Cross-origin or cross-scheme must return nullopt!
    EXPECT_FALSE(
        resolve_same_origin_target("http", "example.com", "/a", "https://example.com/c").has_value());
    EXPECT_FALSE(
        resolve_same_origin_target("http", "example.com", "/a", "http://evil.com/c").has_value());
}

TEST(CachePolicy, StorabilityMatrixRfc9111) {
    config::CacheConfig cfg;
    FakeClock clk(1'700'000'000, 10'000'000'000LL);
    const MonotonicNs t0 = clk.now_mono_ns();
    const int64_t wall = clk.now_wall_epoch_s();

    auto get_req = parse_req("GET /page HTTP/1.1\r\nHost: a.com\r\n\r\n");

    // 1. Standard s-maxage overrides max-age & Expires
    auto r1 = parse_resp("HTTP/1.1 200 OK\r\nCache-Control: max-age=300, s-maxage=15\r\n"
                         "Expires: Wed, 21 Oct 2035 07:28:00 GMT\r\nContent-Length: 4\r\n\r\n");
    const auto d1 = evaluate_storability(get_req.head(), get_req.head_buf(), r1.head(), r1.head_buf(),
                                         4, true, t0, t0, wall, cfg);
    EXPECT_TRUE(d1.should_store);
    EXPECT_EQ(d1.freshness_lifetime_s, 15);
    EXPECT_TRUE(d1.forbid_stale); // s-maxage implies must not serve stale

    // 2. Request no-store -> never store
    auto ns_req = parse_req("GET /page HTTP/1.1\r\nHost: a.com\r\nCache-Control: no-store\r\n\r\n");
    EXPECT_FALSE(evaluate_storability(ns_req.head(), ns_req.head_buf(), r1.head(), r1.head_buf(),
                                      4, true, t0, t0, wall, cfg)
                     .should_store);

    // 3. Response private (including qualified private="X") -> never store, mark HitForMiss
    auto r_priv = parse_resp(
        "HTTP/1.1 200 OK\r\nCache-Control: public, max-age=60, private=\"X-Tok\"\r\nContent-Length: 4\r\n\r\n");
    const auto d_priv = evaluate_storability(get_req.head(), get_req.head_buf(), r_priv.head(),
                                             r_priv.head_buf(), 4, true, t0, t0, wall, cfg);
    EXPECT_FALSE(d_priv.should_store);
    EXPECT_TRUE(d_priv.should_mark_hit_for_miss);

    // 4. Set-Cookie default policy=NoStore blocks storing even with public, max-age=60
    auto r_sc = parse_resp(
        "HTTP/1.1 200 OK\r\nCache-Control: public, max-age=60\r\nSet-Cookie: sid=abc\r\nContent-Length: 4\r\n\r\n");
    EXPECT_FALSE(evaluate_storability(get_req.head(), get_req.head_buf(), r_sc.head(), r_sc.head_buf(),
                                      4, true, t0, t0, wall, cfg)
                     .should_store);

    // 5. Authorization: max-age alone NOT enough; s-maxage / public / must-revalidate IS enough
    auto auth_req = parse_req("GET /me HTTP/1.1\r\nHost: a.com\r\nAuthorization: Bearer x\r\n\r\n");
    auto r_ma = parse_resp("HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nContent-Length: 4\r\n\r\n");
    EXPECT_FALSE(evaluate_storability(auth_req.head(), auth_req.head_buf(), r_ma.head(), r_ma.head_buf(),
                                      4, true, t0, t0, wall, cfg)
                     .should_store);
    auto r_pub = parse_resp("HTTP/1.1 200 OK\r\nCache-Control: public, max-age=60\r\nContent-Length: 4\r\n\r\n");
    EXPECT_TRUE(evaluate_storability(auth_req.head(), auth_req.head_buf(), r_pub.head(), r_pub.head_buf(),
                                     4, true, t0, t0, wall, cfg)
                    .should_store);

    // 6. Response no-cache with ETag -> store with requires_revalidation=true; without validator -> don't store
    auto r_nc_etag = parse_resp(
        "HTTP/1.1 200 OK\r\nCache-Control: no-cache\r\nETag: \"v1\"\r\nContent-Length: 4\r\n\r\n");
    const auto d_nc = evaluate_storability(get_req.head(), get_req.head_buf(), r_nc_etag.head(),
                                           r_nc_etag.head_buf(), 4, true, t0, t0, wall, cfg);
    EXPECT_TRUE(d_nc.should_store);
    EXPECT_TRUE(d_nc.requires_revalidation);

    auto r_nc_no_val = parse_resp("HTTP/1.1 200 OK\r\nCache-Control: no-cache\r\nContent-Length: 4\r\n\r\n");
    EXPECT_FALSE(evaluate_storability(get_req.head(), get_req.head_buf(), r_nc_no_val.head(),
                                      r_nc_no_val.head_buf(), 4, true, t0, t0, wall, cfg)
                     .should_store);

    // 7. Vary: * -> never store
    auto r_vstar = parse_resp(
        "HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nVary: Accept-Encoding, *\r\nContent-Length: 4\r\n\r\n");
    EXPECT_FALSE(evaluate_storability(get_req.head(), get_req.head_buf(), r_vstar.head(),
                                      r_vstar.head_buf(), 4, true, t0, t0, wall, cfg)
                     .should_store);

    // 8. Default heuristic_freshness_enabled=false refuses bare 200 OK without CC/Expires
    auto r_bare = parse_resp("HTTP/1.1 200 OK\r\nLast-Modified: Sun, 06 Nov 1994 08:49:37 GMT\r\nContent-Length: 4\r\n\r\n");
    EXPECT_FALSE(evaluate_storability(get_req.head(), get_req.head_buf(), r_bare.head(),
                                      r_bare.head_buf(), 4, true, t0, t0, wall, cfg)
                     .should_store);

    // 9. 206 Partial Content and 500 Internal Server Error not stored
    auto r_206 = parse_resp("HTTP/1.1 206 Partial Content\r\nCache-Control: max-age=60\r\nContent-Length: 4\r\n\r\n");
    EXPECT_FALSE(evaluate_storability(get_req.head(), get_req.head_buf(), r_206.head(),
                                      r_206.head_buf(), 4, true, t0, t0, wall, cfg)
                     .should_store);
    auto r_500 = parse_resp("HTTP/1.1 500 Internal Server Error\r\nCache-Control: public, max-age=60\r\nContent-Length: 4\r\n\r\n");
    EXPECT_FALSE(evaluate_storability(get_req.head(), get_req.head_buf(), r_500.head(),
                                      r_500.head_buf(), 4, true, t0, t0, wall, cfg)
                     .should_store);

    // 10. GET with body or Range -> Bypass
    auto get_body = parse_req("GET /search HTTP/1.1\r\nHost: a.com\r\nContent-Length: 5\r\n\r\n");
    EXPECT_EQ(classify_request_cache_mode(get_body.head(), get_body.head_buf()),
              RequestCacheMode::Bypass);
    auto get_range = parse_req("GET /vid HTTP/1.1\r\nHost: a.com\r\nRange: bytes=0-99\r\n\r\n");
    EXPECT_EQ(classify_request_cache_mode(get_range.head(), get_range.head_buf()),
              RequestCacheMode::Bypass);
}

TEST(CachePolicy, AgeMathRequestDirectivesAndClientConditionals) {
    config::CacheConfig cfg;
    FakeClock clk(1'700'000'000, 10'000'000'000LL);
    const MonotonicNs req_mono = clk.now_mono_ns();
    clk.advance(std::chrono::seconds(2)); // 2s upstream response delay
    const MonotonicNs resp_mono = clk.now_mono_ns();
    const int64_t resp_wall = clk.now_wall_epoch_s();

    auto req = parse_req("GET /doc HTTP/1.1\r\nHost: a.com\r\n\r\n");
    auto resp = parse_resp("HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nAge: 20\r\n"
                           "ETag: W/\"abc\"\r\nLast-Modified: Sun, 06 Nov 1994 08:49:37 GMT\r\n"
                           "Content-Length: 5\r\n\r\n");

    const auto dec = evaluate_storability(req.head(), req.head_buf(), resp.head(), resp.head_buf(),
                                          5, true, req_mono, resp_mono, resp_wall, cfg);
    ASSERT_TRUE(dec.should_store);
    // corrected_initial_age = age(20) + response_delay(2) = 22
    EXPECT_EQ(dec.corrected_initial_age_s, 22);

    auto entry = build_stored_response(resp.head(), resp.head_buf(), as_bytes_sv("hello"),
                                       dec, resp_mono, resp_wall);

    clk.advance(std::chrono::seconds(5)); // 5s resident time -> current_age = 27
    EXPECT_EQ(entry->current_age_s(clk.now_mono_ns()), 27);
    EXPECT_EQ(entry->remaining_ttl_s(clk.now_mono_ns()), 33);

    // Client max-age=0 forces revalidation even at Age: 0
    auto r_ma0 = parse_req("GET /doc HTTP/1.1\r\nHost: a.com\r\nCache-Control: max-age=0\r\n\r\n");
    EXPECT_EQ(evaluate_reuse(r_ma0.head(), r_ma0.head_buf(), 60, 0, false, false, cfg),
              ReuseAction::Revalidate);

    // Pragma: no-cache honored ONLY when Cache-Control is absent
    auto r_pragma_only = parse_req("GET /doc HTTP/1.1\r\nHost: a.com\r\nPragma: no-cache\r\n\r\n");
    EXPECT_EQ(evaluate_reuse(r_pragma_only.head(), r_pragma_only.head_buf(), 60, 5, false, false, cfg),
              ReuseAction::Revalidate);
    auto r_pragma_and_cc = parse_req(
        "GET /doc HTTP/1.1\r\nHost: a.com\r\nPragma: no-cache\r\nCache-Control: max-age=300\r\n\r\n");
    EXPECT_EQ(evaluate_reuse(r_pragma_and_cc.head(), r_pragma_and_cc.head_buf(), 60, 5, false, false, cfg),
              ReuseAction::ServeFresh);

    // max-stale blocked when forbid_stale=true (e.g. s-maxage or must-revalidate)
    auto r_ms = parse_req("GET /doc HTTP/1.1\r\nHost: a.com\r\nCache-Control: max-stale=60\r\n\r\n");
    EXPECT_EQ(evaluate_reuse(r_ms.head(), r_ms.head_buf(), 10, 20, false, /*forbid_stale=*/false, cfg),
              ReuseAction::ServeFresh);
    EXPECT_EQ(evaluate_reuse(r_ms.head(), r_ms.head_buf(), 10, 20, false, /*forbid_stale=*/true, cfg),
              ReuseAction::Revalidate);

    // only-if-cached on stale entry -> 504
    auto r_oic = parse_req("GET /doc HTTP/1.1\r\nHost: a.com\r\nCache-Control: only-if-cached\r\n\r\n");
    EXPECT_EQ(evaluate_reuse(r_oic.head(), r_oic.head_buf(), 10, 20, false, false, cfg),
              ReuseAction::OnlyIfCachedMiss);

    // Client conditionals: weak If-None-Match matches W/"abc" -> 304 (ignores IMS);
    // strong If-Match rejects W/"abc" -> 412
    auto r_inm = parse_req("GET /doc HTTP/1.1\r\nHost: a.com\r\nIf-None-Match: \"abc\"\r\n"
                           "If-Modified-Since: Sun, 06 Nov 1994 08:49:36 GMT\r\n\r\n");
    EXPECT_EQ(evaluate_client_conditionals(r_inm.head(), r_inm.head_buf(), entry->status_code,
                                           entry->etag, entry->last_modified_epoch_s),
              ClientConditionalAction::Return304);

    auto r_im = parse_req("GET /doc HTTP/1.1\r\nHost: a.com\r\nIf-Match: \"abc\"\r\n\r\n");
    EXPECT_EQ(evaluate_client_conditionals(r_im.head(), r_im.head_buf(), entry->status_code,
                                           entry->etag, entry->last_modified_epoch_s),
              ClientConditionalAction::Return412);
}

TEST(CachePolicy, Merge304PreservesBodyAndEvictsOnNoStore) {
    config::CacheConfig cfg;
    FakeClock clk(1'700'000'000, 10'000'000'000LL);
    auto req = parse_req("GET /item HTTP/1.1\r\nHost: a.com\r\n\r\n");
    auto resp = parse_resp("HTTP/1.1 200 OK\r\nCache-Control: max-age=10\r\nETag: \"v1\"\r\n"
                           "Content-Type: text/plain\r\nContent-Length: 11\r\n\r\n");
    const auto dec = evaluate_storability(req.head(), req.head_buf(), resp.head(), resp.head_buf(),
                                          11, true, clk.now_mono_ns(), clk.now_mono_ns(),
                                          clk.now_wall_epoch_s(), cfg);
    auto old_entry = build_stored_response(resp.head(), resp.head_buf(), as_bytes_sv("hello world"),
                                           dec, clk.now_mono_ns(), clk.now_wall_epoch_s());

    clk.advance(std::chrono::seconds(20)); // Now stale

    // Buggy origin sends Content-Length: 0 on 304 -> MUST be ignored so body stays 11 bytes!
    auto r304 = parse_resp("HTTP/1.1 304 Not Modified\r\nCache-Control: max-age=60\r\n"
                           "Content-Length: 0\r\nETag: \"v1\"\r\n\r\n");
    const auto m1 = merge_304_response(*old_entry, req.head(), req.head_buf(),
                                       r304.head(), r304.head_buf(),
                                       clk.now_mono_ns(), clk.now_mono_ns(),
                                       clk.now_wall_epoch_s(), cfg);
    EXPECT_FALSE(m1.etag_mismatch);
    EXPECT_FALSE(m1.should_evict);
    ASSERT_TRUE(m1.updated != nullptr);
    EXPECT_EQ(m1.updated->body_len, 11u);
    EXPECT_EQ(m1.updated->freshness_lifetime_s, 60);
    EXPECT_EQ(m1.updated->current_age_s(clk.now_mono_ns()), 0);
    const std::string_view hdrs(reinterpret_cast<const char*>(m1.updated->storage.get()),
                                m1.updated->static_hdr_len);
    EXPECT_TRUE(hdrs.find("Content-Length: 11\r\n") != std::string_view::npos);

    // 304 adding Cache-Control: no-store triggers eviction flag
    auto r304_ns = parse_resp("HTTP/1.1 304 Not Modified\r\nCache-Control: no-store\r\n\r\n");
    const auto m2 = merge_304_response(*old_entry, req.head(), req.head_buf(),
                                       r304_ns.head(), r304_ns.head_buf(),
                                       clk.now_mono_ns(), clk.now_mono_ns(),
                                       clk.now_wall_epoch_s(), cfg);
    EXPECT_TRUE(m2.should_evict);
}

TEST(CachePolicy, UnsafeMethodInvalidationCollectsSameOriginTargets) {
    NormalizedTarget target{
        .scheme = "http",
        .normalized_authority = "example.com",
        .target_uri = "/items",
        .peer_is_trusted = false,
    };

    auto r201 = parse_resp("HTTP/1.1 201 Created\r\nLocation: /items/99\r\n"
                           "Content-Location: https://evil.com/pwn\r\nContent-Length: 0\r\n\r\n");
    const auto keys = collect_invalidation_keys(Method::Post, 201, target, r201.head(), r201.head_buf());
    // GET + HEAD for /items and /items/99 (4 keys); evil.com excluded!
    EXPECT_EQ(keys.size(), 4u);

    // 403 Forbidden must NOT invalidate
    auto r403 = parse_resp("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");
    EXPECT_TRUE(collect_invalidation_keys(Method::Delete, 403, target, r403.head(), r403.head_buf())
                    .empty());
}

TEST(CachePolicy, MixedWildcardConditionalsAndUnsizedHeadContentLength) {
    // Mixed "*" + entity-tag across duplicate If-Match / If-None-Match headers must fail closed.
    {
        auto r_im = parse_req(
            "GET /doc HTTP/1.1\r\nHost: a.com\r\nIf-Match: *\r\nIf-Match: \"v1\"\r\n\r\n");
        EXPECT_EQ(evaluate_client_conditionals(r_im.head(), r_im.head_buf(), 200, "\"v1\"",
                                               std::nullopt),
                  ClientConditionalAction::Return412);

        auto r_inm = parse_req(
            "GET /doc HTTP/1.1\r\nHost: a.com\r\nIf-None-Match: *\r\nIf-None-Match: \"v1\"\r\n\r\n");
        EXPECT_EQ(evaluate_client_conditionals(r_inm.head(), r_inm.head_buf(), 200, "\"v1\"",
                                               std::nullopt),
                  ClientConditionalAction::ServeFull);

        // V161-LOW-05: Single-line mixed "*" + entity-tag must behave identically per RFC 9110 §5.3.
        auto r_im_single = parse_req(
            "GET /doc HTTP/1.1\r\nHost: a.com\r\nIf-Match: *, \"v1\"\r\n\r\n");
        EXPECT_EQ(evaluate_client_conditionals(r_im_single.head(), r_im_single.head_buf(), 200,
                                               "\"v1\"", std::nullopt),
                  ClientConditionalAction::Return412);

        auto r_inm_single = parse_req(
            "GET /doc HTTP/1.1\r\nHost: a.com\r\nIf-None-Match: \"v1\", *\r\n\r\n");
        EXPECT_EQ(evaluate_client_conditionals(r_inm_single.head(), r_inm_single.head_buf(), 200,
                                               "\"v1\"", std::nullopt),
                  ClientConditionalAction::ServeFull);

        // Sole "*" still matches even when stored_etag is empty.
        auto r_star = parse_req("GET /doc HTTP/1.1\r\nHost: a.com\r\nIf-None-Match: *\r\n\r\n");
        EXPECT_EQ(evaluate_client_conditionals(r_star.head(), r_star.head_buf(), 200, "",
                                               std::nullopt),
                  ClientConditionalAction::Return304);
    }

    // Cached HEAD without upstream Content-Length must NOT synthesize Content-Length: 0 (RFC 9110 §9.3.2).
    config::CacheConfig cfg;
    FakeClock clk(1'700'000'000, 10'000'000'000LL);
    auto req = parse_req("HEAD /unsized HTTP/1.1\r\nHost: a.com\r\n\r\n");
    auto resp = parse_resp("HTTP/1.1 200 OK\r\nCache-Control: max-age=10\r\nETag: \"u1\"\r\n"
                           "Transfer-Encoding: chunked\r\n\r\n");
    const auto dec = evaluate_storability(req.head(), req.head_buf(), resp.head(), resp.head_buf(),
                                          0, true, clk.now_mono_ns(), clk.now_mono_ns(),
                                          clk.now_wall_epoch_s(), cfg);
    ASSERT_TRUE(dec.should_store);
    auto entry = build_stored_response(resp.head(), resp.head_buf(), {}, dec, clk.now_mono_ns(),
                                       clk.now_wall_epoch_s(), /*is_head_request=*/true);
    EXPECT_EQ(entry->wire_content_length, StoredResponse::kNoWireContentLength);
    const std::string_view hdrs(reinterpret_cast<const char*>(entry->storage.get()),
                                entry->static_hdr_len);
    EXPECT_TRUE(hdrs.find("Content-Length:") == std::string_view::npos);

    // 304 merge must also preserve absence of Content-Length on unsized HEAD!
    clk.advance(std::chrono::seconds(20));
    auto r304 = parse_resp(
        "HTTP/1.1 304 Not Modified\r\nCache-Control: max-age=60\r\nETag: \"u1\"\r\n\r\n");
    const auto merged = merge_304_response(*entry, req.head(), req.head_buf(), r304.head(),
                                           r304.head_buf(), clk.now_mono_ns(), clk.now_mono_ns(),
                                           clk.now_wall_epoch_s(), cfg);
    ASSERT_TRUE(merged.updated != nullptr);
    EXPECT_EQ(merged.updated->wire_content_length, StoredResponse::kNoWireContentLength);
    const std::string_view mhdrs(reinterpret_cast<const char*>(merged.updated->storage.get()),
                                 merged.updated->static_hdr_len);
    EXPECT_TRUE(mhdrs.find("Content-Length:") == std::string_view::npos);

    // V1610-HIGH-01: merge_304_response() with SetCookiePolicy::StripAndStore and Set-Cookie
    // preceding SSO Expires / Last-Modified + heap X-Next must NOT dangle string_views or corrupt
    // updated->last_modified, and must strip Set-Cookie from serialized headers!
    {
        config::CacheConfig sc_cfg;
        sc_cfg.set_cookie_policy = config::SetCookiePolicy::StripAndStore;
        auto req_sc = parse_req("GET /sc304 HTTP/1.1\r\nHost: a.com\r\n\r\n");
        auto orig_resp = parse_resp(
            "HTTP/1.1 200 OK\r\nETag: \"sc1\"\r\nExpires: Wed, 21 Oct 2035 07:28:00 GMT\r\n"
            "Content-Length: 2\r\n\r\n");
        const auto dec_sc = evaluate_storability(req_sc.head(), req_sc.head_buf(), orig_resp.head(),
                                                 orig_resp.head_buf(), 2, true, clk.now_mono_ns(),
                                                 clk.now_mono_ns(), clk.now_wall_epoch_s(), sc_cfg);
        ASSERT_TRUE(dec_sc.should_store);
        auto e_sc = build_stored_response(orig_resp.head(), orig_resp.head_buf(),
                                          as_bytes_sv("ok"), dec_sc, clk.now_mono_ns(),
                                          clk.now_wall_epoch_s());
        clk.advance(std::chrono::seconds(20));
        auto r304_sc = parse_resp(
            "HTTP/1.1 304 Not Modified\r\nETag: \"sc1\"\r\nSet-Cookie: sid=1\r\n"
            "Last-Modified: short\r\nX-Next: 0123456789abcdef0123456789abcdef\r\n"
            "Expires: 0\r\n\r\n");
        const auto m_sc = merge_304_response(*e_sc, req_sc.head(), req_sc.head_buf(),
                                             r304_sc.head(), r304_sc.head_buf(), clk.now_mono_ns(),
                                             clk.now_mono_ns(), clk.now_wall_epoch_s(), sc_cfg);
        ASSERT_TRUE(m_sc.updated != nullptr);
        EXPECT_FALSE(m_sc.should_evict);
        EXPECT_EQ(m_sc.updated->last_modified, "short");
        EXPECT_EQ(m_sc.updated->freshness_lifetime_s, 0);
        const std::string_view sc_hdrs(reinterpret_cast<const char*>(m_sc.updated->storage.get()),
                                       m_sc.updated->static_hdr_len);
        EXPECT_TRUE(sc_hdrs.find("Set-Cookie") == std::string_view::npos);
    }

    // V1610-LOW-01: max-age=0 entry must NEVER report is_fresh() == true even if another worker's
    // cached_mono_ns lags behind response_mono_ns by 1ms.
    {
        auto req_z = parse_req("GET /zero-ttl HTTP/1.1\r\nHost: a.com\r\n\r\n");
        auto resp_z = parse_resp(
            "HTTP/1.1 200 OK\r\nETag: \"z1\"\r\nCache-Control: max-age=0\r\n"
            "Content-Length: 2\r\n\r\n");
        const auto dec_z = evaluate_storability(req_z.head(), req_z.head_buf(), resp_z.head(),
                                                resp_z.head_buf(), 2, true, clk.now_mono_ns(),
                                                clk.now_mono_ns(), clk.now_wall_epoch_s(), cfg);
        ASSERT_TRUE(dec_z.should_store);
        auto e_z = build_stored_response(resp_z.head(), resp_z.head_buf(), as_bytes_sv("ok"), dec_z,
                                         clk.now_mono_ns(), clk.now_wall_epoch_s());
        EXPECT_EQ(e_z->fresh_until_mono_ns, 0);
        EXPECT_FALSE(e_z->is_fresh(clk.now_mono_ns() - 1'000'000LL));
        EXPECT_FALSE(e_z->is_fresh(clk.now_mono_ns()));
    }
}

TEST(CacheControl, SwrSieCdnSurrogateAndSurrogateKeys) {
    // RFC 5861 stale-while-revalidate & stale-if-error in Cache-Control
    {
        const auto cc =
            parse_cache_control("max-age=60, stale-while-revalidate=30, stale-if-error=300");
        EXPECT_EQ(cc.max_age, 60);
        EXPECT_EQ(cc.stale_while_revalidate, 30);
        EXPECT_EQ(cc.stale_if_error, 300);

        // Most-restrictive min() on duplicates
        const auto dup = parse_cache_control(
            "stale-while-revalidate=120, stale-while-revalidate=15, "
            "stale-if-error=600, stale-if-error=45");
        EXPECT_EQ(dup.stale_while_revalidate, 15);
        EXPECT_EQ(dup.stale_if_error, 45);

        // Fail-closed to 0 on malformed / negative / missing values
        const auto bad = parse_cache_control(
            "stale-while-revalidate=abc, stale-if-error=-5");
        EXPECT_EQ(bad.stale_while_revalidate, 0);
        EXPECT_EQ(bad.stale_if_error, 0);

        const auto noval = parse_cache_control("stale-while-revalidate, stale-if-error");
        EXPECT_EQ(noval.stale_while_revalidate, 0);
        EXPECT_EQ(noval.stale_if_error, 0);

        // Overflowing all-digit delta-seconds clamps to kMaxDeltaSeconds
        const auto ovf = parse_cache_control(
            "stale-while-revalidate=99999999999999999, stale-if-error=99999999999999999");
        EXPECT_EQ(ovf.stale_while_revalidate, kMaxDeltaSeconds);
        EXPECT_EQ(ovf.stale_if_error, kMaxDeltaSeconds);
    }

    // RFC 9213 CDN-Cache-Control (RFC 8941 Dictionary)
    {
        const auto cdn = parse_cdn_cache_control(
            "max-age=300, stale-while-revalidate=60, stale-if-error=600");
        ASSERT_TRUE(cdn.has_value());
        EXPECT_EQ(cdn->max_age, 300);
        EXPECT_EQ(cdn->stale_while_revalidate, 60);
        EXPECT_EQ(cdn->stale_if_error, 600);
        EXPECT_FALSE(cdn->no_store);
        EXPECT_FALSE(cdn->is_private);

        // HIGH-03: RFC 8941 ;param=val parameters must NEVER drop no-store/private/max-age
        const auto cdn_ns_param = parse_cdn_cache_control("no-store; reason=\"pii\"");
        ASSERT_TRUE(cdn_ns_param.has_value());
        EXPECT_TRUE(cdn_ns_param->no_store);

        const auto cdn_priv_param =
            parse_cdn_cache_control("private; foo=1, max-age=300; bar=\"baz\"");
        ASSERT_TRUE(cdn_priv_param.has_value());
        EXPECT_TRUE(cdn_priv_param->is_private);
        EXPECT_EQ(cdn_priv_param->max_age, 300);

        const auto cdn_bool_false = parse_cdn_cache_control("no-store=?0, max-age=120");
        ASSERT_TRUE(cdn_bool_false.has_value());
        EXPECT_FALSE(cdn_bool_false->no_store);
        EXPECT_EQ(cdn_bool_false->max_age, 120);

        // HIGH-03: Malformed RFC 8941 syntax returns std::nullopt so Cache-Control is preserved
        EXPECT_FALSE(parse_cdn_cache_control(",").has_value());
        EXPECT_FALSE(parse_cdn_cache_control("=1").has_value());
        EXPECT_FALSE(parse_cdn_cache_control("   ").has_value());
        EXPECT_FALSE(parse_cdn_cache_control("max-age=60,").has_value());
        EXPECT_FALSE(parse_cdn_cache_control("max-age=\"unterminated").has_value());
        EXPECT_FALSE(parse_cdn_cache_control("max-age=60 private").has_value());
        EXPECT_FALSE(parse_cdn_cache_control("no-store; =bad").has_value());
    }

    // Surrogate-Control: parses max-age, no-store, stale-while-revalidate, stale-if-error
    {
        const auto sc = parse_surrogate_control(
            "content=\"ESI/1.0\", max-age=180, stale-while-revalidate=20, stale-if-error=90");
        EXPECT_EQ(sc.max_age, 180);
        EXPECT_EQ(sc.stale_while_revalidate, 20);
        EXPECT_EQ(sc.stale_if_error, 90);
        EXPECT_FALSE(sc.no_store);
        EXPECT_FALSE(sc.is_private);

        const auto sc_ns = parse_surrogate_control("no-store, max-age=60");
        EXPECT_TRUE(sc_ns.no_store);

        // Fail-closed on unterminated quote
        const auto sc_unterm = parse_surrogate_control("content=\"unterminated, max-age=60");
        EXPECT_TRUE(sc_unterm.no_store);

        // Duplicate min() and fail-closed malformed delta-seconds
        const auto sc_dup = parse_surrogate_control("max-age=300, max-age=40, stale-if-error=bad");
        EXPECT_EQ(sc_dup.max_age, 40);
        EXPECT_EQ(sc_dup.stale_if_error, 0);

        // MED-08: no-store-remote, private, no-cache, must-revalidate, proxy-revalidate
        const auto sc_remote = parse_surrogate_control("max-age=120, no-store-remote");
        EXPECT_TRUE(sc_remote.no_store);
        const auto sc_priv = parse_surrogate_control("max-age=120, private");
        EXPECT_TRUE(sc_priv.is_private);
        const auto sc_reval =
            parse_surrogate_control("max-age=120, no-cache, must-revalidate, proxy-revalidate");
        EXPECT_TRUE(sc_reval.no_cache);
        EXPECT_TRUE(sc_reval.must_revalidate);
        EXPECT_TRUE(sc_reval.proxy_revalidate);
    }

    // Surrogate-Key parsing: whitespace-delimited, deduped, control-char rejection, bounds
    {
        const std::array<std::string_view, 2> hdrs = {
            "  tag-a\ttag-b  tag-a  bad\x01tag  bad\x7ftag  toolongtag12345  ",
            "tag-c tag-b tag-d tag-e",
        };
        const auto tags = parse_surrogate_keys(hdrs, /*max_tags=*/3, /*max_len=*/8);
        ASSERT_EQ(tags.size(), 3u);
        EXPECT_EQ(tags[0], "tag-a");
        EXPECT_EQ(tags[1], "tag-b");
        EXPECT_EQ(tags[2], "tag-c");

        // Zero bounds return empty
        EXPECT_TRUE(parse_surrogate_keys("a b", 0, 16).empty());
        EXPECT_TRUE(parse_surrogate_keys("a b", 16, 0).empty());

        // PERF-02: Dedup transition across the 32-tag linear-to-hash threshold
        std::string many;
        for (int i = 0; i < 40; ++i) {
            many += "t" + std::to_string(i) + " ";
        }
        many += "t0 t15 t31 t32 t39 t40";
        const auto many_tags = parse_surrogate_keys(many, 64, 16);
        ASSERT_EQ(many_tags.size(), 41u);
        EXPECT_EQ(many_tags[0], "t0");
        EXPECT_EQ(many_tags[40], "t40");
    }
}

TEST(CachePolicy, Rfc9213PrecedenceAndRouteTtlOverrides) {
    config::CacheConfig cfg;
    FakeClock clk(1'700'000'000, 10'000'000'000LL);
    const MonotonicNs t0 = clk.now_mono_ns();
    const int64_t wall = clk.now_wall_epoch_s();
    auto get_req = parse_req("GET /article HTTP/1.1\r\nHost: a.com\r\n\r\n");

    // 1. Precedence: CDN-Cache-Control > Surrogate-Control > Cache-Control > Expires
    {
        auto resp = parse_resp(
            "HTTP/1.1 200 OK\r\n"
            "Cache-Control: private, max-age=10, stale-while-revalidate=5\r\n"
            "Surrogate-Control: max-age=120, stale-while-revalidate=20\r\n"
            "CDN-Cache-Control: max-age=300, stale-while-revalidate=60, stale-if-error=600\r\n"
            "Surrogate-Key: news article-1 news\r\n"
            "Content-Length: 4\r\n\r\n");
        const auto d = evaluate_storability(get_req.head(), get_req.head_buf(), resp.head(),
                                            resp.head_buf(), 4, true, t0, t0, wall, cfg);
        EXPECT_TRUE(d.should_store);
        EXPECT_EQ(d.freshness_lifetime_s, 300);
        EXPECT_EQ(d.stale_while_revalidate_s, 60);
        EXPECT_EQ(d.stale_if_error_s, 600);
        ASSERT_EQ(d.surrogate_keys.size(), 2u);
        EXPECT_EQ(d.surrogate_keys[0], "news");
        EXPECT_EQ(d.surrogate_keys[1], "article-1");

        // Propagated into StoredResponse
        auto stored = build_stored_response(resp.head(), resp.head_buf(), as_bytes_sv("body"), d,
                                            t0, wall);
        EXPECT_EQ(stored->stale_while_revalidate_s, 60);
        EXPECT_EQ(stored->stale_if_error_s, 600);
        ASSERT_EQ(stored->surrogate_keys.size(), 2u);
        EXPECT_EQ(stored->surrogate_keys[0], "news");
        EXPECT_EQ(stored->surrogate_keys[1], "article-1");
    }

    // 2. Surrogate-Control > Cache-Control (overrides private, max-age=0)
    {
        auto resp = parse_resp(
            "HTTP/1.1 200 OK\r\n"
            "Cache-Control: private, max-age=0\r\n"
            "Surrogate-Control: max-age=180, stale-if-error=90\r\n"
            "Content-Length: 4\r\n\r\n");
        const auto d = evaluate_storability(get_req.head(), get_req.head_buf(), resp.head(),
                                            resp.head_buf(), 4, true, t0, t0, wall, cfg);
        EXPECT_TRUE(d.should_store);
        EXPECT_EQ(d.freshness_lifetime_s, 180);
        EXPECT_EQ(d.stale_if_error_s, 90);
    }

    // 3. Conservative no-store on CDN-Cache-Control or Surrogate-Control
    {
        auto r_cdn_ns = parse_resp(
            "HTTP/1.1 200 OK\r\nCache-Control: public, max-age=300\r\n"
            "CDN-Cache-Control: no-store\r\nContent-Length: 4\r\n\r\n");
        const auto d1 = evaluate_storability(get_req.head(), get_req.head_buf(), r_cdn_ns.head(),
                                             r_cdn_ns.head_buf(), 4, true, t0, t0, wall, cfg);
        EXPECT_FALSE(d1.should_store);
        EXPECT_TRUE(d1.should_mark_hit_for_miss);

        auto r_surr_ns = parse_resp(
            "HTTP/1.1 200 OK\r\nCDN-Cache-Control: max-age=300\r\n"
            "Surrogate-Control: no-store\r\nContent-Length: 4\r\n\r\n");
        const auto d2 = evaluate_storability(get_req.head(), get_req.head_buf(), r_surr_ns.head(),
                                             r_surr_ns.head_buf(), 4, true, t0, t0, wall, cfg);
        EXPECT_FALSE(d2.should_store);
        EXPECT_TRUE(d2.should_mark_hit_for_miss);

        auto r_cdn_priv = parse_resp(
            "HTTP/1.1 200 OK\r\nCache-Control: public, max-age=300\r\n"
            "CDN-Cache-Control: private\r\nContent-Length: 4\r\n\r\n");
        const auto d3 = evaluate_storability(get_req.head(), get_req.head_buf(), r_cdn_priv.head(),
                                             r_cdn_priv.head_buf(), 4, true, t0, t0, wall, cfg);
        EXPECT_FALSE(d3.should_store);
        EXPECT_TRUE(d3.should_mark_hit_for_miss);
    }

    // 4. Non-TTL Surrogate-Control (content="ESI/1.0") does NOT override Cache-Control: private
    {
        auto r_esi = parse_resp(
            "HTTP/1.1 200 OK\r\nCache-Control: private, max-age=60\r\n"
            "Surrogate-Control: content=\"ESI/1.0\"\r\nContent-Length: 4\r\n\r\n");
        const auto d = evaluate_storability(get_req.head(), get_req.head_buf(), r_esi.head(),
                                            r_esi.head_buf(), 4, true, t0, t0, wall, cfg);
        EXPECT_FALSE(d.should_store);
    }

    // 5. RouteTtlOverrides: default_ttl_s, min_ttl_s, max_ttl_s
    {
        auto r_no_ttl = parse_resp("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n");
        // Without route default -> not storable
        EXPECT_FALSE(evaluate_storability(get_req.head(), get_req.head_buf(), r_no_ttl.head(),
                                          r_no_ttl.head_buf(), 4, true, t0, t0, wall, cfg)
                         .should_store);

        // With default_ttl_s -> storable with default TTL
        RouteTtlOverrides rt_def{.default_ttl_s = 45};
        const auto d_def = evaluate_storability(get_req.head(), get_req.head_buf(), r_no_ttl.head(),
                                                r_no_ttl.head_buf(), 4, true, t0, t0, wall, cfg,
                                                false, rt_def);
        EXPECT_TRUE(d_def.should_store);
        EXPECT_EQ(d_def.freshness_lifetime_s, 45);

        // min_ttl_s / max_ttl_s clamp explicit max-age
        RouteTtlOverrides rt_clamp{.default_ttl_s = 60, .min_ttl_s = 30, .max_ttl_s = 120};
        auto r_low = parse_resp(
            "HTTP/1.1 200 OK\r\nCache-Control: max-age=5\r\nContent-Length: 4\r\n\r\n");
        const auto d_low = evaluate_storability(get_req.head(), get_req.head_buf(), r_low.head(),
                                                r_low.head_buf(), 4, true, t0, t0, wall, cfg,
                                                false, rt_clamp);
        EXPECT_TRUE(d_low.should_store);
        EXPECT_EQ(d_low.freshness_lifetime_s, 30);

        auto r_high = parse_resp(
            "HTTP/1.1 200 OK\r\nCache-Control: max-age=3600\r\nContent-Length: 4\r\n\r\n");
        const auto d_high = evaluate_storability(get_req.head(), get_req.head_buf(), r_high.head(),
                                                 r_high.head_buf(), 4, true, t0, t0, wall, cfg,
                                                 false, rt_clamp);
        EXPECT_TRUE(d_high.should_store);
        EXPECT_EQ(d_high.freshness_lifetime_s, 120);

        // Route overrides STILL respect no-store, private, and no-cache
        auto r_ns = parse_resp(
            "HTTP/1.1 200 OK\r\nCache-Control: no-store\r\nContent-Length: 4\r\n\r\n");
        EXPECT_FALSE(evaluate_storability(get_req.head(), get_req.head_buf(), r_ns.head(),
                                          r_ns.head_buf(), 4, true, t0, t0, wall, cfg, false,
                                          rt_clamp)
                         .should_store);

        auto r_priv = parse_resp(
            "HTTP/1.1 200 OK\r\nCache-Control: private, max-age=60\r\nContent-Length: 4\r\n\r\n");
        EXPECT_FALSE(evaluate_storability(get_req.head(), get_req.head_buf(), r_priv.head(),
                                          r_priv.head_buf(), 4, true, t0, t0, wall, cfg, false,
                                          rt_clamp)
                         .should_store);

        auto r_nc = parse_resp(
            "HTTP/1.1 200 OK\r\nCache-Control: no-cache\r\nETag: \"v1\"\r\nContent-Length: 4\r\n\r\n");
        const auto d_nc = evaluate_storability(get_req.head(), get_req.head_buf(), r_nc.head(),
                                               r_nc.head_buf(), 4, true, t0, t0, wall, cfg, false,
                                               rt_clamp);
        EXPECT_TRUE(d_nc.should_store);
        EXPECT_TRUE(d_nc.requires_revalidation);
        EXPECT_EQ(d_nc.freshness_lifetime_s, 0);
    }

    // 6. merge_304_response propagates SWR/SIE/Surrogate-Key and respects CDN/Surrogate/RouteTtl
    {
        auto r_orig = parse_resp(
            "HTTP/1.1 200 OK\r\nETag: \"m1\"\r\n"
            "Cache-Control: max-age=60, stale-while-revalidate=10, stale-if-error=30\r\n"
            "Surrogate-Key: k1 k2\r\nContent-Length: 4\r\n\r\n");
        const auto d_orig = evaluate_storability(get_req.head(), get_req.head_buf(), r_orig.head(),
                                                 r_orig.head_buf(), 4, true, t0, t0, wall, cfg);
        ASSERT_TRUE(d_orig.should_store);
        auto stored = build_stored_response(r_orig.head(), r_orig.head_buf(), as_bytes_sv("body"),
                                            d_orig, t0, wall);

        // 304 without Surrogate-Key preserves existing tags; CDN-Cache-Control updates TTL/SWR/SIE
        clk.advance(std::chrono::seconds(65));
        auto r304 = parse_resp(
            "HTTP/1.1 304 Not Modified\r\nETag: \"m1\"\r\n"
            "CDN-Cache-Control: max-age=500, stale-while-revalidate=40, stale-if-error=200\r\n\r\n");
        RouteTtlOverrides rt_cap{.max_ttl_s = 250};
        const auto m1 = merge_304_response(*stored, get_req.head(), get_req.head_buf(), r304.head(),
                                           r304.head_buf(), clk.now_mono_ns(), clk.now_mono_ns(),
                                           clk.now_wall_epoch_s(), cfg, false, rt_cap);
        EXPECT_FALSE(m1.should_evict);
        ASSERT_TRUE(m1.updated != nullptr);
        EXPECT_EQ(m1.updated->freshness_lifetime_s, 250);
        EXPECT_EQ(m1.updated->stale_while_revalidate_s, 40);
        EXPECT_EQ(m1.updated->stale_if_error_s, 200);
        ASSERT_EQ(m1.updated->surrogate_keys.size(), 2u);
        EXPECT_EQ(m1.updated->surrogate_keys[0], "k1");

        // 304 with new Surrogate-Key replaces tags
        auto r304_tags = parse_resp(
            "HTTP/1.1 304 Not Modified\r\nETag: \"m1\"\r\n"
            "Surrogate-Key: k3\r\n\r\n");
        const auto m2 = merge_304_response(*m1.updated, get_req.head(), get_req.head_buf(),
                                           r304_tags.head(), r304_tags.head_buf(),
                                           clk.now_mono_ns(), clk.now_mono_ns(),
                                           clk.now_wall_epoch_s(), cfg);
        ASSERT_TRUE(m2.updated != nullptr);
        ASSERT_EQ(m2.updated->surrogate_keys.size(), 1u);
        EXPECT_EQ(m2.updated->surrogate_keys[0], "k3");

        // 304 with Surrogate-Control: no-store marks should_evict
        auto r304_ns = parse_resp(
            "HTTP/1.1 304 Not Modified\r\nETag: \"m1\"\r\n"
            "Surrogate-Control: no-store\r\n\r\n");
        const auto m3 = merge_304_response(*m1.updated, get_req.head(), get_req.head_buf(),
                                           r304_ns.head(), r304_ns.head_buf(), clk.now_mono_ns(),
                                           clk.now_mono_ns(), clk.now_wall_epoch_s(), cfg);
        EXPECT_TRUE(m3.should_evict);
    }
}

TEST(CachePolicy, StaleWhileRevalidateAndStaleIfError) {
    config::CacheConfig cfg;
    auto plain_req = parse_req("GET /x HTTP/1.1\r\nHost: a.com\r\n\r\n");

    // SWR window: freshness=60, swr=30 -> stale in [60, 90) serves SWR, >=90 revalidates
    EXPECT_EQ(evaluate_reuse(plain_req.head(), plain_req.head_buf(), 60, 59, false, false, cfg, 30),
              ReuseAction::ServeFresh);
    EXPECT_EQ(evaluate_reuse(plain_req.head(), plain_req.head_buf(), 60, 60, false, false, cfg, 30),
              ReuseAction::ServeStaleWhileRevalidate);
    EXPECT_EQ(evaluate_reuse(plain_req.head(), plain_req.head_buf(), 60, 89, false, false, cfg, 30),
              ReuseAction::ServeStaleWhileRevalidate);
    EXPECT_EQ(evaluate_reuse(plain_req.head(), plain_req.head_buf(), 60, 90, false, false, cfg, 30),
              ReuseAction::Revalidate);

    // SWR blocked by forbid_stale, requires_revalidation, swr=0, or config disabled
    EXPECT_EQ(evaluate_reuse(plain_req.head(), plain_req.head_buf(), 60, 70, false, true, cfg, 30),
              ReuseAction::Revalidate);
    EXPECT_EQ(evaluate_reuse(plain_req.head(), plain_req.head_buf(), 60, 70, true, false, cfg, 30),
              ReuseAction::Revalidate);
    EXPECT_EQ(evaluate_reuse(plain_req.head(), plain_req.head_buf(), 60, 70, false, false, cfg, 0),
              ReuseAction::Revalidate);

    config::CacheConfig swr_off = cfg;
    swr_off.stale_while_revalidate_enabled = false;
    EXPECT_EQ(
        evaluate_reuse(plain_req.head(), plain_req.head_buf(), 60, 70, false, false, swr_off, 30),
        ReuseAction::Revalidate);

    // Client directives demanding freshness prevent SWR
    auto req_nc = parse_req("GET /x HTTP/1.1\r\nHost: a.com\r\nCache-Control: no-cache\r\n\r\n");
    EXPECT_EQ(evaluate_reuse(req_nc.head(), req_nc.head_buf(), 60, 70, false, false, cfg, 30),
              ReuseAction::Revalidate);
    auto req_ma0 = parse_req("GET /x HTTP/1.1\r\nHost: a.com\r\nCache-Control: max-age=0\r\n\r\n");
    EXPECT_EQ(evaluate_reuse(req_ma0.head(), req_ma0.head_buf(), 60, 70, false, false, cfg, 30),
              ReuseAction::Revalidate);
    auto req_mf = parse_req("GET /x HTTP/1.1\r\nHost: a.com\r\nCache-Control: min-fresh=5\r\n\r\n");
    EXPECT_EQ(evaluate_reuse(req_mf.head(), req_mf.head_buf(), 60, 70, false, false, cfg, 30),
              ReuseAction::Revalidate);
    auto req_ns = parse_req("GET /x HTTP/1.1\r\nHost: a.com\r\nCache-Control: no-store\r\n\r\n");
    EXPECT_EQ(evaluate_reuse(req_ns.head(), req_ns.head_buf(), 60, 70, false, false, cfg, 30),
              ReuseAction::Bypass);
    auto req_pragma = parse_req("GET /x HTTP/1.1\r\nHost: a.com\r\nPragma: no-cache\r\n\r\n");
    EXPECT_EQ(
        evaluate_reuse(req_pragma.head(), req_pragma.head_buf(), 60, 70, false, false, cfg, 30),
        ReuseAction::Revalidate);

    // RFC 5861 stale-if-error evaluation
    StoredResponse entry;
    entry.freshness_lifetime_s = 60;
    entry.stale_if_error_s = 300;
    entry.forbid_stale = false;
    entry.requires_revalidation = false;

    EXPECT_TRUE(evaluate_stale_if_error(entry, plain_req.head(), plain_req.head_buf(), 60, cfg));
    EXPECT_TRUE(evaluate_stale_if_error(entry, plain_req.head(), plain_req.head_buf(), 359, cfg));
    EXPECT_FALSE(evaluate_stale_if_error(entry, plain_req.head(), plain_req.head_buf(), 360, cfg));

    // Client directives blocking SIE
    EXPECT_FALSE(evaluate_stale_if_error(entry, req_nc.head(), req_nc.head_buf(), 70, cfg));
    EXPECT_FALSE(evaluate_stale_if_error(entry, req_ns.head(), req_ns.head_buf(), 70, cfg));
    EXPECT_FALSE(evaluate_stale_if_error(entry, req_ma0.head(), req_ma0.head_buf(), 70, cfg));
    EXPECT_FALSE(evaluate_stale_if_error(entry, req_pragma.head(), req_pragma.head_buf(), 70, cfg));

    // Config disabled / forbid_stale / sie=0 block SIE
    config::CacheConfig sie_off = cfg;
    sie_off.stale_if_error_enabled = false;
    EXPECT_FALSE(
        evaluate_stale_if_error(entry, plain_req.head(), plain_req.head_buf(), 70, sie_off));

    StoredResponse forbid_entry;
    forbid_entry.freshness_lifetime_s = 60;
    forbid_entry.stale_if_error_s = 300;
    forbid_entry.forbid_stale = true;
    EXPECT_FALSE(
        evaluate_stale_if_error(forbid_entry, plain_req.head(), plain_req.head_buf(), 70, cfg));

    StoredResponse zero_sie;
    zero_sie.freshness_lifetime_s = 60;
    zero_sie.stale_if_error_s = 0;
    EXPECT_FALSE(
        evaluate_stale_if_error(zero_sie, plain_req.head(), plain_req.head_buf(), 70, cfg));
}

TEST(CachePolicy, Wave1AAuditRegressionsRfc9213304SwrSieAuthVary) {
    config::CacheConfig cfg;
    FakeClock clk(1'700'000'000, 10'000'000'000LL);
    const MonotonicNs t0 = clk.now_mono_ns();
    const int64_t wall = clk.now_wall_epoch_s();
    auto get_req = parse_req("GET /secret HTTP/1.1\r\nHost: a.com\r\n\r\n");

    // 1. HIGH-03: Malformed CDN-Cache-Control MUST NOT wipe out Cache-Control: no-store, private
    {
        RouteTtlOverrides rt_def{.default_ttl_s = 300};
        for (std::string_view bad_cdn : {",", "=1", "max-age=\"unterminated"}) {
            const std::string raw =
                "HTTP/1.1 200 OK\r\nCache-Control: no-store, private\r\nCDN-Cache-Control: " +
                std::string(bad_cdn) + "\r\nContent-Length: 4\r\n\r\n";
            auto resp = parse_resp(raw);
            const auto d = evaluate_storability(get_req.head(), get_req.head_buf(), resp.head(),
                                                resp.head_buf(), 4, true, t0, t0, wall, cfg, false,
                                                rt_def);
            EXPECT_FALSE(d.should_store);
        }

        // Parameterized CDN-Cache-Control: no-store; reason="pii" blocks caching
        auto r_param_ns = parse_resp(
            "HTTP/1.1 200 OK\r\nCache-Control: public, max-age=300\r\n"
            "CDN-Cache-Control: no-store; reason=\"pii\"\r\nContent-Length: 4\r\n\r\n");
        EXPECT_FALSE(evaluate_storability(get_req.head(), get_req.head_buf(), r_param_ns.head(),
                                          r_param_ns.head_buf(), 4, true, t0, t0, wall, cfg)
                         .should_store);

        // Parameterized CDN-Cache-Control: private; foo=1, max-age=300 blocks caching
        auto r_param_priv = parse_resp(
            "HTTP/1.1 200 OK\r\nCache-Control: public, max-age=300\r\n"
            "CDN-Cache-Control: private; foo=1, max-age=300\r\nContent-Length: 4\r\n\r\n");
        EXPECT_FALSE(evaluate_storability(get_req.head(), get_req.head_buf(), r_param_priv.head(),
                                          r_param_priv.head_buf(), 4, true, t0, t0, wall, cfg)
                         .should_store);
    }

    // 2. HIGH-04 + MED-07: 304 omitting CDN-Cache-Control / Surrogate-Control preserves them,
    //    and Connection: CDN-Cache-Control on 304 cannot strip CDN-Cache-Control: no-store.
    {
        auto r_orig = parse_resp(
            "HTTP/1.1 200 OK\r\nETag: \"c1\"\r\n"
            "Cache-Control: private, max-age=0\r\n"
            "CDN-Cache-Control: max-age=300, stale-while-revalidate=60, stale-if-error=120\r\n"
            "Content-Length: 4\r\n\r\n");
        const auto d = evaluate_storability(get_req.head(), get_req.head_buf(), r_orig.head(),
                                            r_orig.head_buf(), 4, true, t0, t0, wall, cfg);
        ASSERT_TRUE(d.should_store);
        auto stored = build_stored_response(r_orig.head(), r_orig.head_buf(), as_bytes_sv("body"),
                                            d, t0, wall);
        EXPECT_EQ(stored->cdn_cache_control,
                  "max-age=300, stale-while-revalidate=60, stale-if-error=120");

        clk.advance(std::chrono::seconds(310));
        auto r304_plain = parse_resp("HTTP/1.1 304 Not Modified\r\nETag: \"c1\"\r\n\r\n");
        const auto m1 = merge_304_response(*stored, get_req.head(), get_req.head_buf(),
                                           r304_plain.head(), r304_plain.head_buf(),
                                           clk.now_mono_ns(), clk.now_mono_ns(),
                                           clk.now_wall_epoch_s(), cfg);
        EXPECT_FALSE(m1.should_evict);
        ASSERT_TRUE(m1.updated != nullptr);
        EXPECT_EQ(m1.updated->freshness_lifetime_s, 300);
        EXPECT_EQ(m1.updated->stale_while_revalidate_s, 60);
        EXPECT_EQ(m1.updated->stale_if_error_s, 120);
        EXPECT_EQ(m1.updated->cdn_cache_control,
                  "max-age=300, stale-while-revalidate=60, stale-if-error=120");

        // Surrogate-Control preserved across 304 when omitted
        auto r_surr = parse_resp(
            "HTTP/1.1 200 OK\r\nETag: \"s1\"\r\nCache-Control: private, max-age=0\r\n"
            "Surrogate-Control: max-age=180, stale-if-error=90\r\nContent-Length: 4\r\n\r\n");
        const auto ds = evaluate_storability(get_req.head(), get_req.head_buf(), r_surr.head(),
                                             r_surr.head_buf(), 4, true, clk.now_mono_ns(),
                                             clk.now_mono_ns(), clk.now_wall_epoch_s(), cfg);
        ASSERT_TRUE(ds.should_store);
        auto stored_s = build_stored_response(r_surr.head(), r_surr.head_buf(), as_bytes_sv("body"),
                                              ds, clk.now_mono_ns(), clk.now_wall_epoch_s());
        auto r304_s = parse_resp("HTTP/1.1 304 Not Modified\r\nETag: \"s1\"\r\n\r\n");
        const auto ms = merge_304_response(*stored_s, get_req.head(), get_req.head_buf(),
                                           r304_s.head(), r304_s.head_buf(), clk.now_mono_ns(),
                                           clk.now_mono_ns(), clk.now_wall_epoch_s(), cfg);
        EXPECT_FALSE(ms.should_evict);
        ASSERT_TRUE(ms.updated != nullptr);
        EXPECT_EQ(ms.updated->freshness_lifetime_s, 180);
        EXPECT_EQ(ms.updated->stale_if_error_s, 90);
        EXPECT_EQ(ms.updated->surrogate_control, "max-age=180, stale-if-error=90");

        // MED-07: Connection: CDN-Cache-Control on 304 cannot strip CDN-Cache-Control: no-store
        auto r304_conn_ns = parse_resp(
            "HTTP/1.1 304 Not Modified\r\nETag: \"c1\"\r\n"
            "Connection: CDN-Cache-Control, Surrogate-Control\r\n"
            "CDN-Cache-Control: no-store\r\n\r\n");
        const auto m_ns = merge_304_response(*stored, get_req.head(), get_req.head_buf(),
                                             r304_conn_ns.head(), r304_conn_ns.head_buf(),
                                             clk.now_mono_ns(), clk.now_mono_ns(),
                                             clk.now_wall_epoch_s(), cfg);
        EXPECT_TRUE(m_ns.should_evict);
    }

    // 3. MED-08: Surrogate-Control no-store-remote / private / must-revalidate / no-cache
    {
        auto r_nsr = parse_resp(
            "HTTP/1.1 200 OK\r\nSurrogate-Control: max-age=120, no-store-remote\r\n"
            "Content-Length: 4\r\n\r\n");
        EXPECT_FALSE(evaluate_storability(get_req.head(), get_req.head_buf(), r_nsr.head(),
                                          r_nsr.head_buf(), 4, true, t0, t0, wall, cfg)
                         .should_store);

        auto r_sp = parse_resp(
            "HTTP/1.1 200 OK\r\nSurrogate-Control: max-age=120, private\r\n"
            "Content-Length: 4\r\n\r\n");
        EXPECT_FALSE(evaluate_storability(get_req.head(), get_req.head_buf(), r_sp.head(),
                                          r_sp.head_buf(), 4, true, t0, t0, wall, cfg)
                         .should_store);

        auto r_smr = parse_resp(
            "HTTP/1.1 200 OK\r\nSurrogate-Control: max-age=120, must-revalidate\r\n"
            "Content-Length: 4\r\n\r\n");
        const auto d_smr = evaluate_storability(get_req.head(), get_req.head_buf(), r_smr.head(),
                                                r_smr.head_buf(), 4, true, t0, t0, wall, cfg);
        EXPECT_TRUE(d_smr.should_store);
        EXPECT_TRUE(d_smr.forbid_stale);
    }

    // 4. MED-10: only-if-cached MUST return OnlyIfCachedMiss before SWR window
    {
        auto r_oic =
            parse_req("GET /swr HTTP/1.1\r\nHost: a.com\r\nCache-Control: only-if-cached\r\n\r\n");
        EXPECT_EQ(evaluate_reuse(r_oic.head(), r_oic.head_buf(), 60, 70, false, false, cfg, 30),
                  ReuseAction::OnlyIfCachedMiss);
    }

    // 5. MED-09: evaluate_stale_if_error enforces client max-age=N and min-fresh=N
    {
        StoredResponse sie_entry;
        sie_entry.freshness_lifetime_s = 60;
        sie_entry.stale_if_error_s = 300;
        sie_entry.forbid_stale = false;
        sie_entry.requires_revalidation = false;

        auto req_ma5 =
            parse_req("GET /x HTTP/1.1\r\nHost: a.com\r\nCache-Control: max-age=5\r\n\r\n");
        EXPECT_FALSE(evaluate_stale_if_error(sie_entry, req_ma5.head(), req_ma5.head_buf(), 70, cfg));
        EXPECT_FALSE(evaluate_stale_if_error(sie_entry, req_ma5.head(), req_ma5.head_buf(), 10, cfg));

        auto req_ma100 =
            parse_req("GET /x HTTP/1.1\r\nHost: a.com\r\nCache-Control: max-age=100\r\n\r\n");
        EXPECT_TRUE(
            evaluate_stale_if_error(sie_entry, req_ma100.head(), req_ma100.head_buf(), 70, cfg));

        auto req_ma5_ms100 = parse_req(
            "GET /x HTTP/1.1\r\nHost: a.com\r\nCache-Control: max-age=5, max-stale=100\r\n\r\n");
        EXPECT_TRUE(evaluate_stale_if_error(sie_entry, req_ma5_ms100.head(),
                                            req_ma5_ms100.head_buf(), 70, cfg));

        auto req_ma5_ms10 = parse_req(
            "GET /x HTTP/1.1\r\nHost: a.com\r\nCache-Control: max-age=5, max-stale=10\r\n\r\n");
        EXPECT_FALSE(evaluate_stale_if_error(sie_entry, req_ma5_ms10.head(),
                                             req_ma5_ms10.head_buf(), 70, cfg));

        auto req_mf30 =
            parse_req("GET /x HTTP/1.1\r\nHost: a.com\r\nCache-Control: min-fresh=30\r\n\r\n");
        EXPECT_FALSE(
            evaluate_stale_if_error(sie_entry, req_mf30.head(), req_mf30.head_buf(), 70, cfg));
    }

    // 6. LOW-13: RouteTtlOverrides::{default_ttl_s, min_ttl_s} skipped on Authorization
    //    unless public or s-maxage is explicitly present (both evaluate_storability & 304).
    {
        auto auth_req =
            parse_req("GET /me HTTP/1.1\r\nHost: a.com\r\nAuthorization: Bearer tok\r\n\r\n");
        RouteTtlOverrides rt{.default_ttl_s = 60, .min_ttl_s = 30};

        auto r_mr_only = parse_resp(
            "HTTP/1.1 200 OK\r\nCache-Control: must-revalidate\r\nETag: \"a1\"\r\n"
            "Content-Length: 4\r\n\r\n");
        EXPECT_FALSE(evaluate_storability(auth_req.head(), auth_req.head_buf(), r_mr_only.head(),
                                          r_mr_only.head_buf(), 4, true, t0, t0, wall, cfg, false,
                                          rt)
                         .should_store);

        auto r_ma0_mr = parse_resp(
            "HTTP/1.1 200 OK\r\nCache-Control: max-age=0, must-revalidate\r\nETag: \"a1\"\r\n"
            "Content-Length: 4\r\n\r\n");
        const auto d_ma0 = evaluate_storability(auth_req.head(), auth_req.head_buf(),
                                                r_ma0_mr.head(), r_ma0_mr.head_buf(), 4, true, t0,
                                                t0, wall, cfg, false, rt);
        ASSERT_TRUE(d_ma0.should_store);
        EXPECT_EQ(d_ma0.freshness_lifetime_s, 0);

        auto stored_auth = build_stored_response(r_ma0_mr.head(), r_ma0_mr.head_buf(),
                                                 as_bytes_sv("body"), d_ma0, t0, wall);
        auto r304_auth = parse_resp(
            "HTTP/1.1 304 Not Modified\r\nETag: \"a1\"\r\nCache-Control: must-revalidate\r\n\r\n");
        const auto m_auth = merge_304_response(*stored_auth, auth_req.head(), auth_req.head_buf(),
                                               r304_auth.head(), r304_auth.head_buf(), t0, t0, wall,
                                               cfg, false, rt);
        ASSERT_TRUE(m_auth.updated != nullptr);
        EXPECT_EQ(m_auth.updated->freshness_lifetime_s, 0);

        // Explicit public still permits route min_ttl_s
        auto r_pub = parse_resp(
            "HTTP/1.1 200 OK\r\nCache-Control: public, max-age=5\r\nContent-Length: 4\r\n\r\n");
        const auto d_pub = evaluate_storability(auth_req.head(), auth_req.head_buf(), r_pub.head(),
                                                r_pub.head_buf(), 4, true, t0, t0, wall, cfg, false,
                                                rt);
        ASSERT_TRUE(d_pub.should_store);
        EXPECT_EQ(d_pub.freshness_lifetime_s, 30);
    }

    // 7. MED-11: VaryRule::matches() duplicate Accept-Encoding parity with extract()
    {
        const std::vector<std::string> vary_ae{"accept-encoding"};
        auto req_dup_gz =
            parse_req("GET /v HTTP/1.1\r\nHost: a.com\r\nAccept-Encoding: gzip, gzip\r\n\r\n");
        auto req_dup_xgz =
            parse_req("GET /v HTTP/1.1\r\nHost: a.com\r\nAccept-Encoding: gzip, x-gzip\r\n\r\n");
        auto req_single_gz =
            parse_req("GET /v HTTP/1.1\r\nHost: a.com\r\nAccept-Encoding: gzip\r\n\r\n");

        const VaryRule rule_dup = VaryRule::extract(vary_ae, req_dup_gz.head(), req_dup_gz.head_buf());
        EXPECT_TRUE(rule_dup.matches(req_dup_gz.head(), req_dup_gz.head_buf()));
        EXPECT_FALSE(rule_dup.matches(req_single_gz.head(), req_single_gz.head_buf()));

        const VaryRule rule_xgz =
            VaryRule::extract(vary_ae, req_dup_xgz.head(), req_dup_xgz.head_buf());
        EXPECT_TRUE(rule_xgz.matches(req_dup_xgz.head(), req_dup_xgz.head_buf()));
        EXPECT_FALSE(rule_xgz.matches(req_single_gz.head(), req_single_gz.head_buf()));
    }
}

TEST(CachePolicy, WcdGuardBlocksRouteTtlSynthesisWithCookieByDefault) {
    config::CacheConfig cfg;
    FakeClock clk(1'700'000'000, 10'000'000'000LL);
    const MonotonicNs t0 = clk.now_mono_ns();
    const int64_t wall = clk.now_wall_epoch_s();

    auto cookie_req =
        parse_req("GET /account/style.css HTTP/1.1\r\nHost: a.com\r\nCookie: sid=secret\r\n\r\n");
    auto plain_req = parse_req("GET /account/style.css HTTP/1.1\r\nHost: a.com\r\n\r\n");

    RouteTtlOverrides rt_safe{.default_ttl_s = 60, .min_ttl_s = 30, .max_ttl_s = 120};
    RouteTtlOverrides rt_opt_in{
        .default_ttl_s = 60,
        .min_ttl_s = 30,
        .max_ttl_s = 120,
        .allow_ttl_synthesis_with_cookie = true,
    };

    // 1. Bare 200 OK without freshness headers: blocked when Cookie is present by default (WCD guard).
    auto r_bare = parse_resp("HTTP/1.1 200 OK\r\nETag: \"w1\"\r\nContent-Length: 4\r\n\r\n");
    EXPECT_FALSE(evaluate_storability(cookie_req.head(), cookie_req.head_buf(), r_bare.head(),
                                      r_bare.head_buf(), 4, true, t0, t0, wall, cfg, false, rt_safe)
                     .should_store);
    // Same request WITHOUT Cookie still synthesizes default_ttl_s.
    const auto d_plain = evaluate_storability(plain_req.head(), plain_req.head_buf(), r_bare.head(),
                                              r_bare.head_buf(), 4, true, t0, t0, wall, cfg, false,
                                              rt_safe);
    ASSERT_TRUE(d_plain.should_store);
    EXPECT_EQ(d_plain.freshness_lifetime_s, 60);

    // Explicit opt-in allow_ttl_synthesis_with_cookie = true permits default_ttl_s with Cookie.
    const auto d_opt = evaluate_storability(cookie_req.head(), cookie_req.head_buf(), r_bare.head(),
                                            r_bare.head_buf(), 4, true, t0, t0, wall, cfg, false,
                                            rt_opt_in);
    ASSERT_TRUE(d_opt.should_store);
    EXPECT_EQ(d_opt.freshness_lifetime_s, 60);

    // 2. Explicit origin max-age=5 with Cookie: min_ttl_s is NOT synthesized unless opt-in is true,
    //    while max_ttl_s ceiling still applies.
    auto r_low = parse_resp(
        "HTTP/1.1 200 OK\r\nCache-Control: max-age=5\r\nETag: \"w2\"\r\nContent-Length: 4\r\n\r\n");
    const auto d_low_safe = evaluate_storability(cookie_req.head(), cookie_req.head_buf(),
                                                 r_low.head(), r_low.head_buf(), 4, true, t0, t0,
                                                 wall, cfg, false, rt_safe);
    ASSERT_TRUE(d_low_safe.should_store);
    EXPECT_EQ(d_low_safe.freshness_lifetime_s, 5);

    RouteTtlOverrides rt_cap_only{.min_ttl_s = 30, .max_ttl_s = 2};
    const auto d_cap = evaluate_storability(cookie_req.head(), cookie_req.head_buf(), r_low.head(),
                                            r_low.head_buf(), 4, true, t0, t0, wall, cfg, false,
                                            rt_cap_only);
    ASSERT_TRUE(d_cap.should_store);
    EXPECT_EQ(d_cap.freshness_lifetime_s, 2);

    const auto d_low_opt = evaluate_storability(cookie_req.head(), cookie_req.head_buf(),
                                                r_low.head(), r_low.head_buf(), 4, true, t0, t0,
                                                wall, cfg, false, rt_opt_in);
    ASSERT_TRUE(d_low_opt.should_store);
    EXPECT_EQ(d_low_opt.freshness_lifetime_s, 30);

    // 3. Authorization guard still blocks synthesis even when allow_ttl_synthesis_with_cookie=true.
    auto auth_cookie_req = parse_req(
        "GET /me HTTP/1.1\r\nHost: a.com\r\nAuthorization: Bearer tok\r\nCookie: sid=1\r\n\r\n");
    auto r_mr = parse_resp(
        "HTTP/1.1 200 OK\r\nCache-Control: must-revalidate\r\nETag: \"a1\"\r\nContent-Length: 4\r\n\r\n");
    EXPECT_FALSE(evaluate_storability(auth_cookie_req.head(), auth_cookie_req.head_buf(),
                                      r_mr.head(), r_mr.head_buf(), 4, true, t0, t0, wall, cfg,
                                      false, rt_opt_in)
                     .should_store);

    // 4. merge_304_response enforces the identical Cookie WCD guard.
    auto stored = build_stored_response(r_low.head(), r_low.head_buf(), as_bytes_sv("body"),
                                        d_low_safe, t0, wall);
    clk.advance(std::chrono::seconds(10));
    auto r304_no_ttl = parse_resp("HTTP/1.1 304 Not Modified\r\nETag: \"w2\"\r\n\r\n");
    const auto m_safe = merge_304_response(*stored, cookie_req.head(), cookie_req.head_buf(),
                                           r304_no_ttl.head(), r304_no_ttl.head_buf(),
                                           clk.now_mono_ns(), clk.now_mono_ns(),
                                           clk.now_wall_epoch_s(), cfg, false, rt_safe);
    ASSERT_TRUE(m_safe.updated != nullptr);
    EXPECT_EQ(m_safe.updated->freshness_lifetime_s, 5); // Inherited max-age=5 not boosted to min_ttl=30

    const auto m_opt = merge_304_response(*stored, cookie_req.head(), cookie_req.head_buf(),
                                          r304_no_ttl.head(), r304_no_ttl.head_buf(),
                                          clk.now_mono_ns(), clk.now_mono_ns(),
                                          clk.now_wall_epoch_s(), cfg, false, rt_opt_in);
    ASSERT_TRUE(m_opt.updated != nullptr);
    EXPECT_EQ(m_opt.updated->freshness_lifetime_s, 30);

    // Stored entry with no CC + 304 with no CC: default_ttl_s blocked with Cookie unless opt-in.
    auto stored_bare = build_stored_response(r_bare.head(), r_bare.head_buf(), as_bytes_sv("body"),
                                             d_plain, t0, wall);
    auto r304_bare = parse_resp("HTTP/1.1 304 Not Modified\r\nETag: \"w1\"\r\n\r\n");
    const auto mb_safe = merge_304_response(*stored_bare, cookie_req.head(), cookie_req.head_buf(),
                                            r304_bare.head(), r304_bare.head_buf(),
                                            clk.now_mono_ns(), clk.now_mono_ns(),
                                            clk.now_wall_epoch_s(), cfg, false, rt_safe);
    ASSERT_TRUE(mb_safe.updated != nullptr);
    EXPECT_EQ(mb_safe.updated->freshness_lifetime_s, 0);

    const auto mb_opt = merge_304_response(*stored_bare, cookie_req.head(), cookie_req.head_buf(),
                                           r304_bare.head(), r304_bare.head_buf(),
                                           clk.now_mono_ns(), clk.now_mono_ns(),
                                           clk.now_wall_epoch_s(), cfg, false, rt_opt_in);
    ASSERT_TRUE(mb_opt.updated != nullptr);
    EXPECT_EQ(mb_opt.updated->freshness_lifetime_s, 60);
}

TEST(CachePolicy, QueryStringKeyNormalizationAndPrimaryKeyEquivalence) {
    using config::QueryKeyMode;

    // 1. Raw mode without sort: fast-path leaves target_uri completely unchanged.
    {
        QueryKeyPolicy raw{};
        EXPECT_TRUE(raw.is_identity());
        EXPECT_EQ(normalize_target_uri_query("/items?b=2&a=1&utm_source=x", raw),
                  "/items?b=2&a=1&utm_source=x");
        EXPECT_EQ(normalize_target_uri_query("/items?", raw), "/items?");
        EXPECT_EQ(normalize_target_uri_query("/no-query", raw), "/no-query");
    }

    // 2. Raw mode + sort_params: sorts strictly by key (preserving duplicate param order!)
    //    and handles empty '?' and '#fragment' consistently with Raw + !sort_params.
    {
        QueryKeyPolicy raw_sort{.mode = QueryKeyMode::Raw, .params = {}, .sort_params = true};
        EXPECT_FALSE(raw_sort.is_identity());
        EXPECT_EQ(normalize_target_uri_query("/items?b=2&a=2&a=1&&flag&#frag", raw_sort),
                  "/items?a=2&a=1&b=2&flag#frag");
        EXPECT_EQ(normalize_target_uri_query("/items?#frag", raw_sort), "/items?#frag");
        EXPECT_EQ(normalize_target_uri_query("/items?", raw_sort), "/items?");
        EXPECT_EQ(normalize_target_uri_query("/items?&&", raw_sort), "/items?");
        EXPECT_EQ(normalize_target_uri_query("/items#frag", raw_sort), "/items#frag");

        // Duplicate parameter values MUST NOT be reordered (prevents cache poisoning!).
        EXPECT_EQ(normalize_target_uri_query("/auth?role=user&role=admin", raw_sort),
                  "/auth?role=user&role=admin");
        EXPECT_EQ(normalize_target_uri_query("/auth?role=admin&role=user", raw_sort),
                  "/auth?role=admin&role=user");
        EXPECT_NE(normalize_target_uri_query("/auth?role=user&role=admin", raw_sort),
                  normalize_target_uri_query("/auth?role=admin&role=user", raw_sort));
    }

    // 3. StripAll mode: drops entire query string and fragment.
    {
        QueryKeyPolicy strip_all{.mode = QueryKeyMode::StripAll, .params = {}, .sort_params = false};
        EXPECT_EQ(normalize_target_uri_query("/static/app.js?v=123&cb=999#top", strip_all),
                  "/static/app.js");
        EXPECT_EQ(normalize_target_uri_query("/static/app.js?", strip_all), "/static/app.js");
        EXPECT_EQ(normalize_target_uri_query("/static/app.js", strip_all), "/static/app.js");
    }

    // 4. StripList mode: drops listed params (including bare key without '='), preserves order unless sorted.
    {
        const std::vector<std::string> strip_params{"utm_source", "utm_medium", "fbclid", "debug"};
        QueryKeyPolicy strip_nosort{
            .mode = QueryKeyMode::StripList, .params = strip_params, .sort_params = false};
        EXPECT_EQ(normalize_target_uri_query(
                      "/p?z=1&utm_source=google&a=2&debug&fbclid=xyz&utm_medium=cpc#sec",
                      strip_nosort),
                  "/p?z=1&a=2");
        EXPECT_EQ(normalize_target_uri_query("/p?utm_source=google&debug", strip_nosort), "/p");

        QueryKeyPolicy strip_sorted{
            .mode = QueryKeyMode::StripList, .params = strip_params, .sort_params = true};
        EXPECT_EQ(normalize_target_uri_query(
                      "/p?z=1&utm_source=google&a=2&debug&fbclid=xyz", strip_sorted),
                  "/p?a=2&z=1");
    }

    // 5. AllowList mode: keeps only listed params, drops everything else.
    {
        const std::vector<std::string> allow_params{"id", "lang"};
        QueryKeyPolicy allow_sorted{
            .mode = QueryKeyMode::AllowList, .params = allow_params, .sort_params = true};
        EXPECT_EQ(normalize_target_uri_query(
                      "/product?lang=en&utm=1&id=42&extra=99#details", allow_sorted),
                  "/product?id=42&lang=en");
        EXPECT_EQ(normalize_target_uri_query("/product?utm=1&ref=home", allow_sorted), "/product");
        // Empty allowlist drops all params.
        QueryKeyPolicy allow_empty{
            .mode = QueryKeyMode::AllowList, .params = {}, .sort_params = false};
        EXPECT_EQ(normalize_target_uri_query("/product?id=42", allow_empty), "/product");
    }

    // 6. build_primary_key / build_primary_key_into equivalence across normalized variants + route helper.
    {
        config::RouteConfig rt;
        rt.query_key_mode = QueryKeyMode::StripList;
        rt.query_strip_params = {"utm_source", "fbclid"};
        rt.query_sort_params = true;
        const QueryKeyPolicy pol = query_key_policy_from_route(rt);

        const PrimaryKey k1 = build_primary_key(
            Method::Get, "https", "shop.example.com", "/item?b=2&utm_source=ad&a=1", pol);
        const PrimaryKey k2 = build_primary_key(
            Method::Get, "https", "shop.example.com", "/item?a=1&fbclid=999&b=2#top", pol);
        const PrimaryKey k_canon = build_primary_key(
            Method::Get, "https", "shop.example.com", "/item?a=1&b=2");
        EXPECT_EQ(k1, k2);
        EXPECT_EQ(k1, k_canon);

        PrimaryKey k_into;
        build_primary_key_into(k_into, Method::Get, "https", "shop.example.com",
                               "/item?utm_source=nl&b=2&a=1", pol);
        EXPECT_EQ(k_into, k_canon);

        // Unrelated query params still remain distinct.
        const PrimaryKey k_diff = build_primary_key(
            Method::Get, "https", "shop.example.com", "/item?a=1&b=3", pol);
        EXPECT_NE(k1, k_diff);
    }

    // 7. Percent-encoded param names cannot bypass StripList/AllowList + sorted binary search + >16 params.
    {
        const std::vector<std::string> sorted_strip{"fbclid", "utm_medium", "utm_source"};
        QueryKeyPolicy strip_bin{
            .mode = QueryKeyMode::StripList,
            .params = sorted_strip,
            .sort_params = true,
            .params_sorted = true,
        };
        EXPECT_EQ(normalize_target_uri_query(
                      "/p?%75tm_source=evil&utm%5Fmedium=ad&b=2&a=1&%66bclid=123", strip_bin),
                  "/p?a=1&b=2");

        const std::vector<std::string> sorted_allow{"id", "lang"};
        QueryKeyPolicy allow_bin{
            .mode = QueryKeyMode::AllowList,
            .params = sorted_allow,
            .sort_params = true,
            .params_sorted = true,
        };
        EXPECT_EQ(normalize_target_uri_query("/p?%69d=42&utm_source=x&%6cang=en", allow_bin),
                  "/p?%69d=42&%6cang=en");

        // normalize_target_uri_query_into reuses buffer cleanly and handles >16 params (SmallSegBuf spill).
        std::string uri_many = "/many?";
        for (int i = 20; i >= 1; --i) {
            if (i < 20) uri_many.push_back('&');
            uri_many += "p" + std::string(i < 10 ? "0" : "") + std::to_string(i) + "=v";
        }
        uri_many += "&%75tm_source=drop";
        std::string reused;
        normalize_target_uri_query_into(reused, uri_many, strip_bin);
        EXPECT_TRUE(reused.starts_with("/many?p01=v&p02=v&"));
        EXPECT_TRUE(reused.ends_with("&p19=v&p20=v"));
        EXPECT_EQ(reused.find("tm_source"), std::string::npos);
    }
}

TEST(CachePolicy, V221Merge304EdgeCasesCdnCcCookieAndStaleWindow) {
    config::CacheConfig cfg;

    // 1. Existing response stored via route default_ttl with SWR=60; on 304, Cookie blocks
    //    default_ttl synthesis -> loses all freshness sources -> MUST evict & clear SWR/SIE!
    {
        auto req_no_cookie = parse_req("GET /item HTTP/1.1\r\nHost: ex.com\r\n\r\n");
        auto resp200 = parse_resp(
            "HTTP/1.1 200 OK\r\n"
            "ETag: \"v1\"\r\n"
            "Cache-Control: stale-while-revalidate=60, stale-if-error=120\r\n"
            "Content-Length: 4\r\n\r\n");
        RouteTtlOverrides with_default{.default_ttl_s = 30};
        const auto dec = evaluate_storability(
            req_no_cookie.head(), req_no_cookie.head_buf(), resp200.head(), resp200.head_buf(),
            4u, true, 1000, 1000, 1'700'000'000, cfg, false, with_default);
        ASSERT_TRUE(dec.should_store);
        auto stored = build_stored_response(resp200.head(), resp200.head_buf(),
                                            as_bytes_sv("body"), dec, 1000, 1'700'000'000);

        auto req_with_cookie = parse_req(
            "GET /item HTTP/1.1\r\nHost: ex.com\r\nCookie: sid=abc\r\n\r\n");
        auto resp304 = parse_resp("HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\n\r\n");
        const auto m = merge_304_response(
            *stored, req_with_cookie.head(), req_with_cookie.head_buf(),
            resp304.head(), resp304.head_buf(), 2000, 2000, 1'700'000'060,
            cfg, false, with_default);
        EXPECT_TRUE(m.should_evict);
        ASSERT_TRUE(m.updated != nullptr);
        EXPECT_EQ(m.updated->stale_while_revalidate_s, 0);
        EXPECT_EQ(m.updated->stale_if_error_s, 0);
    }

    // 2. Malformed/empty CDN-Cache-Control on 304 MUST preserve existing.cdn_cache_control (RFC 9213 §2.2).
    {
        auto req = parse_req("GET /cdn HTTP/1.1\r\nHost: ex.com\r\n\r\n");
        auto resp200 = parse_resp(
            "HTTP/1.1 200 OK\r\n"
            "ETag: \"v1\"\r\n"
            "Cache-Control: max-age=10\r\n"
            "CDN-Cache-Control: max-age=120\r\n"
            "Content-Length: 2\r\n\r\n");
        const auto dec = evaluate_storability(
            req.head(), req.head_buf(), resp200.head(), resp200.head_buf(),
            2u, true, 1000, 1000, 1'700'000'000, cfg);
        ASSERT_TRUE(dec.should_store);
        EXPECT_EQ(dec.freshness_lifetime_s, 120);
        auto stored = build_stored_response(resp200.head(), resp200.head_buf(),
                                            as_bytes_sv("ok"), dec, 1000, 1'700'000'000);

        auto resp304_bad_cdn = parse_resp(
            "HTTP/1.1 304 Not Modified\r\n"
            "ETag: \"v1\"\r\n"
            "CDN-Cache-Control: ???invalid!!!\r\n\r\n");
        const auto m = merge_304_response(
            *stored, req.head(), req.head_buf(),
            resp304_bad_cdn.head(), resp304_bad_cdn.head_buf(),
            2000, 2000, 1'700'000'200, cfg);
        EXPECT_FALSE(m.should_evict);
        ASSERT_TRUE(m.updated != nullptr);
        EXPECT_EQ(m.updated->cdn_cache_control, "max-age=120");
        EXPECT_EQ(m.updated->freshness_lifetime_s, 120);
    }
}

TEST(CachePolicy, V300RangeLookupModeClassification) {
    auto get_range = parse_req(
        "GET /video.mp4 HTTP/1.1\r\nHost: cdn.example.com\r\nRange: bytes=0-1023\r\n\r\n");
    auto get_range_if = parse_req(
        "GET /video.mp4 HTTP/1.1\r\nHost: cdn.example.com\r\n"
        "Range: bytes=0-1023\r\nIf-Range: \"etag-1\"\r\n\r\n");
    auto get_if_only = parse_req(
        "GET /video.mp4 HTTP/1.1\r\nHost: cdn.example.com\r\nIf-Range: \"etag-1\"\r\n\r\n");
    auto get_range_nostore = parse_req(
        "GET /video.mp4 HTTP/1.1\r\nHost: cdn.example.com\r\n"
        "Range: bytes=0-1023\r\nCache-Control: no-store\r\n\r\n");
    auto get_range_auth = parse_req(
        "GET /video.mp4 HTTP/1.1\r\nHost: cdn.example.com\r\n"
        "Range: bytes=0-1023\r\nAuthorization: Bearer secret\r\n\r\n");
    auto get_range_body = parse_req(
        "GET /video.mp4 HTTP/1.1\r\nHost: cdn.example.com\r\n"
        "Range: bytes=0-1023\r\nContent-Length: 4\r\n\r\n");
    auto head_range = parse_req(
        "HEAD /video.mp4 HTTP/1.1\r\nHost: cdn.example.com\r\nRange: bytes=0-1023\r\n\r\n");
    auto post_range = parse_req(
        "POST /video.mp4 HTTP/1.1\r\nHost: cdn.example.com\r\nRange: bytes=0-1023\r\n\r\n");
    auto plain_get = parse_req("GET /video.mp4 HTTP/1.1\r\nHost: cdn.example.com\r\n\r\n");
    auto auth_get = parse_req(
        "GET /video.mp4 HTTP/1.1\r\nHost: cdn.example.com\r\nAuthorization: Bearer s\r\n\r\n");

    // Default (serve_range_from_cache = false): backward-compatible Bypass
    EXPECT_EQ(classify_request_cache_mode(get_range.head(), get_range.head_buf()),
              RequestCacheMode::Bypass);
    EXPECT_EQ(classify_request_cache_mode(get_range_if.head(), get_range_if.head_buf(), false),
              RequestCacheMode::Bypass);

    // serve_range_from_cache = true: GET + Range (with or without If-Range) -> RangeLookup
    EXPECT_EQ(classify_request_cache_mode(get_range.head(), get_range.head_buf(), true),
              RequestCacheMode::RangeLookup);
    EXPECT_EQ(classify_request_cache_mode(get_range_if.head(), get_range_if.head_buf(), true),
              RequestCacheMode::RangeLookup);

    // Bypass conditions still override RangeLookup (no-store, Authorization, body, non-GET, bare If-Range)
    EXPECT_EQ(classify_request_cache_mode(get_range_nostore.head(), get_range_nostore.head_buf(), true),
              RequestCacheMode::Bypass);
    EXPECT_EQ(classify_request_cache_mode(get_range_auth.head(), get_range_auth.head_buf(), true),
              RequestCacheMode::Bypass);
    EXPECT_EQ(classify_request_cache_mode(get_range_body.head(), get_range_body.head_buf(), true),
              RequestCacheMode::Bypass);
    EXPECT_EQ(classify_request_cache_mode(head_range.head(), head_range.head_buf(), true),
              RequestCacheMode::Bypass);
    EXPECT_EQ(classify_request_cache_mode(post_range.head(), post_range.head_buf(), true),
              RequestCacheMode::Bypass);
    EXPECT_EQ(classify_request_cache_mode(get_if_only.head(), get_if_only.head_buf(), true),
              RequestCacheMode::Bypass);

    // Non-range requests unaffected by serve_range_from_cache = true
    EXPECT_EQ(classify_request_cache_mode(plain_get.head(), plain_get.head_buf(), true),
              RequestCacheMode::Cacheable);
    EXPECT_EQ(classify_request_cache_mode(auth_get.head(), auth_get.head_buf(), true),
              RequestCacheMode::NoCoalesce);
}
