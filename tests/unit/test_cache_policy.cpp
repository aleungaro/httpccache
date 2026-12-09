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
