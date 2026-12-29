#include "test_framework.hpp"

#include "config/config.hpp"
#include "http/parser.hpp"
#include "shield/shield.hpp"

#include <arpa/inet.h>
#include <atomic>
#include <cstdlib>
#include <cstring>
#include <netinet/in.h>
#include <new>
#include <string>
#include <string_view>

#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
#define HTTPCCACHE_SHIELD_SANITIZER_ACTIVE 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer)
#define HTTPCCACHE_SHIELD_SANITIZER_ACTIVE 1
#endif
#endif

namespace {

thread_local bool g_count_allocs = false;
thread_local size_t g_alloc_count = 0;

struct ScopedAllocCounter {
    ScopedAllocCounter() noexcept {
        g_alloc_count = 0;
        g_count_allocs = true;
    }
    ~ScopedAllocCounter() noexcept { g_count_allocs = false; }
    [[nodiscard]] size_t count() const noexcept { return g_alloc_count; }
};

} // namespace

#ifndef HTTPCCACHE_SHIELD_SANITIZER_ACTIVE
// Test-binary-only global operator new hooks to assert 0 steady-state hot-path allocations.
[[gnu::noinline]] void* operator new(std::size_t sz) {
    if (g_count_allocs) {
        ++g_alloc_count;
    }
    void* p = std::malloc(sz == 0 ? 1 : sz);
    if (!p) throw std::bad_alloc();
    return p;
}

[[gnu::noinline]] void operator delete(void* p) noexcept { std::free(p); }
[[gnu::noinline]] void operator delete(void* p, std::size_t) noexcept { std::free(p); }
#endif

using namespace httpccache;
using namespace httpccache::config;
using namespace httpccache::shield;

namespace {

sockaddr_storage make_sa_v4(const char* ip) {
    sockaddr_storage ss{};
    sockaddr_in sin{};
    sin.sin_family = AF_INET;
    sin.sin_port = htons(12345);
    const int rc = ::inet_pton(AF_INET, ip, &sin.sin_addr);
    (void)rc;
    std::memcpy(&ss, &sin, sizeof(sin));
    return ss;
}

sockaddr_storage make_sa_v6(const char* ip) {
    sockaddr_storage ss{};
    sockaddr_in6 sin6{};
    sin6.sin6_family = AF_INET6;
    sin6.sin6_port = htons(12345);
    const int rc = ::inet_pton(AF_INET6, ip, &sin6.sin6_addr);
    (void)rc;
    std::memcpy(&ss, &sin6, sizeof(sin6));
    return ss;
}

http::ParsedHead parse_req_head(std::string_view raw) {
    http::HttpParser parser(http::HttpParser::Mode::Request);
    const auto bytes = std::as_bytes(std::span<const char>{raw.data(), raw.size()});
    const auto res = parser.consume_head_zero_copy(bytes);
    (void)res;
    return parser.head();
}

} // namespace

TEST(Shield, ClientNetKeyV4V6MaskingAndV4MappedUnwrapping) {
    // Plain IPv4
    const auto sa_v4 = make_sa_v4("192.0.2.55");
    const ClientNetKey k_v4 = make_client_net_key(sa_v4);
    ASSERT_TRUE(k_v4.valid());
    EXPECT_EQ(k_v4.family, static_cast<uint8_t>(AF_INET));
    EXPECT_EQ(k_v4.prefix_len, 32u);
    EXPECT_EQ(k_v4.bytes[0], 192u);
    EXPECT_EQ(k_v4.bytes[1], 0u);
    EXPECT_EQ(k_v4.bytes[2], 2u);
    EXPECT_EQ(k_v4.bytes[3], 55u);
    for (size_t i = 4; i < 16; ++i) {
        EXPECT_EQ(k_v4.bytes[i], 0u);
    }

    // IPv4-mapped IPv6 unwraps identically to AF_INET /32 with identical hash!
    const auto sa_mapped = make_sa_v6("::ffff:192.0.2.55");
    const ClientNetKey k_mapped = make_client_net_key(sa_mapped);
    EXPECT_EQ(k_mapped, k_v4);
    EXPECT_EQ(hash_client_net_key(k_mapped), hash_client_net_key(k_v4));

    // String overload matches sockaddr_storage bit-for-bit
    EXPECT_EQ(make_client_net_key("192.0.2.55"), k_v4);
    EXPECT_EQ(make_client_net_key("::ffff:192.0.2.55"), k_v4);

    // IPv6 default /64 masking collapses hosts in the same /64 subnet
    const ClientNetKey k_v6_a = make_client_net_key(make_sa_v6("2001:db8:abcd:1234::1"), 64);
    const ClientNetKey k_v6_b =
        make_client_net_key(make_sa_v6("2001:db8:abcd:1234:ffff:ffff:ffff:ffff"), 64);
    const ClientNetKey k_v6_other = make_client_net_key(make_sa_v6("2001:db8:abcd:1235::1"), 64);
    ASSERT_TRUE(k_v6_a.valid());
    EXPECT_EQ(k_v6_a.family, static_cast<uint8_t>(AF_INET6));
    EXPECT_EQ(k_v6_a.prefix_len, 64u);
    EXPECT_EQ(k_v6_a, k_v6_b);
    EXPECT_EQ(hash_client_net_key(k_v6_a), hash_client_net_key(k_v6_b));
    EXPECT_NE(k_v6_a, k_v6_other);
    EXPECT_EQ(make_client_net_key("2001:db8:abcd:1234::cafe", 64), k_v6_a);

    // Non-byte-aligned IPv6 prefixes:
    // /52 covers bits 0..51 (first hex nibble of 4th hextet: 1xxx vs 2xxx)
    const ClientNetKey k_52_a = make_client_net_key(make_sa_v6("2001:db8:abcd:1230::1"), 52);
    const ClientNetKey k_52_b = make_client_net_key(make_sa_v6("2001:db8:abcd:1fff::99"), 52);
    const ClientNetKey k_52_c = make_client_net_key(make_sa_v6("2001:db8:abcd:2230::1"), 52);
    EXPECT_EQ(k_52_a, k_52_b);
    EXPECT_NE(k_52_a, k_52_c);

    // /60 covers bits 0..59 (first 3 hex nibbles of 4th hextet: 123x vs 124x)
    const ClientNetKey k_60_a = make_client_net_key(make_sa_v6("2001:db8:abcd:1230::1"), 60);
    const ClientNetKey k_60_b = make_client_net_key(make_sa_v6("2001:db8:abcd:123f::99"), 60);
    const ClientNetKey k_60_c = make_client_net_key(make_sa_v6("2001:db8:abcd:1240::1"), 60);
    EXPECT_EQ(k_60_a, k_60_b);
    EXPECT_NE(k_60_a, k_60_c);

    // /128 preserves exact IPv6 host
    const ClientNetKey k_128_a = make_client_net_key(make_sa_v6("2001:db8::1"), 128);
    const ClientNetKey k_128_b = make_client_net_key(make_sa_v6("2001:db8::2"), 128);
    EXPECT_NE(k_128_a, k_128_b);

    // Invalid family / invalid string -> invalid key
    sockaddr_storage empty_sa{};
    EXPECT_FALSE(make_client_net_key(empty_sa).valid());
    EXPECT_FALSE(make_client_net_key("not-an-ip").valid());
}

TEST(Shield, IpAclPrecedenceAndDetectOnlyMode) {
    ShieldConfig cfg;
    cfg.enabled = true;
    cfg.mode = ShieldMode::Enforce;
    cfg.ip_denylist.push_back(*parse_cidr("10.0.0.0/8"));
    cfg.ip_denylist.push_back(*parse_cidr("2001:db8:dead::/48"));
    cfg.ip_allowlist.push_back(*parse_cidr("10.0.0.42/32"));
    cfg.ip_allowlist.push_back(*parse_cidr("2001:db8:dead:beef::/64"));

    CompiledShieldPolicy policy(cfg);
    EXPECT_TRUE(policy.enabled());
    EXPECT_TRUE(policy.has_ip_acl());
    EXPECT_FALSE(policy.has_request_checks());

    // Denied IPv4 + IPv4-mapped IPv6
    const auto v_deny = policy.check_accept(make_client_net_key("10.1.2.3"));
    EXPECT_EQ(v_deny.action, Action::Deny);
    EXPECT_EQ(v_deny.status, 403u);
    EXPECT_EQ(v_deny.rule_name, "ip_denylist");
    EXPECT_TRUE(v_deny.is_blocked());

    const auto v_deny_mapped = policy.check_accept(make_client_net_key("::ffff:10.1.2.3"));
    EXPECT_EQ(v_deny_mapped.action, Action::Deny);

    // Allowlist overrides denylist (both IPv4 & IPv6)
    const ClientNetKey allowed_v4 = make_client_net_key("10.0.0.42");
    EXPECT_TRUE(policy.is_allowlisted(allowed_v4));
    EXPECT_EQ(policy.check_accept(allowed_v4).action, Action::Allow);
    EXPECT_EQ(policy.check_accept(make_client_net_key("::ffff:10.0.0.42")).action, Action::Allow);

    EXPECT_EQ(policy.check_accept(make_client_net_key("2001:db8:dead:1111::1")).action,
              Action::Deny);
    EXPECT_EQ(policy.check_accept(make_client_net_key("2001:db8:dead:beef::99")).action,
              Action::Allow);

    // Unlisted IP allowed
    EXPECT_EQ(policy.check_accept(make_client_net_key("198.51.100.1")).action, Action::Allow);

    // DetectOnly returns ShadowMatch instead of Deny
    cfg.mode = ShieldMode::DetectOnly;
    CompiledShieldPolicy shadow_policy(cfg);
    const auto v_shadow = shadow_policy.check_accept(make_client_net_key("10.1.2.3"));
    EXPECT_EQ(v_shadow.action, Action::ShadowMatch);
    EXPECT_TRUE(v_shadow.is_shadow());
    EXPECT_FALSE(v_shadow.is_blocked());
    EXPECT_EQ(v_shadow.rule_name, "ip_denylist");

    // Disabled policy always allows
    cfg.enabled = false;
    CompiledShieldPolicy disabled_policy(cfg);
    EXPECT_FALSE(disabled_policy.enabled());
    EXPECT_FALSE(disabled_policy.has_ip_acl());
    EXPECT_EQ(disabled_policy.check_accept(make_client_net_key("10.1.2.3")).action, Action::Allow);
}

TEST(Shield, DeclarativeRulesMatchingZeroAllocAndShadowPrecedence) {
    ShieldConfig cfg;
    cfg.enabled = true;
    cfg.mode = ShieldMode::Enforce;
    cfg.ip_allowlist.push_back(*parse_cidr("192.0.2.1/32"));

    // Rule 1: Canary DetectOnly rule matching /api/
    {
        ShieldRuleConfig r;
        r.name = "canary-api-ua";
        r.mode = ShieldMode::DetectOnly;
        r.route_prefix = "/api/";
        r.user_agent_contains = {"canarybot"};
        r.status = 403;
        cfg.rules.push_back(std::move(r));
    }
    // Rule 2: Deny TRACE method globally with 405
    {
        ShieldRuleConfig r;
        r.name = "deny-trace";
        r.deny_methods = {"TRACE"};
        r.status = 405;
        cfg.rules.push_back(std::move(r));
    }
    // Rule 3: Allow only GET/HEAD on /static/
    {
        ShieldRuleConfig r;
        r.name = "static-ro";
        r.route_prefix = "/static/";
        r.allow_methods = {"GET", "HEAD"};
        r.status = 405;
        cfg.rules.push_back(std::move(r));
    }
    // Rule 4: Block sensitive path prefixes
    {
        ShieldRuleConfig r;
        r.name = "block-dotfiles";
        r.path_prefixes = {"/.git", "/.env"};
        r.status = 403;
        cfg.rules.push_back(std::move(r));
    }
    // Rule 5: Block path_contains
    {
        ShieldRuleConfig r;
        r.name = "block-wp";
        r.path_contains = {"wp-login", "xmlrpc.php"};
        r.status = 403;
        cfg.rules.push_back(std::move(r));
    }
    // Rule 6: Require X-Api-Key header on /private/
    {
        ShieldRuleConfig r;
        r.name = "require-api-key";
        r.route_prefix = "/private/";
        r.header_name = "X-Api-Key";
        r.header_missing = true;
        r.status = 403;
        cfg.rules.push_back(std::move(r));
    }
    // Rule 7: Block suspicious X-Custom value (case-insensitive)
    {
        ShieldRuleConfig r;
        r.name = "bad-custom-hdr";
        r.header_name = "X-Custom";
        r.header_contains = {"EvilPayload"};
        r.status = 403;
        cfg.rules.push_back(std::move(r));
    }
    // Rule 8: Block scanner User-Agent (case-insensitive)
    {
        ShieldRuleConfig r;
        r.name = "block-scanners";
        r.user_agent_contains = {"sqlmap", "nikto"};
        r.status = 403;
        cfg.rules.push_back(std::move(r));
    }
    // Rule 9: Max query bytes (16)
    {
        ShieldRuleConfig r;
        r.name = "max-query";
        r.max_query_bytes = 16;
        r.status = 429;
        cfg.rules.push_back(std::move(r));
    }
    // Rule 10: Max content length (100)
    {
        ShieldRuleConfig r;
        r.name = "max-body";
        r.max_content_length = 100;
        r.status = 403;
        cfg.rules.push_back(std::move(r));
    }

    const CompiledShieldPolicy policy(cfg);
    EXPECT_TRUE(policy.has_request_checks());
    EXPECT_EQ(policy.rule_count(), 10u);

    const ClientNetKey client = make_client_net_key("203.0.113.10");
    const ClientNetKey allowlisted = make_client_net_key("192.0.2.1");

    const std::string raw_ok = "GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: Mozilla/5.0\r\n\r\n";
    const auto head_ok = parse_req_head(raw_ok);

    const std::string raw_trace = "TRACE /api/test HTTP/1.1\r\nHost: example.com\r\nUser-Agent: CanaryBot/1.0\r\n\r\n";
    const auto head_trace = parse_req_head(raw_trace);

    const std::string raw_canary = "GET /api/test HTTP/1.1\r\nHost: example.com\r\nUser-Agent: CanaryBot/1.0\r\n\r\n";
    const auto head_canary = parse_req_head(raw_canary);

    const std::string raw_hdrs =
        "GET /private/data HTTP/1.1\r\nHost: example.com\r\n"
        "x-api-key: valid\r\n"
        "x-custom: harmless\r\n"
        "X-Custom: contains-eViLpAyLoAd-here\r\n\r\n";
    const auto head_hdrs = parse_req_head(raw_hdrs);

    const std::string raw_ua = "GET / HTTP/1.1\r\nHost: example.com\r\nuser-agent: SqlMap/1.7\r\n\r\n";
    const auto head_ua = parse_req_head(raw_ua);

    const std::string raw_body =
        "POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: 101\r\n\r\n";
    const auto head_body = parse_req_head(raw_body);

    const std::string raw_body_ok =
        "POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: 100\r\n\r\n";
    const auto head_body_ok = parse_req_head(raw_body_ok);

    // Verify 0 heap allocations across all hot-path policy checks!
    {
        ScopedAllocCounter allocs;

        // Clean request allowed
        EXPECT_EQ(policy.check_request(client, "GET", "/index.html", "a=1", head_ok, raw_ok).action,
                  Action::Allow);

        // Canary DetectOnly rule matches alone -> ShadowMatch
        const auto v_can =
            policy.check_request(client, "GET", "/api/test", "", head_canary, raw_canary);
        EXPECT_EQ(v_can.action, Action::ShadowMatch);
        EXPECT_EQ(v_can.rule_name, "canary-api-ua");
        EXPECT_EQ(v_can.rule_id, 1u);

        // Canary DetectOnly rule + Enforce rule (deny-trace) both match -> Enforce wins!
        const auto v_both =
            policy.check_request(client, "TRACE", "/api/test", "", head_trace, raw_trace);
        EXPECT_EQ(v_both.action, Action::Deny);
        EXPECT_EQ(v_both.status, 405u);
        EXPECT_EQ(v_both.rule_name, "deny-trace");
        EXPECT_EQ(v_both.rule_id, 2u);

        // allow_methods on /static/
        EXPECT_EQ(policy.check_request(client, "GET", "/static/app.js", "", head_ok, raw_ok).action,
                  Action::Allow);
        const auto v_static_post =
            policy.check_request(client, "POST", "/static/app.js", "", head_ok, raw_ok);
        EXPECT_EQ(v_static_post.action, Action::Deny);
        EXPECT_EQ(v_static_post.status, 405u);
        EXPECT_EQ(v_static_post.rule_name, "static-ro");

        // path_prefixes
        const auto v_git =
            policy.check_request(client, "GET", "/.git/config", "", head_ok, raw_ok);
        EXPECT_EQ(v_git.action, Action::Deny);
        EXPECT_EQ(v_git.rule_name, "block-dotfiles");

        // path_contains
        const auto v_wp =
            policy.check_request(client, "GET", "/blog/wp-login.php", "", head_ok, raw_ok);
        EXPECT_EQ(v_wp.action, Action::Deny);
        EXPECT_EQ(v_wp.rule_name, "block-wp");

        // header_missing on /private/
        const auto v_miss =
            policy.check_request(client, "GET", "/private/data", "", head_ok, raw_ok);
        EXPECT_EQ(v_miss.action, Action::Deny);
        EXPECT_EQ(v_miss.rule_name, "require-api-key");

        // Multiple headers with same name: 2nd X-Custom triggers case-insensitively (x-api-key present)
        const auto v_hdr =
            policy.check_request(client, "GET", "/private/data", "", head_hdrs, raw_hdrs);
        EXPECT_EQ(v_hdr.action, Action::Deny);
        EXPECT_EQ(v_hdr.rule_name, "bad-custom-hdr");

        // Case-insensitive User-Agent match
        const auto v_ua = policy.check_request(client, "GET", "/", "", head_ua, raw_ua);
        EXPECT_EQ(v_ua.action, Action::Deny);
        EXPECT_EQ(v_ua.rule_name, "block-scanners");

        // max_query_bytes boundary (16 allowed, 17 blocked with 429 + retry_after_s=1)
        EXPECT_EQ(policy.check_request(client, "GET", "/", "0123456789abcdef", head_ok, raw_ok).action,
                  Action::Allow);
        const auto v_q =
            policy.check_request(client, "GET", "/", "0123456789abcdefX", head_ok, raw_ok);
        EXPECT_EQ(v_q.action, Action::Deny);
        EXPECT_EQ(v_q.status, 429u);
        EXPECT_EQ(v_q.retry_after_s, 1u);
        EXPECT_EQ(v_q.rule_name, "max-query");

        // max_content_length boundary (100 allowed, 101 blocked)
        EXPECT_EQ(
            policy.check_request(client, "POST", "/upload", "", head_body_ok, raw_body_ok).action,
            Action::Allow);
        const auto v_b = policy.check_request(client, "POST", "/upload", "", head_body, raw_body);
        EXPECT_EQ(v_b.action, Action::Deny);
        EXPECT_EQ(v_b.rule_name, "max-body");

        // Allowlisted IP bypasses rules
        EXPECT_EQ(policy.check_request(allowlisted, "GET", "/.git/config", "", head_ok, raw_ok).action,
                  Action::Allow);

        EXPECT_EQ(allocs.count(), 0u);
    }
}

TEST(Shield, RateLimiterTokenBucketRefillTlsAnd4xxThrottle) {
    ShieldConfig cfg;
    cfg.enabled = true;
    cfg.mode = ShieldMode::Enforce;
    cfg.max_requests_per_sec = 10;     // 100ms per token
    cfg.request_burst = 3;             // burst of 3
    cfg.max_tls_handshakes_per_sec = 5; // 200ms per token
    cfg.tls_handshake_burst = 2;       // burst of 2
    cfg.max_4xx_per_sec = 4;           // 250ms per token
    cfg.error_4xx_burst = 2;           // burst of 2
    cfg.rate_limit_table_size = 256;

    WorkerRateLimiter rl;
    rl.configure(cfg);
    EXPECT_TRUE(rl.enabled());
    EXPECT_EQ(rl.capacity(), 256u);

    const ClientNetKey ip = make_client_net_key("198.51.100.7");
    const ClientNetKey clean_ip = make_client_net_key("198.51.100.8");
    constexpr int64_t kMs = 1'000'000LL;

    {
        ScopedAllocCounter allocs;

        // 1. Request burst of 3 at t=1000ms
        int64_t t = 1000 * kMs;
        EXPECT_EQ(rl.consume_request(ip, t).action, Action::Allow);
        EXPECT_EQ(rl.consume_request(ip, t).action, Action::Allow);
        EXPECT_EQ(rl.consume_request(ip, t).action, Action::Allow);

        // 4th request at same timestamp rejected with 429 + retry_after_s >= 1
        const auto v_req = rl.consume_request(ip, t);
        EXPECT_EQ(v_req.action, Action::RateLimit);
        EXPECT_EQ(v_req.status, 429u);
        EXPECT_GE(v_req.retry_after_s, 1u);
        EXPECT_EQ(v_req.rule_name, "request_rate_limit");

        // Rapid sub-millisecond polling (every 100us) for 99ms must still reject,
        // and at +100ms must allow exactly 1 token (zero fractional drift!).
        for (int i = 1; i <= 99; ++i) {
            EXPECT_EQ(rl.consume_request(ip, t + i * kMs).action, Action::RateLimit);
        }
        EXPECT_EQ(rl.consume_request(ip, t + 100 * kMs).action, Action::Allow);
        EXPECT_EQ(rl.consume_request(ip, t + 100 * kMs).action, Action::RateLimit);

        // 2. TLS handshake bucket is independent of request bucket on the same ClientNetKey
        EXPECT_EQ(rl.consume_tls_handshake(ip, t).action, Action::Allow);
        EXPECT_EQ(rl.consume_tls_handshake(ip, t).action, Action::Allow);
        const auto v_tls = rl.consume_tls_handshake(ip, t);
        EXPECT_EQ(v_tls.action, Action::RateLimit);
        EXPECT_EQ(v_tls.status, 429u);
        EXPECT_EQ(v_tls.rule_name, "tls_rate_limit");
        // After 200ms, 1 TLS handshake allowed
        EXPECT_EQ(rl.consume_tls_handshake(ip, t + 200 * kMs).action, Action::Allow);

        // 3. 4xx throttling: clean_ip not throttled and check_4xx_throttle does not insert slot
        const size_t size_before = rl.size();
        EXPECT_EQ(rl.check_4xx_throttle(clean_ip, t).action, Action::Allow);
        EXPECT_EQ(rl.size(), size_before);

        // Record 2 4xx errors -> still within burst of 2
        rl.record_4xx(ip, t);
        EXPECT_EQ(rl.check_4xx_throttle(ip, t).action, Action::Allow);
        rl.record_4xx(ip, t);
        EXPECT_EQ(rl.check_4xx_throttle(ip, t).action, Action::Allow);
        // 3rd 4xx error exceeds burst -> throttled!
        rl.record_4xx(ip, t);
        const auto v_4xx = rl.check_4xx_throttle(ip, t);
        EXPECT_EQ(v_4xx.action, Action::RateLimit);
        EXPECT_EQ(v_4xx.status, 429u);
        EXPECT_EQ(v_4xx.rule_name, "error_4xx_rate_limit");
        // After 250ms, 4xx throttle lifts
        EXPECT_EQ(rl.check_4xx_throttle(ip, t + 250 * kMs).action, Action::Allow);

        EXPECT_EQ(allocs.count(), 0u);
    }

    // 4. Reload with same table_size preserves buckets (ip stays throttled at t+100ms),
    //    switching to DetectOnly returns ShadowMatch!
    cfg.mode = ShieldMode::DetectOnly;
    rl.configure(cfg);
    EXPECT_EQ(rl.capacity(), 256u);
    EXPECT_EQ(rl.consume_request(ip, 1100 * kMs).action, Action::ShadowMatch);

    // Reload with different table_size resizes cleanly
    cfg.mode = ShieldMode::Enforce;
    cfg.rate_limit_table_size = 512;
    rl.configure(cfg);
    EXPECT_EQ(rl.capacity(), 512u);
    EXPECT_EQ(rl.size(), 0u);
    EXPECT_EQ(rl.consume_request(ip, 1100 * kMs).action, Action::Allow);

    // Disabling frees table (0 capacity)
    cfg.enabled = false;
    rl.configure(cfg);
    EXPECT_FALSE(rl.enabled());
    EXPECT_EQ(rl.capacity(), 0u);
    EXPECT_EQ(rl.consume_request(ip, 1100 * kMs).action, Action::Allow);
}

TEST(Shield, BoundedTableEvictionAndZeroSteadyStateAllocsUnderIpFlood) {
    ShieldConfig cfg;
    cfg.enabled = true;
    cfg.max_requests_per_sec = 5;
    cfg.request_burst = 2;
    cfg.rate_limit_table_size = 256;

    WorkerRateLimiter rl;
    rl.configure(cfg);
    ASSERT_EQ(rl.capacity(), 256u);

    constexpr int64_t kNs = 1'000'000'000LL;
    {
        ScopedAllocCounter allocs;

        // Flood 4,000 unique IPs into a 256-slot table
        for (uint32_t i = 0; i < 4000u; ++i) {
            ClientNetKey key{};
            key.family = static_cast<uint8_t>(AF_INET);
            key.prefix_len = 32u;
            key.bytes[0] = 10u;
            key.bytes[1] = static_cast<uint8_t>((i >> 16u) & 0xFFu);
            key.bytes[2] = static_cast<uint8_t>((i >> 8u) & 0xFFu);
            key.bytes[3] = static_cast<uint8_t>(i & 0xFFu);

            const auto v = rl.consume_request(key, 10 * kNs + static_cast<int64_t>(i) * 1000LL);
            EXPECT_EQ(v.action, Action::Allow);
        }

        EXPECT_EQ(allocs.count(), 0u);
    }

    EXPECT_EQ(rl.capacity(), 256u);
    EXPECT_LE(rl.size(), 256u);
    EXPECT_GT(rl.evictions(), 0u);
}

TEST(Shield, V301Ipv6ExactAclRoutePrefixBoundaryAndStreamingMaxContentLength) {
    // 1. IPv6 /128 & /96 ACLs match full 128-bit ClientIpAddr even under default ipv6_prefix_len=64
    {
        ShieldConfig cfg;
        cfg.enabled = true;
        cfg.mode = ShieldMode::Enforce;
        cfg.ipv6_prefix_len = 64;
        cfg.ip_denylist.push_back(*parse_cidr("2001:db8::42/128"));
        cfg.ip_denylist.push_back(*parse_cidr("2001:db8:1::/128"));
        cfg.ip_denylist.push_back(*parse_cidr("2001:db8:2::/96"));
        cfg.ip_denylist.push_back(*parse_cidr("::/64"));
        cfg.ip_allowlist.push_back(*parse_cidr("::1/128"));

        const CompiledShieldPolicy policy(cfg);

        const ClientIpAddr denied_42 = make_client_ip_addr("2001:db8::42");
        const ClientIpAddr allowed_43 = make_client_ip_addr("2001:db8::43");
        const ClientIpAddr denied_zero = make_client_ip_addr("2001:db8:1::");
        const ClientIpAddr allowed_one = make_client_ip_addr("2001:db8:1::1");
        const ClientIpAddr denied_96 = make_client_ip_addr("2001:db8:2::dead:beef");
        const ClientIpAddr allowed_96 = make_client_ip_addr("2001:db8:2::1:0:0");
        const ClientIpAddr allow_loopback = make_client_ip_addr("::1");
        const ClientIpAddr deny_sibling = make_client_ip_addr("::2");

        // Rate-limit keys still collapse to /64 without re-parsing IP strings
        EXPECT_EQ(denied_42.mask_for_rate_limit(64), allowed_43.mask_for_rate_limit(64));
        EXPECT_EQ(allow_loopback.mask_for_rate_limit(64), deny_sibling.mask_for_rate_limit(64));
        EXPECT_EQ(make_client_ip_addr("::ffff:192.0.2.55").mask_for_rate_limit(64),
                  make_client_net_key("192.0.2.55"));
        EXPECT_EQ(make_client_ip_addr(make_sa_v6("2001:db8::42")), denied_42);

        ScopedAllocCounter allocs;
        EXPECT_EQ(policy.check_accept(denied_42).action, Action::Deny);
        EXPECT_EQ(policy.check_accept(allowed_43).action, Action::Allow);
        EXPECT_EQ(policy.check_accept(denied_zero).action, Action::Deny);
        EXPECT_EQ(policy.check_accept(allowed_one).action, Action::Allow);
        EXPECT_EQ(policy.check_accept(denied_96).action, Action::Deny);
        EXPECT_EQ(policy.check_accept(allowed_96).action, Action::Allow);
        EXPECT_TRUE(policy.is_allowlisted(allow_loopback));
        EXPECT_FALSE(policy.is_allowlisted(deny_sibling));
        EXPECT_EQ(policy.check_accept(allow_loopback).action, Action::Allow);
        EXPECT_EQ(policy.check_accept(deny_sibling).action, Action::Deny);
        EXPECT_EQ(allocs.count(), 0u);
    }

    // 2. route_prefix enforces path segment boundaries (/api does NOT match /apiv2 or /api-public)
    {
        ShieldConfig cfg;
        cfg.enabled = true;
        cfg.mode = ShieldMode::Enforce;
        {
            ShieldRuleConfig r;
            r.name = "api-post-block";
            r.route_prefix = "/api";
            r.deny_methods = {"POST"};
            r.status = 403;
            cfg.rules.push_back(std::move(r));
        }
        const CompiledShieldPolicy policy(cfg);
        const ClientIpAddr client = make_client_ip_addr("203.0.113.5");
        const std::string raw = "POST /api HTTP/1.1\r\nHost: example.com\r\n\r\n";
        const auto head = parse_req_head(raw);

        EXPECT_EQ(policy.check_request(client, "POST", "/api", "", head, raw).action, Action::Deny);
        EXPECT_EQ(policy.check_request(client, "POST", "/api/", "", head, raw).action, Action::Deny);
        EXPECT_EQ(policy.check_request(client, "POST", "/api/v1", "", head, raw).action,
                  Action::Deny);
        EXPECT_EQ(policy.check_request(client, "POST", "/apiv2", "", head, raw).action,
                  Action::Allow);
        EXPECT_EQ(policy.check_request(client, "POST", "/api-public", "", head, raw).action,
                  Action::Allow);
    }

    // 3. max_content_length exposed on ShieldVerdict & effective_max_content_length() for
    //    lengthless chunked / H2 streams (tightest Enforce rule only, ignoring DetectOnly).
    {
        ShieldConfig cfg;
        cfg.enabled = true;
        cfg.mode = ShieldMode::Enforce;
        cfg.ip_allowlist.push_back(*parse_cidr("198.51.100.1/32"));
        {
            ShieldRuleConfig r;
            r.name = "detect-tight";
            r.mode = ShieldMode::DetectOnly;
            r.route_prefix = "/upload";
            r.max_content_length = 64;
            r.status = 403;
            cfg.rules.push_back(std::move(r));
        }
        {
            ShieldRuleConfig r;
            r.name = "global-body";
            r.route_prefix = "/";
            r.max_content_length = 4096;
            r.status = 403;
            cfg.rules.push_back(std::move(r));
        }
        {
            ShieldRuleConfig r;
            r.name = "upload-body";
            r.route_prefix = "/upload";
            r.max_content_length = 512;
            r.status = 429;
            cfg.rules.push_back(std::move(r));
        }

        const CompiledShieldPolicy policy(cfg);
        const ClientIpAddr client = make_client_ip_addr("203.0.113.9");
        const ClientIpAddr allowed = make_client_ip_addr("198.51.100.1");

        const std::string raw_chunked =
            "POST /upload/file HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n";
        const auto head_chunked = parse_req_head(raw_chunked);
        ASSERT_FALSE(head_chunked.has_content_length);

        ScopedAllocCounter allocs;
        const auto v =
            policy.check_request(client, "POST", "/upload/file", "", head_chunked, raw_chunked);
        EXPECT_EQ(v.action, Action::Allow);
        EXPECT_EQ(v.enforced_max_content_length, 512u);
        EXPECT_EQ(v.enforced_max_content_length_status, 429u);
        EXPECT_EQ(v.enforced_max_content_length_rule_id, 3u);
        EXPECT_EQ(v.enforced_max_content_length_rule_name, "upload-body");
        EXPECT_EQ(policy.effective_max_content_length(
                      client, "POST", "/upload/file", "", head_chunked, raw_chunked),
                  512u);

        // Non-upload path gets only global-body (4096), NOT /upload (512)
        const auto v_other =
            policy.check_request(client, "POST", "/upload2/file", "", head_chunked, raw_chunked);
        EXPECT_EQ(v_other.action, Action::Allow);
        EXPECT_EQ(v_other.enforced_max_content_length, 4096u);
        EXPECT_EQ(v_other.enforced_max_content_length_rule_name, "global-body");

        // Allowlisted IP gets 0 (unrestricted)
        const auto v_allow =
            policy.check_request(allowed, "POST", "/upload/file", "", head_chunked, raw_chunked);
        EXPECT_EQ(v_allow.enforced_max_content_length, 0u);
        EXPECT_EQ(policy.effective_max_content_length(
                      allowed, "POST", "/upload/file", "", head_chunked, raw_chunked),
                  0u);
        EXPECT_EQ(allocs.count(), 0u);
    }
}

TEST(Shield, V301GcraReloadClampOverflowSafetyAndAbuserRetentionEviction) {
    constexpr int64_t kSec = 1'000'000'000LL;
    constexpr int64_t kMs = 1'000'000LL;

    // 1. Tightening 4xx & request limits across SIGHUP clamps old high TATs instead of blocking
    //    clients for hours, and handles extreme/backward timestamps without signed overflow UB.
    {
        ShieldConfig cfg;
        cfg.enabled = true;
        cfg.mode = ShieldMode::Enforce;
        cfg.max_4xx_per_sec = 1;       // emission = 1s
        cfg.error_4xx_burst = 3600;    // tau = 3600s
        cfg.max_requests_per_sec = 1;
        cfg.request_burst = 3600;
        cfg.rate_limit_table_size = 256;

        WorkerRateLimiter rl;
        rl.configure(cfg);

        const ClientNetKey ip = make_client_net_key("198.51.100.77");
        const int64_t t0 = 1000 * kSec;
        for (int i = 0; i < 3602; ++i) {
            rl.record_4xx(ip, t0);
        }
        ASSERT_EQ(rl.check_4xx_throttle(ip, t0).action, Action::RateLimit);

        // Reload to stricter limits (same table_size -> table_ preserved):
        // 10/s (emission = 100ms), burst = 2 (tau = 200ms).
        cfg.max_4xx_per_sec = 10;
        cfg.error_4xx_burst = 2;
        rl.configure(cfg);

        // First check clamps stored TAT to now + tau + emission (t0 + 300ms):
        // retry_after_s must be 1 (NOT 3600!) and throttle must lift after 100ms!
        const auto v_clamped = rl.check_4xx_throttle(ip, t0);
        EXPECT_EQ(v_clamped.action, Action::RateLimit);
        EXPECT_EQ(v_clamped.retry_after_s, 1u);
        EXPECT_EQ(rl.check_4xx_throttle(ip, t0 + 150 * kMs).action, Action::Allow);

        // Extreme near-INT64_MAX timestamps and backward timestamps must not trigger UBSan overflow.
        const ClientNetKey ip2 = make_client_net_key("198.51.100.78");
        const int64_t near_max = std::numeric_limits<int64_t>::max() - 500;
        (void)rl.consume_request(ip2, near_max);
        (void)rl.consume_request(ip2, near_max);
        rl.record_4xx(ip2, near_max);
        (void)rl.check_4xx_throttle(ip2, near_max);
        (void)rl.check_4xx_throttle(ip2, 0);
        (void)rl.check_4xx_throttle(ip2, -1000 * kSec);
    }

    // 2. Under full-window pressure with no idle slots, eviction drops oldest max_tat instead of
    //    prematurely evicting a heavily throttled abuser slot.
    {
        ShieldConfig cfg;
        cfg.enabled = true;
        cfg.mode = ShieldMode::Enforce;
        cfg.max_requests_per_sec = 1; // emission = 1s
        cfg.request_burst = 5;        // tau = 5s
        cfg.rate_limit_table_size = 256;

        WorkerRateLimiter rl;
        rl.configure(cfg);

        const int64_t t0 = 100 * kSec;
        const ClientNetKey abuser = make_client_net_key("192.0.2.1");
        const size_t abuser_home = static_cast<size_t>(hash_client_net_key(abuser)) & 255u;

        // Push abuser to full burst (max_tat = t0 + 5s), so it is actively rate-limited.
        for (int i = 0; i < 5; ++i) {
            ASSERT_EQ(rl.consume_request(abuser, t0).action, Action::Allow);
        }
        ASSERT_EQ(rl.consume_request(abuser, t0).action, Action::RateLimit);

        // Find 32 distinct IPs that hash to the exact same home bucket as `abuser`.
        std::vector<ClientNetKey> colliders;
        colliders.reserve(32);
        for (uint32_t i = 2; colliders.size() < 32 && i < 200000u; ++i) {
            ClientNetKey k{};
            k.family = static_cast<uint8_t>(AF_INET);
            k.prefix_len = 32u;
            k.bytes[0] = 10u;
            k.bytes[1] = static_cast<uint8_t>((i >> 16u) & 0xFFu);
            k.bytes[2] = static_cast<uint8_t>((i >> 8u) & 0xFFu);
            k.bytes[3] = static_cast<uint8_t>(i & 0xFFu);
            if ((static_cast<size_t>(hash_client_net_key(k)) & 255u) == abuser_home) {
                colliders.push_back(k);
            }
        }
        ASSERT_EQ(colliders.size(), 32u);

        // Each collider consumes only 1 token (max_tat = t0 + 1s < abuser's t0 + 5s).
        // Even across 32 colliding insertions (> 2x kMaxProbe), evicting oldest max_tat must
        // retain the heavily throttled abuser!
        for (const auto& k : colliders) {
            EXPECT_EQ(rl.consume_request(k, t0).action, Action::Allow);
        }
        EXPECT_GT(rl.evictions(), 0u);
        EXPECT_EQ(rl.consume_request(abuser, t0).action, Action::RateLimit);
    }
}

TEST(Shield, V302HostHeaderRuleMatchesH2ReqHostWithoutHeaderList) {
    // Build an HTTP/2-style ParsedHead where `req.host` is populated (from :authority / host)
    // and `req.headers` does NOT contain a "Host" entry.
    auto make_h2_head = [](std::string_view host_buf) {
        http::ParsedHead head{};
        head.method = http::Method::Get;
        if (!host_buf.empty()) {
            head.host = http::Slice{.off = 0u, .len = static_cast<uint32_t>(host_buf.size())};
        }
        return head;
    };

    const ClientIpAddr client = make_client_ip_addr("203.0.113.42");

    // 1. header_name = "Host" + header_contains must match req.host case-insensitively over H2.
    {
        ShieldConfig cfg;
        cfg.enabled = true;
        cfg.mode = ShieldMode::Enforce;
        {
            ShieldRuleConfig r;
            r.name = "block-evil-host";
            r.header_name = "Host";
            r.header_contains = {"EVIL.example"};
            r.status = 403;
            cfg.rules.push_back(std::move(r));
        }
        const CompiledShieldPolicy policy(cfg);
        const std::string evil = "sub.evil.example.com";
        const std::string good = "good.example.org";
        const auto h_evil = make_h2_head(evil);
        const auto h_good = make_h2_head(good);

        ScopedAllocCounter allocs;
        const auto v_evil = policy.check_request(client, "GET", "/", "", h_evil, evil);
        EXPECT_EQ(v_evil.action, Action::Deny);
        EXPECT_EQ(v_evil.rule_name, "block-evil-host");

        const auto v_good = policy.check_request(client, "GET", "/", "", h_good, good);
        EXPECT_EQ(v_good.action, Action::Allow);
        EXPECT_EQ(allocs.count(), 0u);
    }

    // 2. header_name = "Host" + header_missing = true must NOT false-positive on H2 requests
    //    with req.host populated, and MUST match when both req.host and headers lack Host.
    {
        ShieldConfig cfg;
        cfg.enabled = true;
        cfg.mode = ShieldMode::Enforce;
        {
            ShieldRuleConfig r;
            r.name = "require-host";
            r.header_name = "host";
            r.header_missing = true;
            r.status = 400;
            cfg.rules.push_back(std::move(r));
        }
        const CompiledShieldPolicy policy(cfg);
        const std::string present_host = "api.example.com";
        const std::string empty_host;
        const auto h_present = make_h2_head(present_host);
        const auto h_missing = make_h2_head(empty_host);

        ScopedAllocCounter allocs;
        EXPECT_EQ(policy.check_request(client, "GET", "/v1", "", h_present, present_host).action,
                  Action::Allow);
        const auto v_miss = policy.check_request(client, "GET", "/v1", "", h_missing, empty_host);
        EXPECT_EQ(v_miss.action, Action::Deny);
        EXPECT_EQ(v_miss.status, 400u);
        EXPECT_EQ(allocs.count(), 0u);
    }

    // 3. header_name = "Host" presence-only rule matches H2 req.host.
    {
        ShieldConfig cfg;
        cfg.enabled = true;
        cfg.mode = ShieldMode::Enforce;
        {
            ShieldRuleConfig r;
            r.name = "host-present";
            r.header_name = "HOST";
            r.status = 403;
            cfg.rules.push_back(std::move(r));
        }
        const CompiledShieldPolicy policy(cfg);
        const std::string present_host = "api.example.com";
        const std::string empty_host;
        EXPECT_EQ(policy.check_request(client, "GET", "/", "", make_h2_head(present_host),
                                       present_host)
                      .action,
                  Action::Deny);
        EXPECT_EQ(policy.check_request(client, "GET", "/", "", make_h2_head(empty_host),
                                       empty_host)
                      .action,
                  Action::Allow);
    }
}
