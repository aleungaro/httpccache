#include "test_framework.hpp"

#include "admin/admin_server.hpp"
#include "proxy/admin_hooks.hpp"
#include "util/logger.hpp"
#include "util/stats.hpp"
#include "util/unique_fd.hpp"

#include <arpa/inet.h>
#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <format>
#include <netinet/in.h>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <tuple>
#include <unistd.h>
#include <utility>
#include <vector>

#ifdef HTTPCCACHE_ENABLE_TLS
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#endif

using namespace httpccache;

namespace {

struct RawHttpResponse {
    int status{0};
    std::string raw;
    std::string headers;
    std::string body;
};

[[nodiscard]] RawHttpResponse send_raw_request(uint16_t port, std::string_view req) {
    RawHttpResponse resp;
    UniqueFd fd(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
    if (!fd.valid()) {
        return resp;
    }

    struct timeval tv{};
    tv.tv_sec = 5;
    tv.tv_usec = 0;
    (void)::setsockopt(fd.get(), SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)::setsockopt(fd.get(), SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    sockaddr_in sin{};
    sin.sin_family = AF_INET;
    sin.sin_port = htons(port);
    if (::inet_pton(AF_INET, "127.0.0.1", &sin.sin_addr) != 1) {
        return resp;
    }
    if (::connect(fd.get(), reinterpret_cast<const sockaddr*>(&sin), sizeof(sin)) != 0) {
        return resp;
    }

    size_t sent = 0;
    while (sent < req.size()) {
        const ssize_t n =
            ::send(fd.get(), req.data() + sent, req.size() - sent, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        sent += static_cast<size_t>(n);
    }

    char buf[4096];
    while (true) {
        const ssize_t n = ::recv(fd.get(), buf, sizeof(buf), 0);
        if (n > 0) {
            resp.raw.append(buf, static_cast<size_t>(n));
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        break;
    }

    const size_t sep = resp.raw.find("\r\n\r\n");
    if (sep != std::string::npos) {
        resp.headers = resp.raw.substr(0, sep);
        resp.body = resp.raw.substr(sep + 4);
    } else {
        resp.headers = resp.raw;
    }

    const size_t sp1 = resp.headers.find(' ');
    if (sp1 != std::string::npos && sp1 + 4 <= resp.headers.size()) {
        const std::string_view code_sv = std::string_view(resp.headers).substr(sp1 + 1, 3);
        if (code_sv[0] >= '0' && code_sv[0] <= '9' &&
            code_sv[1] >= '0' && code_sv[1] <= '9' &&
            code_sv[2] >= '0' && code_sv[2] <= '9') {
            resp.status = (code_sv[0] - '0') * 100 + (code_sv[1] - '0') * 10 + (code_sv[2] - '0');
        }
    }
    return resp;
}

[[nodiscard]] bool has_line(std::string_view text, std::string_view expected_line) {
    size_t pos = 0;
    while (pos < text.size()) {
        const size_t nl = text.find('\n', pos);
        const std::string_view line = (nl == std::string_view::npos)
                                          ? text.substr(pos)
                                          : text.substr(pos, nl - pos);
        if (line == expected_line) {
            return true;
        }
        if (nl == std::string_view::npos) {
            break;
        }
        pos = nl + 1;
    }
    return false;
}

} // namespace

TEST(AdminServer, HealthzAndReadyzStates) {
    std::atomic<bool> draining{false};
    std::vector<proxy::BackendHealthMetric> backends;
    std::mutex backends_mu;

    config::AdminConfig cfg;
    cfg.enabled = true;
    cfg.listen = {.host = "127.0.0.1", .port = 0};

    proxy::AdminHooks hooks;
    hooks.is_draining = [&]() { return draining.load(std::memory_order_acquire); };
    hooks.backend_health = [&]() {
        std::scoped_lock lk(backends_mu);
        return backends;
    };

    admin::AdminServer srv(cfg, std::move(hooks));
    ASSERT_OK(srv.start());
    const uint16_t port = srv.bound_port();
    ASSERT_GT(port, 0u);

    // 1. GET /healthz -> 200 OK ("ok\n")
    {
        const auto r = send_raw_request(
            port, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n");
        EXPECT_EQ(r.status, 200);
        EXPECT_NE(r.headers.find("Content-Type: text/plain; charset=utf-8"), std::string::npos);
        EXPECT_NE(r.headers.find("Connection: close"), std::string::npos);
        EXPECT_EQ(r.body, "ok\n");
    }

    // 2. HEAD /healthz -> 200 OK with Content-Length: 3 and empty body
    {
        const auto r = send_raw_request(
            port, "HEAD /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n");
        EXPECT_EQ(r.status, 200);
        EXPECT_NE(r.headers.find("Content-Length: 3"), std::string::npos);
        EXPECT_TRUE(r.body.empty());
    }

    // 3. GET /readyz with empty backend list & not draining -> 200 OK ("ready\n")
    {
        const auto r = send_raw_request(
            port, "GET /readyz HTTP/1.1\r\nHost: localhost\r\n\r\n");
        EXPECT_EQ(r.status, 200);
        EXPECT_EQ(r.body, "ready\n");
    }

    // 4. GET /readyz with mixed backend health (1 up, 1 down) -> 200 OK
    {
        {
            std::scoped_lock lk(backends_mu);
            backends = {
                {.cluster = "origin", .backend = "10.0.0.1:80", .up = false},
                {.cluster = "origin", .backend = "10.0.0.2:80", .up = true},
            };
        }
        const auto r = send_raw_request(
            port, "GET /readyz HTTP/1.1\r\nHost: localhost\r\n\r\n");
        EXPECT_EQ(r.status, 200);
        EXPECT_EQ(r.body, "ready\n");
    }

    // 5. GET /readyz with ALL backends down -> 503 Service Unavailable
    {
        {
            std::scoped_lock lk(backends_mu);
            backends = {
                {.cluster = "origin", .backend = "10.0.0.1:80", .up = false},
                {.cluster = "origin", .backend = "10.0.0.2:80", .up = false},
            };
        }
        const auto r = send_raw_request(
            port, "GET /readyz HTTP/1.1\r\nHost: localhost\r\n\r\n");
        EXPECT_EQ(r.status, 503);
    }

    // 6. GET /readyz when draining (even if backends are healthy) -> 503 Service Unavailable
    {
        {
            std::scoped_lock lk(backends_mu);
            backends = {
                {.cluster = "origin", .backend = "10.0.0.1:80", .up = true},
            };
        }
        draining.store(true, std::memory_order_release);
        const auto r = send_raw_request(
            port, "GET /readyz HTTP/1.1\r\nHost: localhost\r\n\r\n");
        EXPECT_EQ(r.status, 503);
    }

    srv.stop();
    EXPECT_EQ(srv.bound_port(), 0u);
}

TEST(AdminServer, MetricsPrometheusExpositionAndEscaping) {
    config::AdminConfig cfg;
    cfg.enabled = true;
    cfg.listen = {.host = "127.0.0.1", .port = 0};

    StatsSnapshot snap;
    snap.requests_total = 1000;
    snap.l0_hits = 500;
    snap.l1_hits = 250;
    snap.l2_hits = 50;
    snap.misses = 150;
    snap.revalidations_304 = 25;
    snap.coalesced_waiters = 17;
    snap.bypasses = 12;
    snap.invalidations = 8;
    snap.stale_while_revalidate_hits = 9;
    snap.stale_if_error_hits = 4;
    snap.upstream_errors = 3;
    snap.upstream_timeouts = 2;
    snap.client_errors = 6;
    snap.l1_evictions_small = 11;
    snap.l1_evictions_main = 19;
    snap.purge_requests = 7;
    snap.purge_evictions = 21;
    snap.active_connections = 42;
    snap.idle_pool_connections = 15;
    // Non-cumulative per-bucket counts (14 finite buckets + +Inf at index 14):
    snap.latency_buckets[0] = 2;  // <= 0.0005s
    snap.latency_buckets[1] = 3;  // <= 0.001s
    snap.latency_buckets[4] = 5;  // <= 0.01s
    snap.latency_buckets[10] = 1; // <= 1s
    snap.latency_buckets[11] = 1; // <= 2.5s
    snap.latency_buckets[12] = 2; // <= 5s
    snap.latency_buckets[13] = 1; // <= 10s
    snap.latency_buckets[14] = 2; // +Inf
    snap.latency_count = 17;
    snap.latency_sum_us = 3'501'101; // 3.501101 seconds

    proxy::CacheMetrics cache;
    cache.l1_bytes_used = 1048576;
    cache.l1_entries = 123;
    cache.inflight_fetch_bytes = 65536;
    cache.l2_enabled = true;
    cache.l2_index_entries = 999;
    cache.l2_writes_completed = 888;
    cache.l2_write_drops = 5;
    cache.l2_read_sheds = 2;

    std::vector<proxy::BackendHealthMetric> backends = {
        {.cluster = "api", .backend = "10.0.0.1:8080", .up = true},
        {.cluster = "edge\"quote\\slash\nnewline",
         .backend = "10.0.0.2:8080\"\\x\ny",
         .up = false},
    };

    proxy::AdminHooks hooks;
    hooks.aggregate_stats = [&]() { return snap; };
    hooks.cache_metrics = [&]() { return cache; };
    hooks.backend_health = [&]() { return backends; };
    hooks.is_draining = []() { return false; };

    admin::AdminServer srv(cfg, std::move(hooks));
    ASSERT_OK(srv.start());

    const auto r = send_raw_request(
        srv.bound_port(), "GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n");
    ASSERT_EQ(r.status, 200);
    EXPECT_NE(r.headers.find("Content-Type: text/plain; version=0.0.4; charset=utf-8"),
              std::string::npos);

    // Counters
    EXPECT_TRUE(has_line(r.body, "httpccache_requests_total 1000"));
    EXPECT_TRUE(has_line(r.body, "httpccache_cache_hits_total{tier=\"l0\"} 500"));
    EXPECT_TRUE(has_line(r.body, "httpccache_cache_hits_total{tier=\"l1\"} 250"));
    EXPECT_TRUE(has_line(r.body, "httpccache_cache_hits_total{tier=\"l2\"} 50"));
    EXPECT_TRUE(has_line(r.body, "httpccache_cache_misses_total 150"));
    EXPECT_TRUE(has_line(r.body, "httpccache_revalidations_304_total 25"));
    EXPECT_TRUE(has_line(r.body, "httpccache_coalesced_total 17"));
    EXPECT_TRUE(has_line(r.body, "httpccache_bypasses_total 12"));
    EXPECT_TRUE(has_line(r.body, "httpccache_invalidations_total 8"));
    EXPECT_TRUE(has_line(r.body, "httpccache_stale_while_revalidate_hits_total 9"));
    EXPECT_TRUE(has_line(r.body, "httpccache_stale_if_error_hits_total 4"));
    EXPECT_TRUE(has_line(r.body, "httpccache_upstream_errors_total 3"));
    EXPECT_TRUE(has_line(r.body, "httpccache_upstream_timeouts_total 2"));
    EXPECT_TRUE(has_line(r.body, "httpccache_client_errors_total 6"));
    EXPECT_TRUE(has_line(r.body, "httpccache_evictions_total{queue=\"small\"} 11"));
    EXPECT_TRUE(has_line(r.body, "httpccache_evictions_total{queue=\"main\"} 19"));
    EXPECT_TRUE(has_line(r.body, "httpccache_purge_requests_total 7"));
    EXPECT_TRUE(has_line(r.body, "httpccache_purge_evictions_total 21"));

    // Cumulative monotonic latency histogram buckets
    EXPECT_TRUE(has_line(r.body, "httpccache_request_duration_seconds_bucket{le=\"0.0005\"} 2"));
    EXPECT_TRUE(has_line(r.body, "httpccache_request_duration_seconds_bucket{le=\"0.001\"} 5"));
    EXPECT_TRUE(has_line(r.body, "httpccache_request_duration_seconds_bucket{le=\"0.002\"} 5"));
    EXPECT_TRUE(has_line(r.body, "httpccache_request_duration_seconds_bucket{le=\"0.005\"} 5"));
    EXPECT_TRUE(has_line(r.body, "httpccache_request_duration_seconds_bucket{le=\"0.01\"} 10"));
    EXPECT_TRUE(has_line(r.body, "httpccache_request_duration_seconds_bucket{le=\"0.025\"} 10"));
    EXPECT_TRUE(has_line(r.body, "httpccache_request_duration_seconds_bucket{le=\"0.05\"} 10"));
    EXPECT_TRUE(has_line(r.body, "httpccache_request_duration_seconds_bucket{le=\"0.1\"} 10"));
    EXPECT_TRUE(has_line(r.body, "httpccache_request_duration_seconds_bucket{le=\"0.25\"} 10"));
    EXPECT_TRUE(has_line(r.body, "httpccache_request_duration_seconds_bucket{le=\"0.5\"} 10"));
    EXPECT_TRUE(has_line(r.body, "httpccache_request_duration_seconds_bucket{le=\"1\"} 11"));
    EXPECT_TRUE(has_line(r.body, "httpccache_request_duration_seconds_bucket{le=\"2.5\"} 12"));
    EXPECT_TRUE(has_line(r.body, "httpccache_request_duration_seconds_bucket{le=\"5\"} 14"));
    EXPECT_TRUE(has_line(r.body, "httpccache_request_duration_seconds_bucket{le=\"10\"} 15"));
    EXPECT_TRUE(has_line(r.body, "httpccache_request_duration_seconds_bucket{le=\"+Inf\"} 17"));
    EXPECT_TRUE(has_line(r.body, "httpccache_request_duration_seconds_sum 3.501101"));
    EXPECT_TRUE(has_line(r.body, "httpccache_request_duration_seconds_count 17"));

    // Live gauges & L2 metrics
    EXPECT_TRUE(has_line(r.body, "httpccache_active_connections 42"));
    EXPECT_TRUE(has_line(r.body, "httpccache_idle_pool_connections 15"));
    EXPECT_TRUE(has_line(r.body, "httpccache_l1_bytes_used 1048576"));
    EXPECT_TRUE(has_line(r.body, "httpccache_l1_entries 123"));
    EXPECT_TRUE(has_line(r.body, "httpccache_inflight_fetch_bytes 65536"));
    EXPECT_TRUE(has_line(r.body, "httpccache_l2_index_entries 999"));
    EXPECT_TRUE(has_line(r.body, "httpccache_l2_writes_completed_total 888"));
    EXPECT_TRUE(has_line(r.body, "httpccache_l2_write_drops_total 5"));
    EXPECT_TRUE(has_line(r.body, "httpccache_l2_read_sheds_total 2"));

    // Escaped Prometheus labels
    EXPECT_TRUE(has_line(
        r.body, "httpccache_upstream_backend_up{cluster=\"api\",backend=\"10.0.0.1:8080\"} 1"));
    EXPECT_TRUE(has_line(
        r.body,
        "httpccache_upstream_backend_up{cluster=\"edge\\\"quote\\\\slash\\nnewline\","
        "backend=\"10.0.0.2:8080\\\"\\\\x\\ny\"} 0"));

    srv.stop();
}

TEST(AdminServer, PurgeAuthUriTagAndLiveTokenRotation) {
    config::AdminConfig cfg;
    cfg.enabled = true;
    cfg.listen = {.host = "127.0.0.1", .port = 0};
    cfg.auth_token = ""; // Start fail-closed

    std::mutex call_mu;
    struct UriCall {
        std::string host;
        std::string uri;
        std::string scheme;
    };
    std::vector<UriCall> uri_calls;
    std::vector<std::string> tag_calls;
    std::atomic<uint64_t> purge_req_count{0};

    proxy::AdminHooks hooks;
    hooks.purge_uri = [&](std::string_view host,
                          std::string_view uri,
                          std::string_view scheme) -> uint64_t {
        std::scoped_lock lk(call_mu);
        uri_calls.push_back(UriCall{std::string(host), std::string(uri), std::string(scheme)});
        return 3;
    };
    hooks.purge_tag = [&](std::string_view tag) -> uint64_t {
        std::scoped_lock lk(call_mu);
        tag_calls.emplace_back(std::string(tag));
        return 2;
    };
    hooks.record_purge_request = [&]() {
        purge_req_count.fetch_add(1, std::memory_order_relaxed);
    };

    admin::AdminServer srv(cfg, std::move(hooks));
    ASSERT_OK(srv.start());
    const uint16_t port = srv.bound_port();

    // 1. Empty auth_token -> fail-closed 403 Forbidden
    {
        const auto r = send_raw_request(
            port,
            "POST /purge HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "Authorization: Bearer anything\r\n"
            "X-Purge-Host: example.com\r\n"
            "X-Purge-URI: /index.html\r\n\r\n");
        EXPECT_EQ(r.status, 403);
    }

    // 2. Configure token live via update_auth_token()
    srv.update_auth_token("top-secret-token-v1");

    // 3. Missing Authorization -> 401 Unauthorized
    {
        const auto r = send_raw_request(
            port,
            "POST /purge HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "X-Purge-Host: example.com\r\n"
            "X-Purge-URI: /index.html\r\n\r\n");
        EXPECT_EQ(r.status, 401);
        EXPECT_NE(r.headers.find("WWW-Authenticate: Bearer"), std::string::npos);
    }

    // 4. Wrong token (same length & different length) -> 401 Unauthorized
    {
        const auto r1 = send_raw_request(
            port,
            "POST /purge HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "Authorization: Bearer top-secret-token-v2\r\n"
            "X-Purge-Host: example.com\r\n"
            "X-Purge-URI: /index.html\r\n\r\n");
        EXPECT_EQ(r1.status, 401);

        const auto r2 = send_raw_request(
            port,
            "POST /purge HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "Authorization: Bearer short\r\n"
            "X-Purge-Host: example.com\r\n"
            "X-Purge-URI: /index.html\r\n\r\n");
        EXPECT_EQ(r2.status, 401);
    }

    // 5. Valid token + X-Purge-Host & X-Purge-URI -> 200 OK
    {
        const auto r = send_raw_request(
            port,
            "POST /purge HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "Authorization: Bearer top-secret-token-v1\r\n"
            "X-Purge-Host: example.com\r\n"
            "X-Purge-URI: /assets/app.js\r\n\r\n");
        EXPECT_EQ(r.status, 200);
        EXPECT_NE(r.headers.find("Content-Type: application/json"), std::string::npos);
        EXPECT_EQ(r.body, "{\"purged\":3}\n");

        std::scoped_lock lk(call_mu);
        ASSERT_EQ(uri_calls.size(), 1u);
        EXPECT_EQ(uri_calls[0].host, "example.com");
        EXPECT_EQ(uri_calls[0].uri, "/assets/app.js");
        EXPECT_EQ(uri_calls[0].scheme, "");
    }

    // 6. Valid token + query params ?host=...&uri=... (percent-encoded) -> 200 OK
    {
        const auto r = send_raw_request(
            port,
            "POST /purge?host=cdn.example.com&uri=%2Fapi%2Fv1%3Fq%3Dc%2B%2B HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "Authorization: Bearer top-secret-token-v1\r\n\r\n");
        EXPECT_EQ(r.status, 200);
        EXPECT_EQ(r.body, "{\"purged\":3}\n");

        std::scoped_lock lk(call_mu);
        ASSERT_EQ(uri_calls.size(), 2u);
        EXPECT_EQ(uri_calls[1].host, "cdn.example.com");
        EXPECT_EQ(uri_calls[1].uri, "/api/v1?q=c++");
        EXPECT_EQ(uri_calls[1].scheme, "");
    }

    // 7. Valid token + Surrogate-Key header (multi-tag) -> 200 OK
    {
        const auto r = send_raw_request(
            port,
            "POST /purge HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "Authorization: Bearer top-secret-token-v1\r\n"
            "Surrogate-Key: catalog-1 product-99\r\n\r\n");
        EXPECT_EQ(r.status, 200);
        EXPECT_EQ(r.body, "{\"purged\":4}\n");

        std::scoped_lock lk(call_mu);
        ASSERT_EQ(tag_calls.size(), 2u);
        EXPECT_EQ(tag_calls[0], "catalog-1");
        EXPECT_EQ(tag_calls[1], "product-99");
    }

    // 8. Valid token + ?tag=... query param -> 200 OK
    {
        const auto r = send_raw_request(
            port,
            "POST /purge?tag=homepage-banner HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "Authorization: Bearer top-secret-token-v1\r\n\r\n");
        EXPECT_EQ(r.status, 200);
        EXPECT_EQ(r.body, "{\"purged\":2}\n");

        std::scoped_lock lk(call_mu);
        ASSERT_EQ(tag_calls.size(), 3u);
        EXPECT_EQ(tag_calls[2], "homepage-banner");
    }

    // 9. Missing params -> 400 Bad Request; partial host-only -> 400 Bad Request
    {
        const auto r1 = send_raw_request(
            port,
            "POST /purge HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "Authorization: Bearer top-secret-token-v1\r\n\r\n");
        EXPECT_EQ(r1.status, 400);

        const auto r2 = send_raw_request(
            port,
            "POST /purge HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "Authorization: Bearer top-secret-token-v1\r\n"
            "X-Purge-Host: example.com\r\n\r\n");
        EXPECT_EQ(r2.status, 400);

        const auto r3 = send_raw_request(
            port,
            "POST /purge?tag=%ZZ HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "Authorization: Bearer top-secret-token-v1\r\n\r\n");
        EXPECT_EQ(r3.status, 400);
    }

    // 10. Live token rotation via update_auth_token()
    srv.update_auth_token("rotated-token-v2");
    {
        const auto old_r = send_raw_request(
            port,
            "POST /purge?tag=t1 HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "Authorization: Bearer top-secret-token-v1\r\n\r\n");
        EXPECT_EQ(old_r.status, 401);

        const auto new_r = send_raw_request(
            port,
            "POST /purge?tag=t1 HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "Authorization: Bearer rotated-token-v2\r\n"
            "Content-Length: 4\r\n\r\nbody");
        EXPECT_EQ(new_r.status, 200);
        EXPECT_EQ(new_r.body, "{\"purged\":2}\n");
    }

    // 11. Clearing token restores fail-closed 403
    srv.update_auth_token("");
    {
        const auto r = send_raw_request(
            port,
            "POST /purge?tag=t1 HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "Authorization: Bearer rotated-token-v2\r\n\r\n");
        EXPECT_EQ(r.status, 403);
    }

    // Valid requests above: #5 (URI), #6 (URI), #7 (2 tags), #8 (1 tag), #10 (1 tag) = 5 total.
    EXPECT_EQ(purge_req_count.load(std::memory_order_relaxed), 5u);

    srv.stop();
}

TEST(AdminServer, V201PurgeHardeningMetricsDedupFastReadyzAnd100Continue) {
    config::AdminConfig cfg;
    cfg.enabled = true;
    cfg.listen = {.host = "127.0.0.1", .port = 0};
    cfg.auth_token = "secret-v201";
    cfg.readiness_policy = config::ReadinessPolicy::AnyCluster;

    std::atomic<bool> fast_healthy{true};
    std::atomic<uint64_t> backend_health_calls{0};
    std::atomic<uint64_t> purge_req_count{0};
    std::mutex call_mu;
    std::vector<std::tuple<std::string, std::string, std::string>> uri_calls;
    std::vector<std::string> tag_calls;

    proxy::AdminHooks hooks;
    hooks.is_draining = []() { return false; };
    hooks.has_healthy_backend = [&]() { return fast_healthy.load(std::memory_order_acquire); };
    hooks.backend_health = [&]() -> std::vector<proxy::BackendHealthMetric> {
        backend_health_calls.fetch_add(1, std::memory_order_relaxed);
        return {
            {.cluster = "api", .backend = "10.0.0.1:8080", .up = true},
            {.cluster = "api", .backend = "10.0.0.1:8080", .up = true}, // duplicate!
            {.cluster = "api", .backend = "10.0.0.2:8080", .up = false},
        };
    };
    hooks.purge_uri = [&](std::string_view host,
                          std::string_view uri,
                          std::string_view scheme) -> uint64_t {
        std::scoped_lock lk(call_mu);
        uri_calls.emplace_back(std::string(host), std::string(uri), std::string(scheme));
        return 1;
    };
    hooks.purge_tag = [&](std::string_view tag) -> uint64_t {
        std::scoped_lock lk(call_mu);
        tag_calls.emplace_back(std::string(tag));
        return 1;
    };
    hooks.record_purge_request = [&]() {
        purge_req_count.fetch_add(1, std::memory_order_relaxed);
    };

    admin::AdminServer srv(cfg, std::move(hooks));
    ASSERT_OK(srv.start());
    const uint16_t port = srv.bound_port();

    // 1. /readyz uses zero-alloc has_healthy_backend() fast path without calling backend_health().
    {
        EXPECT_EQ(send_raw_request(port, "GET /readyz HTTP/1.1\r\nHost: localhost\r\n\r\n").status,
                  200);
        fast_healthy.store(false, std::memory_order_release);
        EXPECT_EQ(send_raw_request(port, "GET /readyz HTTP/1.1\r\nHost: localhost\r\n\r\n").status,
                  503);
        EXPECT_EQ(backend_health_calls.load(std::memory_order_relaxed), 0u);
        fast_healthy.store(true, std::memory_order_release);
    }

    // 2. /metrics deduplicates (cluster, backend) series.
    {
        const auto r = send_raw_request(port, "GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n");
        ASSERT_EQ(r.status, 200);
        const std::string needle =
            "httpccache_upstream_backend_up{cluster=\"api\",backend=\"10.0.0.1:8080\"} 1";
        const size_t first = r.body.find(needle);
        ASSERT_NE(first, std::string::npos);
        EXPECT_EQ(r.body.find(needle, first + 1), std::string::npos);
    }

    // 3. X-Purge-Scheme & ?scheme= support + validation.
    {
        const auto r1 = send_raw_request(
            port,
            "POST /purge HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "Authorization: Bearer secret-v201\r\n"
            "X-Purge-Host: example.com\r\n"
            "X-Purge-URI: /secure\r\n"
            "X-Purge-Scheme: HTTPS\r\n\r\n");
        EXPECT_EQ(r1.status, 200);

        const auto r2 = send_raw_request(
            port,
            "POST /purge?host=example.com&uri=%2Ffiles%2Fmy%2520doc.pdf&scheme=http HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "Authorization: Bearer secret-v201\r\n\r\n");
        EXPECT_EQ(r2.status, 200);

        std::scoped_lock lk(call_mu);
        ASSERT_EQ(uri_calls.size(), 2u);
        EXPECT_EQ(std::get<0>(uri_calls[0]), "example.com");
        EXPECT_EQ(std::get<1>(uri_calls[0]), "/secure");
        EXPECT_EQ(std::get<2>(uri_calls[0]), "https");
        EXPECT_EQ(std::get<1>(uri_calls[1]), "/files/my%20doc.pdf");
        EXPECT_EQ(std::get<2>(uri_calls[1]), "http");
    }

    // Invalid scheme, scheme without host/uri, duplicate/conflicting params, bad host, bad URI -> 400.
    {
        const char* bad_reqs[] = {
            "POST /purge?host=example.com&uri=/a&scheme=ftp HTTP/1.1\r\n"
            "Host: localhost\r\nAuthorization: Bearer secret-v201\r\n\r\n",
            "POST /purge?tag=t1&scheme=https HTTP/1.1\r\n"
            "Host: localhost\r\nAuthorization: Bearer secret-v201\r\n\r\n",
            "POST /purge?host=a.com&host=b.com&uri=/x HTTP/1.1\r\n"
            "Host: localhost\r\nAuthorization: Bearer secret-v201\r\n\r\n",
            "POST /purge?host=a.com&uri=/x&uri=/y HTTP/1.1\r\n"
            "Host: localhost\r\nAuthorization: Bearer secret-v201\r\n\r\n",
            "POST /purge?host=a.com&uri=/x HTTP/1.1\r\n"
            "Host: localhost\r\nAuthorization: Bearer secret-v201\r\n"
            "X-Purge-Host: b.com\r\n\r\n",
            "POST /purge?tag=q HTTP/1.1\r\n"
            "Host: localhost\r\nAuthorization: Bearer secret-v201\r\n"
            "Surrogate-Key: h\r\n\r\n",
            "POST /purge?host=bad%20host&uri=/x HTTP/1.1\r\n"
            "Host: localhost\r\nAuthorization: Bearer secret-v201\r\n\r\n",
            "POST /purge?host=example.com:080&uri=/x HTTP/1.1\r\n"
            "Host: localhost\r\nAuthorization: Bearer secret-v201\r\n\r\n",
            "POST /purge?host=example.com&uri=relative/path HTTP/1.1\r\n"
            "Host: localhost\r\nAuthorization: Bearer secret-v201\r\n\r\n",
            "POST /purge?host=example.com&uri=%2Fhas%20space HTTP/1.1\r\n"
            "Host: localhost\r\nAuthorization: Bearer secret-v201\r\n\r\n",
            "POST /purge HTTP/1.1\r\n"
            "Host: localhost\r\nAuthorization: Bearer secret-v201\r\n"
            "X-Purge-Host: example.com\r\nX-Purge-URI: /bad space\r\n\r\n",
        };
        for (const char* req : bad_reqs) {
            EXPECT_EQ(send_raw_request(port, req).status, 400);
        }
    }

    // 4. Tag deduplication, single record_purge_request per HTTP request, and 128-tag cap.
    {
        const uint64_t reqs_before = purge_req_count.load(std::memory_order_relaxed);
        const auto r = send_raw_request(
            port,
            "POST /purge HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "Authorization: Bearer secret-v201\r\n"
            "Surrogate-Key: dup1 dup2 dup1 dup2 dup1\r\n\r\n");
        EXPECT_EQ(r.status, 200);
        EXPECT_EQ(r.body, "{\"purged\":2}\n");
        EXPECT_EQ(purge_req_count.load(std::memory_order_relaxed), reqs_before + 1u);
        {
            std::scoped_lock lk(call_mu);
            ASSERT_EQ(tag_calls.size(), 2u);
            EXPECT_EQ(tag_calls[0], "dup1");
            EXPECT_EQ(tag_calls[1], "dup2");
        }

        // 129 unique tags -> 400 Bad Request
        std::string too_many =
            "POST /purge HTTP/1.1\r\nHost: localhost\r\n"
            "Authorization: Bearer secret-v201\r\nSurrogate-Key: ";
        for (size_t i = 0; i < admin::AdminServer::kMaxPurgeTagsPerRequest + 1; ++i) {
            if (i > 0) too_many.push_back(' ');
            too_many.append("t" + std::to_string(i));
        }
        too_many.append("\r\n\r\n");
        EXPECT_EQ(send_raw_request(port, too_many).status, 400);
    }

    // 5. Expect: 100-continue sends interim 100 Continue before body arrives.
    {
        UniqueFd fd(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
        ASSERT_TRUE(fd.valid());
        struct timeval tv{.tv_sec = 5, .tv_usec = 0};
        (void)::setsockopt(fd.get(), SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        sockaddr_in sin{};
        sin.sin_family = AF_INET;
        sin.sin_port = htons(port);
        ASSERT_EQ(::inet_pton(AF_INET, "127.0.0.1", &sin.sin_addr), 1);
        ASSERT_EQ(::connect(fd.get(), reinterpret_cast<const sockaddr*>(&sin), sizeof(sin)), 0);

        const std::string head =
            "POST /purge?tag=expect100 HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "Authorization: Bearer secret-v201\r\n"
            "Expect: 100-continue\r\n"
            "Content-Length: 5\r\n\r\n";
        ASSERT_EQ(::send(fd.get(), head.data(), head.size(), MSG_NOSIGNAL),
                  static_cast<ssize_t>(head.size()));

        char interim_buf[128]{};
        const ssize_t n1 = ::recv(fd.get(), interim_buf, sizeof(interim_buf), 0);
        ASSERT_GT(n1, 0);
        const std::string interim(interim_buf, static_cast<size_t>(n1));
        EXPECT_NE(interim.find("HTTP/1.1 100 Continue\r\n\r\n"), std::string::npos);

        const char body[] = "hello";
        ASSERT_EQ(::send(fd.get(), body, 5, MSG_NOSIGNAL), 5);
        std::string final_resp;
        char rbuf[512];
        while (true) {
            const ssize_t n = ::recv(fd.get(), rbuf, sizeof(rbuf), 0);
            if (n > 0) {
                final_resp.append(rbuf, static_cast<size_t>(n));
            } else {
                break;
            }
        }
        EXPECT_NE(final_resp.find("HTTP/1.1 200 OK"), std::string::npos);
        EXPECT_NE(final_resp.find("{\"purged\":1}\n"), std::string::npos);
    }

    srv.stop();
}

TEST(AdminServer, RoutingErrorsLimitsAndCleanRestart) {
    config::AdminConfig cfg;
    cfg.enabled = true;
    cfg.listen = {.host = "127.0.0.1", .port = 0};
    cfg.auth_token = "tok";

    proxy::AdminHooks hooks;
    hooks.purge_tag = [](std::string_view) -> uint64_t { return 1; };

    admin::AdminServer srv(cfg, std::move(hooks));
    ASSERT_OK(srv.start());
    const uint16_t port = srv.bound_port();
    ASSERT_GT(port, 0u);

    // 404 Not Found
    {
        const auto r = send_raw_request(
            port, "GET /unknown HTTP/1.1\r\nHost: localhost\r\n\r\n");
        EXPECT_EQ(r.status, 404);
    }

    // 405 Method Not Allowed
    {
        EXPECT_EQ(send_raw_request(
                      port, "POST /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n")
                      .status,
                  405);
        EXPECT_EQ(send_raw_request(
                      port, "DELETE /readyz HTTP/1.1\r\nHost: localhost\r\n\r\n")
                      .status,
                  405);
        EXPECT_EQ(send_raw_request(
                      port, "PUT /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
                      .status,
                  405);
        EXPECT_EQ(send_raw_request(
                      port, "GET /purge HTTP/1.1\r\nHost: localhost\r\n\r\n")
                      .status,
                  405);
    }

    // 431 Header Fields Too Large (> 8 KiB)
    {
        std::string req = "GET /healthz HTTP/1.1\r\nHost: localhost\r\nX-Pad: ";
        req.append(9000, 'a');
        req.append("\r\n\r\n");
        const auto r = send_raw_request(port, req);
        EXPECT_EQ(r.status, 431);
    }

    // 413 Content Too Large (> 64 KiB body)
    {
        const auto r = send_raw_request(
            port,
            "POST /purge?tag=x HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "Authorization: Bearer tok\r\n"
            "Content-Length: 70000\r\n\r\n");
        EXPECT_EQ(r.status, 413);
    }

    // Idempotent stop + clean restart
    srv.stop();
    srv.stop();
    EXPECT_EQ(srv.bound_port(), 0u);

    ASSERT_OK(srv.start());
    ASSERT_GT(srv.bound_port(), 0u);
    EXPECT_EQ(send_raw_request(
                  srv.bound_port(), "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n")
                  .status,
              200);
    srv.stop();
    EXPECT_EQ(srv.bound_port(), 0u);
}

TEST(Stats, LatencyHistogramAndV170CountersAggregate) {
    std::vector<WorkerStats> workers(2);
    workers[0].record_latency_us(100);        // bucket 0 (<=500us)
    workers[0].record_latency_us(500);        // bucket 0 (<=500us)
    workers[0].record_latency_us(501);        // bucket 1 (<=1000us)
    workers[1].record_latency_us(1'000'000);  // bucket 10 (<=1s)
    workers[1].record_latency_us(2'500'000);  // bucket 11 (<=2.5s)
    workers[1].record_latency_us(5'000'000);  // bucket 12 (<=5s)
    workers[1].record_latency_us(10'000'000); // bucket 13 (<=10s)
    workers[1].record_latency_us(15'000'000); // bucket 14 (+Inf)

    WorkerStats::inc(workers[0].stale_while_revalidate_hits, 3);
    WorkerStats::inc(workers[1].stale_if_error_hits, 2);
    WorkerStats::inc(workers[0].upstream_timeouts, 4);
    WorkerStats::inc(workers[1].purge_requests, 5);
    WorkerStats::inc(workers[1].purge_evictions, 11);
    WorkerStats::set_gauge(workers[0].active_connections, 7);
    WorkerStats::set_gauge(workers[1].active_connections, 3);
    WorkerStats::set_gauge(workers[0].idle_pool_connections, 4);
    WorkerStats::set_gauge(workers[1].idle_pool_connections, 6);

    const StatsSnapshot snap = aggregate_stats(workers);
    EXPECT_EQ(snap.latency_buckets[0], 2u);
    EXPECT_EQ(snap.latency_buckets[1], 1u);
    EXPECT_EQ(snap.latency_buckets[10], 1u);
    EXPECT_EQ(snap.latency_buckets[11], 1u);
    EXPECT_EQ(snap.latency_buckets[12], 1u);
    EXPECT_EQ(snap.latency_buckets[13], 1u);
    EXPECT_EQ(snap.latency_buckets[14], 1u);
    EXPECT_EQ(snap.latency_count, 8u);
    EXPECT_EQ(snap.latency_sum_us,
              100u + 500u + 501u + 1'000'000u + 2'500'000u + 5'000'000u + 10'000'000u +
                  15'000'000u);
    EXPECT_EQ(snap.stale_while_revalidate_hits, 3u);
    EXPECT_EQ(snap.stale_if_error_hits, 2u);
    EXPECT_EQ(snap.upstream_timeouts, 4u);
    EXPECT_EQ(snap.purge_requests, 5u);
    EXPECT_EQ(snap.purge_evictions, 11u);
    EXPECT_EQ(snap.active_connections, 10);
    EXPECT_EQ(snap.idle_pool_connections, 10);
}

TEST(AdminServer, V210ExpandedPrometheusMetrics) {
    config::AdminConfig cfg;
    cfg.enabled = true;
    cfg.listen = {.host = "127.0.0.1", .port = 0};

    StatsSnapshot snap;
    snap.requests_total = 200;
    snap.status_2xx = 150;
    snap.status_3xx = 20;
    snap.status_4xx = 18;
    snap.status_5xx = 12;
    snap.status_502 = 7;
    snap.status_504 = 4;
    snap.status_429 = 5;

    snap.hit_latency_buckets[0] = 10; // <= 0.0005s
    snap.hit_latency_buckets[2] = 5;  // <= 0.002s
    snap.hit_latency_buckets[14] = 1; // +Inf
    snap.hit_latency_sum_us = 1'234'567;

    snap.miss_latency_buckets[4] = 3;  // <= 0.01s
    snap.miss_latency_buckets[10] = 2; // <= 1s
    snap.miss_latency_buckets[11] = 1; // <= 2.5s
    snap.miss_latency_buckets[12] = 1; // <= 5s
    snap.miss_latency_buckets[13] = 1; // <= 10s
    snap.miss_latency_buckets[14] = 1; // +Inf
    snap.miss_latency_sum_us = 9'000'042;

    snap.active_h2_streams = 33;
    snap.h2_stream_cap_rejects = 8;
    snap.per_ip_conn_rejects = 14;
    snap.h2_goaway_sent = 6;
    snap.h2_rst_streams = 9;
    snap.tls_handshake_errors = 11;
    snap.shield_ip_denied = 21;
    snap.shield_rate_limited = 22;
    snap.shield_tls_rate_limited = 23;
    snap.shield_rule_blocked = 24;
    snap.shield_shadow_matches = 25;

    snap.route_stats[0] = {.requests = 100, .hits = 80, .errors_5xx = 2};
    snap.route_stats[1] = {.requests = 50, .hits = 10, .errors_5xx = 5};
    snap.route_stats[2] = {.requests = 25, .hits = 15, .errors_5xx = 1}; // duplicate route name
    snap.upstream_stats[0] = {.requests = 70, .hits = 0, .errors_5xx = 6};
    snap.upstream_stats[1] = {.requests = 30, .hits = 0, .errors_5xx = 3};

    proxy::AdminL2Stats l2;
    l2.io_errors = 4;
    l2.crc_errors = 2;
    l2.tombstone_drops = 3;
    l2.tag_index_bytes = 65536;
    l2.tag_index_sheds = 9;

    std::atomic<bool> reload_ok{true};
    std::atomic<uint64_t> reload_total{3};

    proxy::AdminHooks hooks;
    hooks.aggregate_stats = [&]() { return snap; };
    hooks.l2_stats = [&]() { return l2; };
    hooks.tls_cert_not_after_epoch = []() { return int64_t{1900000000}; };
    hooks.config_reload_success = [&]() { return reload_ok.load(std::memory_order_acquire); };
    hooks.config_reload_total = [&]() { return reload_total.load(std::memory_order_acquire); };
    hooks.route_names = []() {
        return std::vector<std::string>{
            "api.example.com/v1",
            "edge\"q\\s\nnl",
            "api.example.com/v1", // duplicate -> aggregated cleanly
        };
    };
    hooks.upstream_names = []() {
        return std::vector<std::string>{
            "origin_primary",
            "origin\"bk\\1\n2",
        };
    };

    admin::AdminServer srv(cfg, std::move(hooks));
    ASSERT_OK(srv.start());
    const uint16_t port = srv.bound_port();

    const auto r = send_raw_request(port, "GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n");
    ASSERT_EQ(r.status, 200);

    // Status classes & specific status counters
    EXPECT_TRUE(has_line(r.body, "httpccache_responses_total{status_class=\"2xx\"} 150"));
    EXPECT_TRUE(has_line(r.body, "httpccache_responses_total{status_class=\"3xx\"} 20"));
    EXPECT_TRUE(has_line(r.body, "httpccache_responses_total{status_class=\"4xx\"} 18"));
    EXPECT_TRUE(has_line(r.body, "httpccache_responses_total{status_class=\"5xx\"} 12"));
    EXPECT_TRUE(has_line(r.body, "httpccache_responses_502_total 7"));
    EXPECT_TRUE(has_line(r.body, "httpccache_responses_504_total 4"));
    EXPECT_TRUE(has_line(r.body, "httpccache_responses_429_total 5"));

    // Split hit/miss latency histograms
    EXPECT_TRUE(has_line(
        r.body,
        "httpccache_request_duration_by_outcome_seconds_bucket{outcome=\"hit\",le=\"0.0005\"} 10"));
    EXPECT_TRUE(has_line(
        r.body,
        "httpccache_request_duration_by_outcome_seconds_bucket{outcome=\"hit\",le=\"0.001\"} 10"));
    EXPECT_TRUE(has_line(
        r.body,
        "httpccache_request_duration_by_outcome_seconds_bucket{outcome=\"hit\",le=\"0.002\"} 15"));
    EXPECT_TRUE(has_line(
        r.body,
        "httpccache_request_duration_by_outcome_seconds_bucket{outcome=\"hit\",le=\"+Inf\"} 16"));
    EXPECT_TRUE(has_line(
        r.body,
        "httpccache_request_duration_by_outcome_seconds_sum{outcome=\"hit\"} 1.234567"));
    EXPECT_TRUE(has_line(
        r.body,
        "httpccache_request_duration_by_outcome_seconds_count{outcome=\"hit\"} 16"));

    EXPECT_TRUE(has_line(
        r.body,
        "httpccache_request_duration_by_outcome_seconds_bucket{outcome=\"miss\",le=\"0.005\"} 0"));
    EXPECT_TRUE(has_line(
        r.body,
        "httpccache_request_duration_by_outcome_seconds_bucket{outcome=\"miss\",le=\"0.01\"} 3"));
    EXPECT_TRUE(has_line(
        r.body,
        "httpccache_request_duration_by_outcome_seconds_bucket{outcome=\"miss\",le=\"1\"} 5"));
    EXPECT_TRUE(has_line(
        r.body,
        "httpccache_request_duration_by_outcome_seconds_bucket{outcome=\"miss\",le=\"2.5\"} 6"));
    EXPECT_TRUE(has_line(
        r.body,
        "httpccache_request_duration_by_outcome_seconds_bucket{outcome=\"miss\",le=\"5\"} 7"));
    EXPECT_TRUE(has_line(
        r.body,
        "httpccache_request_duration_by_outcome_seconds_bucket{outcome=\"miss\",le=\"10\"} 8"));
    EXPECT_TRUE(has_line(
        r.body,
        "httpccache_request_duration_by_outcome_seconds_bucket{outcome=\"miss\",le=\"+Inf\"} 9"));
    EXPECT_TRUE(has_line(
        r.body,
        "httpccache_request_duration_by_outcome_seconds_sum{outcome=\"miss\"} 9.000042"));
    EXPECT_TRUE(has_line(
        r.body,
        "httpccache_request_duration_by_outcome_seconds_count{outcome=\"miss\"} 9"));

    // Per-route (deduplicated & escaped) and per-upstream (escaped)
    EXPECT_TRUE(has_line(r.body, "httpccache_route_requests_total{route=\"api.example.com/v1\"} 125"));
    EXPECT_TRUE(has_line(r.body, "httpccache_route_hits_total{route=\"api.example.com/v1\"} 95"));
    EXPECT_TRUE(has_line(r.body, "httpccache_route_errors_5xx_total{route=\"api.example.com/v1\"} 3"));
    EXPECT_TRUE(has_line(
        r.body, "httpccache_route_requests_total{route=\"edge\\\"q\\\\s\\nnl\"} 50"));
    EXPECT_TRUE(has_line(
        r.body, "httpccache_route_hits_total{route=\"edge\\\"q\\\\s\\nnl\"} 10"));
    EXPECT_TRUE(has_line(
        r.body, "httpccache_route_errors_5xx_total{route=\"edge\\\"q\\\\s\\nnl\"} 5"));

    EXPECT_TRUE(has_line(
        r.body, "httpccache_upstream_requests_total{upstream=\"origin_primary\"} 70"));
    EXPECT_TRUE(has_line(
        r.body, "httpccache_upstream_errors_5xx_total{upstream=\"origin_primary\"} 6"));
    EXPECT_TRUE(has_line(
        r.body, "httpccache_upstream_requests_total{upstream=\"origin\\\"bk\\\\1\\n2\"} 30"));
    EXPECT_TRUE(has_line(
        r.body, "httpccache_upstream_errors_5xx_total{upstream=\"origin\\\"bk\\\\1\\n2\"} 3"));

    // H2 / TLS / abuse
    EXPECT_TRUE(has_line(r.body, "httpccache_active_h2_streams 33"));
    EXPECT_TRUE(has_line(r.body, "httpccache_h2_stream_cap_rejects_total 8"));
    EXPECT_TRUE(has_line(r.body, "httpccache_per_ip_conn_rejects_total 14"));
    EXPECT_TRUE(has_line(r.body, "httpccache_h2_goaway_sent_total 6"));
    EXPECT_TRUE(has_line(r.body, "httpccache_h2_rst_streams_total 9"));
    EXPECT_TRUE(has_line(r.body, "httpccache_tls_handshake_errors_total 11"));
    EXPECT_TRUE(has_line(r.body, "httpccache_shield_ip_denied_total 21"));
    EXPECT_TRUE(has_line(r.body, "httpccache_shield_rate_limited_total 22"));
    EXPECT_TRUE(has_line(r.body, "httpccache_shield_tls_rate_limited_total 23"));
    EXPECT_TRUE(has_line(r.body, "httpccache_shield_rule_blocked_total 24"));
    EXPECT_TRUE(has_line(r.body, "httpccache_shield_shadow_matches_total 25"));

    // L2 observability
    EXPECT_TRUE(has_line(r.body, "httpccache_l2_io_errors_total 4"));
    EXPECT_TRUE(has_line(r.body, "httpccache_l2_crc_errors_total 2"));
    EXPECT_TRUE(has_line(r.body, "httpccache_l2_tombstone_drops_total 3"));
    EXPECT_TRUE(has_line(r.body, "httpccache_l2_tag_index_bytes 65536"));
    EXPECT_TRUE(has_line(r.body, "httpccache_l2_tag_index_sheds_total 9"));

    // Logger drops, TLS cert expiry, config reload
    const std::string exp_drop_norm = std::format(
        "httpccache_logger_dropped_total{{priority=\"normal\"}} {}",
        Logger::instance().dropped_normal_total());
    const std::string exp_drop_prio = std::format(
        "httpccache_logger_dropped_total{{priority=\"priority\"}} {}",
        Logger::instance().dropped_priority_total());
    EXPECT_TRUE(has_line(r.body, exp_drop_norm));
    EXPECT_TRUE(has_line(r.body, exp_drop_prio));
    EXPECT_TRUE(has_line(r.body, "httpccache_tls_cert_not_after_seconds 1900000000"));
    EXPECT_TRUE(has_line(r.body, "httpccache_config_reload_success 1"));
    EXPECT_TRUE(has_line(r.body, "httpccache_config_reload_total 3"));

    // Flip reload_ok to false and confirm gauge updates to 0
    reload_ok.store(false, std::memory_order_release);
    reload_total.store(4, std::memory_order_release);
    const auto r2 = send_raw_request(port, "GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n");
    ASSERT_EQ(r2.status, 200);
    EXPECT_TRUE(has_line(r2.body, "httpccache_config_reload_success 0"));
    EXPECT_TRUE(has_line(r2.body, "httpccache_config_reload_total 4"));

    srv.stop();
}

TEST(AdminServer, V210MetricsAuthRateLimitAndAuditLogs) {
    struct LogSinkGuard {
        std::FILE* fp{nullptr};
        LogLevel prev_lvl{LogLevel::Info};
        explicit LogSinkGuard(std::FILE* f) : fp(f), prev_lvl(Logger::instance().level()) {
            Logger::instance().set_level(LogLevel::Info);
            Logger::instance().set_sink_for_test(fp, /*allow_async=*/false);
        }
        ~LogSinkGuard() {
            Logger::instance().set_sink_for_test(nullptr, false);
            Logger::instance().set_level(prev_lvl);
            if (fp != nullptr) {
                std::fclose(fp);
            }
        }
        std::string read_all() const {
            if (!fp) return {};
            std::fflush(fp);
            std::rewind(fp);
            std::string out;
            char buf[512];
            while (size_t n = std::fread(buf, 1, sizeof(buf), fp)) {
                out.append(buf, n);
            }
            return out;
        }
    };

    std::FILE* tmp_log = std::tmpfile();
    ASSERT_TRUE(tmp_log != nullptr);
    LogSinkGuard log_guard(tmp_log);

    const std::string kSecret = "super-secret-v210-bearer-token";

    config::AdminConfig cfg;
    cfg.enabled = true;
    cfg.listen = {.host = "127.0.0.1", .port = 0};
    cfg.auth_token = kSecret;
    cfg.require_metrics_auth = true;
    cfg.purge_rate_limit_per_sec = 3;

    proxy::AdminHooks hooks;
    hooks.purge_tag = [](std::string_view) -> uint64_t { return 2; };

    admin::AdminServer srv(cfg, std::move(hooks));
    ASSERT_OK(srv.start());
    const uint16_t port = srv.bound_port();

    // 1. GET /metrics with valid token -> 200 OK (does not consume purge rate-limit tokens)
    {
        const auto r = send_raw_request(
            port,
            std::format("GET /metrics HTTP/1.1\r\nHost: localhost\r\n"
                        "Authorization: Bearer {}\r\n\r\n",
                        kSecret));
        EXPECT_EQ(r.status, 200);
        EXPECT_NE(r.body.find("httpccache_requests_total"), std::string::npos);

        const auto rh = send_raw_request(
            port,
            std::format("HEAD /metrics HTTP/1.1\r\nHost: localhost\r\n"
                        "Authorization: Bearer {}\r\n\r\n",
                        kSecret));
        EXPECT_EQ(rh.status, 200);
        EXPECT_TRUE(rh.body.empty());
    }

    // 2. Unauthenticated GET /metrics requests consume dedicated auth-fail bucket (burst=3)
    //    without starving authenticated POST /purge operators.
    for (int i = 0; i < 3; ++i) {
        const auto r = send_raw_request(
            port, "GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n");
        EXPECT_EQ(r.status, 401);
        EXPECT_NE(r.headers.find("WWW-Authenticate: Bearer"), std::string::npos);
    }

    // 3. 4th unauthenticated /metrics exceeds auth-fail burst=3 -> 429 + Retry-After: 1
    {
        const auto r = send_raw_request(
            port,
            "GET /metrics HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer wrong\r\n\r\n");
        EXPECT_EQ(r.status, 429);
        EXPECT_NE(r.headers.find("Retry-After: 1"), std::string::npos);
    }

    // 4. Authenticated POST /purge still has its FULL independent burst=3 -> 3x 200 OK
    for (int i = 0; i < 3; ++i) {
        const auto r = send_raw_request(
            port,
            std::format("POST /purge?tag=t{} HTTP/1.1\r\nHost: localhost\r\n"
                        "Authorization: Bearer {}\r\n\r\n",
                        i, kSecret));
        EXPECT_EQ(r.status, 200);
        EXPECT_EQ(r.body, "{\"purged\":2}\n");
    }

    // 5. 4th authenticated POST /purge exceeds purge burst=3 -> 429 Too Many Requests + Retry-After: 1
    {
        const auto r = send_raw_request(
            port,
            std::format("POST /purge?tag=overflow HTTP/1.1\r\nHost: localhost\r\n"
                        "Authorization: Bearer {}\r\n\r\n",
                        kSecret));
        EXPECT_EQ(r.status, 429);
        EXPECT_NE(r.headers.find("Too Many Requests"), std::string::npos);
        EXPECT_NE(r.headers.find("Retry-After: 1"), std::string::npos);
    }

    // 6. Clearing token with require_metrics_auth=true (and unlimited rate limit) -> 403 fail-closed
    srv.stop();

    cfg.auth_token = "";
    cfg.purge_rate_limit_per_sec = 0; // unlimited
    proxy::AdminHooks hooks2;
    hooks2.purge_tag = [](std::string_view) -> uint64_t { return 1; };
    admin::AdminServer srv2(cfg, std::move(hooks2));
    ASSERT_OK(srv2.start());
    const uint16_t port2 = srv2.bound_port();
    {
        const auto r = send_raw_request(
            port2,
            "GET /metrics HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer anything\r\n\r\n");
        EXPECT_EQ(r.status, 403);
    }
    // Unlimited rate limit allows > 10 purges in a row without 429
    srv2.update_auth_token(kSecret);
    for (int i = 0; i < 10; ++i) {
        const auto r = send_raw_request(
            port2,
            std::format("POST /purge?tag=unlim{} HTTP/1.1\r\nHost: localhost\r\n"
                        "Authorization: Bearer {}\r\n\r\n",
                        i, kSecret));
        EXPECT_EQ(r.status, 200);
    }
    srv2.stop();

    // 7. Verify structured admin_audit logs were emitted and NEVER contain the bearer token
    const std::string logs = log_guard.read_all();
    EXPECT_NE(logs.find("comp=admin_audit"), std::string::npos);
    EXPECT_NE(logs.find("peer=127.0.0.1"), std::string::npos);
    EXPECT_NE(logs.find("action=purge result=ok"), std::string::npos);
    EXPECT_NE(logs.find("action=metrics result=auth_failed"), std::string::npos);
    EXPECT_NE(logs.find("action=purge result=rate_limited"), std::string::npos);
    EXPECT_EQ(logs.find(kSecret), std::string::npos);
}

TEST(AdminServer, V210HealthzWorkersAndReadyzPartialClusterOutage) {
    std::atomic<bool> workers_ok{true};
    std::atomic<bool> all_clusters_ok{true};
    std::atomic<bool> any_backend_ok{true};

    config::AdminConfig cfg;
    cfg.enabled = true;
    cfg.listen = {.host = "127.0.0.1", .port = 0};
    cfg.readiness_policy = config::ReadinessPolicy::AllClusters;

    proxy::AdminHooks hooks;
    hooks.workers_healthy = [&]() { return workers_ok.load(std::memory_order_acquire); };
    hooks.all_clusters_healthy = [&]() { return all_clusters_ok.load(std::memory_order_acquire); };
    hooks.has_healthy_backend = [&]() { return any_backend_ok.load(std::memory_order_acquire); };
    hooks.is_draining = []() { return false; };

    admin::AdminServer srv(cfg, std::move(hooks));
    ASSERT_OK(srv.start());
    const uint16_t port = srv.bound_port();

    // Healthy workers -> /healthz 200
    EXPECT_EQ(send_raw_request(port, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n").status, 200);

    // Stalled/unhealthy worker -> /healthz 503
    workers_ok.store(false, std::memory_order_release);
    {
        const auto r = send_raw_request(port, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n");
        EXPECT_EQ(r.status, 503);
        const auto rh = send_raw_request(port, "HEAD /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n");
        EXPECT_EQ(rh.status, 503);
        EXPECT_TRUE(rh.body.empty());
    }
    workers_ok.store(true, std::memory_order_release);
    EXPECT_EQ(send_raw_request(port, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n").status, 200);

    // /readyz prefers all_clusters_healthy over has_healthy_backend:
    // partial cluster outage (has_healthy_backend=true, all_clusters_healthy=false) -> 503!
    EXPECT_EQ(send_raw_request(port, "GET /readyz HTTP/1.1\r\nHost: localhost\r\n\r\n").status, 200);
    all_clusters_ok.store(false, std::memory_order_release);
    any_backend_ok.store(true, std::memory_order_release);
    EXPECT_EQ(send_raw_request(port, "GET /readyz HTTP/1.1\r\nHost: localhost\r\n\r\n").status, 503);
    srv.stop();

    // Also verify backend_health fallback returns 503 on partial-cluster outage (cluster A up, B down)
    proxy::AdminHooks fallback_hooks;
    fallback_hooks.backend_health = []() {
        return std::vector<proxy::BackendHealthMetric>{
            {.cluster = "cluster_a", .backend = "10.0.0.1:80", .up = true},
            {.cluster = "cluster_b", .backend = "10.0.0.2:80", .up = false},
        };
    };
    admin::AdminServer srv2(cfg, std::move(fallback_hooks));
    ASSERT_OK(srv2.start());
    EXPECT_EQ(
        send_raw_request(srv2.bound_port(), "GET /readyz HTTP/1.1\r\nHost: localhost\r\n\r\n").status,
        503);
    srv2.stop();
}

#ifdef HTTPCCACHE_ENABLE_TLS

namespace {

struct AdminTlsCertBundle {
    std::unique_ptr<EVP_PKEY, decltype([](EVP_PKEY* k) { EVP_PKEY_free(k); })> key;
    std::unique_ptr<X509, decltype([](X509* x) { X509_free(x); })> cert;
    std::string cert_path;
    std::string key_path;
};

bool admin_add_x509_ext(X509* issuer, X509* subject, int nid, const char* value) {
    X509V3_CTX v3ctx;
    X509V3_set_ctx_nodb(&v3ctx);
    X509V3_set_ctx(&v3ctx, issuer, subject, nullptr, nullptr, 0);
    X509_EXTENSION* ext = X509V3_EXT_conf_nid(nullptr, &v3ctx, nid, value);
    if (!ext) return false;
    const int rc = X509_add_ext(subject, ext, -1);
    X509_EXTENSION_free(ext);
    return rc == 1;
}

bool make_admin_test_cert(const std::string& dir,
                          const std::string& stem,
                          const char* cn,
                          long serial,
                          bool is_ca,
                          const char* san,
                          const char* eku,
                          const AdminTlsCertBundle* issuer,
                          AdminTlsCertBundle& out,
                          long valid_seconds = 86400L) {
    out.key.reset(EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256"));
    out.cert.reset(X509_new());
    if (!out.key || !out.cert) return false;

    if (X509_set_version(out.cert.get(), 2) != 1) return false;
    if (ASN1_INTEGER_set(X509_get_serialNumber(out.cert.get()), serial) != 1) return false;
    if (!X509_gmtime_adj(X509_getm_notBefore(out.cert.get()), -60L)) return false;
    if (!X509_gmtime_adj(X509_getm_notAfter(out.cert.get()), valid_seconds)) return false;
    if (X509_set_pubkey(out.cert.get(), out.key.get()) != 1) return false;

    std::unique_ptr<X509_NAME, decltype([](X509_NAME* n) { X509_NAME_free(n); })> subj(
        X509_NAME_new());
    if (!subj) return false;
    if (X509_NAME_add_entry_by_txt(subj.get(), "CN", MBSTRING_ASC,
                                   reinterpret_cast<const unsigned char*>(cn), -1, -1, 0) != 1) {
        return false;
    }
    if (X509_set_subject_name(out.cert.get(), subj.get()) != 1) return false;

    X509* issuer_cert = issuer ? issuer->cert.get() : out.cert.get();
    EVP_PKEY* issuer_key = issuer ? issuer->key.get() : out.key.get();
    if (X509_set_issuer_name(out.cert.get(), X509_get_subject_name(issuer_cert)) != 1) {
        return false;
    }

    if (is_ca) {
        if (!admin_add_x509_ext(issuer_cert, out.cert.get(), NID_basic_constraints,
                                "critical,CA:TRUE")) {
            return false;
        }
        if (!admin_add_x509_ext(issuer_cert, out.cert.get(), NID_key_usage,
                                "critical,keyCertSign,cRLSign")) {
            return false;
        }
    } else {
        if (!admin_add_x509_ext(issuer_cert, out.cert.get(), NID_basic_constraints,
                                "critical,CA:FALSE")) {
            return false;
        }
        if (!admin_add_x509_ext(issuer_cert, out.cert.get(), NID_key_usage,
                                "critical,digitalSignature")) {
            return false;
        }
        if (san && !admin_add_x509_ext(issuer_cert, out.cert.get(), NID_subject_alt_name, san)) {
            return false;
        }
        if (eku && !admin_add_x509_ext(issuer_cert, out.cert.get(), NID_ext_key_usage, eku)) {
            return false;
        }
    }

    if (X509_sign(out.cert.get(), issuer_key, EVP_sha256()) <= 0) return false;

    out.cert_path = dir + "/" + stem + ".crt";
    out.key_path = dir + "/" + stem + ".key";
    {
        std::unique_ptr<BIO, decltype([](BIO* b) { BIO_free_all(b); })> bio(
            BIO_new_file(out.cert_path.c_str(), "wb"));
        if (!bio || PEM_write_bio_X509(bio.get(), out.cert.get()) != 1) return false;
    }
    {
        std::unique_ptr<BIO, decltype([](BIO* b) { BIO_free_all(b); })> bio(
            BIO_new_file(out.key_path.c_str(), "wb"));
        if (!bio || PEM_write_bio_PrivateKey(bio.get(), out.key.get(), nullptr, nullptr, 0,
                                             nullptr, nullptr) != 1) {
            return false;
        }
    }
    return ::chmod(out.key_path.c_str(), 0600) == 0;
}

[[nodiscard]] RawHttpResponse send_tls_request(uint16_t port,
                                               const std::string& ca_file,
                                               const std::string& client_cert,
                                               const std::string& client_key,
                                               std::string_view req,
                                               bool& handshake_ok) {
    handshake_ok = false;
    RawHttpResponse resp;

    std::unique_ptr<SSL_CTX, decltype([](SSL_CTX* c) { SSL_CTX_free(c); })> ctx(
        SSL_CTX_new(TLS_client_method()));
    if (!ctx) return resp;
    if (SSL_CTX_load_verify_locations(ctx.get(), ca_file.c_str(), nullptr) != 1) {
        return resp;
    }
    SSL_CTX_set_verify(ctx.get(), SSL_VERIFY_PEER, nullptr);

    if (!client_cert.empty() && !client_key.empty()) {
        if (SSL_CTX_use_certificate_chain_file(ctx.get(), client_cert.c_str()) != 1) return resp;
        if (SSL_CTX_use_PrivateKey_file(ctx.get(), client_key.c_str(), SSL_FILETYPE_PEM) != 1) {
            return resp;
        }
    }

    UniqueFd fd(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
    if (!fd.valid()) return resp;

    struct timeval tv{};
    tv.tv_sec = 5;
    tv.tv_usec = 0;
    (void)::setsockopt(fd.get(), SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)::setsockopt(fd.get(), SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    sockaddr_in sin{};
    sin.sin_family = AF_INET;
    sin.sin_port = htons(port);
    if (::inet_pton(AF_INET, "127.0.0.1", &sin.sin_addr) != 1) return resp;
    if (::connect(fd.get(), reinterpret_cast<const sockaddr*>(&sin), sizeof(sin)) != 0) {
        return resp;
    }

    std::unique_ptr<SSL, decltype([](SSL* s) { SSL_free(s); })> ssl(SSL_new(ctx.get()));
    if (!ssl) return resp;
    if (SSL_set_fd(ssl.get(), fd.get()) != 1) return resp;
    if (SSL_connect(ssl.get()) != 1) {
        ERR_clear_error();
        return resp;
    }
    handshake_ok = true;

    size_t sent = 0;
    while (sent < req.size()) {
        const int n = SSL_write(ssl.get(), req.data() + sent,
                                static_cast<int>(req.size() - sent));
        if (n <= 0) {
            ERR_clear_error();
            return resp;
        }
        sent += static_cast<size_t>(n);
    }

    char buf[4096];
    while (true) {
        const int n = SSL_read(ssl.get(), buf, static_cast<int>(sizeof(buf)));
        if (n > 0) {
            resp.raw.append(buf, static_cast<size_t>(n));
            continue;
        }
        ERR_clear_error();
        break;
    }

    const size_t sep = resp.raw.find("\r\n\r\n");
    if (sep != std::string::npos) {
        resp.headers = resp.raw.substr(0, sep);
        resp.body = resp.raw.substr(sep + 4);
    } else {
        resp.headers = resp.raw;
    }

    const size_t sp1 = resp.headers.find(' ');
    if (sp1 != std::string::npos && sp1 + 4 <= resp.headers.size()) {
        const std::string_view code_sv = std::string_view(resp.headers).substr(sp1 + 1, 3);
        if (code_sv[0] >= '0' && code_sv[0] <= '9' &&
            code_sv[1] >= '0' && code_sv[1] <= '9' &&
            code_sv[2] >= '0' && code_sv[2] <= '9') {
            resp.status = (code_sv[0] - '0') * 100 + (code_sv[1] - '0') * 10 + (code_sv[2] - '0');
        }
    }
    return resp;
}

} // namespace

TEST(AdminServer, V210AdminTlsAndMtlsHandshakeWithAuthenticatedPurge) {
    namespace fs = std::filesystem;
    const fs::path tmp_dir =
        fs::temp_directory_path() / std::format("httpccache_admin_tls_{}", ::getpid());
    std::error_code ec;
    fs::remove_all(tmp_dir, ec);
    ASSERT_TRUE(fs::create_directories(tmp_dir, ec));

    struct DirCleanup {
        fs::path p;
        ~DirCleanup() {
            std::error_code cleanup_ec;
            fs::remove_all(p, cleanup_ec);
        }
    } cleanup{tmp_dir};

    AdminTlsCertBundle ca;
    AdminTlsCertBundle rogue_ca;
    AdminTlsCertBundle server_cert;
    AdminTlsCertBundle client_cert;
    AdminTlsCertBundle rogue_client;

    const std::string dir_str = tmp_dir.string();
    ASSERT_TRUE(make_admin_test_cert(dir_str, "ca", "AdminTestCA", 1, true, nullptr, nullptr,
                                     nullptr, ca));
    ASSERT_TRUE(make_admin_test_cert(dir_str, "rogue_ca", "RogueCA", 2, true, nullptr, nullptr,
                                     nullptr, rogue_ca));
    ASSERT_TRUE(make_admin_test_cert(dir_str, "server", "localhost", 10, false,
                                     "DNS:localhost,IP:127.0.0.1", "serverAuth", &ca, server_cert));
    ASSERT_TRUE(make_admin_test_cert(dir_str, "client", "admin-client", 20, false,
                                     "DNS:admin-client", "clientAuth", &ca, client_cert));
    ASSERT_TRUE(make_admin_test_cert(dir_str, "rogue_client", "rogue-client", 21, false,
                                     "DNS:rogue-client", "clientAuth", &rogue_ca, rogue_client));

    // Part A: TLS server-only mode + authenticated /purge and /metrics
    {
        std::atomic<uint64_t> purged_tags{0};
        config::AdminConfig cfg;
        cfg.enabled = true;
        cfg.listen = {.host = "127.0.0.1", .port = 0};
        cfg.auth_token = "tls-admin-secret";
        cfg.require_metrics_auth = true;
        cfg.tls_enabled = true;
        cfg.tls_cert_file = server_cert.cert_path;
        cfg.tls_key_file = server_cert.key_path;

        proxy::AdminHooks hooks;
        hooks.purge_tag = [&](std::string_view tag) -> uint64_t {
            if (tag == "tls-tag") {
                purged_tags.fetch_add(1, std::memory_order_relaxed);
                return 3;
            }
            return 0;
        };

        admin::AdminServer srv(cfg, std::move(hooks));
        ASSERT_OK(srv.start());
        const uint16_t port = srv.bound_port();

        bool hs_ok = false;
        const auto r_purge = send_tls_request(
            port, ca.cert_path, "", "",
            "POST /purge?tag=tls-tag HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "Authorization: Bearer tls-admin-secret\r\n\r\n",
            hs_ok);
        ASSERT_TRUE(hs_ok);
        EXPECT_EQ(r_purge.status, 200);
        EXPECT_EQ(r_purge.body, "{\"purged\":3}\n");
        EXPECT_EQ(purged_tags.load(std::memory_order_relaxed), 1u);

        const auto r_metrics = send_tls_request(
            port, ca.cert_path, "", "",
            "GET /metrics HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "Authorization: Bearer tls-admin-secret\r\n\r\n",
            hs_ok);
        ASSERT_TRUE(hs_ok);
        EXPECT_EQ(r_metrics.status, 200);
        EXPECT_NE(r_metrics.body.find("httpccache_requests_total"), std::string::npos);

        // Plaintext HTTP against TLS port is rejected cleanly
        const auto r_plain = send_raw_request(
            port, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n");
        EXPECT_EQ(r_plain.status, 0);

        srv.stop();
    }

    // Part B: mTLS mode (tls_client_ca_file enforces verified client certificate)
    {
        config::AdminConfig cfg;
        cfg.enabled = true;
        cfg.listen = {.host = "127.0.0.1", .port = 0};
        cfg.auth_token = "mtls-admin-secret";
        cfg.tls_enabled = true;
        cfg.tls_cert_file = server_cert.cert_path;
        cfg.tls_key_file = server_cert.key_path;
        cfg.tls_client_ca_file = ca.cert_path;

        proxy::AdminHooks hooks;
        hooks.purge_tag = [](std::string_view) -> uint64_t { return 5; };

        admin::AdminServer srv(cfg, std::move(hooks));
        ASSERT_OK(srv.start());
        const uint16_t port = srv.bound_port();

        // Missing client cert -> TLS handshake / read fails (no HTTP 200)
        bool hs_no_cert = false;
        const auto r_no_cert = send_tls_request(
            port, ca.cert_path, "", "",
            "POST /purge?tag=mtls HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "Authorization: Bearer mtls-admin-secret\r\n\r\n",
            hs_no_cert);
        EXPECT_EQ(r_no_cert.status, 0);

        // Untrusted client cert -> rejected (no HTTP 200)
        bool hs_rogue = false;
        const auto r_rogue = send_tls_request(
            port, ca.cert_path, rogue_client.cert_path, rogue_client.key_path,
            "POST /purge?tag=mtls HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "Authorization: Bearer mtls-admin-secret\r\n\r\n",
            hs_rogue);
        EXPECT_EQ(r_rogue.status, 0);

        // Trusted client cert + valid Bearer token -> 200 OK
        bool hs_valid = false;
        const auto r_ok = send_tls_request(
            port, ca.cert_path, client_cert.cert_path, client_cert.key_path,
            "POST /purge?tag=mtls HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "Authorization: Bearer mtls-admin-secret\r\n\r\n",
            hs_valid);
        ASSERT_TRUE(hs_valid);
        EXPECT_EQ(r_ok.status, 200);
        EXPECT_EQ(r_ok.body, "{\"purged\":5}\n");

        srv.stop();
    }
}

TEST(AdminServer, V221AdminTlsHotReloadAndCertExpiry) {
    namespace fs = std::filesystem;
    const fs::path tmp_dir =
        fs::temp_directory_path() / std::format("httpccache_admin_tls_reload_{}", ::getpid());
    std::error_code ec;
    fs::remove_all(tmp_dir, ec);
    ASSERT_TRUE(fs::create_directories(tmp_dir, ec));

    struct DirCleanup {
        fs::path p;
        ~DirCleanup() {
            std::error_code cleanup_ec;
            fs::remove_all(p, cleanup_ec);
        }
    } cleanup{tmp_dir};

    AdminTlsCertBundle ca1;
    AdminTlsCertBundle ca2;
    AdminTlsCertBundle server1;
    AdminTlsCertBundle server2;

    const std::string dir_str = tmp_dir.string();
    ASSERT_TRUE(make_admin_test_cert(dir_str, "ca1", "AdminReloadCA1", 1, true, nullptr, nullptr,
                                     nullptr, ca1, 86400L * 365));
    ASSERT_TRUE(make_admin_test_cert(dir_str, "ca2", "AdminReloadCA2", 2, true, nullptr, nullptr,
                                     nullptr, ca2, 86400L * 365));
    ASSERT_TRUE(make_admin_test_cert(dir_str, "server1", "localhost", 10, false,
                                     "DNS:localhost,IP:127.0.0.1", "serverAuth", &ca1, server1,
                                     86400L));
    ASSERT_TRUE(make_admin_test_cert(dir_str, "server2", "localhost", 11, false,
                                     "DNS:localhost,IP:127.0.0.1", "serverAuth", &ca2, server2,
                                     86400L * 30));

    config::AdminConfig cfg;
    cfg.enabled = true;
    cfg.listen = {.host = "127.0.0.1", .port = 0};
    cfg.tls_enabled = true;
    cfg.tls_cert_file = server1.cert_path;
    cfg.tls_key_file = server1.key_path;

    admin::AdminServer srv(cfg, proxy::AdminHooks{});
    ASSERT_OK(srv.start());
    const uint16_t port = srv.bound_port();

    const int64_t expiry1 = srv.tls_cert_not_after_epoch();
    ASSERT_GT(expiry1, 0);

    bool hs_ok = false;
    EXPECT_EQ(send_tls_request(port, ca1.cert_path, "", "",
                               "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n", hs_ok)
                  .status,
              200);
    ASSERT_TRUE(hs_ok);
    EXPECT_EQ(send_tls_request(port, ca2.cert_path, "", "",
                               "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n", hs_ok)
                  .status,
              0);
    EXPECT_FALSE(hs_ok);

    // Hot-reload AdminServer TLS context to server2 (signed by ca2 with longer expiry)
    config::ServerTlsConfig new_tls_cfg;
    new_tls_cfg.enabled = true;
    new_tls_cfg.cert_file = server2.cert_path;
    new_tls_cfg.key_file = server2.key_path;
    new_tls_cfg.min_version = "1.3";
    new_tls_cfg.http2 = false;
    new_tls_cfg.session_tickets = false;

    auto new_ctx = net::TlsServerContext::create(new_tls_cfg, {"http/1.1"});
    ASSERT_OK(new_ctx);
    srv.update_tls_context(*new_ctx);

    const int64_t expiry2 = srv.tls_cert_not_after_epoch();
    EXPECT_GT(expiry2, expiry1);

    EXPECT_EQ(send_tls_request(port, ca2.cert_path, "", "",
                               "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n", hs_ok)
                  .status,
              200);
    ASSERT_TRUE(hs_ok);
    EXPECT_EQ(send_tls_request(port, ca1.cert_path, "", "",
                               "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n", hs_ok)
                  .status,
              0);
    EXPECT_FALSE(hs_ok);

    srv.stop();
    EXPECT_EQ(srv.tls_cert_not_after_epoch(), 0);
}

TEST(AdminServer, V302TlsUpdateNullRejectedFailClosed) {
    namespace fs = std::filesystem;
    const fs::path tmp_dir =
        fs::temp_directory_path() / ("httpccache_admin_tls_failclosed_" + std::to_string(::getpid()));
    std::error_code ec;
    fs::remove_all(tmp_dir, ec);
    fs::create_directories(tmp_dir, ec);
    ASSERT_FALSE(ec);
    struct DirCleanup {
        fs::path p;
        ~DirCleanup() {
            std::error_code cleanup_ec;
            fs::remove_all(p, cleanup_ec);
        }
    } cleanup{tmp_dir};

    AdminTlsCertBundle ca;
    AdminTlsCertBundle server;
    const std::string dir_str = tmp_dir.string();
    ASSERT_TRUE(make_admin_test_cert(dir_str, "ca", "AdminFailClosedCA", 1, true, nullptr, nullptr,
                                     nullptr, ca, 86400L * 365));
    ASSERT_TRUE(make_admin_test_cert(dir_str, "server", "localhost", 10, false,
                                     "DNS:localhost,IP:127.0.0.1", "serverAuth", &ca, server,
                                     86400L));

    config::AdminConfig cfg;
    cfg.enabled = true;
    cfg.listen = {.host = "127.0.0.1", .port = 0};
    cfg.tls_enabled = true;
    cfg.tls_cert_file = server.cert_path;
    cfg.tls_key_file = server.key_path;

    admin::AdminServer srv(cfg, proxy::AdminHooks{});
    ASSERT_OK(srv.start());
    const uint16_t port = srv.bound_port();

    const int64_t expiry_before = srv.tls_cert_not_after_epoch();
    ASSERT_GT(expiry_before, 0);

    // Passing nullptr while TLS-enabled AdminServer is running MUST be rejected (fail-closed,
    // never clearing tls_ctx_ or downgrading accepted sockets to plaintext).
    srv.update_tls_context(nullptr);
    EXPECT_EQ(srv.tls_cert_not_after_epoch(), expiry_before);

    bool hs_ok = false;
    EXPECT_EQ(send_tls_request(port, ca.cert_path, "", "",
                               "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n", hs_ok)
                  .status,
              200);
    ASSERT_TRUE(hs_ok);

    // Plaintext HTTP must NOT succeed on a TLS-enabled admin listener!
    EXPECT_EQ(send_raw_request(port, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n").status, 0);

    srv.stop();
    EXPECT_EQ(srv.tls_cert_not_after_epoch(), 0);
}

#else

TEST(AdminServer, V210AdminTlsRejectedWithoutTlsBuild) {
    config::AdminConfig cfg;
    cfg.enabled = true;
    cfg.listen = {.host = "127.0.0.1", .port = 0};
    cfg.tls_enabled = true;
    cfg.tls_cert_file = "/nonexistent/cert.pem";
    cfg.tls_key_file = "/nonexistent/key.pem";

    admin::AdminServer srv(cfg, proxy::AdminHooks{});
    EXPECT_FALSE(srv.start().has_value());
}

#endif // HTTPCCACHE_ENABLE_TLS

TEST(AdminServer, V220SoftPurgeAndFallbackSemantics) {
    config::AdminConfig cfg;
    cfg.enabled = true;
    cfg.listen = {.host = "127.0.0.1", .port = 0};
    cfg.auth_token = "secret-v220";

    std::mutex mu;
    struct UriModeCall {
        std::string scheme;
        std::string host;
        std::string uri;
        bool soft{false};
    };
    struct TagModeCall {
        std::string tag;
        bool soft{false};
    };
    std::vector<UriModeCall> uri_calls;
    std::vector<TagModeCall> tag_calls;
    std::atomic<uint64_t> req_count{0};

    proxy::AdminHooks hooks;
    hooks.purge_uri_mode = [&](std::string_view scheme,
                               std::string_view host,
                               std::string_view uri,
                               bool soft) -> uint64_t {
        std::scoped_lock lk(mu);
        uri_calls.push_back({std::string(scheme), std::string(host), std::string(uri), soft});
        return soft ? 4 : 2;
    };
    hooks.purge_tag_mode = [&](std::string_view tag, bool soft) -> uint64_t {
        std::scoped_lock lk(mu);
        tag_calls.push_back({std::string(tag), soft});
        return soft ? 5 : 3;
    };
    hooks.record_purge_request = [&]() { req_count.fetch_add(1, std::memory_order_relaxed); };

    admin::AdminServer srv(cfg, std::move(hooks));
    ASSERT_OK(srv.start());
    const uint16_t port = srv.bound_port();

    // 1. Soft URI purge via X-Purge-Mode header (case-insensitive) + X-Purge-URL alias
    {
        const auto r = send_raw_request(
            port,
            "POST /purge HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "Authorization: Bearer secret-v220\r\n"
            "X-Purge-Host: example.com\r\n"
            "X-Purge-URL: /docs/guide\r\n"
            "X-Purge-Scheme: https\r\n"
            "X-Purge-Mode: SOFT\r\n\r\n");
        EXPECT_EQ(r.status, 200);
        EXPECT_EQ(r.body, "{\"purged\":4,\"mode\":\"soft\",\"ops\":1}\n");
    }

    // 2. Hard URI purge via ?mode=HARD + ?url= alias
    {
        const auto r = send_raw_request(
            port,
            "POST /purge?host=example.com&url=%2Fhome&mode=HARD HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "Authorization: Bearer secret-v220\r\n\r\n");
        EXPECT_EQ(r.status, 200);
        EXPECT_EQ(r.body, "{\"purged\":2,\"mode\":\"hard\",\"ops\":1}\n");
    }

    // 3. Soft tag purge via X-Purge-Tag + ?mode=soft
    {
        const auto r = send_raw_request(
            port,
            "POST /purge?mode=soft HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "Authorization: Bearer secret-v220\r\n"
            "X-Purge-Tag: tag-a tag-b\r\n\r\n");
        EXPECT_EQ(r.status, 200);
        EXPECT_EQ(r.body, "{\"purged\":10,\"mode\":\"soft\",\"ops\":2}\n");
    }

    // 4. Legacy hard tag purge (no mode param) preserves {"purged":N}\n format
    {
        const auto r = send_raw_request(
            port,
            "POST /purge?tag=legacy-tag HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "Authorization: Bearer secret-v220\r\n\r\n");
        EXPECT_EQ(r.status, 200);
        EXPECT_EQ(r.body, "{\"purged\":3}\n");
    }

    {
        std::scoped_lock lk(mu);
        ASSERT_EQ(uri_calls.size(), 2u);
        EXPECT_EQ(uri_calls[0].scheme, "https");
        EXPECT_EQ(uri_calls[0].host, "example.com");
        EXPECT_EQ(uri_calls[0].uri, "/docs/guide");
        EXPECT_TRUE(uri_calls[0].soft);

        EXPECT_EQ(uri_calls[1].scheme, "");
        EXPECT_EQ(uri_calls[1].host, "example.com");
        EXPECT_EQ(uri_calls[1].uri, "/home");
        EXPECT_FALSE(uri_calls[1].soft);

        ASSERT_EQ(tag_calls.size(), 3u);
        EXPECT_EQ(tag_calls[0].tag, "tag-a");
        EXPECT_TRUE(tag_calls[0].soft);
        EXPECT_EQ(tag_calls[1].tag, "tag-b");
        EXPECT_TRUE(tag_calls[1].soft);
        EXPECT_EQ(tag_calls[2].tag, "legacy-tag");
        EXPECT_FALSE(tag_calls[2].soft);
    }

    // 5. Invalid / conflicting mode values -> 400
    {
        const char* bad_mode_reqs[] = {
            "POST /purge?tag=t1&mode=invalid HTTP/1.1\r\n"
            "Host: localhost\r\nAuthorization: Bearer secret-v220\r\n\r\n",
            "POST /purge?tag=t1&mode= HTTP/1.1\r\n"
            "Host: localhost\r\nAuthorization: Bearer secret-v220\r\n\r\n",
            "POST /purge?tag=t1 HTTP/1.1\r\n"
            "Host: localhost\r\nAuthorization: Bearer secret-v220\r\n"
            "X-Purge-Mode: medium\r\n\r\n",
            "POST /purge?tag=t1 HTTP/1.1\r\n"
            "Host: localhost\r\nAuthorization: Bearer secret-v220\r\n"
            "X-Purge-Mode: \r\n\r\n",
            "POST /purge?tag=t1&mode=hard HTTP/1.1\r\n"
            "Host: localhost\r\nAuthorization: Bearer secret-v220\r\n"
            "X-Purge-Mode: soft\r\n\r\n",
            "POST /purge?tag=t1&mode=soft HTTP/1.1\r\n"
            "Host: localhost\r\nAuthorization: Bearer secret-v220\r\n"
            "X-Purge-Mode: soft\r\n\r\n",
            "POST /purge?tag=t1&mode=soft&mode=hard HTTP/1.1\r\n"
            "Host: localhost\r\nAuthorization: Bearer secret-v220\r\n\r\n",
            "POST /purge?tag=t1 HTTP/1.1\r\n"
            "Host: localhost\r\nAuthorization: Bearer secret-v220\r\n"
            "X-Purge-Mode: soft\r\nX-Purge-Mode: hard\r\n\r\n",
            "POST /purge HTTP/1.1\r\n"
            "Host: localhost\r\nAuthorization: Bearer secret-v220\r\n"
            "Surrogate-Key: a\r\nX-Purge-Tag: b\r\n\r\n",
        };
        for (const char* req : bad_mode_reqs) {
            EXPECT_EQ(send_raw_request(port, req).status, 400);
        }
    }
    EXPECT_EQ(req_count.load(std::memory_order_relaxed), 4u);
    srv.stop();

    // 6. Fallback behavior: legacy purge_uri/purge_tag invoked ONLY when !soft
    std::atomic<uint64_t> legacy_uri_calls{0};
    std::atomic<uint64_t> legacy_tag_calls{0};
    proxy::AdminHooks legacy_hooks;
    legacy_hooks.purge_uri = [&](std::string_view, std::string_view, std::string_view) -> uint64_t {
        legacy_uri_calls.fetch_add(1, std::memory_order_relaxed);
        return 7;
    };
    legacy_hooks.purge_tag = [&](std::string_view) -> uint64_t {
        legacy_tag_calls.fetch_add(1, std::memory_order_relaxed);
        return 6;
    };

    admin::AdminServer legacy_srv(cfg, std::move(legacy_hooks));
    ASSERT_OK(legacy_srv.start());
    const uint16_t lport = legacy_srv.bound_port();

    // Hard mode falls back to legacy hooks
    EXPECT_EQ(send_raw_request(
                  lport,
                  "POST /purge?host=a.com&uri=/x&mode=hard HTTP/1.1\r\n"
                  "Host: localhost\r\nAuthorization: Bearer secret-v220\r\n\r\n")
                  .body,
              "{\"purged\":7,\"mode\":\"hard\",\"ops\":1}\n");
    EXPECT_EQ(send_raw_request(
                  lport,
                  "POST /purge?tag=t1&mode=hard HTTP/1.1\r\n"
                  "Host: localhost\r\nAuthorization: Bearer secret-v220\r\n\r\n")
                  .body,
              "{\"purged\":6,\"mode\":\"hard\",\"ops\":1}\n");
    EXPECT_EQ(legacy_uri_calls.load(std::memory_order_relaxed), 1u);
    EXPECT_EQ(legacy_tag_calls.load(std::memory_order_relaxed), 1u);

    // Soft mode MUST NOT fall back to hard legacy hooks
    EXPECT_EQ(send_raw_request(
                  lport,
                  "POST /purge?host=a.com&uri=/x&mode=soft HTTP/1.1\r\n"
                  "Host: localhost\r\nAuthorization: Bearer secret-v220\r\n\r\n")
                  .body,
              "{\"purged\":0,\"mode\":\"soft\",\"ops\":1}\n");
    EXPECT_EQ(send_raw_request(
                  lport,
                  "POST /purge?tag=t1&mode=soft HTTP/1.1\r\n"
                  "Host: localhost\r\nAuthorization: Bearer secret-v220\r\n\r\n")
                  .body,
              "{\"purged\":0,\"mode\":\"soft\",\"ops\":1}\n");
    EXPECT_EQ(legacy_uri_calls.load(std::memory_order_relaxed), 1u);
    EXPECT_EQ(legacy_tag_calls.load(std::memory_order_relaxed), 1u);

    legacy_srv.stop();
}

TEST(AdminServer, V220PrefixPurgeAndValidation) {
    config::AdminConfig cfg;
    cfg.enabled = true;
    cfg.listen = {.host = "127.0.0.1", .port = 0};
    cfg.auth_token = "prefix-secret";

    std::mutex mu;
    struct PrefixCall {
        std::string scheme;
        std::string host;
        std::string prefix;
        bool soft{false};
    };
    std::vector<PrefixCall> calls;

    proxy::AdminHooks hooks;
    hooks.purge_prefix_mode = [&](std::string_view scheme,
                                  std::string_view host,
                                  std::string_view prefix,
                                  bool soft) -> uint64_t {
        std::scoped_lock lk(mu);
        calls.push_back({std::string(scheme), std::string(host), std::string(prefix), soft});
        return soft ? 9 : 4;
    };

    admin::AdminServer srv(cfg, std::move(hooks));
    ASSERT_OK(srv.start());
    const uint16_t port = srv.bound_port();

    // 1. Hard prefix purge via headers (omitted scheme -> empty string for dual-scheme handling)
    {
        const auto r = send_raw_request(
            port,
            "POST /purge HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "Authorization: Bearer prefix-secret\r\n"
            "X-Purge-Host: cdn.example.com\r\n"
            "X-Purge-Prefix: /assets/\r\n\r\n");
        EXPECT_EQ(r.status, 200);
        EXPECT_EQ(r.body, "{\"purged\":4,\"mode\":\"hard\",\"ops\":1}\n");
    }

    // 2. Soft prefix purge via query params + scheme
    {
        const auto r = send_raw_request(
            port,
            "POST /purge?host=cdn.example.com&prefix=%2Fimg%2Fv2%2F&scheme=HTTPS&mode=soft "
            "HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "Authorization: Bearer prefix-secret\r\n\r\n");
        EXPECT_EQ(r.status, 200);
        EXPECT_EQ(r.body, "{\"purged\":9,\"mode\":\"soft\",\"ops\":1}\n");
    }

    // 3. Max-length prefix (4096 bytes) succeeds; 4097 bytes -> 400
    {
        std::string p4096 = "/" + std::string(4095, 'a');
        ASSERT_EQ(p4096.size(), 4096u);
        const auto ok_r = send_raw_request(
            port,
            std::format("POST /purge HTTP/1.1\r\n"
                        "Host: localhost\r\n"
                        "Authorization: Bearer prefix-secret\r\n"
                        "X-Purge-Host: example.com\r\n"
                        "X-Purge-Prefix: {}\r\n\r\n",
                        p4096));
        EXPECT_EQ(ok_r.status, 200);

        std::string p4097 = "/" + std::string(4096, 'a');
        ASSERT_EQ(p4097.size(), 4097u);
        const auto bad_r = send_raw_request(
            port,
            std::format("POST /purge HTTP/1.1\r\n"
                        "Host: localhost\r\n"
                        "Authorization: Bearer prefix-secret\r\n"
                        "X-Purge-Host: example.com\r\n"
                        "X-Purge-Prefix: {}\r\n\r\n",
                        p4097));
        EXPECT_EQ(bad_r.status, 400);
    }

    {
        std::scoped_lock lk(mu);
        ASSERT_EQ(calls.size(), 3u);
        EXPECT_EQ(calls[0].scheme, "");
        EXPECT_EQ(calls[0].host, "cdn.example.com");
        EXPECT_EQ(calls[0].prefix, "/assets/");
        EXPECT_FALSE(calls[0].soft);

        EXPECT_EQ(calls[1].scheme, "https");
        EXPECT_EQ(calls[1].host, "cdn.example.com");
        EXPECT_EQ(calls[1].prefix, "/img/v2/");
        EXPECT_TRUE(calls[1].soft);

        EXPECT_EQ(calls[2].prefix.size(), 4096u);
    }

    // 4. Invalid/conflicting prefix purge requests -> 400
    {
        const char* bad_reqs[] = {
            // Missing host
            "POST /purge HTTP/1.1\r\n"
            "Host: localhost\r\nAuthorization: Bearer prefix-secret\r\n"
            "X-Purge-Prefix: /assets/\r\n\r\n",
            "POST /purge?prefix=/assets/ HTTP/1.1\r\n"
            "Host: localhost\r\nAuthorization: Bearer prefix-secret\r\n\r\n",
            // Does not start with '/'
            "POST /purge HTTP/1.1\r\n"
            "Host: localhost\r\nAuthorization: Bearer prefix-secret\r\n"
            "X-Purge-Host: example.com\r\nX-Purge-Prefix: assets/\r\n\r\n",
            // Whitespace / CTL / NUL in prefix
            "POST /purge HTTP/1.1\r\n"
            "Host: localhost\r\nAuthorization: Bearer prefix-secret\r\n"
            "X-Purge-Host: example.com\r\nX-Purge-Prefix: /has space/\r\n\r\n",
            "POST /purge?host=example.com&prefix=%2Fbad%20space HTTP/1.1\r\n"
            "Host: localhost\r\nAuthorization: Bearer prefix-secret\r\n\r\n",
            "POST /purge?host=example.com&prefix=%2Fbad%00nul HTTP/1.1\r\n"
            "Host: localhost\r\nAuthorization: Bearer prefix-secret\r\n\r\n",
            "POST /purge?host=example.com&prefix=%2Fbad%0Anl HTTP/1.1\r\n"
            "Host: localhost\r\nAuthorization: Bearer prefix-secret\r\n\r\n",
            // Conflicts with URI / URL / Tag
            "POST /purge HTTP/1.1\r\n"
            "Host: localhost\r\nAuthorization: Bearer prefix-secret\r\n"
            "X-Purge-Host: example.com\r\nX-Purge-Prefix: /a/\r\nX-Purge-URI: /a/1\r\n\r\n",
            "POST /purge HTTP/1.1\r\n"
            "Host: localhost\r\nAuthorization: Bearer prefix-secret\r\n"
            "X-Purge-Host: example.com\r\nX-Purge-Prefix: /a/\r\nX-Purge-URL: /a/1\r\n\r\n",
            "POST /purge HTTP/1.1\r\n"
            "Host: localhost\r\nAuthorization: Bearer prefix-secret\r\n"
            "X-Purge-Host: example.com\r\nX-Purge-Prefix: /a/\r\nSurrogate-Key: t1\r\n\r\n",
            "POST /purge?tag=t1 HTTP/1.1\r\n"
            "Host: localhost\r\nAuthorization: Bearer prefix-secret\r\n"
            "X-Purge-Host: example.com\r\nX-Purge-Prefix: /a/\r\n\r\n",
            // Duplicate / conflicting prefix
            "POST /purge?host=example.com&prefix=/a/&prefix=/b/ HTTP/1.1\r\n"
            "Host: localhost\r\nAuthorization: Bearer prefix-secret\r\n\r\n",
            "POST /purge?host=example.com&prefix=/a/ HTTP/1.1\r\n"
            "Host: localhost\r\nAuthorization: Bearer prefix-secret\r\n"
            "X-Purge-Prefix: /a/\r\n\r\n",
            // Bad host
            "POST /purge?host=bad%20host&prefix=/a/ HTTP/1.1\r\n"
            "Host: localhost\r\nAuthorization: Bearer prefix-secret\r\n\r\n",
        };
        for (const char* req : bad_reqs) {
            EXPECT_EQ(send_raw_request(port, req).status, 400);
        }
    }

    srv.stop();
}

TEST(AdminServer, V220JsonBatchPurgeLimitsValidationAndAudit) {
    struct LogSinkGuard {
        std::FILE* fp{nullptr};
        LogLevel prev_lvl{LogLevel::Info};
        explicit LogSinkGuard(std::FILE* f) : fp(f), prev_lvl(Logger::instance().level()) {
            Logger::instance().set_level(LogLevel::Info);
            Logger::instance().set_sink_for_test(fp, /*allow_async=*/false);
        }
        ~LogSinkGuard() {
            Logger::instance().set_sink_for_test(nullptr, false);
            Logger::instance().set_level(prev_lvl);
            if (fp != nullptr) {
                std::fclose(fp);
            }
        }
        std::string read_all() const {
            if (!fp) return {};
            std::fflush(fp);
            std::rewind(fp);
            std::string out;
            char buf[512];
            while (size_t n = std::fread(buf, 1, sizeof(buf), fp)) {
                out.append(buf, n);
            }
            return out;
        }
    };

    std::FILE* tmp_log = std::tmpfile();
    ASSERT_TRUE(tmp_log != nullptr);
    LogSinkGuard log_guard(tmp_log);

    const std::string kSecret = "batch-super-secret-v220";
    config::AdminConfig cfg;
    cfg.enabled = true;
    cfg.listen = {.host = "127.0.0.1", .port = 0};
    cfg.auth_token = kSecret;
    cfg.purge_rate_limit_per_sec = 0; // unlimited for validation suite

    std::mutex mu;
    std::vector<std::tuple<std::string, std::string, std::string, bool>> uri_calls;
    std::vector<std::tuple<std::string, std::string, std::string, bool>> prefix_calls;
    std::vector<std::pair<std::string, bool>> tag_calls;
    std::atomic<uint64_t> req_count{0};

    proxy::AdminHooks hooks;
    hooks.purge_uri_mode = [&](std::string_view s, std::string_view h, std::string_view u,
                               bool soft) -> uint64_t {
        std::scoped_lock lk(mu);
        uri_calls.emplace_back(std::string(s), std::string(h), std::string(u), soft);
        return 1;
    };
    hooks.purge_prefix_mode = [&](std::string_view s, std::string_view h, std::string_view p,
                                  bool soft) -> uint64_t {
        std::scoped_lock lk(mu);
        prefix_calls.emplace_back(std::string(s), std::string(h), std::string(p), soft);
        return 3;
    };
    hooks.purge_tag_mode = [&](std::string_view t, bool soft) -> uint64_t {
        std::scoped_lock lk(mu);
        tag_calls.emplace_back(std::string(t), soft);
        return 2;
    };
    hooks.record_purge_request = [&]() { req_count.fetch_add(1, std::memory_order_relaxed); };

    admin::AdminServer srv(cfg, std::move(hooks));
    ASSERT_OK(srv.start());
    const uint16_t port = srv.bound_port();

    auto post_json = [&](std::string_view body,
                         std::string_view path = "/purge",
                         std::string_view extra_headers = "",
                         std::string_view ct = "application/json; charset=utf-8") {
        std::string req = std::format(
            "POST {} HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "Authorization: Bearer {}\r\n"
            "Content-Type: {}\r\n"
            "{}"
            "Content-Length: {}\r\n\r\n",
            path, kSecret, ct, extra_headers, body.size());
        req.append(body);
        return send_raw_request(port, req);
    };

    // 1. Mixed urls + prefixes + tags in soft mode with deduplication and escaped '\/'
    {
        const std::string body =
            R"({"mode":"soft","scheme":"HTTPS","host":"example.com",)"
            R"("urls":["/a","/b","/a"],"prefixes":["\/assets\/","\/assets\/"],"tags":["t1","t2","t1"]})";
        const auto r = post_json(body);
        EXPECT_EQ(r.status, 200);
        // 2 unique urls (2*1=2) + 1 unique prefix (1*3=3) + 2 unique tags (2*2=4) = 9 purged, 5 ops
        EXPECT_EQ(r.body, "{\"purged\":9,\"mode\":\"soft\",\"ops\":5}\n");
        EXPECT_EQ(req_count.load(std::memory_order_relaxed), 1u);

        std::scoped_lock lk(mu);
        ASSERT_EQ(uri_calls.size(), 2u);
        EXPECT_EQ(std::get<0>(uri_calls[0]), "https");
        EXPECT_EQ(std::get<1>(uri_calls[0]), "example.com");
        EXPECT_EQ(std::get<2>(uri_calls[0]), "/a");
        EXPECT_TRUE(std::get<3>(uri_calls[0]));
        EXPECT_EQ(std::get<2>(uri_calls[1]), "/b");

        ASSERT_EQ(prefix_calls.size(), 1u);
        EXPECT_EQ(std::get<0>(prefix_calls[0]), "https");
        EXPECT_EQ(std::get<2>(prefix_calls[0]), "/assets/");
        EXPECT_TRUE(std::get<3>(prefix_calls[0]));

        ASSERT_EQ(tag_calls.size(), 2u);
        EXPECT_EQ(tag_calls[0].first, "t1");
        EXPECT_TRUE(tag_calls[0].second);
        EXPECT_EQ(tag_calls[1].first, "t2");
        EXPECT_TRUE(tag_calls[1].second);
    }

    // 2. Tags-only batch in default hard mode without host
    {
        const auto r = post_json(R"({"tags":["only-tag"]})");
        EXPECT_EQ(r.status, 200);
        EXPECT_EQ(r.body, "{\"purged\":2,\"mode\":\"hard\",\"ops\":1}\n");
    }

    // 3. Boundary: exact 65536-byte JSON body -> 200; 65537-byte body -> 413
    {
        std::string exact = R"({"tags":["pad-ok"]})";
        exact.append(admin::AdminServer::kMaxBodyBytes - exact.size(), ' ');
        ASSERT_EQ(exact.size(), 65536u);
        EXPECT_EQ(post_json(exact).status, 200);

        std::string over = exact + " ";
        ASSERT_EQ(over.size(), 65537u);
        EXPECT_EQ(post_json(over).status, 413);
    }

    // 4. Chunked Transfer-Encoding: valid JSON <= 64 KiB succeeds; > 64 KiB -> 413
    {
        const std::string chunk_payload = R"({"tags":["chunked-ok"]})";
        const std::string chunked_ok = std::format(
            "POST /purge HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "Authorization: Bearer {}\r\n"
            "Content-Type: application/json\r\n"
            "Transfer-Encoding: chunked\r\n\r\n"
            "{:x}\r\n{}\r\n0\r\n\r\n",
            kSecret, chunk_payload.size(), chunk_payload);
        const auto r = send_raw_request(port, chunked_ok);
        EXPECT_EQ(r.status, 200);
        EXPECT_EQ(r.body, "{\"purged\":2,\"mode\":\"hard\",\"ops\":1}\n");

        // Chunked > 64 KiB -> 413
        std::string big_chunk(4096, ' ');
        std::string chunked_over = std::format(
            "POST /purge HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "Authorization: Bearer {}\r\n"
            "Content-Type: application/json\r\n"
            "Transfer-Encoding: chunked\r\n\r\n",
            kSecret);
        for (int i = 0; i < 17; ++i) { // 17 * 4096 = 69632 > 65536
            chunked_over.append(std::format("{:x}\r\n{}\r\n", big_chunk.size(), big_chunk));
        }
        chunked_over.append("0\r\n\r\n");
        EXPECT_EQ(send_raw_request(port, chunked_over).status, 413);
    }

    // 5. Boundary: 256 total ops (with <= 16 prefixes) succeeds; 257 total ops -> 400; > 16 prefixes -> 400
    {
        std::string ok256 = R"({"host":"example.com","urls":[)";
        for (int i = 0; i < 184; ++i) {
            if (i > 0) ok256.push_back(',');
            ok256.append(std::format("\"/u{}\"", i));
        }
        ok256.append(R"(],"prefixes":[)");
        for (size_t i = 0; i < admin::AdminServer::kMaxPurgeBatchPrefixes; ++i) {
            if (i > 0) ok256.push_back(',');
            ok256.append(std::format("\"/p{}/\"", i));
        }
        ok256.append(R"(],"tags":[)");
        for (int i = 0; i < 56; ++i) {
            if (i > 0) ok256.push_back(',');
            ok256.append(std::format("\"t{}\"", i));
        }
        ok256.append("]}");
        const auto r_ok = post_json(ok256);
        EXPECT_EQ(r_ok.status, 200);
        // 184*1 + 16*3 + 56*2 = 184 + 48 + 112 = 344 purged, 256 ops
        EXPECT_EQ(r_ok.body, "{\"purged\":344,\"mode\":\"hard\",\"ops\":256}\n");

        std::string bad17_prefixes = R"({"host":"example.com","prefixes":[)";
        for (size_t i = 0; i < admin::AdminServer::kMaxPurgeBatchPrefixes + 1; ++i) {
            if (i > 0) bad17_prefixes.push_back(',');
            bad17_prefixes.append(std::format("\"/p{}/\"", i));
        }
        bad17_prefixes.append("]}");
        EXPECT_EQ(post_json(bad17_prefixes).status, 400);

        std::string bad257 = R"({"tags":[)";
        for (int i = 0; i < 257; ++i) {
            if (i > 0) bad257.push_back(',');
            bad257.append(std::format("\"t{}\"", i));
        }
        bad257.append("]}");
        EXPECT_EQ(post_json(bad257).status, 400);
    }

    // 6. Strict RFC 8259 & semantic validation rejections -> 400
    {
        const std::string bad_bodies[] = {
            "",
            "{}",
            R"({"urls":[],"prefixes":[],"tags":[]})",
            R"(["/a"])",
            R"({"tags":["t1",]})",
            R"({"tags":["t1"],})",
            R"({"tags":["t1"]} trailing)",
            R"({"tags":["t1", 123]})",
            R"({"urls":[null],"host":"example.com"})",
            R"({"prefixes":[true],"host":"example.com"})",
            R"({"tags":[{}]})",
            R"({"unknown":"x","tags":["t1"]})",
            R"({"tags":["a"],"tags":["b"]})",
            R"({"mode":"invalid","tags":["t1"]})",
            R"({"mode":1,"tags":["t1"]})",
            R"({"scheme":"ftp","host":"example.com","urls":["/a"]})",
            R"({"scheme":"https","tags":["t1"]})",
            R"({"urls":["/a"]})",
            R"({"prefixes":["/assets/"]})",
            R"({"host":"bad host","urls":["/a"]})",
            R"({"host":"example.com","urls":["relative"]})",
            R"({"host":"example.com","urls":["/bad space"]})",
            R"({"host":"example.com","prefixes":["no-slash"]})",
            R"({"tags":[""]})",
            R"({"tags":["has space"]})",
            R"({"tags":["bad\ntag"]})",
            R"({"tags":["\u0000"]})",
            R"({"tags":["\uD800"]})",
            std::string("{\"tags\":[\"raw\nctl\"]}"),
            std::string("{\"tags\":[\"raw\0nul\"]}", 21),
        };
        for (const auto& body : bad_bodies) {
            EXPECT_EQ(post_json(body).status, 400);
        }

        // Non-JSON body without header/query targets -> 400
        EXPECT_EQ(post_json(R"({"tags":["t1"]})", "/purge", "", "text/plain").status, 400);
        // Non-UTF-8 JSON charset -> 400
        EXPECT_EQ(post_json(R"({"tags":["t1"]})", "/purge", "", "application/json; charset=utf-16")
                      .status,
                  400);
        // Mixing JSON batch with single-item headers or query params -> 400
        EXPECT_EQ(post_json(R"({"tags":["t1"]})", "/purge?tag=t2").status, 400);
        EXPECT_EQ(post_json(R"({"tags":["t1"]})", "/purge?prefix=/a/").status, 400);
        EXPECT_EQ(post_json(R"({"tags":["t1"]})", "/purge", "X-Purge-URL: /a\r\n").status, 400);
        EXPECT_EQ(post_json(R"({"tags":["t1"]})", "/purge", "X-Purge-Prefix: /a/\r\n").status, 400);
        EXPECT_EQ(post_json(R"({"tags":["t1"]})", "/purge", "X-Purge-Tag: t2\r\n").status, 400);
        EXPECT_EQ(post_json(R"({"mode":"soft","tags":["t1"]})", "/purge", "X-Purge-Mode: hard\r\n")
                      .status,
                  400);
    }

    srv.stop();

    // 7. Rate-limit counts 1 request per batch & audit log records mode/ops/affected without secret
    cfg.purge_rate_limit_per_sec = 2;
    proxy::AdminHooks rl_hooks;
    rl_hooks.purge_tag_mode = [](std::string_view, bool) -> uint64_t { return 1; };
    admin::AdminServer rl_srv(cfg, std::move(rl_hooks));
    ASSERT_OK(rl_srv.start());
    const uint16_t rl_port = rl_srv.bound_port();

    auto send_rl_batch = [&]() {
        const std::string body = R"({"mode":"soft","tags":["a","b","c","d","e"]})";
        std::string req = std::format(
            "POST /purge HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "Authorization: Bearer {}\r\n"
            "Content-Type: application/json\r\n"
            "Content-Length: {}\r\n\r\n{}",
            kSecret, body.size(), body);
        return send_raw_request(rl_port, req);
    };
    EXPECT_EQ(send_rl_batch().status, 200);
    EXPECT_EQ(send_rl_batch().status, 200);
    EXPECT_EQ(send_rl_batch().status, 429);
    rl_srv.stop();

    const std::string logs = log_guard.read_all();
    EXPECT_NE(logs.find("comp=admin_audit"), std::string::npos);
    EXPECT_NE(logs.find("batch=1"), std::string::npos);
    EXPECT_NE(logs.find("peer=127.0.0.1"), std::string::npos);
    EXPECT_NE(logs.find("mode=soft"), std::string::npos);
    EXPECT_NE(logs.find("ops=5"), std::string::npos);
    EXPECT_NE(logs.find("affected=9"), std::string::npos);
    EXPECT_EQ(logs.find(kSecret), std::string::npos);
}

TEST(AdminServer, V221UnauthFloodDoesNotStarveAuthenticatedPurges) {
    config::AdminConfig cfg;
    cfg.enabled = true;
    cfg.listen = {.host = "127.0.0.1", .port = 0};
    cfg.auth_token = "operator-secret-v221";
    cfg.purge_rate_limit_per_sec = 2;

    proxy::AdminHooks hooks;
    hooks.purge_tag = [](std::string_view) -> uint64_t { return 1; };

    admin::AdminServer srv(cfg, std::move(hooks));
    ASSERT_OK(srv.start());
    const uint16_t port = srv.bound_port();

    // Flood POST /purge with invalid/missing credentials until auth-fail bucket returns 429.
    EXPECT_EQ(send_raw_request(
                  port,
                  "POST /purge?tag=t1 HTTP/1.1\r\nHost: localhost\r\n"
                  "Authorization: Bearer wrong-1\r\n\r\n")
                  .status,
              401);
    EXPECT_EQ(send_raw_request(
                  port,
                  "POST /purge?tag=t1 HTTP/1.1\r\nHost: localhost\r\n\r\n")
                  .status,
              401);
    EXPECT_EQ(send_raw_request(
                  port,
                  "POST /purge?tag=t1 HTTP/1.1\r\nHost: localhost\r\n"
                  "Authorization: Bearer wrong-3\r\n\r\n")
                  .status,
              429);

    // Authenticated operator still gets full purge burst (2x 200 OK) despite auth-fail saturation!
    for (int i = 0; i < 2; ++i) {
        const auto r = send_raw_request(
            port,
            std::format("POST /purge?tag=valid{} HTTP/1.1\r\nHost: localhost\r\n"
                        "Authorization: Bearer operator-secret-v221\r\n\r\n",
                        i));
        EXPECT_EQ(r.status, 200);
        EXPECT_EQ(r.body, "{\"purged\":1}\n");
    }
    EXPECT_EQ(send_raw_request(
                  port,
                  "POST /purge?tag=valid_over HTTP/1.1\r\nHost: localhost\r\n"
                  "Authorization: Bearer operator-secret-v221\r\n\r\n")
                  .status,
              429);

    srv.stop();
}

namespace {
[[nodiscard]] RawHttpResponse send_raw_request_from_ip(std::string_view src_ip,
                                                       uint16_t port,
                                                       std::string_view req) {
    RawHttpResponse resp;
    UniqueFd fd(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
    if (!fd.valid()) {
        return resp;
    }

    struct timeval tv{};
    tv.tv_sec = 5;
    tv.tv_usec = 0;
    (void)::setsockopt(fd.get(), SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)::setsockopt(fd.get(), SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    sockaddr_in local{};
    local.sin_family = AF_INET;
    local.sin_port = 0;
    std::string src_str(src_ip);
    if (::inet_pton(AF_INET, src_str.c_str(), &local.sin_addr) != 1) {
        return resp;
    }
    if (::bind(fd.get(), reinterpret_cast<const sockaddr*>(&local), sizeof(local)) != 0) {
        return resp;
    }

    sockaddr_in sin{};
    sin.sin_family = AF_INET;
    sin.sin_port = htons(port);
    if (::inet_pton(AF_INET, "127.0.0.1", &sin.sin_addr) != 1) {
        return resp;
    }
    if (::connect(fd.get(), reinterpret_cast<const sockaddr*>(&sin), sizeof(sin)) != 0) {
        return resp;
    }

    size_t sent = 0;
    while (sent < req.size()) {
        const ssize_t n =
            ::send(fd.get(), req.data() + sent, req.size() - sent, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        sent += static_cast<size_t>(n);
    }

    char buf[4096];
    while (true) {
        const ssize_t n = ::recv(fd.get(), buf, sizeof(buf), 0);
        if (n > 0) {
            resp.raw.append(buf, static_cast<size_t>(n));
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        break;
    }

    const size_t sep = resp.raw.find("\r\n\r\n");
    if (sep != std::string::npos) {
        resp.headers = resp.raw.substr(0, sep);
        resp.body = resp.raw.substr(sep + 4);
    } else {
        resp.headers = resp.raw;
    }

    const size_t sp1 = resp.headers.find(' ');
    if (sp1 != std::string::npos && sp1 + 4 <= resp.headers.size()) {
        const std::string_view code_sv = std::string_view(resp.headers).substr(sp1 + 1, 3);
        if (code_sv[0] >= '0' && code_sv[0] <= '9' &&
            code_sv[1] >= '0' && code_sv[1] <= '9' &&
            code_sv[2] >= '0' && code_sv[2] <= '9') {
            resp.status = (code_sv[0] - '0') * 100 + (code_sv[1] - '0') * 10 + (code_sv[2] - '0');
        }
    }
    return resp;
}
} // namespace

TEST(AdminServer, V230PerIpRateLimiterIsolationAndBoundedEviction) {
    // 1. Direct PerIpRateLimiter unit test: isolation, ::ffff: normalization, and LRU eviction cap.
    {
        admin::PerIpRateLimiter default_rl;
        EXPECT_EQ(default_rl.capacity(), 1024u);

        admin::PerIpRateLimiter rl(3);
        const auto t0 = std::chrono::steady_clock::now();

        // IP A consumes burst=2, 3rd rejected; ::ffff:10.0.0.1 shares IP A's bucket.
        EXPECT_TRUE(rl.try_consume("10.0.0.1", 2, t0));
        EXPECT_TRUE(rl.try_consume("::ffff:10.0.0.1", 2, t0));
        EXPECT_FALSE(rl.try_consume("10.0.0.1", 2, t0));

        // IP B has an independent full burst.
        EXPECT_TRUE(rl.try_consume("10.0.0.2", 2, t0));
        EXPECT_TRUE(rl.try_consume("10.0.0.2", 2, t0));
        EXPECT_FALSE(rl.try_consume("10.0.0.2", 2, t0));

        // IP C fills capacity to 3.
        EXPECT_TRUE(rl.try_consume("10.0.0.3", 2, t0));
        EXPECT_EQ(rl.size(), 3u);

        // Touch IP A so IP B becomes oldest, then insert IP D -> evicts IP B, keeps size == 3.
        EXPECT_FALSE(rl.try_consume("10.0.0.1", 2, t0));
        EXPECT_TRUE(rl.try_consume("10.0.0.4", 2, t0));
        EXPECT_EQ(rl.size(), 3u);
        // IP A is still rate-limited (not evicted), while evicted IP B gets fresh tokens.
        EXPECT_FALSE(rl.try_consume("10.0.0.1", 2, t0));
        EXPECT_TRUE(rl.try_consume("10.0.0.2", 2, t0));
    }

    // 2. End-to-end AdminServer per-IP isolation across distinct loopback source IPs.
    config::AdminConfig cfg;
    cfg.enabled = true;
    cfg.listen = {.host = "127.0.0.1", .port = 0};
    cfg.auth_token = "v230-per-ip-tok";
    cfg.purge_rate_limit_per_sec = 2;

    proxy::AdminHooks hooks;
    hooks.purge_tag = [](std::string_view) -> uint64_t { return 1; };

    admin::AdminServer srv(cfg, std::move(hooks));
    ASSERT_OK(srv.start());
    const uint16_t port = srv.bound_port();

    const std::string valid_req =
        "POST /purge?tag=t1 HTTP/1.1\r\nHost: localhost\r\n"
        "Authorization: Bearer v230-per-ip-tok\r\n\r\n";

    // Noisy operator at 127.0.0.1 exhausts its burst=2 -> 3rd gets 429.
    EXPECT_EQ(send_raw_request_from_ip("127.0.0.1", port, valid_req).status, 200);
    EXPECT_EQ(send_raw_request_from_ip("127.0.0.1", port, valid_req).status, 200);
    EXPECT_EQ(send_raw_request_from_ip("127.0.0.1", port, valid_req).status, 429);

    // Legitimate operator at 127.0.0.2 is completely unaffected -> full burst=2 succeeds!
    EXPECT_EQ(send_raw_request_from_ip("127.0.0.2", port, valid_req).status, 200);
    EXPECT_EQ(send_raw_request_from_ip("127.0.0.2", port, valid_req).status, 200);
    EXPECT_EQ(send_raw_request_from_ip("127.0.0.2", port, valid_req).status, 429);

    srv.stop();
}

TEST(AdminServer, V230ReadinessPolicyWorkersHealthyAndSplitCertExpiryMetrics) {
    std::atomic<bool> draining{false};
    std::atomic<bool> workers_ok{true};
    std::mutex mu;
    std::vector<proxy::BackendHealthMetric> backends = {
        {.cluster = "primary", .backend = "10.0.0.1:80", .up = true, .required = true},
        {.cluster = "optional", .backend = "10.0.0.2:80", .up = false, .required = false},
    };

    config::AdminConfig cfg;
    cfg.enabled = true;
    cfg.listen = {.host = "127.0.0.1", .port = 0};
    cfg.readiness_policy = config::ReadinessPolicy::RequiredClusters;

    proxy::AdminHooks hooks;
    hooks.is_draining = [&]() { return draining.load(std::memory_order_acquire); };
    hooks.workers_healthy = [&]() { return workers_ok.load(std::memory_order_acquire); };
    hooks.backend_health = [&]() {
        std::scoped_lock lk(mu);
        return backends;
    };
    hooks.ingress_tls_cert_not_after_epoch = []() { return int64_t{1900000100}; };
    hooks.admin_tls_cert_not_after_epoch = []() { return int64_t{1900000500}; };

    admin::AdminServer srv(cfg, std::move(hooks));
    ASSERT_OK(srv.start());
    const uint16_t port = srv.bound_port();

    auto readyz = [&]() {
        return send_raw_request(port, "GET /readyz HTTP/1.1\r\nHost: localhost\r\n\r\n").status;
    };

    // 1. RequiredClusters: primary up, optional down -> 200 OK.
    EXPECT_EQ(readyz(), 200);

    // 2. AllClusters: optional down -> 503.
    srv.update_readiness_policy(config::ReadinessPolicy::AllClusters);
    EXPECT_EQ(readyz(), 503);

    // 3. AnyCluster: primary up -> 200 OK; both down -> 503.
    srv.update_readiness_policy(config::ReadinessPolicy::AnyCluster);
    EXPECT_EQ(readyz(), 200);
    {
        std::scoped_lock lk(mu);
        backends[0].up = false;
    }
    EXPECT_EQ(readyz(), 503);

    // 4. DrainOnly: both clusters down -> STILL 200 OK (allows SIE stale serving).
    srv.update_readiness_policy(config::ReadinessPolicy::DrainOnly);
    EXPECT_EQ(readyz(), 200);

    // 5. workers_healthy=false ALWAYS flips /readyz to 503 even under DrainOnly!
    workers_ok.store(false, std::memory_order_release);
    EXPECT_EQ(readyz(), 503);
    workers_ok.store(true, std::memory_order_release);
    EXPECT_EQ(readyz(), 200);

    // 6. draining=true ALWAYS flips /readyz to 503 under DrainOnly!
    draining.store(true, std::memory_order_release);
    EXPECT_EQ(readyz(), 503);
    draining.store(false, std::memory_order_release);

    // 7. Split plane="ingress" and plane="admin" TLS cert expiry metrics in their own clean
    //    metric family + unlabelled min in httpccache_tls_cert_not_after_seconds (zero mixed labels).
    const auto m = send_raw_request(port, "GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n");
    ASSERT_EQ(m.status, 200);
    EXPECT_TRUE(has_line(m.body, "httpccache_tls_cert_not_after_seconds 1900000100"));
    EXPECT_EQ(m.body.find("httpccache_tls_cert_not_after_seconds{"), std::string::npos);
    EXPECT_TRUE(has_line(m.body,
                         "httpccache_tls_plane_cert_not_after_seconds{plane=\"ingress\"} 1900000100"));
    EXPECT_TRUE(has_line(m.body,
                         "httpccache_tls_plane_cert_not_after_seconds{plane=\"admin\"} 1900000500"));

    srv.stop();
}

TEST(AdminServer, V301PerIpRateLimiterIpv6CanonicalizationAndReadyzFallbackPolicy) {
    // 1. #203 #7: PerIpRateLimiter canonicalizes hex & dotted v4-mapped IPv6 and masks IPv6 to /64
    {
        admin::PerIpRateLimiter rl(4);
        const auto t0 = std::chrono::steady_clock::now();

        // IPv4, dotted v4-mapped IPv6, hex v4-mapped IPv6, and expanded v4-mapped IPv6 share one bucket!
        EXPECT_TRUE(rl.try_consume("10.0.0.1", 3, t0));
        EXPECT_TRUE(rl.try_consume("::ffff:10.0.0.1", 3, t0));
        EXPECT_TRUE(rl.try_consume("::ffff:0a00:0001", 3, t0));
        EXPECT_FALSE(rl.try_consume("0:0:0:0:0:FFFF:a00:1", 3, t0));
        EXPECT_EQ(rl.size(), 1u);

        // Native IPv6 addresses in the same /64 share one bucket (host-bit rotation blocked!)
        EXPECT_TRUE(rl.try_consume("2001:db8:abcd:1234::1", 2, t0));
        EXPECT_TRUE(rl.try_consume("2001:0DB8:abcd:1234:dead:beef::99", 2, t0));
        EXPECT_FALSE(rl.try_consume("2001:db8:abcd:1234:ffff:ffff:ffff:ffff", 2, t0));
        EXPECT_EQ(rl.size(), 2u);

        // Different /64 gets an independent bucket
        EXPECT_TRUE(rl.try_consume("2001:db8:abcd:1235::1", 2, t0));
        EXPECT_EQ(rl.size(), 3u);
    }

    // 2. #203 #11: handle_readyz() fallback honors RequiredClusters vs AllClusters even when
    //    all_clusters_healthy and has_healthy_backend are also populated.
    {
        std::mutex mu;
        std::vector<proxy::BackendHealthMetric> backends = {
            {.cluster = "primary", .backend = "10.0.0.1:80", .up = true, .required = true},
            {.cluster = "optional", .backend = "10.0.0.2:80", .up = false, .required = false},
        };

        config::AdminConfig cfg;
        cfg.enabled = true;
        cfg.listen = {.host = "127.0.0.1", .port = 0};
        cfg.readiness_policy = config::ReadinessPolicy::RequiredClusters;

        proxy::AdminHooks hooks;
        hooks.all_clusters_healthy = []() { return false; }; // optional is down
        hooks.has_healthy_backend = []() { return true; };   // at least one backend is up
        hooks.backend_health = [&]() {
            std::scoped_lock lk(mu);
            return backends;
        };

        admin::AdminServer srv(cfg, std::move(hooks));
        ASSERT_OK(srv.start());
        const uint16_t port = srv.bound_port();
        auto readyz = [&]() {
            return send_raw_request(port, "GET /readyz HTTP/1.1\r\nHost: localhost\r\n\r\n").status;
        };

        // RequiredClusters: must NOT use all_clusters_healthy (false) — primary is up -> 200 OK!
        EXPECT_EQ(readyz(), 200);

        // RequiredClusters with primary DOWN and optional UP: must prefer backend_health over
        // has_healthy_backend (true) -> 503!
        {
            std::scoped_lock lk(mu);
            backends[0].up = false;
            backends[1].up = true;
        }
        EXPECT_EQ(readyz(), 503);

        // AllClusters: uses all_clusters_healthy (false) -> 503.
        srv.update_readiness_policy(config::ReadinessPolicy::AllClusters);
        EXPECT_EQ(readyz(), 503);
        srv.stop();
    }

    // 3. AllClusters with all_clusters_healthy unset prefers backend_health over has_healthy_backend.
    {
        config::AdminConfig cfg;
        cfg.enabled = true;
        cfg.listen = {.host = "127.0.0.1", .port = 0};
        cfg.readiness_policy = config::ReadinessPolicy::AllClusters;

        proxy::AdminHooks hooks;
        hooks.has_healthy_backend = []() { return true; };
        hooks.backend_health = []() {
            return std::vector<proxy::BackendHealthMetric>{
                {.cluster = "c1", .backend = "10.0.0.1:80", .up = true, .required = true},
                {.cluster = "c2", .backend = "10.0.0.2:80", .up = false, .required = false},
            };
        };

        admin::AdminServer srv(cfg, std::move(hooks));
        ASSERT_OK(srv.start());
        const auto r = send_raw_request(
            srv.bound_port(), "GET /readyz HTTP/1.1\r\nHost: localhost\r\n\r\n");
        EXPECT_EQ(r.status, 503);
        srv.stop();
    }
}
