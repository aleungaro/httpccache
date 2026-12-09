#include "test_framework.hpp"

#include "admin/admin_server.hpp"
#include "proxy/admin_hooks.hpp"
#include "util/stats.hpp"
#include "util/unique_fd.hpp"

#include <arpa/inet.h>
#include <atomic>
#include <cerrno>
#include <cstring>
#include <format>
#include <netinet/in.h>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <sys/time.h>
#include <tuple>
#include <unistd.h>
#include <utility>
#include <vector>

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
    // Non-cumulative per-bucket counts:
    snap.latency_buckets[0] = 2;  // <= 0.0005s
    snap.latency_buckets[1] = 3;  // <= 0.001s
    snap.latency_buckets[4] = 5;  // <= 0.01s
    snap.latency_buckets[10] = 1; // <= 1s
    snap.latency_buckets[11] = 2; // +Inf
    snap.latency_count = 13;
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
    EXPECT_TRUE(has_line(r.body, "httpccache_request_duration_seconds_bucket{le=\"+Inf\"} 13"));
    EXPECT_TRUE(has_line(r.body, "httpccache_request_duration_seconds_sum 3.501101"));
    EXPECT_TRUE(has_line(r.body, "httpccache_request_duration_seconds_count 13"));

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

    // 413 Content Too Large (> 16 KiB body)
    {
        const auto r = send_raw_request(
            port,
            "POST /purge?tag=x HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "Authorization: Bearer tok\r\n"
            "Content-Length: 20000\r\n\r\n");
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
    workers[0].record_latency_us(100);       // bucket 0 (<=500us)
    workers[0].record_latency_us(500);       // bucket 0 (<=500us)
    workers[0].record_latency_us(501);       // bucket 1 (<=1000us)
    workers[1].record_latency_us(1'000'000); // bucket 10 (<=1000000us)
    workers[1].record_latency_us(2'500'000); // bucket 11 (+Inf)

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
    EXPECT_EQ(snap.latency_count, 5u);
    EXPECT_EQ(snap.latency_sum_us, 100u + 500u + 501u + 1'000'000u + 2'500'000u);
    EXPECT_EQ(snap.stale_while_revalidate_hits, 3u);
    EXPECT_EQ(snap.stale_if_error_hits, 2u);
    EXPECT_EQ(snap.upstream_timeouts, 4u);
    EXPECT_EQ(snap.purge_requests, 5u);
    EXPECT_EQ(snap.purge_evictions, 11u);
    EXPECT_EQ(snap.active_connections, 10);
    EXPECT_EQ(snap.idle_pool_connections, 10);
}
