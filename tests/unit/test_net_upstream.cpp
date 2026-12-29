#include "test_framework.hpp"

#include "config/config.hpp"
#include "net/reactor.hpp"
#include "net/socket.hpp"
#include "net/timer_heap.hpp"
#ifdef HTTPCCACHE_ENABLE_TLS
#include "net/tls_context.hpp"
#endif
#include "upstream/dns_refresher.hpp"
#include "upstream/health.hpp"
#include "upstream/pool.hpp"
#include "upstream/router.hpp"
#include "util/buffer.hpp"
#include "util/clock.hpp"
#include "util/unique_fd.hpp"

#include <atomic>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <limits>
#include <memory>
#include <mutex>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <vector>
#ifdef HTTPCCACHE_ENABLE_TLS
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#endif

using namespace httpccache;
using namespace httpccache::net;
using namespace httpccache::upstream;

namespace {

std::pair<UniqueFd, UniqueFd> make_socketpair_nb() {
    int fds[2]{-1, -1};
    const int rc = ::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, fds);
    if (rc != 0) return {{}, {}};
    return {UniqueFd(fds[0]), UniqueFd(fds[1])};
}

} // namespace

TEST(NetUtil, IoBufferMoveResetsMovedFromState) {
    // GAP-MED-14: Moved-from IoBuffer must report size()==0, empty()==true, and remain reusable.
    IoBuffer src(1024, 256);
    ASSERT_TRUE(src.append("hello world"));
    EXPECT_EQ(src.size(), 11u);

    IoBuffer dst(std::move(src));
    EXPECT_EQ(dst.readable_str(), "hello world");
    EXPECT_TRUE(src.empty());
    EXPECT_EQ(src.size(), 0u);
    ASSERT_TRUE(src.append("reused"));
    EXPECT_EQ(src.readable_str(), "reused");

    IoBuffer dst2(512);
    dst2 = std::move(dst);
    EXPECT_EQ(dst2.readable_str(), "hello world");
    EXPECT_TRUE(dst.empty());
    EXPECT_EQ(dst.size(), 0u);
}

TEST(NetUtil, UniqueFdSelfResetIsNoop) {
    // GAP-LOW-20: Self-resetting with own fd must not close the descriptor.
    auto [fd_left, fd_right] = make_socketpair_nb();
    ASSERT_TRUE(fd_left.valid());
    const int raw = fd_left.get();
    fd_left.reset(raw);
    EXPECT_EQ(fd_left.get(), raw);
    const char ch = 'Z';
    EXPECT_EQ(::send(fd_left.get(), &ch, 1, MSG_NOSIGNAL), 1);
    char got = 0;
    EXPECT_EQ(::recv(fd_right.get(), &got, 1, 0), 1);
    EXPECT_EQ(got, 'Z');
}

TEST(NetReactor, TimerHeapOrderingCancelAndReentrantSchedule) {
    TimerHeap heap;
    ASSERT_OK(heap.init());

    std::vector<int> fired;
    auto h1 = heap.schedule(300, [&]() { fired.push_back(3); });
    auto h2 = heap.schedule(100, [&]() {
        fired.push_back(1);
        (void)heap.schedule(150, [&]() { fired.push_back(15); });
    });
    auto h3 = heap.schedule(200, [&]() { fired.push_back(2); });

    heap.cancel(h3);
    EXPECT_FALSE(h3.valid());
    heap.cancel(h3); // Double cancel is safe no-op

    heap.fire_expired(250);
    ASSERT_EQ(fired.size(), 2u);
    EXPECT_EQ(fired[0], 1);
    EXPECT_EQ(fired[1], 15);
    EXPECT_TRUE(h1.valid());
    EXPECT_TRUE(h2.valid()); // Expired handle still safe to cancel
    heap.cancel(h2);

    heap.fire_expired(500);
    ASSERT_EQ(fired.size(), 3u);
    EXPECT_EQ(fired[2], 3);
}

TEST(NetReactor, DeferredImmediateDestructionAndRebindBool) {
    // GAP-MED-13 + GAP-LOW-18: Deferred closures destroy immediately after execution, and
    // rebind_cb() returns false for stale tokens.
    Reactor r;
    ASSERT_OK(r.init());

    auto [fd_left, fd_right] = make_socketpair_nb();
    ASSERT_TRUE(fd_left.valid());

    auto tok = r.add_fd(fd_left.get(), EPOLLIN, [](uint32_t) {});
    ASSERT_OK(tok);
    EXPECT_TRUE(r.rebind_cb(*tok, EPOLLIN | EPOLLRDHUP, [](uint32_t) {}));

    FdToken stale = *tok;
    r.remove_fd(*tok);
    EXPECT_FALSE(r.rebind_cb(stale, EPOLLIN, [](uint32_t) {}));

    auto sentinel = std::make_shared<int>(42);
    std::weak_ptr<int> weak = sentinel;
    r.defer([s = std::move(sentinel), &r]() {
        (void)s;
        r.stop();
    });
    r.set_wakeup_handler([]() {});
    r.notify_wakeup();
    r.run();

    // Deferred closure must already be destroyed (not retained in deferred_drain_!)
    EXPECT_TRUE(weak.expired());
}

TEST(UpstreamRouter, WildcardSubdomainsAndStripPrefixCollapse) {
    // GAP-MED-18: Wildcard subdomain matching & double-slash strip_prefix collapse.
    const std::string toml = R"(
[[upstreams]]
name = "default_up"
servers = ["127.0.0.1:9001"]

[[upstreams]]
name = "wild_up"
servers = ["127.0.0.1:9002"]

[[upstreams]]
name = "deep_wild_up"
servers = ["127.0.0.1:9003"]

[[upstreams]]
name = "exact_up"
servers = ["127.0.0.1:9004"]

[[routes]]
host = "*"
prefix = "/"
upstream = "default_up"

[[routes]]
host = "*.example.com"
prefix = "/"
upstream = "wild_up"

[[routes]]
host = "*.api.example.com"
prefix = "/v1"
upstream = "deep_wild_up"
strip_prefix = true

[[routes]]
host = "exact.example.com"
prefix = "/"
upstream = "exact_up"
)";
    auto cfg = config::parse_config_string(toml);
    ASSERT_OK(cfg);

    const auto rt = RouteTable::build(*cfg);

    // Exact host beats wildcard
    auto m1 = rt.match("exact.example.com", "/foo");
    ASSERT_TRUE(m1.has_value());
    EXPECT_EQ(cfg->upstreams[m1->cluster_idx].name, "exact_up");

    // Longer wildcard suffix (*.api.example.com) beats *.example.com
    auto m2 = rt.match("v2.api.example.com", "/v1/items");
    ASSERT_TRUE(m2.has_value());
    EXPECT_EQ(cfg->upstreams[m2->cluster_idx].name, "deep_wild_up");
    EXPECT_TRUE(m2->strip_prefix);

    // Regular subdomain hits *.example.com
    auto m3 = rt.match("blog.example.com:8080", "/post");
    ASSERT_TRUE(m3.has_value());
    EXPECT_EQ(cfg->upstreams[m3->cluster_idx].name, "wild_up");

    // Bare apex domain does NOT match *.example.com -> falls back to "*"
    auto m4 = rt.match("example.com", "/");
    ASSERT_TRUE(m4.has_value());
    EXPECT_EQ(cfg->upstreams[m4->cluster_idx].name, "default_up");

    // strip_prefix collapses repeated leading slashes
    EXPECT_EQ(RouteTable::apply_strip_prefix("/v1//items?a=1", "/v1"), "/items?a=1");
    EXPECT_EQ(RouteTable::apply_strip_prefix("/v1///", "/v1"), "/");
    EXPECT_EQ(RouteTable::apply_strip_prefix("/v1?x=2", "/v1"), "/?x=2");
}

TEST(UpstreamPool, PeekStaleRejectionPurgeEpochAndBucketReclaim) {
    FakeClock clk;
    Reactor r(clk);
    ASSERT_OK(r.init());
    UpstreamPool pool(r);

    // 1. Clean socket recycles LIFO and preserves purge_epoch
    auto [c1, s1] = make_socketpair_nb();
    ASSERT_TRUE(c1.valid());
    pool.release("10.0.0.1:80", std::move(c1), 4, std::chrono::milliseconds(5000));
    EXPECT_EQ(pool.total_idle(), 1u);

    auto got = pool.acquire_with_token("10.0.0.1:80");
    ASSERT_TRUE(got.valid());
    EXPECT_EQ(pool.total_idle(), 0u);
    const uint64_t old_epoch = got.purge_epoch;

    // 2. Purge bumps epoch -> releasing socket checked out before purge is rejected!
    pool.purge_endpoint("10.0.0.1:80");
    pool.release_transport_with_token("10.0.0.1:80", std::move(got.transport), got.tok, 4,
                                      std::chrono::milliseconds(5000), old_epoch);
    EXPECT_EQ(pool.total_idle(), 0u);

    // 3. MSG_PEEK rejects sockets with unsolicited bytes or EOF
    auto [c2, s2] = make_socketpair_nb();
    pool.release("10.0.0.1:80", std::move(c2), 4, std::chrono::milliseconds(5000));
    const char junk = 'X';
    EXPECT_EQ(::send(s2.get(), &junk, 1, MSG_NOSIGNAL), 1);
    auto stale = pool.acquire_with_token("10.0.0.1:80");
    EXPECT_FALSE(stale.valid());
    EXPECT_EQ(pool.total_idle(), 0u);

    // 4. GAP-LOW-18: prune_except reclaims dead buckets and allows reuse
    auto [c3, s3] = make_socketpair_nb();
    pool.release("old.ep:80", std::move(c3), 4, std::chrono::milliseconds(5000));
    EXPECT_EQ(pool.total_idle(), 1u);
    pool.prune_except({"10.0.0.1:80"});
    EXPECT_EQ(pool.total_idle(), 0u);
    auto [c4, s4] = make_socketpair_nb();
    pool.release("new.ep:80", std::move(c4), 4, std::chrono::milliseconds(5000));
    EXPECT_EQ(pool.total_idle(), 1u);
}

TEST(UpstreamBalancer, HalfOpenResetGuardCancelAndOverflowClamp) {
    ClusterInfo cl;
    cl.name = "c";
    cl.cfg.balancer = config::BalancerPolicy::RoundRobin;
    cl.cfg.passive_fail_threshold = 2;
    cl.cfg.passive_eject_duration = std::chrono::milliseconds(1000);

    auto h0 = std::make_shared<SharedBackendHealth>();
    auto h1 = std::make_shared<SharedBackendHealth>();
    cl.backends.push_back(BackendInfo{.backend_id = 0, .endpoint = {"127.0.0.1", 9001},
                                      .resolved = {}, .endpoint_key = "127.0.0.1:9001", .health = h0});
    cl.backends.push_back(BackendInfo{.backend_id = 1, .endpoint = {"127.0.0.1", 9002},
                                      .resolved = {}, .endpoint_key = "127.0.0.1:9002", .health = h1});

    WorkerBalancer bal;
    bal.sync_backends({cl}, {}, 1);

    // GAP-LOW-06: on_request_cancelled() must NOT reset consec_failures!
    bal.on_request_start(0, "127.0.0.1:9001", 1);
    bal.on_request_done(0, "127.0.0.1:9001", /*failure=*/true, std::numeric_limits<double>::quiet_NaN(),
                        cl.cfg, 1'000'000'000LL, 1);
    bal.on_request_start(0, "127.0.0.1:9001", 1);
    bal.on_request_cancelled(0, "127.0.0.1:9001", 1); // Client aborted mid-flight
    // 2nd real failure must still trip passive_fail_threshold == 2 and eject backend 0!
    bal.on_request_start(0, "127.0.0.1:9001", 1);
    bal.on_request_done(0, "127.0.0.1:9001", /*failure=*/true, 500.0, cl.cfg, 1'000'000'000LL, 1);

    // Backend 0 is now ejected until 2s -> pick() must choose backend 1!
    EXPECT_EQ(bal.pick(cl, 1'500'000'000LL, std::nullopt, 1), 1u);

    // GAP-HIGH-04: After DNS reset to snap_gen=2, picking with stale snap_gen=1 must NOT
    // wedge half_open_in_flight!
    bal.sync_backends({cl}, {"127.0.0.1:9001"}, 2);
    // Re-eject under gen 2, then advance past eject_until
    bal.on_request_start(0, "127.0.0.1:9001", 2);
    bal.on_request_done(0, "127.0.0.1:9001", true, 100.0, cl.cfg, 2'000'000'000LL, 2);
    bal.on_request_start(0, "127.0.0.1:9001", 2);
    bal.on_request_done(0, "127.0.0.1:9001", true, 100.0, cl.cfg, 2'000'000'000LL, 2);
    // Stale pick with snap_gen=1 at t=5s must not wedge backend 0
    (void)bal.pick(cl, 5'000'000'000LL, 1, 1);
    // Live pick with snap_gen=2 at t=5s must still see backend 0 available for half-open probe
    EXPECT_EQ(bal.pick(cl, 5'000'000'000LL, 1, 2), 0u);
    bal.on_request_done(0, "127.0.0.1:9001", false, 200.0, cl.cfg, 5'100'000'000LL, 2);

    // GAP-LOW-19: Huge passive_eject_duration does not overflow int64_t
    config::UpstreamConfig huge_cfg = cl.cfg;
    huge_cfg.passive_eject_duration = std::chrono::milliseconds(100'000'000'000LL);
    bal.on_request_done(1, "127.0.0.1:9002", true, 50.0, huge_cfg, 6'000'000'000LL, 2);
    bal.on_request_done(1, "127.0.0.1:9002", true, 50.0, huge_cfg, 6'000'000'000LL, 2);
    // Clamped to <= 60s, so at +61s backend 1 is probeable again!
    EXPECT_EQ(bal.pick(cl, 67'000'000'000LL, 0, 2), 1u);
}

TEST(UpstreamHealth, ActiveProbeFailoverAndRecovery) {
    // Minimal loopback probe server that switches between 500 -> 200.
    auto listen_res = create_listen_socket(config::EndpointAddr{"127.0.0.1", 0}, false, 16);
    ASSERT_OK(listen_res);
    UniqueFd lfd = std::move(*listen_res);
    const uint16_t port = get_bound_port(lfd.get());
    ASSERT_GT(port, 0u);

    std::atomic<bool> serve_ok{false};
    std::atomic<bool> stop_srv{false};
    std::atomic<bool> saw_host_port{false};
    std::jthread srv([&]() {
        while (!stop_srv.load(std::memory_order_relaxed)) {
            std::string peer;
            auto c = accept_nonblocking(lfd.get(), peer);
            if (!c || !c->valid()) {
                std::this_thread::sleep_for(std::chrono::milliseconds(5));
                continue;
            }
            char buf[512]{};
            for (int tries = 0; tries < 20; ++tries) {
                const ssize_t n = ::recv(c->get(), buf, sizeof(buf) - 1, 0);
                if (n > 0) {
                    const std::string_view req(buf, static_cast<size_t>(n));
                    const std::string expect_host = "Host: 127.0.0.1:" + std::to_string(port);
                    if (req.find(expect_host) != std::string_view::npos) {
                        saw_host_port.store(true, std::memory_order_relaxed);
                    }
                    break;
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(2));
            }
            const char* resp = serve_ok.load(std::memory_order_relaxed)
                                   ? "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
                                   : "HTTP/1.1 500 Err\r\nContent-Length: 3\r\n\r\nerr";
            (void)::send(c->get(), resp, std::strlen(resp), MSG_NOSIGNAL);
        }
    });

    auto resolved = resolve_endpoint(config::EndpointAddr{"127.0.0.1", port});
    ASSERT_OK(resolved);
    auto health = std::make_shared<SharedBackendHealth>();

    std::atomic<int> unhealthy_cb_count{0};
    HealthChecker hc([&](const std::string&) { unhealthy_cb_count.fetch_add(1); });

    ProbeTarget pt;
    pt.endpoint_key = "127.0.0.1:" + std::to_string(port);
    pt.endpoint = config::EndpointAddr{"127.0.0.1", port};
    pt.resolved = *resolved;
    pt.health_check_path = "/healthz";
    pt.interval = std::chrono::milliseconds(100);
    pt.timeout = std::chrono::milliseconds(500);
    pt.fall = 2;
    pt.rise = 2;
    pt.health = health;

    ASSERT_OK(hc.start({pt}));

    // Wait for 2 failing probes -> active_healthy transitions to false
    for (int i = 0; i < 60 && health->active_healthy.load(std::memory_order_acquire); ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(25));
    }
    EXPECT_FALSE(health->active_healthy.load(std::memory_order_acquire));
    EXPECT_GE(unhealthy_cb_count.load(), 1);
    EXPECT_TRUE(saw_host_port.load());

    // Flip server healthy -> wait for 2 passing probes -> active_healthy returns to true
    serve_ok.store(true, std::memory_order_relaxed);
    for (int i = 0; i < 60 && !health->active_healthy.load(std::memory_order_acquire); ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(25));
    }
    EXPECT_TRUE(health->active_healthy.load(std::memory_order_acquire));

    hc.stop();
    stop_srv.store(true, std::memory_order_relaxed);
}

TEST(UpstreamHealth, Split12ByteBadStatusDnsIpResetAndHalfOpenCancel) {
    // CONF-MED-08: A backend sending "HTTP/1.1 200" in TCP packet 1 followed by "0\r\n" in packet 2
    // MUST be rejected (not prematurely accepted at 12 bytes!).
    auto listen_res = create_listen_socket(config::EndpointAddr{"127.0.0.1", 0}, false, 16);
    ASSERT_OK(listen_res);
    UniqueFd lfd = std::move(*listen_res);
    const uint16_t port = get_bound_port(lfd.get());
    ASSERT_GT(port, 0u);

    std::atomic<bool> stop_srv{false};
    std::jthread srv([&]() {
        while (!stop_srv.load(std::memory_order_relaxed)) {
            std::string peer;
            auto c = accept_nonblocking(lfd.get(), peer);
            if (!c || !c->valid()) {
                std::this_thread::sleep_for(std::chrono::milliseconds(5));
                continue;
            }
            char buf[512]{};
            for (int tries = 0; tries < 20; ++tries) {
                if (::recv(c->get(), buf, sizeof(buf), 0) > 0) break;
                std::this_thread::sleep_for(std::chrono::milliseconds(2));
            }
            // Send exact 12 bytes, pause to trigger EAGAIN on client, then send malformed "0\r\n"!
            (void)::send(c->get(), "HTTP/1.1 200", 12, MSG_NOSIGNAL);
            std::this_thread::sleep_for(std::chrono::milliseconds(15));
            (void)::send(c->get(), "0\r\n\r\n", 5, MSG_NOSIGNAL);
        }
    });

    auto resolved = resolve_endpoint(config::EndpointAddr{"127.0.0.1", port});
    ASSERT_OK(resolved);
    auto health1 = std::make_shared<SharedBackendHealth>();

    HealthChecker hc;
    ProbeTarget pt;
    pt.endpoint_key = "127.0.0.1:" + std::to_string(port);
    pt.endpoint = config::EndpointAddr{"127.0.0.1", port};
    pt.resolved = *resolved;
    pt.health_check_path = "/healthz";
    pt.interval = std::chrono::milliseconds(60);
    pt.timeout = std::chrono::milliseconds(300);
    pt.fall = 2;
    pt.rise = 1;
    pt.health = health1;

    ASSERT_OK(hc.start({pt}));
    for (int i = 0; i < 60 && health1->active_healthy.load(std::memory_order_acquire); ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    EXPECT_FALSE(health1->active_healthy.load(std::memory_order_acquire));

    // CONF-MED-07: Replacing SharedBackendHealth (DNS IP change on SIGHUP) must reset consec_fail
    // to 0 instead of inheriting consec_fail >= fall from the old failing IP!
    auto health2 = std::make_shared<SharedBackendHealth>();
    pt.health = health2;
    pt.fall = 3;
    pt.interval = std::chrono::milliseconds(80);
    hc.update_targets({pt});
    // Wait ~110ms (1 probe fails -> consec_fail should be 1 < 3, NOT 3 >= 3 immediately!)
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    EXPECT_TRUE(health2->active_healthy.load(std::memory_order_acquire));

    hc.stop();
    stop_srv.store(true, std::memory_order_relaxed);

    // LOW-N4: Cancelling a non-probe request must NOT clear half_open_in_flight while probe runs!
    ClusterInfo cl;
    cl.name = "c";
    cl.cfg.balancer = config::BalancerPolicy::RoundRobin;
    cl.cfg.passive_fail_threshold = 1;
    cl.cfg.passive_eject_duration = std::chrono::milliseconds(500);
    auto h0 = std::make_shared<SharedBackendHealth>();
    auto h1 = std::make_shared<SharedBackendHealth>();
    cl.backends.push_back(BackendInfo{.backend_id = 0, .endpoint = {"127.0.0.1", 1}, .resolved = {}, .endpoint_key = "b0", .health = h0});
    cl.backends.push_back(BackendInfo{.backend_id = 1, .endpoint = {"127.0.0.1", 2}, .resolved = {}, .endpoint_key = "b1", .health = h1});

    WorkerBalancer bal;
    bal.sync_backends({cl}, {}, 1);
    bal.on_request_start(0, "b0", 1); // Pre-ejection slow request R0
    bal.on_request_start(0, "b0", 1);
    bal.on_request_done(0, "b0", true, 100.0, cl.cfg, 1'000'000'000LL, 1); // Ejects b0 until 1.5s

    // After ejection expires (2.0s), pick claims half_open_in_flight for R1 on b0
    bool claimed_probe = false;
    const size_t p1 = bal.pick(cl, 2'000'000'000LL, 1, 1, &claimed_probe);
    EXPECT_EQ(p1, 0u);
    EXPECT_TRUE(claimed_probe);

    // Non-probe R0 cancels -> MUST NOT release R1's half_open_in_flight!
    bal.on_request_cancelled(0, "b0", 1, /*was_half_open_probe=*/false);
    // Next pick without excluding b1 must avoid b0 (still half_open_in_flight) and pick b1!
    bool claimed2 = false;
    EXPECT_EQ(bal.pick(cl, 2'000'000'000LL, std::nullopt, 1, &claimed2), 1u);
    EXPECT_FALSE(claimed2);

    // Now probe R1 cancels -> releases half_open_in_flight!
    bal.on_request_cancelled(0, "b0", 1, /*was_half_open_probe=*/true);
    EXPECT_EQ(bal.pick(cl, 2'000'000'000LL, 1, 1, &claimed2), 0u);
    EXPECT_TRUE(claimed2);

    // LOW-N3: UpstreamPool monotonic purge_epoch across prune + re-add
    Reactor r;
    ASSERT_OK(r.init());
    UpstreamPool pool(r);
    int sv1[2]{-1, -1}, sv2[2]{-1, -1};
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sv1), 0);
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sv2), 0);
    pool.sync_backends({cl});
    const uint64_t ep_before = pool.current_purge_epoch(0, "b0");
    pool.prune_except({"b1"});
    pool.sync_backends({cl});
    const uint64_t ep_after = pool.current_purge_epoch(0, "b0");
    EXPECT_GT(ep_after, ep_before);
    // Releasing with stale pre-prune epoch must be rejected (0 idle)!
    pool.release_by_id(0, "b0", UniqueFd(sv1[0]), FdToken{}, 4, std::chrono::seconds(30), ep_before);
    EXPECT_EQ(pool.total_idle(), 0u);
    ::close(sv1[1]);
    ::close(sv2[0]);
    ::close(sv2[1]);

    // V161-LOW-01: HealthChecker rejects bare-CR status line and LF-only >= 64B responses.
    for (std::string_view bad_resp : {
             std::string_view("HTTP/1.1 200\rX\r\n\r\n"),
             std::string_view("HTTP/1.1 200 OK\nContent-Type: text/plain\nContent-Length: 2\n\nok\n\n"),
         }) {
        auto lres = create_listen_socket(config::EndpointAddr{"127.0.0.1", 0}, false, 16);
        ASSERT_OK(lres);
        UniqueFd bfd = std::move(*lres);
        const uint16_t bport = get_bound_port(bfd.get());
        std::atomic<bool> stop_bad{false};
        std::jthread bsrv([&]() {
            while (!stop_bad.load(std::memory_order_relaxed)) {
                std::string peer;
                auto c = accept_nonblocking(bfd.get(), peer);
                if (!c || !c->valid()) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(5));
                    continue;
                }
                char rbuf[256]{};
                for (int tries = 0; tries < 20; ++tries) {
                    if (::recv(c->get(), rbuf, sizeof(rbuf), 0) > 0) break;
                    std::this_thread::sleep_for(std::chrono::milliseconds(2));
                }
                (void)::send(c->get(), bad_resp.data(), bad_resp.size(), MSG_NOSIGNAL);
            }
        });
        auto bres = resolve_endpoint(config::EndpointAddr{"127.0.0.1", bport});
        ASSERT_OK(bres);
        auto bhealth = std::make_shared<SharedBackendHealth>();
        HealthChecker bhc;
        ProbeTarget bpt;
        bpt.endpoint_key = "127.0.0.1:" + std::to_string(bport);
        bpt.endpoint = config::EndpointAddr{"127.0.0.1", bport};
        bpt.resolved = *bres;
        bpt.health_check_path = "/healthz";
        bpt.interval = std::chrono::milliseconds(50);
        bpt.timeout = std::chrono::milliseconds(250);
        bpt.fall = 2;
        bpt.rise = 1;
        bpt.health = bhealth;
        ASSERT_OK(bhc.start({bpt}));
        for (int i = 0; i < 60 && bhealth->active_healthy.load(std::memory_order_acquire); ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
        EXPECT_FALSE(bhealth->active_healthy.load(std::memory_order_acquire));
        bhc.stop();
        stop_bad.store(true, std::memory_order_relaxed);
    }

    // V1611-LOW-01: Alternating requests across two 2-backend Round-Robin clusters must NOT
    // starve any backend (per-cluster RR counters, unaffected by other clusters).
    {
        ClusterInfo ca;
        ca.cfg.name = "cluster_a";
        ca.cfg.balancer = config::BalancerPolicy::RoundRobin;
        for (int i = 0; i < 2; ++i) {
            BackendInfo b;
            b.endpoint_key = "127.0.0.1:" + std::to_string(9100 + i);
            b.health = std::make_shared<SharedBackendHealth>();
            ca.backends.push_back(std::move(b));
        }
        ClusterInfo cb;
        cb.cfg.name = "cluster_b";
        cb.cfg.balancer = config::BalancerPolicy::RoundRobin;
        for (int i = 0; i < 2; ++i) {
            BackendInfo b;
            b.endpoint_key = "127.0.0.1:" + std::to_string(9200 + i);
            b.health = std::make_shared<SharedBackendHealth>();
            cb.backends.push_back(std::move(b));
        }
        WorkerBalancer wb;
        size_t a_counts[2] = {0, 0};
        size_t b_counts[2] = {0, 0};
        for (int i = 0; i < 10; ++i) {
            ++a_counts[wb.pick(ca, 1'000'000'000LL)];
            ++b_counts[wb.pick(cb, 1'000'000'000LL)];
        }
        EXPECT_EQ(a_counts[0], 5u);
        EXPECT_EQ(a_counts[1], 5u);
        EXPECT_EQ(b_counts[0], 5u);
        EXPECT_EQ(b_counts[1], 5u);
    }

    // V1611-LOW-02: Port-qualified exact route.host with trusted_proxies matches both :443
    // (http default scheme) and port-stripped authority (https via X-Forwarded-Proto).
    {
        config::Config rcfg;
        rcfg.server.default_scheme = "http";
        auto cidr = config::parse_cidr("127.0.0.1/32");
        ASSERT_OK(cidr);
        rcfg.server.trusted_proxies.push_back(*cidr);
        config::UpstreamConfig ucfg;
        ucfg.name = "api";
        rcfg.upstreams.push_back(ucfg);
        rcfg.routes.push_back(config::RouteConfig{
            .host = "api.example.com:443",
            .prefix = "/v1",
            .upstream = "api",
            .strip_prefix = false,
            .cache_enabled = true,
        });
        const auto rt = RouteTable::build(rcfg);
        EXPECT_TRUE(rt.match("api.example.com:443", "/v1/items").has_value());
        EXPECT_TRUE(rt.match("api.example.com", "/v1/items").has_value());
    }
}

TEST(NetSocket, ResolveEndpointAllDedupAndHelpers) {
    EXPECT_TRUE(is_numeric_ip("127.0.0.1"));
    EXPECT_TRUE(is_numeric_ip("::1"));
    EXPECT_TRUE(is_numeric_ip("2001:db8::1"));
    EXPECT_FALSE(is_numeric_ip("localhost"));
    EXPECT_FALSE(is_numeric_ip("svc.default.svc.cluster.local"));
    EXPECT_FALSE(is_numeric_ip(""));
    EXPECT_FALSE(is_numeric_ip("[::1]"));

    const config::EndpointAddr v4_ep{"127.0.0.1", 8080};
    auto v4_all = resolve_endpoint_all(v4_ep);
    ASSERT_OK(v4_all);
    ASSERT_EQ(v4_all->size(), 1u);
    EXPECT_EQ(format_resolved_ip((*v4_all)[0]), "127.0.0.1");
    auto v4_one = resolve_endpoint(v4_ep);
    ASSERT_OK(v4_one);
    EXPECT_TRUE(resolved_addr_equal((*v4_all)[0], *v4_one));

    const config::EndpointAddr v6_ep{"::1", 8443};
    auto v6_all = resolve_endpoint_all(v6_ep);
    ASSERT_OK(v6_all);
    ASSERT_EQ(v6_all->size(), 1u);
    EXPECT_EQ(format_resolved_ip((*v6_all)[0]), "::1");
    auto v6_one = resolve_endpoint(v6_ep);
    ASSERT_OK(v6_one);
    EXPECT_TRUE(resolved_addr_equal((*v6_all)[0], *v6_one));
    EXPECT_FALSE(resolved_addr_equal((*v4_all)[0], (*v6_all)[0]));

    // Hostname resolution returns deduplicated A/AAAA list matching resolve_endpoint()[0].
    const config::EndpointAddr local_ep{"localhost", 8080};
    auto local_all = resolve_endpoint_all(local_ep);
    ASSERT_OK(local_all);
    ASSERT_GE(local_all->size(), 1u);
    EXPECT_LE(local_all->size(), kMaxResolvedAddrs);
    for (size_t i = 0; i < local_all->size(); ++i) {
        EXPECT_FALSE(format_resolved_ip((*local_all)[i]).empty());
        for (size_t j = i + 1; j < local_all->size(); ++j) {
            EXPECT_FALSE(resolved_addr_equal((*local_all)[i], (*local_all)[j]));
        }
    }
    auto local_one = resolve_endpoint(local_ep);
    ASSERT_OK(local_one);
    EXPECT_TRUE(resolved_addr_equal((*local_all)[0], *local_one));
}

TEST(DnsRefresher, LifecycleChangeDetectionAndTransientErrorRetention) {
    auto make_addr = [](const std::string& ip, uint16_t port) -> ResolvedAddr {
        auto r = resolve_endpoint(config::EndpointAddr{ip, port});
        return r ? *r : ResolvedAddr{};
    };

    // 1. Numeric-only config triggers zero resolver calls and stops promptly.
    {
        auto cfg = std::make_shared<config::Config>();
        config::UpstreamConfig u;
        u.name = "num";
        u.servers.push_back(config::EndpointAddr{"127.0.0.1", 8080});
        u.dns_refresh_interval = std::chrono::milliseconds(10);
        cfg->upstreams.push_back(std::move(u));

        std::atomic<int> resolve_calls{0};
        std::atomic<int> changes{0};
        DnsRefresher refresher(
            [&]() { changes.fetch_add(1, std::memory_order_relaxed); },
            [&](const config::EndpointAddr& ep) -> Result<std::vector<ResolvedAddr>> {
                resolve_calls.fetch_add(1, std::memory_order_relaxed);
                return resolve_endpoint_all(ep);
            });
        ASSERT_OK(refresher.start(cfg));
        std::this_thread::sleep_for(std::chrono::milliseconds(30));
        const auto t0 = std::chrono::steady_clock::now();
        refresher.stop();
        const auto stop_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                 std::chrono::steady_clock::now() - t0)
                                 .count();
        EXPECT_LT(stop_ms, 200);
        EXPECT_EQ(resolve_calls.load(), 0);
        EXPECT_EQ(changes.load(), 0);
    }

    // 2. Hostname refresh: baseline -> rotation (no change) -> transient error (keep LKG) ->
    //    recovery to same set (no change) -> IP set change (callback fires once) -> update_config.
    {
        const ResolvedAddr ip1 = make_addr("10.0.0.1", 8080);
        const ResolvedAddr ip2 = make_addr("10.0.0.2", 8080);
        const ResolvedAddr ip3 = make_addr("10.0.0.3", 8080);

        std::atomic<int> call_num{0};
        std::atomic<int> changes{0};
        DnsRefresher refresher(
            [&]() { changes.fetch_add(1, std::memory_order_release); },
            [&](const config::EndpointAddr&) -> Result<std::vector<ResolvedAddr>> {
                const int n = call_num.fetch_add(1, std::memory_order_acq_rel);
                if (n == 0) return std::vector<ResolvedAddr>{ip1, ip2}; // baseline
                if (n == 1) return std::vector<ResolvedAddr>{ip2, ip1}; // rotated order (same set)
                if (n == 2) return std::unexpected(Error::make(ErrorCode::IoError, "SERVFAIL"));
                if (n == 3) return std::vector<ResolvedAddr>{ip1, ip2}; // recovered same set
                return std::vector<ResolvedAddr>{ip1, ip3};             // IP set changed!
            });

        auto cfg = std::make_shared<config::Config>();
        config::UpstreamConfig u;
        u.name = "svc";
        u.servers.push_back(config::EndpointAddr{"svc.internal", 8080});
        u.dns_refresh_interval = std::chrono::milliseconds(15);
        cfg->upstreams.push_back(u);

        ASSERT_OK(refresher.start(cfg));
        for (int i = 0; i < 100 && changes.load(std::memory_order_acquire) == 0; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        EXPECT_EQ(changes.load(std::memory_order_acquire), 1);
        EXPECT_GE(call_num.load(std::memory_order_acquire), 5);

        // Update config to disable refresh (0ms) and verify prompt stop.
        auto disabled_cfg = std::make_shared<config::Config>();
        u.dns_refresh_interval = std::chrono::milliseconds(0);
        disabled_cfg->upstreams.push_back(u);
        refresher.update_config(disabled_cfg);

        const auto t0 = std::chrono::steady_clock::now();
        refresher.stop();
        const auto stop_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                 std::chrono::steady_clock::now() - t0)
                                 .count();
        EXPECT_LT(stop_ms, 200);
    }
}

namespace {

class MockTlsTransport final : public Transport {
public:
    explicit MockTlsTransport(UniqueFd fd, std::string alpn = "http/1.1") noexcept
        : inner_(std::move(fd)), alpn_(std::move(alpn)) {}

    [[nodiscard]] int fd() const noexcept override { return inner_.fd(); }
    void set_fd(UniqueFd fd) noexcept override { inner_.set_fd(std::move(fd)); }
    [[nodiscard]] UniqueFd release_fd() noexcept override { return inner_.release_fd(); }

    [[nodiscard]] IoResult handshake() noexcept override {
        ++handshake_calls;
        if (handshake_step == 0) {
            ++handshake_step;
            return IoResult::want_read();
        }
        if (handshake_step == 1) {
            ++handshake_step;
            return IoResult::want_write();
        }
        hs_done = true;
        return IoResult::ok(0);
    }

    [[nodiscard]] bool handshake_done() const noexcept override { return hs_done; }
    [[nodiscard]] std::string_view alpn_protocol() const noexcept override { return alpn_; }
    [[nodiscard]] bool has_pending_read_bytes() const noexcept override {
        return pending_read_bytes;
    }
    [[nodiscard]] bool is_idle_clean() const noexcept override {
        if (!force_clean) return false;
        return Transport::is_idle_clean();
    }
    [[nodiscard]] bool is_tls() const noexcept override { return true; }

    [[nodiscard]] IoResult read(std::span<std::byte> dst) noexcept override {
        if (next_read_want_write) {
            next_read_want_write = false;
            return IoResult::want_write();
        }
        return inner_.read(dst);
    }

    [[nodiscard]] IoResult writev(std::span<const struct iovec> iovs) noexcept override {
        if (next_write_want_read) {
            next_write_want_read = false;
            return IoResult::want_read();
        }
        return inner_.writev(iovs);
    }

    void shutdown_write() noexcept override { inner_.shutdown_write(); }
    void close() noexcept override { inner_.close(); }

    int handshake_step{0};
    int handshake_calls{0};
    bool hs_done{false};
    bool pending_read_bytes{false};
    bool force_clean{true};
    bool next_read_want_write{false};
    bool next_write_want_read{false};

private:
    PlainTcpTransport inner_;
    std::string alpn_;
};

} // namespace

TEST(NetTransport, MockTlsHandshakeCrossInterestAndPoolReuse) {
    FakeClock clk;
    Reactor r(clk);
    ASSERT_OK(r.init());
    UpstreamPool pool(r);

    // 1. Mock Transport handshake progression: WantRead -> WantWrite -> Ok + ALPN
    auto [c1, s1] = make_socketpair_nb();
    ASSERT_TRUE(c1.valid());
    auto t1 = std::make_unique<MockTlsTransport>(std::move(c1), "h2");
    EXPECT_TRUE(t1->is_tls());
    EXPECT_FALSE(t1->handshake_done());
    EXPECT_FALSE(t1->is_idle_clean()); // Handshake incomplete -> not idle clean!

    EXPECT_EQ(t1->handshake().status, IoStatus::WantRead);
    EXPECT_FALSE(t1->handshake_done());
    EXPECT_EQ(t1->handshake().status, IoStatus::WantWrite);
    EXPECT_FALSE(t1->handshake_done());
    EXPECT_EQ(t1->handshake().status, IoStatus::Ok);
    EXPECT_TRUE(t1->handshake_done());
    EXPECT_EQ(t1->alpn_protocol(), "h2");
    EXPECT_TRUE(t1->is_idle_clean());

    // Cross-interest read WantWrite & writev WantRead
    t1->next_read_want_write = true;
    std::byte buf[8]{};
    EXPECT_EQ(t1->read(buf).status, IoStatus::WantWrite);

    t1->next_write_want_read = true;
    const char msg[] = "hi";
    struct iovec iv{.iov_base = const_cast<char*>(msg), .iov_len = 2};
    EXPECT_EQ(t1->writev(std::span<const struct iovec>{&iv, 1}).status, IoStatus::WantRead);

    // 2. UpstreamPool stores & returns the exact std::unique_ptr<Transport> (preserving TLS state!)
    const Transport* raw_ptr = t1.get();
    pool.release_transport_with_token("tls.example.com:443", std::move(t1), FdToken{}, 4,
                                      std::chrono::seconds(30));
    EXPECT_EQ(pool.total_idle(), 1u);

    auto pooled = pool.acquire_with_token("tls.example.com:443");
    ASSERT_TRUE(pooled.valid());
    EXPECT_EQ(pooled.transport.get(), raw_ptr);
    EXPECT_TRUE(pooled.transport->is_tls());
    EXPECT_EQ(pooled.transport->alpn_protocol(), "h2");
    EXPECT_EQ(pool.total_idle(), 0u);

    // 3. Re-pool with pending_read_bytes=true -> default Transport::is_idle_clean() rejects!
    auto* mock_ptr = static_cast<MockTlsTransport*>(pooled.transport.get());
    mock_ptr->pending_read_bytes = true;
    pool.release_transport_with_token("tls.example.com:443", std::move(pooled.transport),
                                      pooled.tok, 4, std::chrono::seconds(30));
    EXPECT_EQ(pool.total_idle(), 1u);
    auto rejected = pool.acquire_with_token("tls.example.com:443");
    EXPECT_FALSE(rejected.valid());
    EXPECT_EQ(pool.total_idle(), 0u);

    // 4. Custom is_idle_clean() == false rejects even on a quiet socket
    auto [c2, s2] = make_socketpair_nb();
    ASSERT_TRUE(c2.valid());
    auto t2 = std::make_unique<MockTlsTransport>(std::move(c2));
    t2->hs_done = true;
    t2->force_clean = false;
    pool.release_transport_with_token("tls.example.com:443", std::move(t2), FdToken{}, 4,
                                      std::chrono::seconds(30));
    EXPECT_EQ(pool.total_idle(), 1u);
    auto rejected2 = pool.acquire_with_token("tls.example.com:443");
    EXPECT_FALSE(rejected2.valid());
    EXPECT_EQ(pool.total_idle(), 0u);

    // 5. Backward-compatible UniqueFd acquire() extracts fd cleanly from pooled Transport
    auto [c3, s3] = make_socketpair_nb();
    const int expected_fd = c3.get();
    pool.release("plain.example.com:80", std::move(c3), 4, std::chrono::seconds(30));
    UniqueFd raw = pool.acquire("plain.example.com:80");
    EXPECT_EQ(raw.get(), expected_fd);
    EXPECT_EQ(pool.total_idle(), 0u);
    (void)s1;
    (void)s2;
    (void)s3;
}

TEST(UpstreamRouter, TlsIngressNormalizesRoutesUnderHttpsScheme) {
    // #62 MED-07: When server.tls.enabled=true, RouteTable::build() must normalize configured
    // route hosts under "https" (stripping :443, keeping :80) to match ClientConn.
    config::Config cfg;
    cfg.server.default_scheme = "http";
    cfg.server.tls.enabled = true;

    config::UpstreamConfig u1;
    u1.name = "tls_app";
    config::UpstreamConfig u2;
    u2.name = "port80_app";
    cfg.upstreams.push_back(u1);
    cfg.upstreams.push_back(u2);

    cfg.routes.push_back(config::RouteConfig{
        .host = "example.com:443",
        .prefix = "/",
        .upstream = "tls_app",
        .strip_prefix = false,
        .cache_enabled = true,
    });
    cfg.routes.push_back(config::RouteConfig{
        .host = "legacy.example.com:80",
        .prefix = "/",
        .upstream = "port80_app",
        .strip_prefix = false,
        .cache_enabled = true,
    });

    const auto rt = RouteTable::build(cfg);
    // HTTPS request to example.com:443 arrives normalized as "example.com" -> matches!
    auto m1 = rt.match("example.com", "/index.html");
    ASSERT_TRUE(m1.has_value());
    EXPECT_EQ(m1->cluster_idx, 0u);

    // HTTPS request to legacy.example.com (port 443 stripped) must NOT match :80 route!
    auto m2 = rt.match("legacy.example.com", "/index.html");
    EXPECT_FALSE(m2.has_value());
    // Explicit :80 authority still matches :80 route.
    auto m3 = rt.match("legacy.example.com:80", "/index.html");
    ASSERT_TRUE(m3.has_value());
    EXPECT_EQ(m3->cluster_idx, 1u);
}

TEST(UpstreamPool, RetainsWarmTlsSocketOnSessionTicketEpollIn) {
    // #62 MED-06: When an idle TLS 1.3 socket wakes with EPOLLIN for a post-handshake control
    // record (NewSessionTicket) and is_idle_clean() drains it cleanly, keep the entry warm.
    class TicketDrainingTlsTransport final : public Transport {
    public:
        explicit TicketDrainingTlsTransport(UniqueFd fd) noexcept : inner_(std::move(fd)) {}
        [[nodiscard]] int fd() const noexcept override { return inner_.fd(); }
        void set_fd(UniqueFd fd) noexcept override { inner_.set_fd(std::move(fd)); }
        [[nodiscard]] UniqueFd release_fd() noexcept override { return inner_.release_fd(); }
        [[nodiscard]] IoResult read(std::span<std::byte> dst) noexcept override {
            return inner_.read(dst);
        }
        [[nodiscard]] IoResult writev(std::span<const struct iovec> iovs) noexcept override {
            return inner_.writev(iovs);
        }
        void shutdown_write() noexcept override { inner_.shutdown_write(); }
        void close() noexcept override { inner_.close(); }
        [[nodiscard]] bool is_tls() const noexcept override { return true; }
        [[nodiscard]] bool is_idle_clean() const noexcept override {
            ++clean_checks;
            if (drain_ticket_on_peek) {
                char buf[64];
                while (::recv(inner_.fd(), buf, sizeof(buf), MSG_DONTWAIT) > 0) {
                }
                return true;
            }
            return inner_.is_idle_clean();
        }
        mutable int clean_checks{0};
        bool drain_ticket_on_peek{true};

    private:
        PlainTcpTransport inner_;
    };

    Reactor r(SystemClock::instance());
    ASSERT_OK(r.init());
    UpstreamPool pool(r);

    auto [c1, s1] = make_socketpair_nb();
    ASSERT_TRUE(c1.valid());
    auto t1 = std::make_unique<TicketDrainingTlsTransport>(std::move(c1));
    TicketDrainingTlsTransport* raw_t1 = t1.get();
    pool.release_transport_with_token(
        "tls13.origin:443", std::move(t1), FdToken{}, 4, std::chrono::seconds(30));
    EXPECT_EQ(pool.total_idle(), 1u);

    // Send a simulated post-handshake ticket byte -> EPOLLIN fires -> is_idle_clean() drains it
    // -> socket stays warm in the pool! Then close peer -> EPOLLRDHUP/EPOLLHUP must evict!
    const char ticket = 'T';
    ASSERT_EQ(::send(s1.get(), &ticket, 1, MSG_NOSIGNAL), 1);
    size_t idle_after_ticket = 99;
    int checks_after_ticket = 0;
    (void)r.schedule_after(std::chrono::milliseconds(15), [&]() {
        checks_after_ticket = raw_t1->clean_checks;
        idle_after_ticket = pool.total_idle();
        s1.reset();
        (void)r.schedule_after(std::chrono::milliseconds(15), [&]() { r.stop(); });
    });
    r.run();
    EXPECT_GE(checks_after_ticket, 1);
    EXPECT_EQ(idle_after_ticket, 1u);
    EXPECT_EQ(pool.total_idle(), 0u);
}

TEST(DnsRefresher, SeededBaselinesRetryOnPublishFailSighupRaceAndBoundedDetach) {
    auto make_addr = [](const std::string& ip, uint16_t port) -> ResolvedAddr {
        auto r = resolve_endpoint(config::EndpointAddr{ip, port});
        return r ? *r : ResolvedAddr{};
    };
    const ResolvedAddr ip1 = make_addr("10.0.0.1", 8080);
    const ResolvedAddr ip2 = make_addr("10.0.0.2", 8080);

    // 1. Seeded baseline + first check failure + publish failure retry:
    //    - Call 0 fails (transient DNS error) -> seeded baseline ip1 is preserved!
    //    - Call 1 returns ip2 -> on_publish returns false -> last_ips NOT committed!
    //    - Call 2 returns ip2 -> on_publish returns true -> commits ip2 & snapshot_resolved() updated!
    {
        std::atomic<int> resolve_calls{0};
        std::atomic<int> publish_attempts{0};
        std::atomic<bool> saw_ip2_in_map{false};

        DnsRefresher refresher(
            [&](const DnsRefresher::ResolvedMap& resolved) -> bool {
                const int attempt = publish_attempts.fetch_add(1, std::memory_order_acq_rel);
                if (const auto it = resolved.find("svc.seeded:8080");
                    it != resolved.end() && !it->second.empty() &&
                    format_resolved_ip(it->second[0]) == "10.0.0.2") {
                    saw_ip2_in_map.store(true, std::memory_order_release);
                }
                return attempt >= 1; // Fail first publish attempt, succeed on retry
            },
            [&](const config::EndpointAddr&) -> Result<std::vector<ResolvedAddr>> {
                const int n = resolve_calls.fetch_add(1, std::memory_order_acq_rel);
                if (n == 0) {
                    return std::unexpected(Error::make(ErrorCode::IoError, "EAI_AGAIN"));
                }
                return std::vector<ResolvedAddr>{ip2};
            });

        auto cfg = std::make_shared<config::Config>();
        config::UpstreamConfig u;
        u.name = "svc";
        u.servers.push_back(config::EndpointAddr{"svc.seeded", 8080});
        u.dns_refresh_interval = std::chrono::milliseconds(15);
        cfg->upstreams.push_back(u);

        DnsRefresher::ResolvedMap seed;
        seed.emplace("svc.seeded:8080", std::vector<ResolvedAddr>{ip1});
        ASSERT_OK(refresher.start(cfg, seed));

        for (int i = 0; i < 100 && publish_attempts.load(std::memory_order_acquire) < 2; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        EXPECT_GE(publish_attempts.load(std::memory_order_acquire), 2);
        EXPECT_TRUE(saw_ip2_in_map.load(std::memory_order_acquire));

        const auto snap = refresher.snapshot_resolved();
        const auto it = snap.find("svc.seeded:8080");
        ASSERT_TRUE(it != snap.end());
        ASSERT_EQ(it->second.size(), 1u);
        EXPECT_EQ(format_resolved_ip(it->second[0]), "10.0.0.2");

        EXPECT_TRUE(refresher.stop());
        EXPECT_FALSE(refresher.detached_on_stop());
    }

    // 2. Concurrent SIGHUP (update_config) during IP resolution must NEVER drop the IP change.
    {
        std::mutex gate_mu;
        std::condition_variable gate_cv;
        bool in_resolve_second = false;
        bool release_resolve = false;
        std::atomic<int> resolve_calls{0};
        std::atomic<int> published{0};

        DnsRefresher refresher(
            [&](const DnsRefresher::ResolvedMap& resolved) -> bool {
                if (const auto it = resolved.find("svc.race:8080");
                    it != resolved.end() && !it->second.empty() &&
                    format_resolved_ip(it->second[0]) == "10.0.0.2") {
                    published.fetch_add(1, std::memory_order_release);
                }
                return true;
            },
            [&](const config::EndpointAddr&) -> Result<std::vector<ResolvedAddr>> {
                const int n = resolve_calls.fetch_add(1, std::memory_order_acq_rel);
                if (n == 0) {
                    return std::vector<ResolvedAddr>{ip1};
                }
                if (n == 1) {
                    std::unique_lock lk(gate_mu);
                    in_resolve_second = true;
                    gate_cv.notify_all();
                    gate_cv.wait(lk, [&]() { return release_resolve; });
                }
                return std::vector<ResolvedAddr>{ip2};
            });

        auto cfg = std::make_shared<config::Config>();
        config::UpstreamConfig u;
        u.name = "svc";
        u.servers.push_back(config::EndpointAddr{"svc.race", 8080});
        u.dns_refresh_interval = std::chrono::milliseconds(15);
        cfg->upstreams.push_back(u);

        ASSERT_OK(refresher.start(cfg));
        {
            std::unique_lock lk(gate_mu);
            ASSERT_TRUE(gate_cv.wait_for(
                lk, std::chrono::seconds(2), [&]() { return in_resolve_second; }));
        }
        // Simulate concurrent SIGHUP bumping config_gen_ while IP change ip1->ip2 is in flight.
        refresher.update_config(cfg);
        {
            std::scoped_lock lk(gate_mu);
            release_resolve = true;
        }
        gate_cv.notify_all();

        for (int i = 0; i < 100 && published.load(std::memory_order_acquire) == 0; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        EXPECT_EQ(published.load(std::memory_order_acquire), 1);
        EXPECT_TRUE(refresher.stop());
    }

    // 3. Stuck resolver detaches cleanly within wait_timeout on stop() without hanging or UAF.
    {
        struct HangGate {
            std::mutex mu;
            std::condition_variable cv;
            bool entered{false};
            bool release{false};
        };
        auto gate = std::make_shared<HangGate>();

        {
            DnsRefresher refresher(
                [](const DnsRefresher::ResolvedMap&) -> bool { return true; },
                [gate](const config::EndpointAddr&) -> Result<std::vector<ResolvedAddr>> {
                    std::unique_lock lk(gate->mu);
                    gate->entered = true;
                    gate->cv.notify_all();
                    gate->cv.wait(lk, [&]() { return gate->release; });
                    return std::unexpected(Error::make(ErrorCode::IoError, "cancelled"));
                });

            auto cfg = std::make_shared<config::Config>();
            config::UpstreamConfig u;
            u.name = "stuck";
            u.servers.push_back(config::EndpointAddr{"stuck.invalid", 8080});
            u.dns_refresh_interval = std::chrono::milliseconds(15);
            cfg->upstreams.push_back(u);

            ASSERT_OK(refresher.start(cfg));
            {
                std::unique_lock lk(gate->mu);
                ASSERT_TRUE(gate->cv.wait_for(
                    lk, std::chrono::seconds(2), [&]() { return gate->entered; }));
            }

            refresher.request_stop();
            const auto t0 = std::chrono::steady_clock::now();
            const bool joined = refresher.stop(std::chrono::milliseconds(40));
            const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                        std::chrono::steady_clock::now() - t0)
                                        .count();
            EXPECT_FALSE(joined);
            EXPECT_TRUE(refresher.detached_on_stop());
            EXPECT_LT(elapsed_ms, 500);
        }
        // DnsRefresher object is now DESTROYED; releasing the detached thread must not UAF!
        {
            std::scoped_lock lk(gate->mu);
            gate->release = true;
        }
        gate->cv.notify_all();
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
}

#ifdef HTTPCCACHE_ENABLE_TLS
TEST(TlsContext, ClientContentFingerprintDetectsInPlaceRotationAndHardening) {
    namespace fs = std::filesystem;
    const fs::path tmp_dir = fs::temp_directory_path() /
                             ("httpccache_tls_fp_test_" + std::to_string(::getpid()));
    fs::create_directories(tmp_dir);
    struct Cleanup {
        fs::path dir;
        ~Cleanup() noexcept {
            std::error_code ec;
            fs::remove_all(dir, ec);
        }
    } cleanup{tmp_dir};

    auto write_self_signed = [](const fs::path& cert_path,
                                const fs::path& key_path,
                                const char* cn,
                                long serial) -> bool {
        EVP_PKEY* pkey = EVP_EC_gen("P-256");
        if (!pkey) return false;
        X509* x = X509_new();
        if (!x) {
            EVP_PKEY_free(pkey);
            return false;
        }
        (void)X509_set_version(x, 2);
        (void)ASN1_INTEGER_set(X509_get_serialNumber(x), serial);
        (void)X509_gmtime_adj(X509_getm_notBefore(x), 0);
        (void)X509_gmtime_adj(X509_getm_notAfter(x), 86400L);
        (void)X509_set_pubkey(x, pkey);
        X509_NAME* name = X509_NAME_new();
        if (!name) {
            X509_free(x);
            EVP_PKEY_free(pkey);
            return false;
        }
        (void)X509_NAME_add_entry_by_txt(
            name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>(cn), -1, -1, 0);
        (void)X509_set_subject_name(x, name);
        (void)X509_set_issuer_name(x, name);
        X509_NAME_free(name);
        const bool signed_ok = (X509_sign(x, pkey, EVP_sha256()) > 0);
        bool ok = false;
        if (signed_ok) {
            std::FILE* cf = std::fopen(cert_path.c_str(), "wb");
            std::FILE* kf = std::fopen(key_path.c_str(), "wb");
            if (cf && kf) {
                ok = (PEM_write_X509(cf, x) == 1) &&
                     (PEM_write_PrivateKey(kf, pkey, nullptr, nullptr, 0, nullptr, nullptr) == 1);
            }
            if (cf) (void)std::fclose(cf);
            if (kf) (void)std::fclose(kf);
            if (ok) {
                ok = (::chmod(key_path.c_str(), 0600) == 0);
            }
        }
        X509_free(x);
        EVP_PKEY_free(pkey);
        return ok;
    };

    const fs::path ca_path = tmp_dir / "ca.pem";
    const fs::path key_path = tmp_dir / "ca.key";
    ASSERT_TRUE(write_self_signed(ca_path, key_path, "ca-v1.local", 1));

    // 1. TlsClientContext: SSL_OP_NO_RENEGOTIATION, SNI/verify differences, and in-place CA rotation.
    config::UpstreamConfig u1;
    u1.name = "tls_a";
    u1.tls = true;
    u1.tls_verify = true;
    u1.tls_sni = "a.internal";
    u1.tls_ca_file = ca_path.string();
    auto ctx1 = TlsClientContext::create(u1);
    ASSERT_OK(ctx1);
    EXPECT_NE(SSL_CTX_get_options((*ctx1)->native_handle()) & SSL_OP_NO_RENEGOTIATION, 0u);

    auto ctx1_dup = TlsClientContext::create(u1);
    ASSERT_OK(ctx1_dup);
    EXPECT_EQ((*ctx1)->content_fingerprint(), (*ctx1_dup)->content_fingerprint());

    config::UpstreamConfig u2 = u1;
    u2.tls_sni = "b.internal";
    auto ctx2 = TlsClientContext::create(u2);
    ASSERT_OK(ctx2);
    EXPECT_NE((*ctx1)->content_fingerprint(), (*ctx2)->content_fingerprint());

    // Overwrite ca.pem IN PLACE at the exact same path -> fingerprint MUST change!
    ASSERT_TRUE(write_self_signed(ca_path, key_path, "ca-v2.local", 2));
    auto ctx1_rotated = TlsClientContext::create(u1);
    ASSERT_OK(ctx1_rotated);
    EXPECT_NE((*ctx1)->content_fingerprint(), (*ctx1_rotated)->content_fingerprint());

    // 2. TlsServerContext: TLS 1.2 mTLS context creation succeeds with session ID context & ciphers.
    config::ServerTlsConfig scfg;
    scfg.enabled = true;
    scfg.cert_file = ca_path.string();
    scfg.key_file = key_path.string();
    scfg.client_ca_file = ca_path.string();
    scfg.require_client_cert = true;
    scfg.min_version = "1.2";
    auto sctx = TlsServerContext::create(scfg, {"h2", "http/1.1"});
    ASSERT_OK(sctx);
    EXPECT_NE(SSL_CTX_get_options((*sctx)->native_handle()) & SSL_OP_NO_RENEGOTIATION, 0u);
}
#endif

TEST(UpstreamBalancer, CrossWorkerSharedPassiveBreakerAndSingleHalfOpenProbe) {
    ClusterInfo cl;
    cl.name = "shared_cb";
    cl.cfg.name = "shared_cb";
    cl.cfg.balancer = config::BalancerPolicy::RoundRobin;
    cl.cfg.passive_fail_threshold = 4;
    cl.cfg.passive_eject_duration = std::chrono::milliseconds(1000);

    auto h0 = std::make_shared<SharedBackendHealth>();
    auto h1 = std::make_shared<SharedBackendHealth>();
    cl.backends.push_back(BackendInfo{
        .backend_id = 0,
        .endpoint = {"127.0.0.1", 9101},
        .resolved = {},
        .endpoint_key = "127.0.0.1:9101",
        .health = h0,
    });
    cl.backends.push_back(BackendInfo{
        .backend_id = 1,
        .endpoint = {"127.0.0.1", 9102},
        .resolved = {},
        .endpoint_key = "127.0.0.1:9102",
        .health = h1,
    });

    WorkerBalancer w1;
    WorkerBalancer w2;
    w1.sync_backends({cl}, {}, 1);
    w2.sync_backends({cl}, {}, 1);

    // 1. Split failures across 2 workers (2 + 2 == threshold 4): BOTH workers immediately eject b0!
    constexpr MonotonicNs t0 = 10'000'000'000LL;
    for (int i = 0; i < 2; ++i) {
        w1.on_request_start(0, "127.0.0.1:9101", 1);
        w1.on_request_done(0, "127.0.0.1:9101", /*failure=*/true, 100.0, cl.cfg, t0, 1);
        w2.on_request_start(0, "127.0.0.1:9101", 1);
        w2.on_request_done(0, "127.0.0.1:9101", /*failure=*/true, 100.0, cl.cfg, t0, 1);
    }
    EXPECT_EQ(h0->passive_consec_failures.load(std::memory_order_acquire), 4u);
    EXPECT_GT(h0->passive_ejected_until_ns.load(std::memory_order_acquire), t0);

    // During ejection window, BOTH workers route exclusively to b1.
    for (int i = 0; i < 4; ++i) {
        EXPECT_EQ(w1.pick(cl, t0 + 500'000'000LL, std::nullopt, 1), 1u);
        EXPECT_EQ(w2.pick(cl, t0 + 500'000'000LL, std::nullopt, 1), 1u);
    }

    // 2. After ejection expires, ONLY ONE worker across the entire process claims half-open probe!
    const MonotonicNs t_probe = t0 + 2'000'000'000LL;
    bool claimed1 = false;
    const size_t p1 = w1.pick(cl, t_probe, 1, 1, &claimed1);
    EXPECT_EQ(p1, 0u);
    EXPECT_TRUE(claimed1);
    EXPECT_TRUE(h0->passive_half_open_inflight.load(std::memory_order_acquire));

    // Worker 2 MUST NOT probe b0 simultaneously — routes to b1 instead!
    bool claimed2 = false;
    const size_t p2 = w2.pick(cl, t_probe, std::nullopt, 1, &claimed2);
    EXPECT_EQ(p2, 1u);
    EXPECT_FALSE(claimed2);

    // 3. When w1's half-open probe succeeds, BOTH workers immediately see b0 healthy again!
    w1.on_request_start(0, "127.0.0.1:9101", 1);
    w1.on_request_done(0, "127.0.0.1:9101", /*failure=*/false, 50.0, cl.cfg, t_probe + 1000, 1);
    EXPECT_EQ(h0->passive_consec_failures.load(std::memory_order_acquire), 0u);
    EXPECT_EQ(h0->passive_ejected_until_ns.load(std::memory_order_acquire), 0LL);
    EXPECT_FALSE(h0->passive_half_open_inflight.load(std::memory_order_acquire));

    bool saw_b0_on_w2 = false;
    for (int i = 0; i < 4; ++i) {
        if (w2.pick(cl, t_probe + 2000, std::nullopt, 1) == 0u) {
            saw_b0_on_w2 = true;
            break;
        }
    }
    EXPECT_TRUE(saw_b0_on_w2);

    // 4. Multi-threaded race on half-open claim: across 4 workers, EXACTLY 1 claims half-open!
    for (int i = 0; i < 4; ++i) {
        w1.on_request_done(0, "127.0.0.1:9101", true, 100.0, cl.cfg, t_probe + 5000, 1);
    }
    const MonotonicNs t_race = t_probe + 5'000'000'000LL;
    std::atomic<int> ready{0};
    std::atomic<bool> go{false};
    std::atomic<int> claimed_count{0};
    std::vector<std::jthread> threads;
    for (int tid = 0; tid < 4; ++tid) {
        threads.emplace_back([&]() {
            WorkerBalancer local_bal;
            local_bal.sync_backends({cl}, {}, 1);
            ready.fetch_add(1, std::memory_order_release);
            while (!go.load(std::memory_order_acquire)) {
                std::this_thread::yield();
            }
            bool claimed = false;
            (void)local_bal.pick(cl, t_race, 1, 1, &claimed);
            if (claimed) {
                claimed_count.fetch_add(1, std::memory_order_relaxed);
            }
        });
    }
    while (ready.load(std::memory_order_acquire) < 4) {
        std::this_thread::yield();
    }
    go.store(true, std::memory_order_release);
    threads.clear();
    EXPECT_EQ(claimed_count.load(), 1);
}

TEST(UpstreamBalancer, ClusterRetryBudgetMathFloorWindowAndConcurrency) {
    // 1. budget_pct == 0 strictly disables retries.
    {
        ClusterRetryBudget budget(2);
        constexpr MonotonicNs t = 5'000'000'000LL;
        for (int i = 0; i < 100; ++i) {
            budget.record_request(t);
        }
        EXPECT_FALSE(budget.try_consume_retry(0, t));
    }

    // 2. Low-QPS floor (min_retries_per_sec = 2) allows 2 retries/sec even at 0 requests.
    {
        ClusterRetryBudget budget(2);
        constexpr MonotonicNs t = 10'000'000'000LL;
        EXPECT_TRUE(budget.try_consume_retry(20, t));
        EXPECT_TRUE(budget.try_consume_retry(20, t));
        EXPECT_FALSE(budget.try_consume_retry(20, t));
        // Advancing 1 second opens a fresh 1-second floor bucket.
        EXPECT_TRUE(budget.try_consume_retry(20, t + 1'000'000'000LL));
        EXPECT_TRUE(budget.try_consume_retry(20, t + 1'000'000'000LL));
        EXPECT_FALSE(budget.try_consume_retry(20, t + 1'000'000'000LL));
    }

    // 3. Percentage budget: 100 requests @ 20% = 20 retries, 21st rejected; crosses 1s boundary
    //    smoothly; expires cleanly after 10s window.
    {
        ClusterInfo cl;
        cl.cfg.retry_budget_percent = 20;
        constexpr MonotonicNs t = 20'000'000'000LL;
        for (int i = 0; i < 100; ++i) {
            WorkerBalancer::record_request(cl, t);
        }
        int granted = 0;
        for (int i = 0; i < 30; ++i) {
            if (WorkerBalancer::try_consume_retry(cl, t)) {
                ++granted;
            }
        }
        EXPECT_EQ(granted, 20);

        // 1s later: old 20 retries still count against 20% of 100 requests, only floor=2 allowed.
        int granted_next = 0;
        for (int i = 0; i < 10; ++i) {
            if (WorkerBalancer::try_consume_retry(cl, t + 1'000'000'000LL)) {
                ++granted_next;
            }
        }
        EXPECT_EQ(granted_next, 2);

        // 11s later: old 10s window expired; 50 new requests @ 20% -> 10 retries!
        const MonotonicNs t_fresh = t + 12'000'000'000LL;
        for (int i = 0; i < 50; ++i) {
            WorkerBalancer::record_request(cl, t_fresh);
        }
        int fresh_granted = 0;
        for (int i = 0; i < 20; ++i) {
            if (WorkerBalancer::try_consume_retry(cl, t_fresh)) {
                ++fresh_granted;
            }
        }
        EXPECT_EQ(fresh_granted, 10);
    }

    // 4. Multi-threaded lock-free contention never over-grants retries.
    {
        ClusterRetryBudget budget(2);
        constexpr MonotonicNs t = 50'000'000'000LL;
        for (int i = 0; i < 200; ++i) {
            budget.record_request(t);
        }
        // 200 requests * 25% = 50 exact retries allowed.
        std::atomic<int> total_granted{0};
        std::vector<std::jthread> threads;
        for (int tid = 0; tid < 4; ++tid) {
            threads.emplace_back([&]() {
                for (int i = 0; i < 50; ++i) {
                    if (budget.try_consume_retry(25, t)) {
                        total_granted.fetch_add(1, std::memory_order_relaxed);
                    }
                }
            });
        }
        threads.clear();
        EXPECT_EQ(total_granted.load(), 50);
    }
}

TEST(DnsRefresher, ParallelResolutionPreventsHeadOfLineBlocking) {
    auto make_addr = [](const std::string& ip, uint16_t port) -> ResolvedAddr {
        auto r = resolve_endpoint(config::EndpointAddr{ip, port});
        return r ? *r : ResolvedAddr{};
    };

    struct BlockGate {
        std::mutex mu;
        std::condition_variable cv;
        bool blocked_entered{false};
        bool release{false};
    };
    auto gate = std::make_shared<BlockGate>();

    const ResolvedAddr fast_old = make_addr("10.1.0.1", 8080);
    const ResolvedAddr fast1_new = make_addr("10.1.1.2", 8080);
    const ResolvedAddr fast2_new = make_addr("10.1.2.2", 8080);
    const ResolvedAddr fast3_new = make_addr("10.1.3.2", 8080);

    std::atomic<bool> f1_published{false};
    std::atomic<bool> f2_published{false};
    std::atomic<bool> f3_published{false};

    DnsRefresher refresher(
        [&](const DnsRefresher::ResolvedMap& m) -> bool {
            if (auto it = m.find("fast1.local:8080");
                it != m.end() && !it->second.empty() &&
                format_resolved_ip(it->second[0]) == "10.1.1.2") {
                f1_published.store(true, std::memory_order_release);
            }
            if (auto it = m.find("fast2.local:8080");
                it != m.end() && !it->second.empty() &&
                format_resolved_ip(it->second[0]) == "10.1.2.2") {
                f2_published.store(true, std::memory_order_release);
            }
            if (auto it = m.find("fast3.local:8080");
                it != m.end() && !it->second.empty() &&
                format_resolved_ip(it->second[0]) == "10.1.3.2") {
                f3_published.store(true, std::memory_order_release);
            }
            return true;
        },
        [gate, fast1_new, fast2_new, fast3_new](
            const config::EndpointAddr& ep) -> Result<std::vector<ResolvedAddr>> {
            if (ep.host == "blackholed.invalid") {
                std::unique_lock lk(gate->mu);
                gate->blocked_entered = true;
                gate->cv.notify_all();
                gate->cv.wait(lk, [&]() { return gate->release; });
                return std::unexpected(Error::make(ErrorCode::IoError, "timed out"));
            }
            if (ep.host == "fast1.local") return std::vector<ResolvedAddr>{fast1_new};
            if (ep.host == "fast2.local") return std::vector<ResolvedAddr>{fast2_new};
            if (ep.host == "fast3.local") return std::vector<ResolvedAddr>{fast3_new};
            return std::unexpected(Error::make(ErrorCode::IoError, "unknown"));
        });

    auto cfg = std::make_shared<config::Config>();
    for (const char* host : {"blackholed.invalid", "fast1.local", "fast2.local", "fast3.local"}) {
        config::UpstreamConfig u;
        u.name = host;
        u.servers.push_back(config::EndpointAddr{host, 8080});
        u.dns_refresh_interval = std::chrono::milliseconds(15);
        cfg->upstreams.push_back(std::move(u));
    }

    DnsRefresher::ResolvedMap seed;
    seed.emplace("blackholed.invalid:8080", std::vector<ResolvedAddr>{fast_old});
    seed.emplace("fast1.local:8080", std::vector<ResolvedAddr>{fast_old});
    seed.emplace("fast2.local:8080", std::vector<ResolvedAddr>{fast_old});
    seed.emplace("fast3.local:8080", std::vector<ResolvedAddr>{fast_old});

    ASSERT_OK(refresher.start(cfg, seed));

    // Wait for blackholed.invalid to block in its worker thread.
    {
        std::unique_lock lk(gate->mu);
        ASSERT_TRUE(gate->cv.wait_for(
            lk, std::chrono::seconds(2), [&]() { return gate->blocked_entered; }));
    }

    // While blackholed.invalid is STILL blocked, ALL 3 fast clusters MUST resolve and publish!
    for (int i = 0; i < 150; ++i) {
        if (f1_published.load(std::memory_order_acquire) &&
            f2_published.load(std::memory_order_acquire) &&
            f3_published.load(std::memory_order_acquire)) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    EXPECT_TRUE(f1_published.load(std::memory_order_acquire));
    EXPECT_TRUE(f2_published.load(std::memory_order_acquire));
    EXPECT_TRUE(f3_published.load(std::memory_order_acquire));

    // Unblock blackholed.invalid and verify clean join on stop().
    {
        std::scoped_lock lk(gate->mu);
        gate->release = true;
    }
    gate->cv.notify_all();
    EXPECT_TRUE(refresher.stop(std::chrono::milliseconds(1000)));
    EXPECT_FALSE(refresher.detached_on_stop());
}

TEST(UpstreamBalancer, V301HappyEyeballsMultiExcludePreferFamilyAndHalfOpenRelease) {
    auto make_addr = [](const std::string& ip, uint16_t port) -> ResolvedAddr {
        auto r = resolve_endpoint(config::EndpointAddr{ip, port});
        return r ? *r : ResolvedAddr{};
    };

    ClusterInfo cl;
    cl.name = "he_dual";
    cl.cfg.name = "he_dual";
    cl.cfg.balancer = config::BalancerPolicy::RoundRobin;
    cl.cfg.passive_fail_threshold = 2;
    cl.cfg.passive_eject_duration = std::chrono::milliseconds(1000);

    auto h0 = std::make_shared<SharedBackendHealth>();
    auto h1 = std::make_shared<SharedBackendHealth>();
    auto h2 = std::make_shared<SharedBackendHealth>();
    cl.backends.push_back(BackendInfo{
        .backend_id = 0,
        .endpoint = {"::1", 9201},
        .resolved = make_addr("::1", 9201),
        .endpoint_key = "[::1]:9201",
        .health = h0,
    });
    cl.backends.push_back(BackendInfo{
        .backend_id = 1,
        .endpoint = {"127.0.0.1", 9202},
        .resolved = make_addr("127.0.0.1", 9202),
        .endpoint_key = "127.0.0.1:9202",
        .health = h1,
    });
    cl.backends.push_back(BackendInfo{
        .backend_id = 2,
        .endpoint = {"::1", 9203},
        .resolved = make_addr("::1", 9203),
        .endpoint_key = "[::1]:9203",
        .health = h2,
    });

    WorkerBalancer bal;
    bal.sync_backends({cl}, {}, 1);

    constexpr MonotonicNs t0 = 10'000'000'000LL;
    // 1. Multi-exclude + prefer_family avoids A_v6 -> B_v4 -> A_v6 ping-pong and reaches C_v6!
    {
        const std::array<size_t, 1> ex1{0u};
        EXPECT_EQ(bal.pick(cl, t0, ex1, 1, nullptr, AF_INET), 1u);

        const std::array<size_t, 2> ex2{0u, 1u};
        EXPECT_EQ(bal.pick(cl, t0, ex2, 1, nullptr, AF_INET6), 2u);

        // Even when all 3 backends are excluded, panic fallback returns a valid index.
        const std::array<size_t, 3> ex3{0u, 1u, 2u};
        EXPECT_LT(bal.pick(cl, t0, ex3, 1, nullptr, AF_INET), cl.backends.size());
    }

    // 2. prefer_family enforces snap_generation >= reset_snap_gen before claiming half-open.
    bal.sync_backends({cl}, {"127.0.0.1:9202"}, 2);
    bal.on_request_start(1, "127.0.0.1:9202", 2);
    bal.on_request_done(1, "127.0.0.1:9202", true, 100.0, cl.cfg, t0, 2);
    bal.on_request_start(1, "127.0.0.1:9202", 2);
    bal.on_request_done(1, "127.0.0.1:9202", true, 100.0, cl.cfg, t0, 2);
    EXPECT_GT(h1->passive_ejected_until_ns.load(std::memory_order_acquire), t0);

    const MonotonicNs t_probe = t0 + 5'000'000'000LL;
    {
        const std::array<size_t, 1> ex{0u};
        bool claimed_stale = false;
        (void)bal.pick(cl, t_probe, ex, /*snap_generation=*/1, &claimed_stale, AF_INET);
        EXPECT_FALSE(claimed_stale);
        EXPECT_FALSE(h1->passive_half_open_inflight.load(std::memory_order_acquire));

        bool claimed_live = false;
        const size_t picked = bal.pick(cl, t_probe, ex, /*snap_generation=*/2, &claimed_live, AF_INET);
        EXPECT_EQ(picked, 1u);
        EXPECT_TRUE(claimed_live);
        EXPECT_TRUE(h1->passive_half_open_inflight.load(std::memory_order_acquire));
    }

    // 3. on_request_cancelled() & on_request_done() release passive_half_open_inflight across
    //    req_snap_gen < reset_snap_gen ONLY when was_half_open_probe == true (never wedges!).
    bal.on_request_cancelled(1, "127.0.0.1:9202", /*req_snap_gen=*/1, /*was_half_open_probe=*/false);
    EXPECT_TRUE(h1->passive_half_open_inflight.load(std::memory_order_acquire));

    bal.on_request_cancelled(1, "127.0.0.1:9202", /*req_snap_gen=*/1, /*was_half_open_probe=*/true);
    EXPECT_FALSE(h1->passive_half_open_inflight.load(std::memory_order_acquire));

    // Re-claim under gen 2, then test stale-gen on_request_done(was_half_open_probe=true).
    {
        const std::array<size_t, 1> ex{0u};
        bool claimed = false;
        EXPECT_EQ(bal.pick(cl, t_probe, ex, 2, &claimed, AF_INET), 1u);
        EXPECT_TRUE(claimed);
        const uint32_t fails_before = h1->passive_consec_failures.load(std::memory_order_acquire);
        bal.on_request_done(1, "127.0.0.1:9202", /*failure=*/true, 50.0, cl.cfg, t_probe,
                            /*req_snap_gen=*/1, /*was_half_open_probe=*/true);
        EXPECT_FALSE(h1->passive_half_open_inflight.load(std::memory_order_acquire));
        // Stale-gen completion must NOT mutate gen-2 failure count!
        EXPECT_EQ(h1->passive_consec_failures.load(std::memory_order_acquire), fails_before);
    }
}

TEST(UpstreamBalancer, V301ClusterRetryBudgetRejectsBackwardsEpochSkew) {
    ClusterRetryBudget budget(2);
    constexpr MonotonicNs t_now = 20'000'000'000LL;
    constexpr MonotonicNs t_stale = 10'000'000'000LL; // Same ep % 10 slot, 10s older!

    for (int i = 0; i < 100; ++i) {
        budget.record_request(t_now);
    }
    // Consume 5 retries out of 20 allowed (20% of 100).
    for (int i = 0; i < 5; ++i) {
        EXPECT_TRUE(budget.try_consume_retry(20, t_now));
    }

    // Stalled worker with 10s older timestamp must NOT wipe bucket or roll epoch backwards.
    budget.record_request(t_stale);
    EXPECT_FALSE(budget.try_consume_retry(20, t_stale));

    // Remaining 15 retries at t_now must still be exact (16th rejected).
    int remaining = 0;
    for (int i = 0; i < 25; ++i) {
        if (budget.try_consume_retry(20, t_now)) {
            ++remaining;
        }
    }
    EXPECT_EQ(remaining, 15);
}

TEST(DnsRefresher, V301ResolverExceptionSafetyAndSighupRemoveReaddSingleInflight) {
    auto make_addr = [](const std::string& ip, uint16_t port) -> ResolvedAddr {
        auto r = resolve_endpoint(config::EndpointAddr{ip, port});
        return r ? *r : ResolvedAddr{};
    };

    // 1. Throwing resolver does NOT call std::terminate() and recovers on subsequent tick.
    {
        const ResolvedAddr ip1 = make_addr("10.5.0.1", 8080);
        const ResolvedAddr ip2 = make_addr("10.5.0.2", 8080);
        std::atomic<int> calls{0};
        std::atomic<bool> published_ip2{false};

        DnsRefresher refresher(
            [&](const DnsRefresher::ResolvedMap& m) -> bool {
                if (auto it = m.find("throw.local:8080");
                    it != m.end() && !it->second.empty() &&
                    format_resolved_ip(it->second[0]) == "10.5.0.2") {
                    published_ip2.store(true, std::memory_order_release);
                }
                return true;
            },
            [&](const config::EndpointAddr&) -> Result<std::vector<ResolvedAddr>> {
                const int n = calls.fetch_add(1, std::memory_order_acq_rel);
                if (n == 0) {
                    throw std::runtime_error("simulated resolver failure");
                }
                return std::vector<ResolvedAddr>{ip2};
            });

        auto cfg = std::make_shared<config::Config>();
        config::UpstreamConfig u;
        u.name = "throw_up";
        u.servers.push_back(config::EndpointAddr{"throw.local", 8080});
        u.dns_refresh_interval = std::chrono::milliseconds(15);
        cfg->upstreams.push_back(std::move(u));

        DnsRefresher::ResolvedMap seed;
        seed.emplace("throw.local:8080", std::vector<ResolvedAddr>{ip1});
        ASSERT_OK(refresher.start(cfg, seed));

        for (int i = 0; i < 150 && !published_ip2.load(std::memory_order_acquire); ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        EXPECT_TRUE(published_ip2.load(std::memory_order_acquire));
        EXPECT_GE(calls.load(std::memory_order_acquire), 2);
        EXPECT_TRUE(refresher.stop(std::chrono::milliseconds(1000)));
    }

    // 2. SIGHUP remove + re-add while a resolve is in-flight must NOT spawn a duplicate resolve.
    {
        const ResolvedAddr ip1 = make_addr("10.6.0.1", 8080);
        const ResolvedAddr ip2 = make_addr("10.6.0.2", 8080);

        struct Gate {
            std::mutex mu;
            std::condition_variable cv;
            bool entered{false};
            bool release{false};
            int cur_inflight{0};
            int max_inflight{0};
            int total_calls{0};
        };
        auto gate = std::make_shared<Gate>();
        std::atomic<bool> published_ip2{false};

        DnsRefresher refresher(
            [&](const DnsRefresher::ResolvedMap& m) -> bool {
                if (auto it = m.find("readd.local:8080");
                    it != m.end() && !it->second.empty() &&
                    format_resolved_ip(it->second[0]) == "10.6.0.2") {
                    published_ip2.store(true, std::memory_order_release);
                }
                return true;
            },
            [gate, ip2](const config::EndpointAddr&) -> Result<std::vector<ResolvedAddr>> {
                int call_num = 0;
                {
                    std::unique_lock lk(gate->mu);
                    ++gate->cur_inflight;
                    gate->max_inflight = std::max(gate->max_inflight, gate->cur_inflight);
                    call_num = ++gate->total_calls;
                    if (call_num == 1) {
                        gate->entered = true;
                        gate->cv.notify_all();
                        gate->cv.wait(lk, [&]() { return gate->release; });
                    }
                    --gate->cur_inflight;
                }
                return std::vector<ResolvedAddr>{ip2};
            });

        auto make_cfg = [](bool include) {
            auto c = std::make_shared<config::Config>();
            if (include) {
                config::UpstreamConfig u;
                u.name = "readd_up";
                u.servers.push_back(config::EndpointAddr{"readd.local", 8080});
                u.dns_refresh_interval = std::chrono::milliseconds(10);
                c->upstreams.push_back(std::move(u));
            }
            return c;
        };

        DnsRefresher::ResolvedMap seed;
        seed.emplace("readd.local:8080", std::vector<ResolvedAddr>{ip1});
        ASSERT_OK(refresher.start(make_cfg(true), seed));

        {
            std::unique_lock lk(gate->mu);
            ASSERT_TRUE(gate->cv.wait_for(
                lk, std::chrono::seconds(2), [&]() { return gate->entered; }));
        }

        // SIGHUP remove, then SIGHUP re-add while Worker 1 is STILL blocked!
        refresher.update_config(make_cfg(false));
        std::this_thread::sleep_for(std::chrono::milliseconds(25));
        refresher.update_config(make_cfg(true), seed);
        std::this_thread::sleep_for(std::chrono::milliseconds(60));

        {
            std::scoped_lock lk(gate->mu);
            EXPECT_EQ(gate->max_inflight, 1);
            EXPECT_EQ(gate->total_calls, 1);
            gate->release = true;
        }
        gate->cv.notify_all();

        for (int i = 0; i < 150 && !published_ip2.load(std::memory_order_acquire); ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        EXPECT_TRUE(published_ip2.load(std::memory_order_acquire));
        {
            std::scoped_lock lk(gate->mu);
            EXPECT_EQ(gate->max_inflight, 1);
        }
        EXPECT_TRUE(refresher.stop(std::chrono::milliseconds(1000)));
    }
}

TEST(UpstreamBalancer, V302StalePreResetProbeDoesNotClearNewSharedHealthHalfOpen) {
    auto make_addr = [](const std::string& ip, uint16_t port) -> ResolvedAddr {
        auto r = resolve_endpoint(config::EndpointAddr{ip, port});
        return r ? *r : ResolvedAddr{};
    };

    ClusterInfo cl;
    cl.name = "dns_reset_cl";
    cl.cfg.name = "dns_reset_cl";
    cl.cfg.passive_fail_threshold = 2;
    cl.cfg.passive_eject_duration = std::chrono::milliseconds(2000);

    auto h1 = std::make_shared<SharedBackendHealth>();
    cl.backends.push_back(BackendInfo{
        .backend_id = 0,
        .endpoint = {"127.0.0.1", 9301},
        .resolved = make_addr("127.0.0.1", 9301),
        .endpoint_key = "127.0.0.1:9301",
        .health = h1,
    });

    WorkerBalancer bal;
    bal.sync_backends({cl}, {}, /*snap_generation=*/1);

    constexpr MonotonicNs t0 = 10'000'000'000LL;
    // Trip h1 in gen 1 and claim a half-open probe on h1.
    bal.on_request_start(0, "127.0.0.1:9301", 1);
    bal.on_request_done(0, "127.0.0.1:9301", true, 100.0, cl.cfg, t0, 1);
    bal.on_request_start(0, "127.0.0.1:9301", 1);
    bal.on_request_done(0, "127.0.0.1:9301", true, 100.0, cl.cfg, t0, 1);
    const MonotonicNs t1 = t0 + 3'000'000'000LL;
    bool claimed_h1 = false;
    EXPECT_EQ(bal.pick(cl, t1, std::nullopt, 1, &claimed_h1), 0u);
    ASSERT_TRUE(claimed_h1);
    ASSERT_TRUE(h1->passive_half_open_inflight.load(std::memory_order_acquire));

    // Simulate DNS IP/TLS change: allocate fresh SharedBackendHealth h2 at snap_gen = 2.
    auto h2 = std::make_shared<SharedBackendHealth>();
    cl.backends[0].health = h2;
    bal.sync_backends({cl}, {"127.0.0.1:9301"}, /*snap_generation=*/2);

    // Trip h2 in gen 2 and claim a gen-2 half-open probe on h2.
    bal.on_request_start(0, "127.0.0.1:9301", 2);
    bal.on_request_done(0, "127.0.0.1:9301", true, 100.0, cl.cfg, t1, 2);
    bal.on_request_start(0, "127.0.0.1:9301", 2);
    bal.on_request_done(0, "127.0.0.1:9301", true, 100.0, cl.cfg, t1, 2);
    const MonotonicNs t2 = t1 + 3'000'000'000LL;
    bool claimed_h2 = false;
    EXPECT_EQ(bal.pick(cl, t2, std::nullopt, 2, &claimed_h2), 0u);
    ASSERT_TRUE(claimed_h2);
    ASSERT_TRUE(h2->passive_half_open_inflight.load(std::memory_order_acquire));

    // Stale pre-reset gen-1 probe finishing/cancelling with expected_health = h1.get() must NOT
    // prematurely clear h2->passive_half_open_inflight!
    bal.on_request_cancelled(0, "127.0.0.1:9301", /*req_snap_gen=*/1,
                             /*was_half_open_probe=*/true, h1.get());
    EXPECT_TRUE(h2->passive_half_open_inflight.load(std::memory_order_acquire));

    bal.on_request_done(0, "127.0.0.1:9301", /*failure=*/true, 50.0, cl.cfg, t2,
                        /*req_snap_gen=*/1, /*was_half_open_probe=*/true, h1.get());
    EXPECT_TRUE(h2->passive_half_open_inflight.load(std::memory_order_acquire));

    // Conversely, if the SAME SharedBackendHealth instance (h2.get()) is passed on a pre-reset
    // completion, it MUST still release passive_half_open_inflight so reused health never wedges.
    bal.on_request_cancelled(0, "127.0.0.1:9301", /*req_snap_gen=*/1,
                             /*was_half_open_probe=*/true, h2.get());
    EXPECT_FALSE(h2->passive_half_open_inflight.load(std::memory_order_acquire));
}
