#include "test_framework.hpp"

#include "config/config.hpp"
#include "net/reactor.hpp"
#include "net/socket.hpp"
#include "net/timer_heap.hpp"
#include "upstream/health.hpp"
#include "upstream/pool.hpp"
#include "upstream/router.hpp"
#include "util/buffer.hpp"
#include "util/clock.hpp"
#include "util/unique_fd.hpp"

#include <atomic>
#include <chrono>
#include <cmath>
#include <cstring>
#include <limits>
#include <memory>
#include <string>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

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
    ASSERT_TRUE(got.fd.valid());
    EXPECT_EQ(pool.total_idle(), 0u);
    const uint64_t old_epoch = got.purge_epoch;

    // 2. Purge bumps epoch -> releasing socket checked out before purge is rejected!
    pool.purge_endpoint("10.0.0.1:80");
    pool.release_with_token("10.0.0.1:80", std::move(got.fd), got.tok, 4,
                            std::chrono::milliseconds(5000), old_epoch);
    EXPECT_EQ(pool.total_idle(), 0u);

    // 3. MSG_PEEK rejects sockets with unsolicited bytes or EOF
    auto [c2, s2] = make_socketpair_nb();
    pool.release("10.0.0.1:80", std::move(c2), 4, std::chrono::milliseconds(5000));
    const char junk = 'X';
    EXPECT_EQ(::send(s2.get(), &junk, 1, MSG_NOSIGNAL), 1);
    auto stale = pool.acquire_with_token("10.0.0.1:80");
    EXPECT_FALSE(stale.fd.valid());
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
