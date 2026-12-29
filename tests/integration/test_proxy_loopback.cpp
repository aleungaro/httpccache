#include "test_framework.hpp"

#include "config/config.hpp"
#include "http/date.hpp"
#include "http/parser.hpp"
#include "net/socket.hpp"
#include "proxy/server.hpp"
#include "util/logger.hpp"

#include <arpa/inet.h>
#include <atomic>
#include <barrier>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <format>
#include <functional>
#include <mutex>
#include <netinet/in.h>
#include <poll.h>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <unordered_map>
#include <vector>

using namespace httpccache;
using namespace httpccache::http;
using namespace httpccache::proxy;

namespace {

struct SimpleResponse {
    uint16_t status{0};
    std::string raw_head;
    std::string body;

    [[nodiscard]] std::string header(std::string_view name) const {
        HttpParser p(HttpParser::Mode::Response);
        (void)p.consume_head(std::as_bytes(std::span<const char>{raw_head.data(), raw_head.size()}));
        if (auto v = p.head().find_header(p.head_buf(), name)) {
            return std::string(*v);
        }
        return {};
    }
};

// Blocking HTTP/1.1 loopback test client (supports keep-alive over one socket).
class TestClient {
public:
    bool connect_to(uint16_t port) {
        fd_.reset(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
        if (!fd_.valid()) return false;
        struct timeval tv{.tv_sec = 5, .tv_usec = 0};
        (void)::setsockopt(fd_.get(), SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        (void)::setsockopt(fd_.get(), SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

        sockaddr_in sin{};
        sin.sin_family = AF_INET;
        sin.sin_port = htons(port);
        sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        return ::connect(fd_.get(), reinterpret_cast<const sockaddr*>(&sin), sizeof(sin)) == 0;
    }

    SimpleResponse request(std::string_view raw_req, bool is_head = false) {
        SimpleResponse out;
        if (!fd_.valid()) return out;

        size_t sent = 0;
        while (sent < raw_req.size()) {
            const ssize_t n = ::send(fd_.get(), raw_req.data() + sent, raw_req.size() - sent,
                                     MSG_NOSIGNAL);
            if (n <= 0) return out;
            sent += static_cast<size_t>(n);
        }

        HttpParser p(HttpParser::Mode::Response, {}, is_head);
        bool head_done = false;
        char buf[4096];

        while (true) {
            if (!head_done && !rx_buf_.empty()) {
                const auto r = p.consume_head(
                    std::as_bytes(std::span<const char>{rx_buf_.data(), rx_buf_.size()}));
                rx_buf_.erase(0, r.consumed);
                if (r.status == HttpParser::StepStatus::Error) return out;
                if (r.status == HttpParser::StepStatus::HeadComplete) {
                    head_done = true;
                    out.status = p.head().status_code;
                    out.raw_head = std::string(p.head_buf());
                    if (p.state() == HttpParser::State::Complete) {
                        return out;
                    }
                }
            }
            if (head_done && !rx_buf_.empty()) {
                const auto r = p.consume_body(
                    std::as_bytes(std::span<const char>{rx_buf_.data(), rx_buf_.size()}),
                    [&](std::span<const std::byte> c) {
                        out.body.append(reinterpret_cast<const char*>(c.data()), c.size());
                        return true;
                    });
                rx_buf_.erase(0, r.consumed);
                if (r.status == HttpParser::StepStatus::BodyComplete) return out;
                if (r.status == HttpParser::StepStatus::Error) return out;
            }

            const ssize_t n = ::recv(fd_.get(), buf, sizeof(buf), 0);
            if (n == 0) {
                if (head_done && p.head().framing == BodyFraming::CloseDelimited) {
                    return out;
                }
                return out;
            }
            if (n < 0) return out;
            rx_buf_.append(buf, static_cast<size_t>(n));
        }
    }

    bool expect_closed() {
        char b = 0;
        const ssize_t n = ::recv(fd_.get(), &b, 1, 0);
        return n <= 0;
    }

private:
    UniqueFd fd_;
    std::string rx_buf_;
};

// Lightweight multi-connection mock HTTP/1.1 origin server for loopback tests.
class MockOrigin {
public:
    using Handler = std::function<std::string(const ParsedHead&, std::string_view)>;

    explicit MockOrigin(Handler handler) : handler_(std::move(handler)) {}
    ~MockOrigin() { stop(); }

    uint16_t start() {
        auto fd = net::create_listen_socket(
            config::EndpointAddr{.host = "127.0.0.1", .port = 0}, /*reuseport=*/false, 128);
        if (!fd) return 0;
        listen_fd_ = std::move(*fd);
        port_ = net::get_bound_port(listen_fd_.get());
        stop_flag_.store(false, std::memory_order_release);
        accept_thread_ = std::jthread([this]() { accept_loop(); });
        return port_;
    }

    void stop() {
        if (stop_flag_.exchange(true, std::memory_order_acq_rel)) return;
        if (accept_thread_.joinable()) accept_thread_.join();
        listen_fd_.reset();
        std::vector<std::jthread> to_join;
        {
            std::scoped_lock lk(mu_);
            to_join.swap(conn_threads_);
        }
        for (auto& t : to_join) {
            if (t.joinable()) t.join();
        }
    }

    uint64_t hits_for(const std::string& path) const {
        std::scoped_lock lk(counts_mu_);
        const auto it = hits_.find(path);
        return it == hits_.end() ? 0ULL : it->second;
    }

private:
    void accept_loop() {
        while (!stop_flag_.load(std::memory_order_acquire)) {
            struct pollfd pfd{.fd = listen_fd_.get(), .events = POLLIN, .revents = 0};
            if (pfd.fd < 0) break;
            const int rc = ::poll(&pfd, 1, 20);
            if (rc <= 0) continue;

            std::string peer;
            auto cfd = net::accept_nonblocking(listen_fd_.get(), peer);
            if (!cfd || !cfd->valid()) continue;

            // Switch accepted test socket to blocking with short timeout for clean thread handler
            int flags = ::fcntl(cfd->get(), F_GETFL, 0);
            (void)::fcntl(cfd->get(), F_SETFL, flags & ~O_NONBLOCK);
            struct timeval tv{.tv_sec = 2, .tv_usec = 0};
            (void)::setsockopt(cfd->get(), SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            (void)::setsockopt(cfd->get(), SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

            std::scoped_lock lk(mu_);
            conn_threads_.emplace_back([this, fd = std::move(*cfd)]() mutable {
                handle_conn(std::move(fd));
            });
        }
    }

    void handle_conn(UniqueFd fd) {
        std::string buf;
        char tmp[4096];
        while (!stop_flag_.load(std::memory_order_acquire)) {
            HttpParser p(HttpParser::Mode::Request);
            bool head_done = false;
            while (!head_done) {
                if (!buf.empty()) {
                    const auto r = p.consume_head(
                        std::as_bytes(std::span<const char>{buf.data(), buf.size()}));
                    buf.erase(0, r.consumed);
                    if (r.status == HttpParser::StepStatus::Error) return;
                    if (r.status == HttpParser::StepStatus::HeadComplete) {
                        head_done = true;
                        break;
                    }
                }
                const ssize_t n = ::recv(fd.get(), tmp, sizeof(tmp), 0);
                if (n <= 0) return;
                buf.append(tmp, static_cast<size_t>(n));
            }

            // Drain any request body
            while (p.state() != HttpParser::State::Complete) {
                if (!buf.empty()) {
                    const auto r = p.consume_body(
                        std::as_bytes(std::span<const char>{buf.data(), buf.size()}),
                        [](std::span<const std::byte>) { return true; });
                    buf.erase(0, r.consumed);
                    if (r.status == HttpParser::StepStatus::BodyComplete) break;
                    if (r.status == HttpParser::StepStatus::Error) return;
                }
                const ssize_t n = ::recv(fd.get(), tmp, sizeof(tmp), 0);
                if (n <= 0) return;
                buf.append(tmp, static_cast<size_t>(n));
            }

            const std::string path(p.head().path.view(p.head_buf()));
            if (path != "/healthz") {
                std::scoped_lock lk(counts_mu_);
                ++hits_[path];
            }

            const std::string resp = handler_(p.head(), p.head_buf());
            size_t sent = 0;
            while (sent < resp.size()) {
                const ssize_t n = ::send(fd.get(), resp.data() + sent, resp.size() - sent,
                                         MSG_NOSIGNAL);
                if (n <= 0) return;
                sent += static_cast<size_t>(n);
            }
            if (!p.head().keep_alive) return;
        }
    }

    Handler handler_;
    UniqueFd listen_fd_;
    uint16_t port_{0};
    std::atomic<bool> stop_flag_{false};
    std::jthread accept_thread_;
    std::mutex mu_;
    std::vector<std::jthread> conn_threads_;
    mutable std::mutex counts_mu_;
    std::unordered_map<std::string, uint64_t> hits_;
};

std::shared_ptr<const config::Config> make_test_config(uint16_t origin_a_port,
                                                       uint16_t origin_b_port,
                                                       uint16_t dead_port = 0,
                                                       bool route_dyn_to_b = false) {
    std::string servers_a = std::format("\"127.0.0.1:{}\"", origin_a_port);
    if (dead_port > 0) {
        servers_a = std::format("\"127.0.0.1:{}\", \"127.0.0.1:{}\"", dead_port, origin_a_port);
    }

    const std::string toml = std::format(R"toml(
[server]
listen = "127.0.0.1:0"
workers = 4
reuseport = true
shutdown_grace = "3s"
log_level = "error"

[cache]
enabled = true
max_object_bytes = "512KiB"
cache_status_header = true

[cache.l0]
enabled = true
max_bytes_per_worker = "1MiB"
max_object_bytes = "64KiB"

[cache.l1]
max_bytes = "16MiB"
shards = 8

[[upstreams]]
name = "origin_a"
servers = [{}]
balancer = "round_robin"
connect_timeout = "1s"
header_timeout = "5s"
body_timeout = "5s"
health_check_path = "/healthz"
health_check_interval = "5s"

[[upstreams]]
name = "origin_b"
servers = ["127.0.0.1:{}"]
balancer = "round_robin"
connect_timeout = "1s"
header_timeout = "5s"
body_timeout = "5s"
health_check_path = "/healthz"
health_check_interval = "5s"

[[routes]]
host = "*"
prefix = "/static/"
upstream = "origin_b"

[[routes]]
host = "*"
prefix = "/dynamic"
upstream = "{}"

[[routes]]
host = "*"
prefix = "/"
upstream = "origin_a"
)toml",
                                         servers_a, origin_b_port,
                                         route_dyn_to_b ? "origin_b" : "origin_a");

    auto parsed = config::parse_config_string(toml);
    return std::make_shared<const config::Config>(std::move(*parsed));
}

} // namespace

TEST(ProxyLoopback, EndToEndCachingVaryRevalSingleflightInvalidationAndReload) {
    Logger::instance().set_level(LogLevel::Error);

    std::atomic<int> item_version{1};

    MockOrigin origin_a([&](const ParsedHead& req, std::string_view base) -> std::string {
        const std::string_view path = req.path.view(base);
        if (path == "/healthz") {
            return "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        }
        if (path == "/hello") {
            return "HTTP/1.1 200 OK\r\nCache-Control: public, max-age=120\r\n"
                   "ETag: \"hello-1\"\r\nContent-Length: 11\r\n\r\nhello world";
        }
        if (path == "/vary") {
            const auto ae = req.find_header(base, "Accept-Encoding").value_or("");
            if (ae.find("br") != std::string_view::npos &&
                ae.find("br;q=0") == std::string_view::npos) {
                return "HTTP/1.1 200 OK\r\nCache-Control: max-age=120\r\nVary: Accept-Encoding\r\n"
                       "ETag: \"v-br\"\r\nContent-Length: 7\r\n\r\nbr-body";
            }
            return "HTTP/1.1 200 OK\r\nCache-Control: max-age=120\r\nVary: Accept-Encoding\r\n"
                   "ETag: \"v-gzip\"\r\nContent-Length: 9\r\n\r\ngzip-body";
        }
        if (path == "/reval") {
            if (req.find_header(base, "If-None-Match") == "\"r1\"") {
                // Intentionally send Content-Length: 0 on 304 to verify 304 CL ignore!
                return "HTTP/1.1 304 Not Modified\r\nETag: \"r1\"\r\n"
                       "Cache-Control: max-age=120\r\nContent-Length: 0\r\n\r\n";
            }
            return "HTTP/1.1 200 OK\r\nCache-Control: no-cache\r\nETag: \"r1\"\r\n"
                   "Content-Length: 13\r\n\r\nreval-payload";
        }
        if (path == "/slow") {
            std::this_thread::sleep_for(std::chrono::milliseconds(80));
            return "HTTP/1.1 200 OK\r\nCache-Control: max-age=120\r\n"
                   "Content-Length: 7\r\n\r\nslow-ok";
        }
        if (path == "/items/1" || path == "/items/2") {
            if (req.method == Method::Post) {
                item_version.store(2, std::memory_order_release);
                return "HTTP/1.1 201 Created\r\nLocation: /items/2\r\nContent-Length: 7\r\n\r\nupdated";
            }
            const std::string body = std::format("v{}", item_version.load(std::memory_order_acquire));
            return std::format("HTTP/1.1 200 OK\r\nCache-Control: max-age=120\r\n"
                               "Content-Length: {}\r\n\r\n{}",
                               body.size(), body);
        }
        if (path == "/dynamic") {
            return "HTTP/1.1 200 OK\r\nCache-Control: no-store\r\nContent-Length: 6\r\n\r\nfrom-A";
        }
        return "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\n\r\nnot found";
    });

    MockOrigin origin_b([](const ParsedHead& req, std::string_view base) -> std::string {
        const std::string_view path = req.path.view(base);
        if (path == "/healthz") {
            return "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        }
        if (path == "/dynamic") {
            return "HTTP/1.1 200 OK\r\nCache-Control: no-store\r\nContent-Length: 6\r\n\r\nfrom-B";
        }
        return "HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nContent-Length: 8\r\n\r\nstatic-B";
    });

    const uint16_t port_a = origin_a.start();
    const uint16_t port_b = origin_b.start();
    ASSERT_GT(port_a, 0u);
    ASSERT_GT(port_b, 0u);

    auto cfg = make_test_config(port_a, port_b);
    Server server(cfg);
    ASSERT_OK(server.start());
    const uint16_t proxy_port = server.bound_port();
    ASSERT_GT(proxy_port, 0u);

    // 1. Keep-alive MISS -> L1 HIT -> L0 HIT + HEAD-from-GET
    {
        TestClient c;
        ASSERT_TRUE(c.connect_to(proxy_port));

        const auto r1 = c.request("GET /hello HTTP/1.1\r\nHost: app.local\r\n\r\n");
        ASSERT_EQ(r1.status, 200u);
        EXPECT_EQ(r1.body, "hello world");
        EXPECT_TRUE(r1.header("Cache-Status").find("fwd=miss") != std::string::npos);
        EXPECT_TRUE(r1.header("Cache-Status").find("stored") != std::string::npos);

        const auto r2 = c.request("GET /hello HTTP/1.1\r\nHost: app.local\r\n\r\n");
        ASSERT_EQ(r2.status, 200u);
        EXPECT_EQ(r2.body, "hello world");
        EXPECT_TRUE(r2.header("Cache-Status").find("hit") != std::string::npos);

        const auto r3 = c.request("GET /hello HTTP/1.1\r\nHost: app.local\r\n\r\n");
        ASSERT_EQ(r3.status, 200u);
        EXPECT_EQ(r3.body, "hello world");

        const auto rh = c.request("HEAD /hello HTTP/1.1\r\nHost: app.local\r\n\r\n", /*is_head=*/true);
        ASSERT_EQ(rh.status, 200u);
        EXPECT_EQ(rh.body.size(), 0u);
        EXPECT_EQ(rh.header("Content-Length"), "11");
        EXPECT_TRUE(rh.header("Cache-Status").find("hit") != std::string::npos);

        EXPECT_EQ(origin_a.hits_for("/hello"), 1ULL);
    }

    // 2. Vary: Accept-Encoding + q=0 safety + client 304 / 412 directly from cache
    {
        TestClient c;
        ASSERT_TRUE(c.connect_to(proxy_port));

        const auto v1 = c.request("GET /vary HTTP/1.1\r\nHost: app.local\r\nAccept-Encoding: br, gzip\r\n\r\n");
        ASSERT_EQ(v1.status, 200u);
        EXPECT_EQ(v1.body, "br-body");

        const auto v2 = c.request("GET /vary HTTP/1.1\r\nHost: app.local\r\nAccept-Encoding: gzip, br;q=0\r\n\r\n");
        ASSERT_EQ(v2.status, 200u);
        EXPECT_EQ(v2.body, "gzip-body");

        const auto v3 = c.request("GET /vary HTTP/1.1\r\nHost: app.local\r\nAccept-Encoding: gzip\r\n\r\n");
        ASSERT_EQ(v3.status, 200u);
        EXPECT_EQ(v3.body, "gzip-body");
        EXPECT_TRUE(v3.header("Cache-Status").find("hit") != std::string::npos);

        const auto v304 = c.request(
            "GET /vary HTTP/1.1\r\nHost: app.local\r\nAccept-Encoding: gzip\r\nIf-None-Match: \"v-gzip\"\r\n\r\n");
        ASSERT_EQ(v304.status, 304u);
        EXPECT_TRUE(v304.body.empty());

        const auto v412 = c.request(
            "GET /vary HTTP/1.1\r\nHost: app.local\r\nAccept-Encoding: gzip\r\nIf-Match: \"wrong\"\r\n\r\n");
        ASSERT_EQ(v412.status, 412u);

        EXPECT_EQ(origin_a.hits_for("/vary"), 2ULL);
    }

    // 3. Upstream 304 Not Modified revalidation (ignoring buggy Content-Length: 0 on 304)
    {
        TestClient c;
        ASSERT_TRUE(c.connect_to(proxy_port));

        const auto r1 = c.request("GET /reval HTTP/1.1\r\nHost: app.local\r\n\r\n");
        ASSERT_EQ(r1.status, 200u);
        EXPECT_EQ(r1.body, "reval-payload");

        const auto r2 = c.request("GET /reval HTTP/1.1\r\nHost: app.local\r\n\r\n");
        ASSERT_EQ(r2.status, 200u);
        EXPECT_EQ(r2.body, "reval-payload");
        EXPECT_TRUE(r2.header("Cache-Status").find("fwd-status=304") != std::string::npos);

        // Now cached with max-age=120 from the 304 -> 3rd request hits without contacting origin!
        const auto r3 = c.request("GET /reval HTTP/1.1\r\nHost: app.local\r\n\r\n");
        ASSERT_EQ(r3.status, 200u);
        EXPECT_EQ(r3.body, "reval-payload");
        EXPECT_TRUE(r3.header("Cache-Status").find("hit") != std::string::npos);
        EXPECT_EQ(origin_a.hits_for("/reval"), 2ULL);
    }

    // 4. Singleflight thundering-herd collapse: 16 concurrent clients -> 1 origin request!
    {
        constexpr int kConcurrency = 16;
        std::barrier sync_start(kConcurrency);
        std::atomic<int> ok_count{0};
        {
            std::vector<std::jthread> clients;
            clients.reserve(kConcurrency);
            for (int i = 0; i < kConcurrency; ++i) {
                clients.emplace_back([&]() {
                    TestClient c;
                    if (!c.connect_to(proxy_port)) return;
                    sync_start.arrive_and_wait();
                    const auto r = c.request("GET /slow HTTP/1.1\r\nHost: app.local\r\n\r\n");
                    if (r.status == 200 && r.body == "slow-ok") {
                        ok_count.fetch_add(1, std::memory_order_relaxed);
                    }
                });
            }
        }
        EXPECT_EQ(ok_count.load(), kConcurrency);
        EXPECT_EQ(origin_a.hits_for("/slow"), 1ULL);
    }

    // 5. Unsafe POST invalidation of target URI + same-origin Location across L0 & L1
    {
        TestClient c;
        ASSERT_TRUE(c.connect_to(proxy_port));

        for (int i = 0; i < 3; ++i) {
            EXPECT_EQ(c.request("GET /items/1 HTTP/1.1\r\nHost: app.local\r\n\r\n").body, "v1");
            EXPECT_EQ(c.request("GET /items/2 HTTP/1.1\r\nHost: app.local\r\n\r\n").body, "v1");
        }
        const auto post_r = c.request(
            "POST /items/1 HTTP/1.1\r\nHost: app.local\r\nContent-Length: 2\r\n\r\nhi");
        ASSERT_EQ(post_r.status, 201u);

        EXPECT_EQ(c.request("GET /items/1 HTTP/1.1\r\nHost: app.local\r\n\r\n").body, "v2");
        EXPECT_EQ(c.request("GET /items/2 HTTP/1.1\r\nHost: app.local\r\n\r\n").body, "v2");
    }

    // 6. Smuggling rejection (400 + close), Via loop (508), Multi-upstream routing & Live Reload
    {
        TestClient bad;
        ASSERT_TRUE(bad.connect_to(proxy_port));
        const auto r400 = bad.request(
            "POST / HTTP/1.1\r\nHost: app.local\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n");
        EXPECT_EQ(r400.status, 400u);
        EXPECT_TRUE(bad.expect_closed());

        TestClient loop;
        ASSERT_TRUE(loop.connect_to(proxy_port));
        const auto r508 = loop.request(
            "GET /hello HTTP/1.1\r\nHost: app.local\r\nVia: 1.1 httpccache\r\n\r\n");
        EXPECT_EQ(r508.status, 508u);

        TestClient c;
        ASSERT_TRUE(c.connect_to(proxy_port));
        EXPECT_EQ(c.request("GET /static/app.js HTTP/1.1\r\nHost: app.local\r\n\r\n").body, "static-B");
        EXPECT_EQ(c.request("GET /dynamic HTTP/1.1\r\nHost: app.local\r\n\r\n").body, "from-A");

        // Live hot-reload re-routing /dynamic from origin_a to origin_b on same keep-alive socket!
        auto cfg2 = make_test_config(port_a, port_b, /*dead_port=*/0, /*route_dyn_to_b=*/true);
        ASSERT_OK(server.reload_from_config(*cfg2));
        std::this_thread::sleep_for(std::chrono::milliseconds(30));

        EXPECT_EQ(c.request("GET /dynamic HTTP/1.1\r\nHost: app.local\r\n\r\n").body, "from-B");
    }

    const StatsSnapshot stats = server.stats_snapshot();
    EXPECT_GT(stats.requests_total, 20ULL);
    EXPECT_GT(stats.l0_hits + stats.l1_hits, 0ULL);
    EXPECT_GT(stats.coalesced_waiters, 0ULL);
    EXPECT_GT(stats.invalidations, 0ULL);

    server.shutdown_gracefully();
    origin_a.stop();
    origin_b.stop();
}

TEST(WorkerBalancer, IgnoresPreDnsResetCompletions) {
    // SEC4-MED-02: After SIGHUP resolves an endpoint to a new IP (reset_endpoints at gen 2),
    // completions from old-IP gen-1 requests must not decrement new IP's inflight or eject it!
    upstream::WorkerBalancer bal;
    config::UpstreamConfig ucfg;
    ucfg.name = "api";
    ucfg.balancer = config::BalancerPolicy::RoundRobin;
    ucfg.passive_fail_threshold = 2;
    ucfg.passive_eject_duration = std::chrono::milliseconds(10000);

    upstream::ClusterInfo cl;
    cl.cfg = ucfg;
    upstream::BackendInfo b0;
    b0.endpoint_key = "api:80";
    b0.backend_id = 0;
    b0.health = std::make_shared<upstream::SharedBackendHealth>();
    upstream::BackendInfo b1;
    b1.endpoint_key = "api2:80";
    b1.backend_id = 1;
    b1.health = std::make_shared<upstream::SharedBackendHealth>();
    cl.backends = {b0, b1};

    const std::vector<upstream::ClusterInfo> clusters{cl};
    bal.sync_backends(clusters, {}, /*snap_generation=*/1);

    // Start 2 requests on old IP (gen 1)
    bal.on_request_start(0, "api:80", 1);
    bal.on_request_start(0, "api:80", 1);

    // SIGHUP resolves api:80 to new IP -> reset_endpoints at gen 2
    bal.sync_backends(clusters, {"api:80"}, /*snap_generation=*/2);

    // Old-IP gen-1 requests fail -> must NOT eject healthy new IP!
    const MonotonicNs t0 = 1'000'000'000LL;
    bal.on_request_done(0, "api:80", /*failure=*/true, 500.0, ucfg, t0, /*req_snap_gen=*/1);
    bal.on_request_done(0, "api:80", /*failure=*/true, 500.0, ucfg, t0, /*req_snap_gen=*/1);

    // Also verify new-IP gen-2 request works normally & backend 0 is still selectable
    size_t picked_b0 = 0;
    for (int i = 0; i < 16; ++i) {
        if (bal.pick(cl, t0 + 1000, std::nullopt, 2) == 0) {
            ++picked_b0;
        }
    }
    EXPECT_GT(picked_b0, 0u);
}

TEST(ProxyLoopback, V170AdminPurgeSwrSieCdnControlRouteTtlAnd504Timeout) {
    Logger::instance().set_level(LogLevel::Error);

    std::atomic<int> swr_version{1};
    std::atomic<bool> sie_fail_origin{false};
    std::atomic<int> purge_uri_version{1};
    std::atomic<int> tag_version{1};

    MockOrigin origin([&](const ParsedHead& req, std::string_view base) -> std::string {
        const std::string_view path = req.path.view(base);
        if (path == "/healthz") {
            return "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        }
        if (path == "/swr") {
            const int v = swr_version.load(std::memory_order_acquire);
            const std::string body = std::format("swr-v{}", v);
            const int max_age = (v == 1) ? 1 : 60;
            return std::format(
                "HTTP/1.1 200 OK\r\nCache-Control: public, max-age={}, stale-while-revalidate=60\r\n"
                "ETag: \"swr-{}\"\r\nContent-Length: {}\r\n\r\n{}",
                max_age, v, body.size(), body);
        }
        if (path == "/sie") {
            if (sie_fail_origin.load(std::memory_order_acquire)) {
                return "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\n\r\ndown";
            }
            return "HTTP/1.1 200 OK\r\nCache-Control: public, max-age=1, stale-if-error=60\r\n"
                   "ETag: \"sie-1\"\r\nContent-Length: 6\r\n\r\nsie-v1";
        }
        if (path == "/purge-uri") {
            const int v = purge_uri_version.load(std::memory_order_acquire);
            const std::string body = std::format("uri-v{}", v);
            return std::format(
                "HTTP/1.1 200 OK\r\nCache-Control: public, max-age=120\r\n"
                "Content-Length: {}\r\n\r\n{}",
                body.size(), body);
        }
        if (path == "/tag/a" || path == "/tag/b") {
            const int v = tag_version.load(std::memory_order_acquire);
            const std::string body = std::format("tag-{}-v{}", path, v);
            return std::format(
                "HTTP/1.1 200 OK\r\nCache-Control: public, max-age=120\r\n"
                "Surrogate-Key: catalog-v1 item-{}\r\nContent-Length: {}\r\n\r\n{}",
                path == "/tag/a" ? "a" : "b", body.size(), body);
        }
        if (path == "/untagged") {
            return "HTTP/1.1 200 OK\r\nCache-Control: public, max-age=120\r\n"
                   "Content-Length: 8\r\n\r\nuntagged";
        }
        if (path == "/cdn-cc") {
            return "HTTP/1.1 200 OK\r\nCache-Control: no-store\r\n"
                   "CDN-Cache-Control: max-age=60\r\nContent-Length: 6\r\n\r\ncdn-ok";
        }
        if (path == "/surr-cc") {
            return "HTTP/1.1 200 OK\r\nCache-Control: private, max-age=0\r\n"
                   "Surrogate-Control: max-age=60\r\nContent-Length: 7\r\n\r\nsurr-ok";
        }
        if (path == "/default-ttl/item") {
            return "HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\ndef-ttl";
        }
        if (path == "/timeout") {
            std::this_thread::sleep_for(std::chrono::milliseconds(900));
            return "HTTP/1.1 200 OK\r\nCache-Control: no-store\r\nContent-Length: 4\r\n\r\nlate";
        }
        return "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\n\r\nnot found";
    });

    const uint16_t origin_port = origin.start();
    ASSERT_GT(origin_port, 0u);

    auto make_v170_cfg = [&](std::string_view token) {
        const std::string toml = std::format(R"toml(
[server]
listen = "127.0.0.1:0"
workers = 2
reuseport = true
shutdown_grace = "2s"
log_level = "error"

[admin]
enabled = true
listen = "127.0.0.1:0"
auth_token = "{}"

[cache]
enabled = true
max_object_bytes = "256KiB"
cache_status_header = true
stale_while_revalidate_enabled = true
stale_if_error_enabled = true

[cache.l0]
enabled = true
max_bytes_per_worker = "512KiB"
max_object_bytes = "64KiB"

[cache.l1]
max_bytes = "8MiB"
shards = 4

[[upstreams]]
name = "origin"
servers = ["127.0.0.1:{}"]
balancer = "round_robin"
connect_timeout = "1s"
header_timeout = "300ms"
body_timeout = "2s"
health_check_path = "/healthz"
health_check_interval = "5s"

[[routes]]
host = "*"
prefix = "/default-ttl/"
upstream = "origin"
default_ttl = "60s"

[[routes]]
host = "*"
prefix = "/"
upstream = "origin"
)toml",
                                             token, origin_port);
        auto parsed = config::parse_config_string(toml);
        return std::make_shared<const config::Config>(std::move(*parsed));
    };

    Server server(make_v170_cfg("secret-v1"));
    ASSERT_OK(server.start());
    const uint16_t proxy_port = server.bound_port();
    const uint16_t admin_port = server.admin_bound_port();
    ASSERT_GT(proxy_port, 0u);
    ASSERT_GT(admin_port, 0u);

    auto admin_req = [&](std::string_view raw) -> SimpleResponse {
        TestClient ac;
        if (!ac.connect_to(admin_port)) return {};
        return ac.request(raw);
    };

    // 1. Admin /healthz & /readyz
    {
        const auto hz = admin_req("GET /healthz HTTP/1.1\r\nHost: admin\r\n\r\n");
        ASSERT_EQ(hz.status, 200u);
        EXPECT_EQ(hz.body, "ok\n");

        const auto rz = admin_req("GET /readyz HTTP/1.1\r\nHost: admin\r\n\r\n");
        ASSERT_EQ(rz.status, 200u);
        EXPECT_EQ(rz.body, "ready\n");
    }

    // 2. Seed SWR & SIE entries early so we only pay one >1s wait
    const auto swr_sie_seed_time = std::chrono::steady_clock::now();
    {
        TestClient c;
        ASSERT_TRUE(c.connect_to(proxy_port));
        const auto r_swr1 = c.request("GET /swr HTTP/1.1\r\nHost: app.local\r\n\r\n");
        ASSERT_EQ(r_swr1.status, 200u);
        EXPECT_EQ(r_swr1.body, "swr-v1");

        const auto r_sie1 = c.request("GET /sie HTTP/1.1\r\nHost: app.local\r\n\r\n");
        ASSERT_EQ(r_sie1.status, 200u);
        EXPECT_EQ(r_sie1.body, "sie-v1");
    }

    // 3. CDN-Cache-Control, Surrogate-Control, Route default_ttl, and proxy-internal header stripping
    {
        TestClient c;
        ASSERT_TRUE(c.connect_to(proxy_port));

        const auto r_cdn1 = c.request("GET /cdn-cc HTTP/1.1\r\nHost: app.local\r\n\r\n");
        ASSERT_EQ(r_cdn1.status, 200u);
        EXPECT_EQ(r_cdn1.body, "cdn-ok");
        EXPECT_TRUE(r_cdn1.header("CDN-Cache-Control").empty());

        const auto r_cdn2 = c.request("GET /cdn-cc HTTP/1.1\r\nHost: app.local\r\n\r\n");
        ASSERT_EQ(r_cdn2.status, 200u);
        EXPECT_EQ(r_cdn2.body, "cdn-ok");
        EXPECT_TRUE(r_cdn2.header("Cache-Status").find("hit") != std::string::npos);
        EXPECT_TRUE(r_cdn2.header("CDN-Cache-Control").empty());
        EXPECT_EQ(origin.hits_for("/cdn-cc"), 1ULL);

        const auto r_surr1 = c.request("GET /surr-cc HTTP/1.1\r\nHost: app.local\r\n\r\n");
        ASSERT_EQ(r_surr1.status, 200u);
        EXPECT_EQ(r_surr1.body, "surr-ok");
        EXPECT_TRUE(r_surr1.header("Surrogate-Control").empty());

        const auto r_surr2 = c.request("GET /surr-cc HTTP/1.1\r\nHost: app.local\r\n\r\n");
        ASSERT_EQ(r_surr2.status, 200u);
        EXPECT_TRUE(r_surr2.header("Cache-Status").find("hit") != std::string::npos);
        EXPECT_EQ(origin.hits_for("/surr-cc"), 1ULL);

        const auto r_def1 = c.request("GET /default-ttl/item HTTP/1.1\r\nHost: app.local\r\n\r\n");
        ASSERT_EQ(r_def1.status, 200u);
        EXPECT_EQ(r_def1.body, "def-ttl");

        const auto r_def2 = c.request("GET /default-ttl/item HTTP/1.1\r\nHost: app.local\r\n\r\n");
        ASSERT_EQ(r_def2.status, 200u);
        EXPECT_TRUE(r_def2.header("Cache-Status").find("hit") != std::string::npos);
        EXPECT_EQ(origin.hits_for("/default-ttl/item"), 1ULL);
    }

    // 4. Authenticated /purge (URI + Surrogate-Key tag + live token rotation)
    {
        TestClient c;
        ASSERT_TRUE(c.connect_to(proxy_port));

        ASSERT_EQ(c.request("GET /purge-uri HTTP/1.1\r\nHost: App.Local:80\r\n\r\n").body, "uri-v1");
        const auto ta = c.request("GET /tag/a HTTP/1.1\r\nHost: app.local\r\n\r\n");
        ASSERT_EQ(ta.body, "tag-/tag/a-v1");
        EXPECT_TRUE(ta.header("Surrogate-Key").empty());
        ASSERT_EQ(c.request("GET /tag/b HTTP/1.1\r\nHost: app.local\r\n\r\n").body, "tag-/tag/b-v1");
        ASSERT_EQ(c.request("GET /untagged HTTP/1.1\r\nHost: app.local\r\n\r\n").body, "untagged");

        // Unauthenticated /purge -> 401
        const auto unauth = admin_req(
            "POST /purge HTTP/1.1\r\nHost: admin\r\nX-Purge-Host: app.local\r\n"
            "X-Purge-URI: /purge-uri\r\nContent-Length: 0\r\n\r\n");
        EXPECT_EQ(unauth.status, 401u);

        // Authenticated URI purge with unnormalized Host ("APP.LOCAL:80")
        purge_uri_version.store(2, std::memory_order_release);
        const auto pu = admin_req(
            "POST /purge HTTP/1.1\r\nHost: admin\r\nAuthorization: Bearer secret-v1\r\n"
            "X-Purge-Host: APP.LOCAL:80\r\nX-Purge-URI: /purge-uri\r\nContent-Length: 0\r\n\r\n");
        ASSERT_EQ(pu.status, 200u);
        EXPECT_EQ(pu.body, "{\"purged\":1}\n");
        EXPECT_EQ(c.request("GET /purge-uri HTTP/1.1\r\nHost: app.local\r\n\r\n").body, "uri-v2");

        // Rotate auth_token via hot reload -> old token rejected, new token accepted for tag purge
        ASSERT_OK(server.reload_from_config(*make_v170_cfg("secret-v2")));
        const auto old_tok = admin_req(
            "POST /purge HTTP/1.1\r\nHost: admin\r\nAuthorization: Bearer secret-v1\r\n"
            "Surrogate-Key: catalog-v1\r\nContent-Length: 0\r\n\r\n");
        EXPECT_EQ(old_tok.status, 401u);

        tag_version.store(2, std::memory_order_release);
        const auto pt = admin_req(
            "POST /purge HTTP/1.1\r\nHost: admin\r\nAuthorization: Bearer secret-v2\r\n"
            "Surrogate-Key: catalog-v1\r\nContent-Length: 0\r\n\r\n");
        ASSERT_EQ(pt.status, 200u);
        EXPECT_EQ(pt.body, "{\"purged\":2}\n");

        EXPECT_EQ(c.request("GET /tag/a HTTP/1.1\r\nHost: app.local\r\n\r\n").body, "tag-/tag/a-v2");
        EXPECT_EQ(c.request("GET /tag/b HTTP/1.1\r\nHost: app.local\r\n\r\n").body, "tag-/tag/b-v2");
        const auto unt = c.request("GET /untagged HTTP/1.1\r\nHost: app.local\r\n\r\n");
        EXPECT_EQ(unt.body, "untagged");
        EXPECT_TRUE(unt.header("Cache-Status").find("hit") != std::string::npos);
        EXPECT_EQ(origin.hits_for("/untagged"), 1ULL);
    }

    // 5. Upstream timeout -> 504 Gateway Timeout + upstream_timeouts counter
    {
        TestClient c;
        ASSERT_TRUE(c.connect_to(proxy_port));
        const auto r504 = c.request("GET /timeout HTTP/1.1\r\nHost: app.local\r\n\r\n");
        EXPECT_EQ(r504.status, 504u);
    }

    // Wait so /swr and /sie (seeded earlier with max-age=1) are strictly stale (> 1s old).
    const auto stale_ready = swr_sie_seed_time + std::chrono::milliseconds(1150);
    if (std::chrono::steady_clock::now() < stale_ready) {
        std::this_thread::sleep_until(stale_ready);
    }

    // 6. SWR background refresh + SIE 503 fallback
    {
        swr_version.store(2, std::memory_order_release);
        sie_fail_origin.store(true, std::memory_order_release);

        TestClient c;
        ASSERT_TRUE(c.connect_to(proxy_port));

        // SWR: serves stale swr-v1 immediately with detail="stale-while-revalidate" and refreshes in bg
        const auto r_swr2 = c.request("GET /swr HTTP/1.1\r\nHost: app.local\r\n\r\n");
        ASSERT_EQ(r_swr2.status, 200u);
        EXPECT_EQ(r_swr2.body, "swr-v1");
        EXPECT_TRUE(r_swr2.header("Cache-Status").find("detail=\"stale-while-revalidate\"") !=
                    std::string::npos);

        // Wait up to 1.5s for background SWR refresh to populate swr-v2
        std::string refreshed_body;
        for (int attempt = 0; attempt < 30; ++attempt) {
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
            const auto r_swr3 = c.request("GET /swr HTTP/1.1\r\nHost: app.local\r\n\r\n");
            if (r_swr3.status == 200u && r_swr3.body == "swr-v2") {
                refreshed_body = r_swr3.body;
                break;
            }
        }
        EXPECT_EQ(refreshed_body, "swr-v2");

        // SIE: origin returns 503 -> serves stale sie-v1 with detail="stale-if-error"
        const auto r_sie2 = c.request("GET /sie HTTP/1.1\r\nHost: app.local\r\n\r\n");
        ASSERT_EQ(r_sie2.status, 200u);
        EXPECT_EQ(r_sie2.body, "sie-v1");
        EXPECT_TRUE(r_sie2.header("Cache-Status").find("detail=\"stale-if-error\"") !=
                    std::string::npos);
    }

    // 7. Prometheus /metrics exposition verifies all new v1.7.0 counters, histogram & gauges
    {
        const auto m = admin_req("GET /metrics HTTP/1.1\r\nHost: admin\r\n\r\n");
        ASSERT_EQ(m.status, 200u);
        EXPECT_TRUE(m.body.find("httpccache_requests_total ") != std::string::npos);
        EXPECT_TRUE(m.body.find("httpccache_request_duration_seconds_bucket{le=\"+Inf\"} ") !=
                    std::string::npos);
        EXPECT_TRUE(m.body.find("httpccache_request_duration_seconds_count ") != std::string::npos);
        EXPECT_TRUE(m.body.find("httpccache_stale_while_revalidate_hits_total ") !=
                    std::string::npos);
        EXPECT_TRUE(m.body.find("httpccache_stale_while_revalidate_hits_total 0\n") ==
                    std::string::npos);
        EXPECT_TRUE(m.body.find("httpccache_stale_if_error_hits_total 1\n") !=
                    std::string::npos);
        EXPECT_TRUE(m.body.find("httpccache_upstream_timeouts_total 1\n") != std::string::npos);
        EXPECT_TRUE(m.body.find("httpccache_purge_requests_total 2\n") != std::string::npos);
        EXPECT_TRUE(m.body.find("httpccache_purge_evictions_total 3\n") != std::string::npos);
        EXPECT_TRUE(m.body.find("httpccache_active_connections ") != std::string::npos);
        EXPECT_TRUE(m.body.find("httpccache_idle_pool_connections ") != std::string::npos);
        EXPECT_TRUE(m.body.find("httpccache_l1_entries ") != std::string::npos);
        EXPECT_TRUE(m.body.find("httpccache_upstream_backend_up{cluster=\"origin\"") !=
                    std::string::npos);
    }

    const StatsSnapshot stats = server.stats_snapshot();
    EXPECT_GE(stats.stale_while_revalidate_hits, 1ULL);
    EXPECT_GE(stats.stale_if_error_hits, 1ULL);
    EXPECT_GE(stats.upstream_timeouts, 1ULL);
    EXPECT_GE(stats.purge_requests, 2ULL);
    EXPECT_GE(stats.purge_evictions, 3ULL);
    EXPECT_GT(stats.latency_count, 0ULL);

    server.shutdown_gracefully();
    origin.stop();
}

TEST(ProxyLoopback, V201HeadSwrCoalesceSieProtectionWaiter504AndDualSchemePurge) {
    // Regression test covering:
    // - V200-CRIT-03: HEAD-on-stale-GET SWR never delivers bodyless HEAD response to GET waiters
    // - V200-HIGH-09: no-cache client on 503 never wipes SIE entry; coalesced waiters get SIE & 504
    // - V200-HIGH-08: dual-scheme POST /purge with trusted_proxies + explicit X-Purge-Scheme
    std::atomic<int> swr_head_ver{1};
    std::atomic<bool> swr_head_delay{false};
    std::atomic<bool> sie_origin_down{false};
    std::atomic<int> sie_down_hits{0};
    std::atomic<int> dual_ver{1};

    const std::string body_v1(4096, 'X');
    const std::string body_v2(4096, 'Y');

    MockOrigin origin([&](const ParsedHead& req, std::string_view base) -> std::string {
        const std::string_view uri = req.path.view(base);
        const bool is_head = (req.method == Method::Head);
        if (uri == "/healthz") {
            return "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        }
        if (uri == "/swr-head") {
            if (swr_head_delay.load(std::memory_order_acquire)) {
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
            }
            const std::string& b = (swr_head_ver.load(std::memory_order_acquire) == 1) ? body_v1
                                                                                       : body_v2;
            return std::format(
                "HTTP/1.1 200 OK\r\nCache-Control: public, max-age=1, stale-while-revalidate=60\r\n"
                "Content-Length: {}\r\n\r\n{}",
                b.size(), is_head ? std::string_view{} : std::string_view(b));
        }
        if (uri == "/sie-shared") {
            if (sie_origin_down.load(std::memory_order_acquire)) {
                sie_down_hits.fetch_add(1, std::memory_order_relaxed);
                std::this_thread::sleep_for(std::chrono::milliseconds(120));
                return "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\n\r\ndown";
            }
            return "HTTP/1.1 200 OK\r\nCache-Control: public, max-age=1, stale-if-error=60\r\n"
                   "Content-Length: 8\r\n\r\nsie-good";
        }
        if (uri == "/timeout-coalesce") {
            std::this_thread::sleep_for(std::chrono::milliseconds(500));
            return "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nlate";
        }
        if (uri == "/dual") {
            const std::string_view proto = req.find_header(base, "X-Forwarded-Proto").value_or("http");
            const std::string b = std::format("{}-v{}", proto, dual_ver.load(std::memory_order_acquire));
            return std::format(
                "HTTP/1.1 200 OK\r\nCache-Control: public, max-age=60\r\nContent-Length: {}\r\n\r\n{}",
                b.size(), b);
        }
        return "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
    });
    const uint16_t origin_port = origin.start();
    ASSERT_GT(origin_port, 0u);

    auto cfg = std::make_shared<config::Config>();
    cfg->server.listen = config::EndpointAddr{"127.0.0.1", 0};
    cfg->server.workers = 1;
    cfg->server.reuseport = false;
    cfg->server.cpu_affinity = false;
    cfg->server.log_level = LogLevel::Warn;
    cfg->server.shutdown_grace = std::chrono::milliseconds(1500);
    auto cidr = config::parse_cidr("127.0.0.1/32");
    ASSERT_OK(cidr);
    cfg->server.trusted_proxies.push_back(*cidr);

    cfg->admin.enabled = true;
    cfg->admin.listen = config::EndpointAddr{"127.0.0.1", 0};
    cfg->admin.auth_token = "v201-tok";

    cfg->cache.l0.enabled = true;
    cfg->cache.l1.shards = 4;
    cfg->cache.l1.max_bytes = 8ULL * 1024 * 1024;
    cfg->cache.max_object_bytes = 256 * 1024;

    config::UpstreamConfig up;
    up.name = "origin";
    up.servers.push_back(config::EndpointAddr{"127.0.0.1", origin_port});
    up.header_timeout = std::chrono::milliseconds(200);
    up.body_timeout = std::chrono::milliseconds(2000);
    up.health_check_path = "/healthz";
    up.health_check_interval = std::chrono::milliseconds(60'000);
    cfg->upstreams.push_back(up);

    cfg->routes.push_back(config::RouteConfig{
        .host = "app.local", .prefix = "/", .upstream = "origin", .cache_enabled = true});

    Server server(cfg);
    ASSERT_OK(server.start());
    const uint16_t proxy_port = server.bound_port();
    const uint16_t admin_port = server.admin_bound_port();

    auto admin_req = [&](std::string_view raw) -> SimpleResponse {
        TestClient ac;
        if (!ac.connect_to(admin_port)) return {};
        return ac.request(raw);
    };

    // 1. Seed /swr-head and /sie-shared early so we only pay one >1.1s wait.
    const auto seed_t = std::chrono::steady_clock::now();
    {
        TestClient c;
        ASSERT_TRUE(c.connect_to(proxy_port));
        const auto r1 = c.request("GET /swr-head HTTP/1.1\r\nHost: app.local\r\n\r\n");
        ASSERT_EQ(r1.status, 200u);
        EXPECT_EQ(r1.body, body_v1);

        const auto r2 = c.request("GET /sie-shared HTTP/1.1\r\nHost: app.local\r\n\r\n");
        ASSERT_EQ(r2.status, 200u);
        EXPECT_EQ(r2.body, "sie-good");
    }

    // 2. Dual-scheme POST /purge with trusted_proxies (V200-HIGH-08)
    {
        TestClient c;
        ASSERT_TRUE(c.connect_to(proxy_port));
        ASSERT_EQ(
            c.request("GET /dual HTTP/1.1\r\nHost: app.local\r\nX-Forwarded-Proto: http\r\n\r\n")
                .body,
            "http-v1");
        ASSERT_EQ(
            c.request("GET /dual HTTP/1.1\r\nHost: app.local\r\nX-Forwarded-Proto: https\r\n\r\n")
                .body,
            "https-v1");

        // Explicit X-Purge-Scheme: https purges ONLY https, leaving http cached!
        dual_ver.store(2, std::memory_order_release);
        const auto p_https = admin_req(
            "POST /purge HTTP/1.1\r\nHost: admin\r\nAuthorization: Bearer v201-tok\r\n"
            "X-Purge-Host: app.local\r\nX-Purge-URI: /dual\r\nX-Purge-Scheme: https\r\n"
            "Content-Length: 0\r\n\r\n");
        ASSERT_EQ(p_https.status, 200u);
        EXPECT_EQ(p_https.body, "{\"purged\":1}\n");

        EXPECT_EQ(
            c.request("GET /dual HTTP/1.1\r\nHost: app.local\r\nX-Forwarded-Proto: http\r\n\r\n")
                .body,
            "http-v1");
        EXPECT_EQ(
            c.request("GET /dual HTTP/1.1\r\nHost: app.local\r\nX-Forwarded-Proto: https\r\n\r\n")
                .body,
            "https-v2");

        // Omitted X-Purge-Scheme with trusted_proxies purges BOTH http and https!
        dual_ver.store(3, std::memory_order_release);
        const auto p_both = admin_req(
            "POST /purge HTTP/1.1\r\nHost: admin\r\nAuthorization: Bearer v201-tok\r\n"
            "X-Purge-Host: app.local\r\nX-Purge-URI: /dual\r\nContent-Length: 0\r\n\r\n");
        ASSERT_EQ(p_both.status, 200u);
        EXPECT_EQ(p_both.body, "{\"purged\":2}\n");
        EXPECT_EQ(
            c.request("GET /dual HTTP/1.1\r\nHost: app.local\r\nX-Forwarded-Proto: http\r\n\r\n")
                .body,
            "http-v3");
        EXPECT_EQ(
            c.request("GET /dual HTTP/1.1\r\nHost: app.local\r\nX-Forwarded-Proto: https\r\n\r\n")
                .body,
            "https-v3");
        EXPECT_EQ(server.stats_snapshot().purge_requests, 2ULL);
    }

    // 3. Coalesced waiters on upstream timeout all receive 504 (NOT 502) (V200-HIGH-09)
    {
        std::vector<SimpleResponse> resps(3);
        std::vector<std::thread> threads;
        std::barrier sync_start(3);
        for (size_t i = 0; i < 3; ++i) {
            threads.emplace_back([&, i]() {
                TestClient c;
                if (!c.connect_to(proxy_port)) return;
                sync_start.arrive_and_wait();
                resps[i] = c.request(
                    "GET /timeout-coalesce HTTP/1.1\r\nHost: app.local\r\nConnection: close\r\n\r\n");
            });
        }
        for (auto& t : threads) t.join();
        for (const auto& r : resps) {
            EXPECT_EQ(r.status, 504u);
        }
    }

    // Wait for /swr-head and /sie-shared (max-age=1) to enter stale window
    const auto stale_ready = seed_t + std::chrono::milliseconds(1150);
    if (std::chrono::steady_clock::now() < stale_ready) {
        std::this_thread::sleep_until(stale_ready);
    }

    // 4. HEAD-on-stale-GET SWR never corrupts concurrent GET waiters with bodyless HEAD (V200-CRIT-03)
    {
        swr_head_ver.store(2, std::memory_order_release);
        swr_head_delay.store(true, std::memory_order_release);

        TestClient hc;
        ASSERT_TRUE(hc.connect_to(proxy_port));
        const auto h_resp = hc.request(
            "HEAD /swr-head HTTP/1.1\r\nHost: app.local\r\n\r\n", /*is_head=*/true);
        ASSERT_EQ(h_resp.status, 200u);
        EXPECT_TRUE(h_resp.body.empty());

        // Immediately send GET with min-fresh=10 (forces Revalidate + singleflight join on GET:...)
        // while HEAD BackgroundReval is in flight: must NEVER coalesce onto HEAD's flight or
        // receive a bodyless HEAD response with Content-Length: 4096!
        TestClient gc;
        ASSERT_TRUE(gc.connect_to(proxy_port));
        const auto g_resp1 = gc.request(
            "GET /swr-head HTTP/1.1\r\nHost: app.local\r\nCache-Control: min-fresh=10\r\n\r\n");
        ASSERT_EQ(g_resp1.status, 200u);
        EXPECT_EQ(g_resp1.body.size(), 4096u);
        EXPECT_EQ(g_resp1.body, body_v2);

        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        const auto g_resp2 = gc.request("GET /swr-head HTTP/1.1\r\nHost: app.local\r\n\r\n");
        ASSERT_EQ(g_resp2.status, 200u);
        EXPECT_EQ(g_resp2.body.size(), 4096u);
        EXPECT_EQ(g_resp2.body, body_v2);
    }

    // 5. no-cache client on 503 does NOT wipe SIE; coalesced waiters receive SIE without stampede (V200-HIGH-09)
    {
        sie_origin_down.store(true, std::memory_order_release);
        sie_down_hits.store(0, std::memory_order_release);

        TestClient nc;
        ASSERT_TRUE(nc.connect_to(proxy_port));
        const auto nc_resp = nc.request(
            "GET /sie-shared HTTP/1.1\r\nHost: app.local\r\nCache-Control: no-cache\r\n\r\n");
        ASSERT_EQ(nc_resp.status, 503u);

        sie_down_hits.store(0, std::memory_order_release);
        std::vector<SimpleResponse> resps(3);
        std::vector<std::thread> threads;
        std::barrier sync_start(3);
        for (size_t i = 0; i < 3; ++i) {
            threads.emplace_back([&, i]() {
                TestClient c;
                if (!c.connect_to(proxy_port)) return;
                sync_start.arrive_and_wait();
                resps[i] = c.request(
                    "GET /sie-shared HTTP/1.1\r\nHost: app.local\r\nConnection: close\r\n\r\n");
            });
        }
        for (auto& t : threads) t.join();

        for (const auto& r : resps) {
            ASSERT_EQ(r.status, 200u);
            EXPECT_EQ(r.body, "sie-good");
            EXPECT_TRUE(r.header("Cache-Status").find("detail=\"stale-if-error\"") !=
                        std::string::npos);
        }
        // Coalesced waiters must NOT stampede the down origin!
        EXPECT_LE(sie_down_hits.load(std::memory_order_acquire), 1);
    }

    server.shutdown_gracefully();
    origin.stop();
}

TEST(ProxyLoopback, V210PerIpCapAccessLogTracingServerTimingAndWcdCookieGuard) {
    // v2.1.0 end-to-end integration test covering:
    // 1. max_connections_per_ip cap & per_ip_conn_rejects metric + clean slot release
    // 2. server.access_log=true emitting comp=access at LogLevel::Info with req_id/traceparent
    // 3. X-Request-Id echo/generation, traceparent forwarding, Server-Timing header
    // 4. Split hit/miss latency histograms, status-class counters, per-route/upstream counters
    // 5. WCD cookie-bearing route.default_ttl protection (allow_ttl_synthesis_with_cookie=false vs true)
    // 6. Server AdminHooks wiring (/healthz, /readyz, /metrics)
    std::atomic<int> safe_hits{0};
    std::atomic<int> allow_hits{0};
    std::atomic<int> trace_hits{0};
    std::mutex tp_mu;
    std::string observed_traceparent;

    MockOrigin origin([&](const ParsedHead& req, std::string_view base) -> std::string {
        const std::string_view uri = req.path.view(base);
        if (uri == "/healthz") {
            return "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        }
        if (uri == "/trace-item") {
            const int n = trace_hits.fetch_add(1, std::memory_order_relaxed) + 1;
            if (auto tp = req.find_header(base, "traceparent")) {
                std::scoped_lock lk(tp_mu);
                observed_traceparent.assign(*tp);
            }
            const std::string b = std::format("trace-v{}", n);
            return std::format(
                "HTTP/1.1 200 OK\r\nCache-Control: public, max-age=60\r\nContent-Length: {}\r\n\r\n{}",
                b.size(), b);
        }
        if (uri == "/bypass-item") {
            return "HTTP/1.1 200 OK\r\nCache-Control: no-store\r\nContent-Length: 6\r\n\r\nbypass";
        }
        if (uri.starts_with("/wcd-safe")) {
            const int n = safe_hits.fetch_add(1, std::memory_order_relaxed) + 1;
            const std::string b = std::format("safe-{}", n);
            // Intentionally omit Cache-Control so only route.default_ttl could synthesize a TTL.
            return std::format("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}", b.size(), b);
        }
        if (uri.starts_with("/wcd-allow")) {
            const int n = allow_hits.fetch_add(1, std::memory_order_relaxed) + 1;
            const std::string b = std::format("allow-{}", n);
            return std::format("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}", b.size(), b);
        }
        return "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
    });
    const uint16_t origin_port = origin.start();
    ASSERT_GT(origin_port, 0u);

    std::FILE* log_fp = std::tmpfile();
    ASSERT_TRUE(log_fp != nullptr);
    struct LogSinkGuard {
        std::FILE* fp;
        ~LogSinkGuard() {
            Logger::instance().set_sink_for_test(nullptr);
            if (fp) std::fclose(fp);
        }
    } log_guard{log_fp};
    Logger::instance().set_sink_for_test(log_fp, /*allow_async=*/false);

    auto cfg = std::make_shared<config::Config>();
    cfg->server.listen = config::EndpointAddr{"127.0.0.1", 0};
    cfg->server.workers = 1;
    cfg->server.reuseport = false;
    cfg->server.cpu_affinity = false;
    cfg->server.log_level = LogLevel::Info;
    cfg->server.access_log = true;
    cfg->server.emit_request_id_header = true;
    cfg->server.max_connections_per_ip = 2;
    cfg->server.shutdown_grace = std::chrono::milliseconds(1500);

    cfg->admin.enabled = true;
    cfg->admin.listen = config::EndpointAddr{"127.0.0.1", 0};

    cfg->cache.l0.enabled = true;
    cfg->cache.l1.shards = 4;
    cfg->cache.l1.max_bytes = 8ULL * 1024 * 1024;
    cfg->cache.max_object_bytes = 256 * 1024;
    cfg->cache.cache_status_header = true;

    config::UpstreamConfig up;
    up.name = "origin";
    up.servers.push_back(config::EndpointAddr{"127.0.0.1", origin_port});
    up.header_timeout = std::chrono::milliseconds(2000);
    up.body_timeout = std::chrono::milliseconds(2000);
    up.health_check_path = "/healthz";
    up.health_check_interval = std::chrono::milliseconds(60'000);
    cfg->upstreams.push_back(up);

    // Route 0: /wcd-safe (default_ttl=60s, allow_ttl_synthesis_with_cookie=false)
    cfg->routes.push_back(config::RouteConfig{
        .host = "app.local",
        .prefix = "/wcd-safe",
        .upstream = "origin",
        .cache_enabled = true,
        .default_ttl = std::chrono::milliseconds(60'000),
        .allow_ttl_synthesis_with_cookie = false,
    });
    // Route 1: /wcd-allow (default_ttl=60s, allow_ttl_synthesis_with_cookie=true)
    cfg->routes.push_back(config::RouteConfig{
        .host = "app.local",
        .prefix = "/wcd-allow",
        .upstream = "origin",
        .cache_enabled = true,
        .default_ttl = std::chrono::milliseconds(60'000),
        .allow_ttl_synthesis_with_cookie = true,
    });
    // Route 2: catch-all /
    cfg->routes.push_back(config::RouteConfig{
        .host = "app.local",
        .prefix = "/",
        .upstream = "origin",
        .cache_enabled = true,
    });

    Server server(cfg);
    ASSERT_OK(server.start());
    const uint16_t proxy_port = server.bound_port();
    const uint16_t admin_port = server.admin_bound_port();

    auto admin_req = [&](std::string_view raw) -> SimpleResponse {
        TestClient ac;
        if (!ac.connect_to(admin_port)) return {};
        return ac.request(raw);
    };

    // 1. Per-IP connection cap (max_connections_per_ip = 2)
    {
        TestClient c1;
        ASSERT_TRUE(c1.connect_to(proxy_port));
        // Send a keep-alive request on c1 so it is guaranteed accepted by the worker.
        ASSERT_EQ(c1.request("GET /bypass-item HTTP/1.1\r\nHost: app.local\r\n\r\n").status, 200u);
        {
            TestClient c2;
            ASSERT_TRUE(c2.connect_to(proxy_port));
            ASSERT_EQ(c2.request("GET /bypass-item HTTP/1.1\r\nHost: app.local\r\n\r\n").status, 200u);

            // 3rd simultaneous connection from 127.0.0.1 must be immediately closed by worker.
            TestClient c3;
            if (c3.connect_to(proxy_port)) {
                const auto r3 = c3.request("GET /bypass-item HTTP/1.1\r\nHost: app.local\r\n\r\n");
                EXPECT_EQ(r3.status, 0u);
            }
            // Poll briefly for per_ip_conn_rejects increment.
            for (int i = 0; i < 40 && server.stats_snapshot().per_ip_conn_rejects == 0; ++i) {
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
            }
            EXPECT_GE(server.stats_snapshot().per_ip_conn_rejects, 1ULL);
        }
        // c2 closed -> wait briefly for worker reap -> new connection succeeds!
        for (int i = 0; i < 40 && server.stats_snapshot().active_connections >= 2; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        TestClient c4;
        ASSERT_TRUE(c4.connect_to(proxy_port));
        ASSERT_EQ(c4.request("GET /bypass-item HTTP/1.1\r\nHost: app.local\r\n\r\n").status, 200u);
    }
    for (int i = 0; i < 40 && server.stats_snapshot().active_connections > 0; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }

    // 2. X-Request-Id, traceparent forwarding, Server-Timing & access_log at Info level
    std::string generated_req_id;
    {
        TestClient c;
        ASSERT_TRUE(c.connect_to(proxy_port));
        const std::string tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        const auto r_miss = c.request(
            "GET /trace-item HTTP/1.1\r\nHost: app.local\r\n"
            "X-Request-Id: req-custom-42\r\n"
            "traceparent: " + tp + "\r\n\r\n");
        ASSERT_EQ(r_miss.status, 200u);
        EXPECT_EQ(r_miss.body, "trace-v1");
        EXPECT_EQ(r_miss.header("X-Request-Id"), "req-custom-42");
        EXPECT_TRUE(r_miss.header("Server-Timing").find("cache;desc=MISS;dur=") !=
                    std::string::npos);
        {
            std::scoped_lock lk(tp_mu);
            EXPECT_EQ(observed_traceparent, tp);
        }

        // Second request without X-Request-Id -> cache HIT + generated 16-hex X-Request-Id!
        const auto r_hit = c.request("GET /trace-item HTTP/1.1\r\nHost: app.local\r\n\r\n");
        ASSERT_EQ(r_hit.status, 200u);
        EXPECT_EQ(r_hit.body, "trace-v1");
        generated_req_id = r_hit.header("X-Request-Id");
        EXPECT_EQ(generated_req_id.size(), 16u);
        EXPECT_TRUE(r_hit.header("Server-Timing").find("cache;desc=HIT;dur=") !=
                    std::string::npos);
    }

    // 3. WCD cookie-bearing route.default_ttl protection end-to-end
    {
        TestClient c;
        ASSERT_TRUE(c.connect_to(proxy_port));

        // /wcd-safe with Cookie -> MUST NOT synthesize TTL (not cached!)
        const auto s_c1 = c.request(
            "GET /wcd-safe/profile HTTP/1.1\r\nHost: app.local\r\nCookie: sid=secret\r\n\r\n");
        const auto s_c2 = c.request(
            "GET /wcd-safe/profile HTTP/1.1\r\nHost: app.local\r\nCookie: sid=secret\r\n\r\n");
        ASSERT_EQ(s_c1.status, 200u);
        ASSERT_EQ(s_c2.status, 200u);
        EXPECT_NE(s_c1.body, s_c2.body);
        EXPECT_TRUE(s_c1.header("Cache-Status").find("stored") == std::string::npos);

        // /wcd-safe WITHOUT Cookie -> default_ttl DOES cache!
        const auto s_nc1 = c.request("GET /wcd-safe/public HTTP/1.1\r\nHost: app.local\r\n\r\n");
        const auto s_nc2 = c.request("GET /wcd-safe/public HTTP/1.1\r\nHost: app.local\r\n\r\n");
        ASSERT_EQ(s_nc1.status, 200u);
        ASSERT_EQ(s_nc2.status, 200u);
        EXPECT_EQ(s_nc1.body, s_nc2.body);
        EXPECT_TRUE(s_nc2.header("Cache-Status").find("hit") != std::string::npos);

        // /wcd-allow with Cookie (allow_ttl_synthesis_with_cookie=true) -> DOES cache!
        const auto a_c1 = c.request(
            "GET /wcd-allow/item HTTP/1.1\r\nHost: app.local\r\nCookie: sid=optin\r\n\r\n");
        const auto a_c2 = c.request(
            "GET /wcd-allow/item HTTP/1.1\r\nHost: app.local\r\nCookie: sid=optin\r\n\r\n");
        ASSERT_EQ(a_c1.status, 200u);
        ASSERT_EQ(a_c2.status, 200u);
        EXPECT_EQ(a_c1.body, a_c2.body);
        EXPECT_TRUE(a_c2.header("Cache-Status").find("hit") != std::string::npos);
    }

    // 4. Verify Admin /healthz, /readyz, and expanded /metrics hooks wired in Server
    {
        EXPECT_EQ(admin_req("GET /healthz HTTP/1.1\r\nHost: admin\r\n\r\n").status, 200u);
        EXPECT_EQ(admin_req("GET /readyz HTTP/1.1\r\nHost: admin\r\n\r\n").status, 200u);
        const auto m = admin_req("GET /metrics HTTP/1.1\r\nHost: admin\r\n\r\n");
        ASSERT_EQ(m.status, 200u);
        EXPECT_TRUE(m.body.find("httpccache_per_ip_conn_rejects_total ") != std::string::npos);
        EXPECT_TRUE(m.body.find("httpccache_responses_total{status_class=\"2xx\"} ") !=
                    std::string::npos);
        EXPECT_TRUE(m.body.find("httpccache_request_duration_by_outcome_seconds_count{outcome=\"hit\"} ") !=
                    std::string::npos);
        EXPECT_TRUE(m.body.find("httpccache_request_duration_by_outcome_seconds_count{outcome=\"miss\"} ") !=
                    std::string::npos);
        EXPECT_TRUE(m.body.find("httpccache_route_requests_total{route=\"app.local/wcd-safe\"} ") !=
                    std::string::npos);
        EXPECT_TRUE(m.body.find("httpccache_upstream_requests_total{upstream=\"origin\"} ") !=
                    std::string::npos);
        EXPECT_TRUE(m.body.find("httpccache_config_reload_success 1\n") != std::string::npos);
    }

    // 5. Verify split hit/miss latency, status classes, and per-route/upstream counters
    const StatsSnapshot stats = server.stats_snapshot();
    EXPECT_GE(stats.hit_latency_count, 3ULL);
    EXPECT_GE(stats.miss_latency_count, 6ULL);
    EXPECT_GE(stats.status_2xx, 9ULL);
    EXPECT_GE(stats.route_stats[0].requests, 4ULL); // /wcd-safe
    EXPECT_GE(stats.route_stats[1].requests, 2ULL); // /wcd-allow
    EXPECT_GE(stats.route_stats[2].requests, 5ULL); // /
    EXPECT_GE(stats.upstream_stats[0].requests, 11ULL);

    server.shutdown_gracefully();
    origin.stop();

    // 6. Inspect captured log file for Info-level comp=access records with req_id & traceparent
    std::fflush(log_fp);
    std::rewind(log_fp);
    std::string log_contents;
    char buf[4096];
    while (const size_t n = std::fread(buf, 1, sizeof(buf), log_fp)) {
        log_contents.append(buf, n);
    }
    EXPECT_TRUE(log_contents.find("level=info comp=access msg=\"req_id=req-custom-42") !=
                std::string::npos);
    EXPECT_TRUE(log_contents.find("traceparent=00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01") !=
                std::string::npos);
    EXPECT_TRUE(log_contents.find("req_id=" + generated_req_id) != std::string::npos);
    EXPECT_TRUE(log_contents.find("peer_ip=127.0.0.1") != std::string::npos);
    EXPECT_TRUE(log_contents.find("upstream=origin") != std::string::npos);
}

TEST(ProxyLoopback, V220QueryKeyNormSoftPurgePrefixAndJsonBatch) {
    // v2.2.0 end-to-end integration test covering:
    // 1. Per-route query-string cache-key normalization (strip_list+sort, strip_all) +
    //    verbatim upstream forwarding + normalized POST /purge matching
    // 2. Soft-purge (X-Purge-Mode: soft) serving stale under SWR + background revalidation
    // 3. Host-scoped prefix purge (X-Purge-Prefix)
    // 4. JSON batch POST /purge (urls + prefixes + tags)
    std::atomic<int> norm_hits{0};
    std::atomic<int> strip_all_hits{0};
    std::atomic<int> swr_version{1};
    std::atomic<int> swr_hits{0};
    std::atomic<int> pfx_hits{0};
    std::atomic<int> batch_hits{0};
    std::mutex uri_mu;
    std::string last_norm_uri;

    MockOrigin origin([&](const ParsedHead& req, std::string_view base) -> std::string {
        const std::string_view uri = req.path.view(base);
        if (uri == "/healthz") {
            return "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        }
        if (uri.starts_with("/norm/")) {
            const int n = norm_hits.fetch_add(1, std::memory_order_relaxed) + 1;
            {
                std::scoped_lock lk(uri_mu);
                last_norm_uri.assign(req.raw_target.view(base));
            }
            const std::string b = std::format("norm-{}", n);
            return std::format(
                "HTTP/1.1 200 OK\r\nCache-Control: public, max-age=60\r\nContent-Length: {}\r\n\r\n{}",
                b.size(), b);
        }
        if (uri.starts_with("/strip-all/")) {
            const int n = strip_all_hits.fetch_add(1, std::memory_order_relaxed) + 1;
            const std::string b = std::format("sa-{}", n);
            return std::format(
                "HTTP/1.1 200 OK\r\nCache-Control: public, max-age=60\r\nContent-Length: {}\r\n\r\n{}",
                b.size(), b);
        }
        if (uri == "/swr/doc") {
            swr_hits.fetch_add(1, std::memory_order_relaxed);
            const int v = swr_version.load(std::memory_order_acquire);
            const std::string b = std::format("swr-v{}", v);
            return std::format(
                "HTTP/1.1 200 OK\r\nCache-Control: public, max-age=60, stale-while-revalidate=60\r\n"
                "Surrogate-Key: swr-tag\r\nContent-Length: {}\r\n\r\n{}",
                b.size(), b);
        }
        if (uri.starts_with("/assets/") || uri.starts_with("/other/")) {
            const int n = pfx_hits.fetch_add(1, std::memory_order_relaxed) + 1;
            const std::string b = std::format("pfx-{}-{}", uri, n);
            return std::format(
                "HTTP/1.1 200 OK\r\nCache-Control: public, max-age=60\r\nContent-Length: {}\r\n\r\n{}",
                b.size(), b);
        }
        if (uri.starts_with("/batch/")) {
            const int n = batch_hits.fetch_add(1, std::memory_order_relaxed) + 1;
            const std::string b = std::format("batch-{}-{}", uri, n);
            const std::string sk = (uri == "/batch/tagged") ? "Surrogate-Key: batch-tag\r\n" : "";
            return std::format(
                "HTTP/1.1 200 OK\r\nCache-Control: public, max-age=60\r\n{}Content-Length: {}\r\n\r\n{}",
                sk, b.size(), b);
        }
        return "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
    });
    const uint16_t origin_port = origin.start();
    ASSERT_GT(origin_port, 0u);

    auto cfg = std::make_shared<config::Config>();
    cfg->server.listen = config::EndpointAddr{"127.0.0.1", 0};
    cfg->server.workers = 1;
    cfg->server.reuseport = false;
    cfg->server.cpu_affinity = false;
    cfg->server.log_level = LogLevel::Error;
    cfg->server.shutdown_grace = std::chrono::milliseconds(1500);

    cfg->admin.enabled = true;
    cfg->admin.listen = config::EndpointAddr{"127.0.0.1", 0};
    cfg->admin.auth_token = "v22-secret";
    cfg->admin.purge_rate_limit_per_sec = 0;

    cfg->cache.l0.enabled = true;
    cfg->cache.l1.shards = 4;
    cfg->cache.l1.max_bytes = 8ULL * 1024 * 1024;
    cfg->cache.max_object_bytes = 256 * 1024;
    cfg->cache.cache_status_header = true;
    cfg->cache.stale_while_revalidate_enabled = true;

    config::UpstreamConfig up;
    up.name = "origin";
    up.servers.push_back(config::EndpointAddr{"127.0.0.1", origin_port});
    up.header_timeout = std::chrono::milliseconds(2000);
    up.body_timeout = std::chrono::milliseconds(2000);
    up.health_check_path = "/healthz";
    up.health_check_interval = std::chrono::milliseconds(60'000);
    cfg->upstreams.push_back(up);

    // Route 0: /norm/ -> strip_list + sort
    cfg->routes.push_back(config::RouteConfig{
        .host = "*",
        .prefix = "/norm/",
        .upstream = "origin",
        .cache_enabled = true,
        .query_key_mode = config::QueryKeyMode::StripList,
        .query_strip_params = {"utm_source", "fbclid"},
        .query_sort_params = true,
    });
    // Route 1: /strip-all/ -> strip_all
    cfg->routes.push_back(config::RouteConfig{
        .host = "*",
        .prefix = "/strip-all/",
        .upstream = "origin",
        .cache_enabled = true,
        .query_key_mode = config::QueryKeyMode::StripAll,
    });
    // Route 2: catch-all raw
    cfg->routes.push_back(config::RouteConfig{
        .host = "*",
        .prefix = "/",
        .upstream = "origin",
        .cache_enabled = true,
    });

    Server server(cfg);
    ASSERT_OK(server.start());
    const uint16_t proxy_port = server.bound_port();
    const uint16_t admin_port = server.admin_bound_port();

    auto admin_req = [&](std::string_view raw) -> SimpleResponse {
        TestClient ac;
        if (!ac.connect_to(admin_port)) return {};
        return ac.request(raw);
    };

    TestClient c;
    ASSERT_TRUE(c.connect_to(proxy_port));

    // 1. Query-string key normalization + verbatim upstream URI + normalized POST /purge
    {
        const auto r1 = c.request(
            "GET /norm/item?b=2&utm_source=ads&a=1 HTTP/1.1\r\nHost: app.local\r\n\r\n");
        ASSERT_EQ(r1.status, 200u);
        EXPECT_EQ(r1.body, "norm-1");
        {
            std::scoped_lock lk(uri_mu);
            EXPECT_EQ(last_norm_uri, "/norm/item?b=2&utm_source=ads&a=1");
        }

        // Reordered params + different stripped param -> MUST HIT!
        const auto r2 = c.request(
            "GET /norm/item?a=1&fbclid=xyz&b=2 HTTP/1.1\r\nHost: app.local\r\n\r\n");
        ASSERT_EQ(r2.status, 200u);
        EXPECT_EQ(r2.body, "norm-1");
        EXPECT_TRUE(r2.header("Cache-Status").find("hit") != std::string::npos);
        EXPECT_EQ(norm_hits.load(), 1);

        // Different retained param -> MISS
        const auto r3 = c.request(
            "GET /norm/item?a=1&b=3 HTTP/1.1\r\nHost: app.local\r\n\r\n");
        ASSERT_EQ(r3.status, 200u);
        EXPECT_EQ(r3.body, "norm-2");

        // Purge using unnormalized query string -> MUST normalize and evict normalized key!
        const auto pr = admin_req(
            "POST /purge HTTP/1.1\r\nHost: admin\r\nAuthorization: Bearer v22-secret\r\n"
            "X-Purge-Host: app.local\r\nX-Purge-URI: /norm/item?b=2&utm_source=email&a=1\r\n"
            "Content-Length: 0\r\n\r\n");
        ASSERT_EQ(pr.status, 200u);
        EXPECT_TRUE(pr.body.find("\"purged\":1") != std::string::npos);

        const auto r4 = c.request(
            "GET /norm/item?a=1&b=2 HTTP/1.1\r\nHost: app.local\r\n\r\n");
        ASSERT_EQ(r4.status, 200u);
        EXPECT_EQ(r4.body, "norm-3");

        // strip_all route + purge
        const auto sa1 = c.request(
            "GET /strip-all/p?foo=1 HTTP/1.1\r\nHost: app.local\r\n\r\n");
        const auto sa2 = c.request(
            "GET /strip-all/p?bar=2 HTTP/1.1\r\nHost: app.local\r\n\r\n");
        ASSERT_EQ(sa1.status, 200u);
        ASSERT_EQ(sa2.status, 200u);
        EXPECT_EQ(sa1.body, sa2.body);
        EXPECT_TRUE(sa2.header("Cache-Status").find("hit") != std::string::npos);

        const auto sa_pr = admin_req(
            "POST /purge HTTP/1.1\r\nHost: admin\r\nAuthorization: Bearer v22-secret\r\n"
            "X-Purge-Host: app.local\r\nX-Purge-URI: /strip-all/p?baz=99\r\n"
            "Content-Length: 0\r\n\r\n");
        ASSERT_EQ(sa_pr.status, 200u);
        EXPECT_TRUE(sa_pr.body.find("\"purged\":1") != std::string::npos);
        const auto sa3 = c.request(
            "GET /strip-all/p?foo=1 HTTP/1.1\r\nHost: app.local\r\n\r\n");
        EXPECT_NE(sa3.body, sa1.body);
    }

    // 2. Soft-purge + SWR serving stale immediately + background revalidation
    {
        const auto s1 = c.request("GET /swr/doc HTTP/1.1\r\nHost: app.local\r\n\r\n");
        ASSERT_EQ(s1.status, 200u);
        EXPECT_EQ(s1.body, "swr-v1");
        const auto s2 = c.request("GET /swr/doc HTTP/1.1\r\nHost: app.local\r\n\r\n");
        ASSERT_EQ(s2.status, 200u);
        EXPECT_TRUE(s2.header("Cache-Status").find("hit") != std::string::npos);

        swr_version.store(2, std::memory_order_release);
        const auto sp = admin_req(
            "POST /purge HTTP/1.1\r\nHost: admin\r\nAuthorization: Bearer v22-secret\r\n"
            "X-Purge-Host: app.local\r\nX-Purge-URI: /swr/doc\r\nX-Purge-Mode: soft\r\n"
            "Content-Length: 0\r\n\r\n");
        ASSERT_EQ(sp.status, 200u);
        EXPECT_TRUE(sp.body.find("\"purged\":1") != std::string::npos);
        EXPECT_TRUE(sp.body.find("\"mode\":\"soft\"") != std::string::npos);

        // Next request gets stale v1 immediately and triggers async SWR background refresh!
        const auto s_stale = c.request("GET /swr/doc HTTP/1.1\r\nHost: app.local\r\n\r\n");
        ASSERT_EQ(s_stale.status, 200u);
        EXPECT_EQ(s_stale.body, "swr-v1");
        EXPECT_TRUE(s_stale.header("Cache-Status").find("hit") != std::string::npos);

        // Poll briefly until background SWR stores v2.
        std::string refreshed_body;
        for (int i = 0; i < 60; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
            const auto r = c.request("GET /swr/doc HTTP/1.1\r\nHost: app.local\r\n\r\n");
            if (r.status == 200u && r.body == "swr-v2") {
                refreshed_body = r.body;
                break;
            }
        }
        EXPECT_EQ(refreshed_body, "swr-v2");
    }

    // 3. Host-scoped prefix purge
    {
        const auto a1 = c.request("GET /assets/a.js HTTP/1.1\r\nHost: app.local\r\n\r\n");
        const auto a2 = c.request("GET /assets/b.css HTTP/1.1\r\nHost: app.local\r\n\r\n");
        const auto o1 = c.request("GET /other/c.js HTTP/1.1\r\nHost: app.local\r\n\r\n");
        const auto h2 = c.request("GET /assets/a.js HTTP/1.1\r\nHost: other.local\r\n\r\n");
        ASSERT_EQ(a1.status, 200u);
        ASSERT_EQ(a2.status, 200u);
        ASSERT_EQ(o1.status, 200u);
        ASSERT_EQ(h2.status, 200u);

        const auto pp = admin_req(
            "POST /purge HTTP/1.1\r\nHost: admin\r\nAuthorization: Bearer v22-secret\r\n"
            "X-Purge-Host: app.local\r\nX-Purge-Prefix: /assets/\r\n"
            "Content-Length: 0\r\n\r\n");
        ASSERT_EQ(pp.status, 200u);
        EXPECT_TRUE(pp.body.find("\"purged\":2") != std::string::npos);

        // Evicted on app.local /assets/*
        EXPECT_NE(c.request("GET /assets/a.js HTTP/1.1\r\nHost: app.local\r\n\r\n").body, a1.body);
        EXPECT_NE(c.request("GET /assets/b.css HTTP/1.1\r\nHost: app.local\r\n\r\n").body, a2.body);
        // Spared on app.local /other/* AND other.local /assets/*
        const auto o1_after = c.request("GET /other/c.js HTTP/1.1\r\nHost: app.local\r\n\r\n");
        EXPECT_EQ(o1_after.body, o1.body);
        EXPECT_TRUE(o1_after.header("Cache-Status").find("hit") != std::string::npos);
        const auto h2_after = c.request("GET /assets/a.js HTTP/1.1\r\nHost: other.local\r\n\r\n");
        EXPECT_EQ(h2_after.body, h2.body);
        EXPECT_TRUE(h2_after.header("Cache-Status").find("hit") != std::string::npos);
    }

    // 4. JSON batch POST /purge (urls + prefixes + tags)
    {
        const auto bu1 = c.request("GET /batch/u1 HTTP/1.1\r\nHost: app.local\r\n\r\n");
        const auto bp1 = c.request("GET /batch/pfx/1 HTTP/1.1\r\nHost: app.local\r\n\r\n");
        const auto bp2 = c.request("GET /batch/pfx/2 HTTP/1.1\r\nHost: app.local\r\n\r\n");
        const auto bt1 = c.request("GET /batch/tagged HTTP/1.1\r\nHost: app.local\r\n\r\n");
        const auto bkeep = c.request("GET /batch/keep HTTP/1.1\r\nHost: app.local\r\n\r\n");
        ASSERT_EQ(bu1.status, 200u);
        ASSERT_EQ(bp1.status, 200u);
        ASSERT_EQ(bp2.status, 200u);
        ASSERT_EQ(bt1.status, 200u);
        ASSERT_EQ(bkeep.status, 200u);

        const std::string jbody =
            R"({"mode":"hard","host":"app.local","urls":["/batch/u1"],"prefixes":["/batch/pfx/"],"tags":["batch-tag"]})";
        const std::string jreq = std::format(
            "POST /purge HTTP/1.1\r\nHost: admin\r\nAuthorization: Bearer v22-secret\r\n"
            "Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            jbody.size(), jbody);
        const auto br = admin_req(jreq);
        ASSERT_EQ(br.status, 200u);
        EXPECT_TRUE(br.body.find("\"purged\":4") != std::string::npos);
        EXPECT_TRUE(br.body.find("\"ops\":3") != std::string::npos);
        EXPECT_TRUE(br.body.find("\"mode\":\"hard\"") != std::string::npos);

        EXPECT_NE(c.request("GET /batch/u1 HTTP/1.1\r\nHost: app.local\r\n\r\n").body, bu1.body);
        EXPECT_NE(c.request("GET /batch/pfx/1 HTTP/1.1\r\nHost: app.local\r\n\r\n").body, bp1.body);
        EXPECT_NE(c.request("GET /batch/pfx/2 HTTP/1.1\r\nHost: app.local\r\n\r\n").body, bp2.body);
        EXPECT_NE(c.request("GET /batch/tagged HTTP/1.1\r\nHost: app.local\r\n\r\n").body, bt1.body);
        const auto bk_after = c.request("GET /batch/keep HTTP/1.1\r\nHost: app.local\r\n\r\n");
        EXPECT_EQ(bk_after.body, bkeep.body);
        EXPECT_TRUE(bk_after.header("Cache-Status").find("hit") != std::string::npos);
    }

    server.shutdown_gracefully();
    origin.stop();
}

TEST(ProxyLoopback, V221RequestIdNonLeakServerTimingGateAndPurgeCanonicalization) {
    // v2.2.1 (#128 High #4, High #5, Low #1):
    // 1. Origin-echoed X-Request-Id is stripped from cached responses (no cross-client leak) and
    //    omitted on passthroughs when httpccache emits X-Request-Id (no duplicate headers).
    // 2. Server-Timing is strictly gated on cache.cache_status_header (not server.access_log).
    // 3. Admin /purge canonicalizes percent-encoded paths BEFORE route query-policy matching.
    std::atomic<int> api_hits{0};
    std::atomic<int> pass_hits{0};

    MockOrigin origin([&](const ParsedHead& req, std::string_view base) -> std::string {
        const std::string_view uri = req.path.view(base);
        if (uri == "/healthz") {
            return "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        }
        const std::string_view echoed_rid =
            req.find_header(base, "X-Request-Id").value_or("origin-default-rid");
        if (uri.starts_with("/api/")) {
            const int n = api_hits.fetch_add(1) + 1;
            const std::string body = std::format("api-v{}", n);
            return std::format(
                "HTTP/1.1 200 OK\r\nCache-Control: public, max-age=120\r\n"
                "X-Request-Id: {}\r\nContent-Length: {}\r\n\r\n{}",
                echoed_rid, body.size(), body);
        }
        const int n = pass_hits.fetch_add(1) + 1;
        const std::string body = std::format("pass-v{}", n);
        return std::format(
            "HTTP/1.1 200 OK\r\nCache-Control: no-store\r\n"
            "X-Request-Id: {}\r\nContent-Length: {}\r\n\r\n{}",
            echoed_rid, body.size(), body);
    });
    const uint16_t origin_port = origin.start();

    auto cfg = std::make_shared<config::Config>();
    cfg->server.listen = config::EndpointAddr{"127.0.0.1", 0};
    cfg->server.workers = 1;
    cfg->server.reuseport = false;
    cfg->server.log_level = LogLevel::Error;
    cfg->server.access_log = true; // Enable access_log while cache_status_header is FALSE!
    cfg->cache.enabled = true;
    cfg->cache.cache_status_header = false;
    cfg->cache.l0.enabled = true;
    cfg->cache.l1.shards = 4;
    cfg->cache.l1.max_bytes = 4 * 1024 * 1024;
    cfg->admin.enabled = true;
    cfg->admin.listen = config::EndpointAddr{"127.0.0.1", 0};
    cfg->admin.auth_token = "v221-purge-tok";
    cfg->admin.purge_rate_limit_per_sec = 0;

    config::UpstreamConfig up;
    up.name = "origin";
    up.servers.push_back(config::EndpointAddr{"127.0.0.1", origin_port});
    up.health_check_interval = std::chrono::milliseconds(60'000);
    cfg->upstreams.push_back(up);

    cfg->routes.push_back(config::RouteConfig{
        .host = "*",
        .prefix = "/api/",
        .upstream = "origin",
        .cache_enabled = true,
        .query_key_mode = config::QueryKeyMode::StripList,
        .query_strip_params = {"utm"},
        .query_sort_params = true,
    });
    cfg->routes.push_back(config::RouteConfig{
        .host = "*",
        .prefix = "/",
        .upstream = "origin",
        .cache_enabled = true,
    });

    Server server(cfg);
    ASSERT_OK(server.start());
    const uint16_t proxy_port = server.bound_port();
    const uint16_t admin_port = server.admin_bound_port();

    auto count_header_occurrences = [](const std::string& raw_head, std::string_view needle) {
        size_t count = 0;
        size_t pos = 0;
        while ((pos = raw_head.find(needle, pos)) != std::string::npos) {
            ++count;
            pos += needle.size();
        }
        return count;
    };

    TestClient c;
    ASSERT_TRUE(c.connect_to(proxy_port));

    // 1. Client A primes /api/items?b=2&utm=ad1&a=1 with X-Request-Id: client-A-secret.
    const auto r_a = c.request(
        "GET /api/items?b=2&utm=ad1&a=1 HTTP/1.1\r\nHost: app.local\r\n"
        "X-Request-Id: client-A-secret\r\n\r\n");
    ASSERT_EQ(r_a.status, 200u);
    EXPECT_EQ(r_a.body, "api-v1");
    EXPECT_EQ(r_a.header("X-Request-Id"), "client-A-secret");
    EXPECT_EQ(count_header_occurrences(r_a.raw_head, "X-Request-Id:"), 1u);
    EXPECT_TRUE(r_a.header("Server-Timing").empty());

    // 2. Client B hits the SAME normalized cached entry with its own X-Request-Id:
    //    MUST NOT leak client-A-secret or duplicate X-Request-Id!
    const auto r_b = c.request(
        "GET /api/items?a=1&b=2 HTTP/1.1\r\nHost: app.local\r\n"
        "X-Request-Id: client-B-id\r\n\r\n");
    ASSERT_EQ(r_b.status, 200u);
    EXPECT_EQ(r_b.body, "api-v1");
    EXPECT_EQ(api_hits.load(), 1);
    EXPECT_EQ(r_b.header("X-Request-Id"), "client-B-id");
    EXPECT_EQ(count_header_occurrences(r_b.raw_head, "X-Request-Id:"), 1u);
    EXPECT_EQ(r_b.raw_head.find("client-A-secret"), std::string::npos);
    EXPECT_TRUE(r_b.header("Server-Timing").empty());

    // 3. Passthrough (no-store) where origin echoes X-Request-Id: MUST emit exactly 1 X-Request-Id
    //    and NO Server-Timing header!
    const auto r_pass = c.request(
        "GET /pass/items HTTP/1.1\r\nHost: app.local\r\n"
        "X-Request-Id: client-C-pass\r\n\r\n");
    ASSERT_EQ(r_pass.status, 200u);
    EXPECT_EQ(r_pass.body, "pass-v1");
    EXPECT_EQ(r_pass.header("X-Request-Id"), "client-C-pass");
    EXPECT_EQ(count_header_occurrences(r_pass.raw_head, "X-Request-Id:"), 1u);
    EXPECT_TRUE(r_pass.header("Server-Timing").empty());

    // 4. Admin /purge with percent-encoded unreserved char (/%61pi/items) + unnormalized query:
    //    canonicalization runs BEFORE route matching -> matches /api/ StripList+sort -> evicts!
    TestClient ac;
    ASSERT_TRUE(ac.connect_to(admin_port));
    const auto pr = ac.request(
        "POST /purge HTTP/1.1\r\nHost: admin\r\nAuthorization: Bearer v221-purge-tok\r\n"
        "X-Purge-Host: app.local\r\nX-Purge-URI: /%61pi/items?b=2&utm=email&a=1\r\n"
        "Content-Length: 0\r\n\r\n");
    ASSERT_EQ(pr.status, 200u);
    EXPECT_TRUE(pr.body.find("\"purged\":1") != std::string::npos);

    const auto r_after = c.request(
        "GET /api/items?a=1&b=2 HTTP/1.1\r\nHost: app.local\r\n\r\n");
    ASSERT_EQ(r_after.status, 200u);
    EXPECT_EQ(r_after.body, "api-v2");
    EXPECT_EQ(api_hits.load(), 2);

    server.shutdown_gracefully();
    origin.stop();
}

TEST(ProxyLoopback, V230IdleProgressSseStreamingAndMaxStreamDuration) {
    // Raw streaming TCP origin sending chunked text/event-stream responses spaced 300ms apart
    // for ~1.8s (exceeding body_timeout=1000ms) so idle-progress refresh & max_stream_duration_ms
    // are verified end-to-end.
    UniqueFd lfd(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
    ASSERT_TRUE(lfd.valid());
    int one = 1;
    (void)::setsockopt(lfd.get(), SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    sockaddr_in sin{};
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = 0;
    ASSERT_EQ(::bind(lfd.get(), reinterpret_cast<const sockaddr*>(&sin), sizeof(sin)), 0);
    ASSERT_EQ(::listen(lfd.get(), 16), 0);
    socklen_t slen = sizeof(sin);
    ASSERT_EQ(::getsockname(lfd.get(), reinterpret_cast<sockaddr*>(&sin), &slen), 0);
    const uint16_t origin_port = ntohs(sin.sin_port);

    std::atomic<bool> stop_origin{false};
    std::atomic<int> sse_origin_hits{0};
    std::jthread origin_thread([&, raw_lfd = lfd.get()]() {
        while (!stop_origin.load(std::memory_order_acquire)) {
            struct pollfd pfd{.fd = raw_lfd, .events = POLLIN, .revents = 0};
            const int pr = ::poll(&pfd, 1, 50);
            if (pr <= 0) continue;
            UniqueFd cfd(::accept4(raw_lfd, nullptr, nullptr, SOCK_CLOEXEC));
            if (!cfd.valid()) continue;

            std::string req;
            char buf[2048];
            while (req.find("\r\n\r\n") == std::string::npos) {
                const ssize_t n = ::recv(cfd.get(), buf, sizeof(buf), 0);
                if (n <= 0) break;
                req.append(buf, static_cast<size_t>(n));
            }
            if (req.find("GET /healthz ") == 0) {
                const std::string_view ok = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                (void)::send(cfd.get(), ok.data(), ok.size(), MSG_NOSIGNAL);
                continue;
            }
            const bool is_capped = (req.find("GET /capped") == 0);
            const int total_chunks = is_capped ? 12 : 6;
            if (!is_capped) {
                sse_origin_hits.fetch_add(1, std::memory_order_relaxed);
            }
            const std::string_view hdr =
                "HTTP/1.1 200 OK\r\n"
                "Content-Type: text/event-stream; charset=utf-8\r\n"
                "Cache-Control: public, max-age=60\r\n"
                "Transfer-Encoding: chunked\r\n"
                "Connection: close\r\n\r\n";
            if (::send(cfd.get(), hdr.data(), hdr.size(), MSG_NOSIGNAL) <= 0) continue;

            bool broken = false;
            for (int i = 0; i < total_chunks && !stop_origin.load(std::memory_order_acquire); ++i) {
                std::this_thread::sleep_for(std::chrono::milliseconds(300));
                const std::string payload = std::format("data: ev{}\n\n", i);
                const std::string chunk = std::format("{:x}\r\n{}\r\n", payload.size(), payload);
                if (::send(cfd.get(), chunk.data(), chunk.size(), MSG_NOSIGNAL) <= 0) {
                    broken = true;
                    break;
                }
            }
            if (!broken) {
                const std::string_view fin = "0\r\n\r\n";
                (void)::send(cfd.get(), fin.data(), fin.size(), MSG_NOSIGNAL);
            }
        }
    });

    auto cfg = std::make_shared<config::Config>();
    cfg->server.listen = config::EndpointAddr{"127.0.0.1", 0};
    cfg->server.workers = 1;
    cfg->server.reuseport = false;
    cfg->server.cpu_affinity = false;
    cfg->server.log_level = LogLevel::Error;
    cfg->server.shutdown_grace = std::chrono::milliseconds(1500);
    cfg->cache.enabled = true;
    cfg->cache.l0.enabled = true;
    cfg->cache.l1.shards = 4;
    cfg->cache.l1.max_bytes = 8ULL * 1024 * 1024;
    cfg->cache.max_object_bytes = 256 * 1024;

    config::UpstreamConfig up;
    up.name = "sse_origin";
    up.servers.push_back(config::EndpointAddr{"127.0.0.1", origin_port});
    up.header_timeout = std::chrono::milliseconds(2000);
    up.body_timeout = std::chrono::milliseconds(1000); // 1s idle timeout < 1.8s total stream!
    up.health_check_interval = std::chrono::milliseconds(60'000);
    cfg->upstreams.push_back(up);

    cfg->routes.push_back(config::RouteConfig{
        .host = "*",
        .prefix = "/capped",
        .upstream = "sse_origin",
        .cache_enabled = true,
        .max_stream_duration_ms = 1200,
    });
    cfg->routes.push_back(config::RouteConfig{
        .host = "*",
        .prefix = "/",
        .upstream = "sse_origin",
        .cache_enabled = true,
        .max_stream_duration_ms = 0, // unlimited; idle-progress timeout only
    });

    Server server(cfg);
    ASSERT_OK(server.start());
    const uint16_t proxy_port = server.bound_port();

    // 1. /sse lasts ~1.8s (> 1s body_timeout) and completes cleanly with all 6 chunks!
    {
        TestClient c;
        ASSERT_TRUE(c.connect_to(proxy_port));
        const auto r = c.request("GET /sse HTTP/1.1\r\nHost: app.local\r\nConnection: close\r\n\r\n");
        ASSERT_EQ(r.status, 200u);
        for (int i = 0; i < 6; ++i) {
            EXPECT_NE(r.body.find(std::format("data: ev{}\n\n", i)), std::string::npos);
        }
    }

    // 2. Second /sse request MUST hit origin again (text/event-stream is never buffered/cached!).
    {
        TestClient c;
        ASSERT_TRUE(c.connect_to(proxy_port));
        const auto r = c.request("GET /sse HTTP/1.1\r\nHost: app.local\r\nConnection: close\r\n\r\n");
        ASSERT_EQ(r.status, 200u);
        EXPECT_EQ(sse_origin_hits.load(), 2);
    }

    // 3. /capped (max_stream_duration_ms = 1200ms) hard-caps the 3.6s stream early!
    {
        TestClient c;
        ASSERT_TRUE(c.connect_to(proxy_port));
        const auto t0 = std::chrono::steady_clock::now();
        const auto r =
            c.request("GET /capped HTTP/1.1\r\nHost: app.local\r\nConnection: close\r\n\r\n");
        const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                    std::chrono::steady_clock::now() - t0)
                                    .count();
        EXPECT_EQ(r.status, 200u);
        EXPECT_LT(elapsed_ms, 2800);
        EXPECT_EQ(r.body.find("data: ev11\n\n"), std::string::npos);
    }

    stop_origin.store(true, std::memory_order_release);
    server.shutdown_gracefully();
}

TEST(ProxyLoopback, V230Upstream5xxRetryBudgetAndHappyEyeballs) {
    // 1. RFC 8305 §4 Happy Eyeballs family interleaving in build_runtime_snapshot().
    {
        auto he_cfg = std::make_shared<config::Config>();
        config::UpstreamConfig u;
        u.name = "dual";
        u.happy_eyeballs = true;
        u.servers = {
            config::EndpointAddr{"127.0.0.1", 8080},
            config::EndpointAddr{"127.0.0.2", 8080},
            config::EndpointAddr{"::1", 8080},
            config::EndpointAddr{"::2", 8080},
        };
        he_cfg->upstreams.push_back(u);
        he_cfg->routes.push_back(config::RouteConfig{.host = "*", .prefix = "/", .upstream = "dual"});

        auto snap = build_runtime_snapshot(he_cfg);
        ASSERT_OK(snap);
        ASSERT_EQ((*snap)->clusters[0].backends.size(), 4u);
        EXPECT_EQ((*snap)->clusters[0].backends[0].resolved.addr.ss_family, AF_INET6);
        EXPECT_EQ((*snap)->clusters[0].backends[1].resolved.addr.ss_family, AF_INET);
        EXPECT_EQ((*snap)->clusters[0].backends[2].resolved.addr.ss_family, AF_INET6);
        EXPECT_EQ((*snap)->clusters[0].backends[3].resolved.addr.ss_family, AF_INET);

        // With happy_eyeballs = false, original order is preserved.
        he_cfg->upstreams[0].happy_eyeballs = false;
        auto snap_off = build_runtime_snapshot(he_cfg);
        ASSERT_OK(snap_off);
        EXPECT_EQ((*snap_off)->clusters[0].backends[0].resolved.addr.ss_family, AF_INET);
        EXPECT_EQ((*snap_off)->clusters[0].backends[1].resolved.addr.ss_family, AF_INET);
        EXPECT_EQ((*snap_off)->clusters[0].backends[2].resolved.addr.ss_family, AF_INET6);
        EXPECT_EQ((*snap_off)->clusters[0].backends[3].resolved.addr.ss_family, AF_INET6);
    }

    // 2. End-to-end idempotent 503 retry, POST non-retry, and retry_budget_percent = 0 enforcement.
    std::atomic<int> bad_hits{0};
    std::atomic<int> good_hits{0};
    MockOrigin bad_origin([&](const ParsedHead& req, std::string_view base) -> std::string {
        if (req.path.view(base) == "/healthz") {
            return "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        }
        bad_hits.fetch_add(1, std::memory_order_relaxed);
        return "HTTP/1.1 503 Service Unavailable\r\nCache-Control: no-store\r\nContent-Length: 4\r\n\r\ndown";
    });
    MockOrigin good_origin([&](const ParsedHead& req, std::string_view base) -> std::string {
        if (req.path.view(base) == "/healthz") {
            return "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        }
        good_hits.fetch_add(1, std::memory_order_relaxed);
        return "HTTP/1.1 200 OK\r\nCache-Control: no-store\r\nContent-Length: 7\r\n\r\nhealthy";
    });
    const uint16_t bad_port = bad_origin.start();
    const uint16_t good_port = good_origin.start();
    ASSERT_GT(bad_port, 0u);
    ASSERT_GT(good_port, 0u);

    auto cfg = std::make_shared<config::Config>();
    cfg->server.listen = config::EndpointAddr{"127.0.0.1", 0};
    cfg->server.workers = 1;
    cfg->server.reuseport = false;
    cfg->server.cpu_affinity = false;
    cfg->server.log_level = LogLevel::Error;
    cfg->server.shutdown_grace = std::chrono::milliseconds(1500);
    cfg->cache.enabled = true;

    config::UpstreamConfig u_retry;
    u_retry.name = "retry_up";
    u_retry.balancer = config::BalancerPolicy::RoundRobin;
    u_retry.servers = {
        config::EndpointAddr{"127.0.0.1", bad_port},
        config::EndpointAddr{"127.0.0.1", good_port},
    };
    u_retry.retry_on_5xx = true;
    u_retry.max_retries = 1;
    u_retry.retry_budget_percent = 20;
    u_retry.passive_fail_threshold = 100; // keep both eligible so RR hits bad_origin deterministically
    u_retry.health_check_interval = std::chrono::milliseconds(60'000);
    cfg->upstreams.push_back(u_retry);

    config::UpstreamConfig u_nobudget = u_retry;
    u_nobudget.name = "nobudget_up";
    u_nobudget.retry_budget_percent = 0; // 0% budget denies all 5xx retries
    cfg->upstreams.push_back(u_nobudget);

    cfg->routes.push_back(config::RouteConfig{
        .host = "*", .prefix = "/nobudget", .upstream = "nobudget_up", .cache_enabled = false});
    cfg->routes.push_back(config::RouteConfig{
        .host = "*", .prefix = "/", .upstream = "retry_up", .cache_enabled = false});

    Server server(cfg);
    ASSERT_OK(server.start());
    const uint16_t proxy_port = server.bound_port();

    TestClient c;
    ASSERT_TRUE(c.connect_to(proxy_port));

    // GET #1 hits bad_origin (RR idx 0) -> 503 -> retries to good_origin -> 200 "healthy"!
    const auto r_get = c.request("GET /item HTTP/1.1\r\nHost: app.local\r\n\r\n");
    ASSERT_EQ(r_get.status, 200u);
    EXPECT_EQ(r_get.body, "healthy");
    EXPECT_EQ(bad_hits.load(), 1);
    EXPECT_EQ(good_hits.load(), 1);

    // Send 2 POSTs under RoundRobin: one hits good_origin (200), one hits bad_origin (503) and
    // MUST NOT retry onto good_origin!
    const auto r_post1 = c.request(
        "POST /submit HTTP/1.1\r\nHost: app.local\r\nContent-Length: 2\r\n\r\nhi");
    const auto r_post2 = c.request(
        "POST /submit HTTP/1.1\r\nHost: app.local\r\nContent-Length: 2\r\n\r\nhi");
    EXPECT_TRUE((r_post1.status == 200u && r_post2.status == 503u) ||
                (r_post1.status == 503u && r_post2.status == 200u));
    EXPECT_EQ(bad_hits.load(), 2);
    EXPECT_EQ(good_hits.load(), 2);

    // Zero retry budget (/nobudget): GET hits bad_origin -> retry denied -> returns 503!
    const auto r_nb = c.request("GET /nobudget/x HTTP/1.1\r\nHost: app.local\r\n\r\n");
    ASSERT_EQ(r_nb.status, 503u);
    EXPECT_EQ(r_nb.body, "down");

    server.shutdown_gracefully();
    bad_origin.stop();
    good_origin.stop();
}

TEST(ProxyLoopback, V230AccessLogL0FastPathAndReadinessPolicies) {
    MockOrigin origin([](const ParsedHead& req, std::string_view base) -> std::string {
        if (req.path.view(base) == "/healthz") {
            return "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        }
        return "HTTP/1.1 200 OK\r\nCache-Control: public, max-age=60\r\nContent-Length: 7\r\n\r\nl0-body";
    });
    const uint16_t origin_port = origin.start();
    ASSERT_GT(origin_port, 0u);

    // Pick a closed port for an optional down cluster.
    uint16_t closed_port = 0;
    {
        UniqueFd tmp(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
        ASSERT_TRUE(tmp.valid());
        sockaddr_in sin{};
        sin.sin_family = AF_INET;
        sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sin.sin_port = 0;
        ASSERT_EQ(::bind(tmp.get(), reinterpret_cast<const sockaddr*>(&sin), sizeof(sin)), 0);
        socklen_t slen = sizeof(sin);
        ASSERT_EQ(::getsockname(tmp.get(), reinterpret_cast<sockaddr*>(&sin), &slen), 0);
        closed_port = ntohs(sin.sin_port);
    }

    std::FILE* log_fp = std::tmpfile();
    ASSERT_TRUE(log_fp != nullptr);
    struct LogSinkGuard {
        std::FILE* fp;
        ~LogSinkGuard() {
            Logger::instance().set_sink_for_test(nullptr);
            if (fp) std::fclose(fp);
        }
    } log_guard{log_fp};
    Logger::instance().set_sink_for_test(log_fp, /*allow_async=*/false);

    auto cfg = std::make_shared<config::Config>();
    cfg->server.listen = config::EndpointAddr{"127.0.0.1", 0};
    cfg->server.workers = 1;
    cfg->server.reuseport = false;
    cfg->server.cpu_affinity = false;
    cfg->server.log_level = LogLevel::Info;
    cfg->server.access_log = true;
    cfg->server.emit_request_id_header = false; // Decoupled from access_log -> L0 fast path!
    cfg->server.shutdown_grace = std::chrono::milliseconds(1500);

    cfg->admin.enabled = true;
    cfg->admin.listen = config::EndpointAddr{"127.0.0.1", 0};
    cfg->admin.readiness_policy = config::ReadinessPolicy::RequiredClusters;

    cfg->cache.enabled = true;
    cfg->cache.l0.enabled = true;
    cfg->cache.l1.shards = 4;
    cfg->cache.l1.max_bytes = 8ULL * 1024 * 1024;
    cfg->cache.max_object_bytes = 256 * 1024;

    config::UpstreamConfig u_primary;
    u_primary.name = "primary";
    u_primary.servers = {config::EndpointAddr{"127.0.0.1", origin_port}};
    u_primary.required_for_readyz = true;
    u_primary.health_check_interval = std::chrono::milliseconds(100);
    u_primary.health_fall = 1;
    u_primary.health_rise = 1;
    cfg->upstreams.push_back(u_primary);

    config::UpstreamConfig u_opt;
    u_opt.name = "optional";
    u_opt.servers = {config::EndpointAddr{"127.0.0.1", closed_port}};
    u_opt.required_for_readyz = false;
    u_opt.health_check_interval = std::chrono::milliseconds(100);
    u_opt.health_check_timeout = std::chrono::milliseconds(100);
    u_opt.health_fall = 1;
    u_opt.health_rise = 1;
    cfg->upstreams.push_back(u_opt);

    cfg->routes.push_back(config::RouteConfig{
        .host = "*", .prefix = "/", .upstream = "primary", .cache_enabled = true});

    Server server(cfg);
    ASSERT_OK(server.start());
    const uint16_t proxy_port = server.bound_port();
    const uint16_t admin_port = server.admin_bound_port();

    auto admin_req = [&](std::string_view raw) -> SimpleResponse {
        TestClient ac;
        if (!ac.connect_to(admin_port)) return {};
        return ac.request(raw);
    };

    // 1. Prime cache then hit L0 with access_log=true & emit_request_id_header=false:
    //    NO X-Request-Id header on wire, L0 hit counter increments, comp=access logs req_id!
    {
        TestClient c;
        ASSERT_TRUE(c.connect_to(proxy_port));
        const auto r1 = c.request("GET /l0-fast HTTP/1.1\r\nHost: app.local\r\n\r\n");
        ASSERT_EQ(r1.status, 200u);
        EXPECT_EQ(r1.body, "l0-body");
        EXPECT_TRUE(r1.header("X-Request-Id").empty());

        // Warm through L1 2-hit admission filter into L0, then hit L0 inline fast path!
        for (int i = 0; i < 4; ++i) {
            const auto rh = c.request("GET /l0-fast HTTP/1.1\r\nHost: app.local\r\n\r\n");
            ASSERT_EQ(rh.status, 200u);
            EXPECT_EQ(rh.body, "l0-body");
            EXPECT_TRUE(rh.header("X-Request-Id").empty());
        }
        EXPECT_GE(server.stats_snapshot().l0_hits, 1ULL);

        // Client-provided X-Request-Id IS still echoed on the response wire.
        const auto r3 = c.request(
            "GET /l0-fast HTTP/1.1\r\nHost: app.local\r\nX-Request-Id: client-echo-9\r\n\r\n");
        ASSERT_EQ(r3.status, 200u);
        EXPECT_EQ(r3.header("X-Request-Id"), "client-echo-9");
    }

    // 2. Wait for optional cluster health check to mark it down -> /readyz stays 200 under RequiredClusters!
    const std::string opt_down_needle = std::format(
        "httpccache_upstream_backend_up{{cluster=\"optional\",backend=\"127.0.0.1:{}\"}} 0\n",
        closed_port);
    bool opt_marked_down = false;
    for (int i = 0; i < 60; ++i) {
        const auto m = admin_req("GET /metrics HTTP/1.1\r\nHost: admin\r\n\r\n");
        if (m.body.find(opt_down_needle) != std::string::npos) {
            opt_marked_down = true;
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    ASSERT_TRUE(opt_marked_down);
    EXPECT_EQ(admin_req("GET /readyz HTTP/1.1\r\nHost: admin\r\n\r\n").status, 200u);

    // 3. Live reload to AllClusters -> /readyz flips to 503!
    config::Config cand = *cfg;
    cand.admin.readiness_policy = config::ReadinessPolicy::AllClusters;
    ASSERT_OK(server.reload_from_config(cand));
    EXPECT_EQ(admin_req("GET /readyz HTTP/1.1\r\nHost: admin\r\n\r\n").status, 503u);

    // 4. Live reload to DrainOnly -> /readyz flips back to 200!
    cand.admin.readiness_policy = config::ReadinessPolicy::DrainOnly;
    ASSERT_OK(server.reload_from_config(cand));
    EXPECT_EQ(admin_req("GET /readyz HTTP/1.1\r\nHost: admin\r\n\r\n").status, 200u);

    server.shutdown_gracefully();
    origin.stop();

    std::fflush(log_fp);
    std::rewind(log_fp);
    std::string logs;
    char lbuf[1024];
    while (size_t n = std::fread(lbuf, 1, sizeof(lbuf), log_fp)) {
        logs.append(lbuf, n);
    }
    EXPECT_NE(logs.find("comp=access"), std::string::npos);
    EXPECT_NE(logs.find("cache=l0_hit"), std::string::npos);
    EXPECT_NE(logs.find("req_id=client-echo-9"), std::string::npos);
}

TEST(ProxyLoopback, V240ShieldIpAclDetectOnlyAndLiveReload) {
    MockOrigin origin([](const ParsedHead& req, std::string_view base) -> std::string {
        if (req.path.view(base) == "/healthz") {
            return "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        }
        return "HTTP/1.1 200 OK\r\nCache-Control: no-store\r\nContent-Length: 5\r\n\r\nhello";
    });
    const uint16_t origin_port = origin.start();
    ASSERT_GT(origin_port, 0u);

    std::FILE* log_fp = std::tmpfile();
    ASSERT_TRUE(log_fp != nullptr);
    struct LogSinkGuard {
        std::FILE* fp;
        ~LogSinkGuard() {
            Logger::instance().set_sink_for_test(nullptr);
            if (fp) std::fclose(fp);
        }
    } log_guard{log_fp};
    Logger::instance().set_sink_for_test(log_fp, /*allow_async=*/false);

    auto cfg = std::make_shared<config::Config>();
    cfg->server.listen = config::EndpointAddr{"127.0.0.1", 0};
    cfg->server.workers = 1;
    cfg->server.reuseport = false;
    cfg->server.cpu_affinity = false;
    cfg->server.log_level = LogLevel::Info;
    cfg->server.shutdown_grace = std::chrono::milliseconds(1500);
    cfg->cache.enabled = false;

    cfg->shield.enabled = true;
    cfg->shield.mode = config::ShieldMode::Enforce;
    cfg->shield.ip_denylist.push_back(*config::parse_cidr("127.0.0.1/32"));

    config::UpstreamConfig u;
    u.name = "origin";
    u.servers = {config::EndpointAddr{"127.0.0.1", origin_port}};
    u.health_check_interval = std::chrono::milliseconds(60'000);
    cfg->upstreams.push_back(u);
    cfg->routes.push_back(config::RouteConfig{
        .host = "*", .prefix = "/", .upstream = "origin", .cache_enabled = false});

    Server server(cfg);
    ASSERT_OK(server.start());
    const uint16_t proxy_port = server.bound_port();

    // 1. Denied IP is dropped pre-HTTP at accept(); client sees EOF/reset (status 0).
    {
        TestClient c;
        ASSERT_TRUE(c.connect_to(proxy_port));
        const auto r = c.request("GET /ok HTTP/1.1\r\nHost: app.local\r\n\r\n");
        EXPECT_EQ(r.status, 0u);
    }
    bool saw_deny = false;
    for (int i = 0; i < 40; ++i) {
        if (server.stats_snapshot().shield_ip_denied >= 1ULL) {
            saw_deny = true;
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    EXPECT_TRUE(saw_deny);

    // 2. Live reload adding ip_allowlist (overrides ip_denylist) -> 200 OK!
    config::Config cand = *cfg;
    cand.shield.ip_allowlist.push_back(*config::parse_cidr("127.0.0.1/32"));
    ASSERT_OK(server.reload_from_config(cand));
    bool got_200 = false;
    for (int i = 0; i < 40; ++i) {
        TestClient c;
        if (c.connect_to(proxy_port)) {
            const auto r = c.request("GET /ok HTTP/1.1\r\nHost: app.local\r\n\r\n");
            if (r.status == 200u && r.body == "hello") {
                got_200 = true;
                break;
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    ASSERT_TRUE(got_200);

    // 3. Live reload clearing allowlist and switching to DetectOnly shadow mode -> 200 OK + shadow match!
    cand.shield.ip_allowlist.clear();
    cand.shield.mode = config::ShieldMode::DetectOnly;
    ASSERT_OK(server.reload_from_config(cand));
    bool saw_shadow = false;
    for (int i = 0; i < 40; ++i) {
        TestClient c;
        ASSERT_TRUE(c.connect_to(proxy_port));
        const auto r = c.request("GET /ok HTTP/1.1\r\nHost: app.local\r\n\r\n");
        if (r.status == 200u && r.body == "hello" &&
            server.stats_snapshot().shield_shadow_matches >= 1ULL) {
            saw_shadow = true;
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    ASSERT_TRUE(saw_shadow);

    server.shutdown_gracefully();
    origin.stop();

    std::fflush(log_fp);
    std::rewind(log_fp);
    std::string logs;
    char lbuf[1024];
    while (size_t n = std::fread(lbuf, 1, sizeof(lbuf), log_fp)) {
        logs.append(lbuf, n);
    }
    EXPECT_NE(logs.find("level=info comp=shield"), std::string::npos);
    EXPECT_EQ(logs.find("level=warn comp=shield"), std::string::npos);
    EXPECT_EQ(logs.find("level=error comp=shield"), std::string::npos);
}

TEST(ProxyLoopback, V240ShieldRateLimit4xxThrottleAndDeclarativeRules) {
    MockOrigin origin([](const ParsedHead& req, std::string_view base) -> std::string {
        const std::string_view p = req.path.view(base);
        if (p == "/healthz") {
            return "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        }
        if (p == "/missing") {
            return "HTTP/1.1 404 Not Found\r\nCache-Control: no-store\r\nContent-Length: 4\r\n\r\nnope";
        }
        return "HTTP/1.1 200 OK\r\nCache-Control: no-store\r\nContent-Length: 2\r\n\r\nok";
    });
    const uint16_t origin_port = origin.start();
    ASSERT_GT(origin_port, 0u);

    auto cfg = std::make_shared<config::Config>();
    cfg->server.listen = config::EndpointAddr{"127.0.0.1", 0};
    cfg->server.workers = 1;
    cfg->server.reuseport = false;
    cfg->server.cpu_affinity = false;
    cfg->server.log_level = LogLevel::Error;
    cfg->server.shutdown_grace = std::chrono::milliseconds(1500);
    cfg->cache.enabled = false;

    cfg->shield.enabled = true;
    cfg->shield.mode = config::ShieldMode::Enforce;
    {
        config::ShieldRuleConfig r;
        r.name = "deny-put";
        r.deny_methods = {"PUT"};
        r.status = 405;
        cfg->shield.rules.push_back(std::move(r));
    }
    {
        config::ShieldRuleConfig r;
        r.name = "deny-wp";
        r.path_prefixes = {"/wp-admin"};
        r.status = 403;
        cfg->shield.rules.push_back(std::move(r));
    }
    {
        config::ShieldRuleConfig r;
        r.name = "deny-ua";
        r.user_agent_contains = {"badbot"};
        r.status = 403;
        cfg->shield.rules.push_back(std::move(r));
    }
    {
        config::ShieldRuleConfig r;
        r.name = "deny-hdr";
        r.header_name = "X-Evil";
        r.header_contains = {"exploit"};
        r.status = 403;
        cfg->shield.rules.push_back(std::move(r));
    }
    {
        config::ShieldRuleConfig r;
        r.name = "deny-big-query";
        r.max_query_bytes = 10;
        r.status = 403;
        cfg->shield.rules.push_back(std::move(r));
    }

    config::UpstreamConfig u;
    u.name = "origin";
    u.servers = {config::EndpointAddr{"127.0.0.1", origin_port}};
    u.health_check_interval = std::chrono::milliseconds(60'000);
    cfg->upstreams.push_back(u);
    cfg->routes.push_back(config::RouteConfig{
        .host = "*", .prefix = "/", .upstream = "origin", .cache_enabled = false});

    Server server(cfg);
    ASSERT_OK(server.start());
    const uint16_t proxy_port = server.bound_port();

    // 1. Declarative L7 rules
    {
        TestClient c;
        ASSERT_TRUE(c.connect_to(proxy_port));
        EXPECT_EQ(c.request("GET /ok?a=1 HTTP/1.1\r\nHost: app.local\r\n\r\n").status, 200u);
        EXPECT_EQ(c.request("PUT /ok HTTP/1.1\r\nHost: app.local\r\nContent-Length: 0\r\n\r\n").status,
                  405u);
        EXPECT_EQ(c.request("GET /wp-admin/login HTTP/1.1\r\nHost: app.local\r\n\r\n").status, 403u);
        EXPECT_EQ(c.request("GET /ok HTTP/1.1\r\nHost: app.local\r\nUser-Agent: BadBot/2.0\r\n\r\n")
                      .status,
                  403u);
        EXPECT_EQ(
            c.request("GET /ok HTTP/1.1\r\nHost: app.local\r\nX-Evil: try-EXPLOIT-now\r\n\r\n")
                .status,
            403u);
        EXPECT_EQ(c.request("GET /ok?0123456789abcdef HTTP/1.1\r\nHost: app.local\r\n\r\n").status,
                  403u);
        EXPECT_EQ(server.stats_snapshot().shield_rule_blocked, 5ULL);
    }

    // 2. Live reload to per-IP RPS rate limit (2 RPS, burst 2) -> 429 + Retry-After!
    config::Config cand = *cfg;
    cand.shield.rules.clear();
    cand.shield.max_requests_per_sec = 2;
    cand.shield.request_burst = 2;
    ASSERT_OK(server.reload_from_config(cand));
    // Wait until worker consumes snapshot before bursting
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    {
        TestClient c;
        ASSERT_TRUE(c.connect_to(proxy_port));
        int ok_count = 0;
        int rl_count = 0;
        std::string retry_after;
        for (int i = 0; i < 6; ++i) {
            const auto r = c.request("GET /ok HTTP/1.1\r\nHost: app.local\r\n\r\n");
            if (r.status == 200u) {
                ++ok_count;
            } else if (r.status == 429u) {
                ++rl_count;
                retry_after = r.header("Retry-After");
            }
        }
        EXPECT_GE(ok_count, 1);
        EXPECT_GE(rl_count, 1);
        EXPECT_FALSE(retry_after.empty());
        EXPECT_GE(server.stats_snapshot().shield_rate_limited, 1ULL);
        EXPECT_GE(server.stats_snapshot().status_429, 1ULL);
    }

    // 3. Live reload adding ip_allowlist -> bypasses RPS rate limit completely!
    cand.shield.ip_allowlist.push_back(*config::parse_cidr("127.0.0.1/32"));
    ASSERT_OK(server.reload_from_config(cand));
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    {
        TestClient c;
        ASSERT_TRUE(c.connect_to(proxy_port));
        for (int i = 0; i < 6; ++i) {
            EXPECT_EQ(c.request("GET /ok HTTP/1.1\r\nHost: app.local\r\n\r\n").status, 200u);
        }
    }

    // 4. Live reload to 4xx burst throttling (max_4xx_per_sec = 1, burst = 1):
    //    bursting /missing (origin 404) triggers 429 + Retry-After on subsequent /ok!
    cand.shield.ip_allowlist.clear();
    cand.shield.max_requests_per_sec = 0;
    cand.shield.request_burst = 0;
    cand.shield.max_4xx_per_sec = 1;
    cand.shield.error_4xx_burst = 1;
    ASSERT_OK(server.reload_from_config(cand));
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    {
        TestClient c;
        ASSERT_TRUE(c.connect_to(proxy_port));
        EXPECT_EQ(c.request("GET /missing HTTP/1.1\r\nHost: app.local\r\n\r\n").status, 404u);
        EXPECT_EQ(c.request("GET /missing HTTP/1.1\r\nHost: app.local\r\n\r\n").status, 404u);
        const auto r_throttled = c.request("GET /ok HTTP/1.1\r\nHost: app.local\r\n\r\n");
        EXPECT_EQ(r_throttled.status, 429u);
        EXPECT_FALSE(r_throttled.header("Retry-After").empty());
    }

    server.shutdown_gracefully();
    origin.stop();
}

TEST(ProxyLoopback, V30ZeroCopyRange206And416AndIfRangeAndMultiRangeFallback) {
    const std::string full_body = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    ASSERT_EQ(full_body.size(), 36u);

    std::atomic<int> blob_hits{0};
    std::atomic<int> miss_range_hits{0};

    MockOrigin origin([&](const ParsedHead& req, std::string_view req_base) {
        const std::string_view target = req.raw_target.view(req_base);
        const auto range_hdr = req.find_header(req_base, "Range");
        if (target == "/blob") {
            blob_hits.fetch_add(1, std::memory_order_relaxed);
            if (range_hdr) {
                const std::string body = "origin-multi-range";
                return std::format(
                    "HTTP/1.1 200 OK\r\n"
                    "Content-Type: text/plain\r\n"
                    "X-Origin-Range-Fallback: 1\r\n"
                    "Content-Length: {}\r\n"
                    "Connection: keep-alive\r\n\r\n{}",
                    body.size(), body);
            }
            const std::string now_date = http::format_http_date(static_cast<int64_t>(std::time(nullptr)));
            return std::format(
                "HTTP/1.1 200 OK\r\n"
                "Content-Type: application/octet-stream\r\n"
                "Cache-Control: public, max-age=60\r\n"
                "Date: {}\r\n"
                "ETag: \"blob-v1\"\r\n"
                "Last-Modified: Wed, 21 Oct 2015 07:28:00 GMT\r\n"
                "Content-Length: {}\r\n"
                "Connection: keep-alive\r\n\r\n{}",
                now_date, full_body.size(), full_body);
        }
        if (target == "/weak-lm") {
            const std::string now_date = http::format_http_date(static_cast<int64_t>(std::time(nullptr)));
            return std::format(
                "HTTP/1.1 200 OK\r\n"
                "Content-Type: application/octet-stream\r\n"
                "Cache-Control: public, max-age=60\r\n"
                "Date: {}\r\n"
                "Last-Modified: {}\r\n"
                "Content-Length: {}\r\n"
                "Connection: keep-alive\r\n\r\n{}",
                now_date, now_date, full_body.size(), full_body);
        }
        if (target == "/miss-range") {
            miss_range_hits.fetch_add(1, std::memory_order_relaxed);
            const std::string body = "0123";
            return std::format(
                "HTTP/1.1 206 Partial Content\r\n"
                "Content-Range: bytes 0-3/36\r\n"
                "Content-Length: {}\r\n"
                "Connection: keep-alive\r\n\r\n{}",
                body.size(), body);
        }
        return std::string(
            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n");
    });
    const uint16_t origin_port = origin.start();
    ASSERT_GT(origin_port, 0u);

    auto cfg = std::make_shared<config::Config>();
    cfg->server.listen = config::EndpointAddr{"127.0.0.1", 0};
    cfg->server.workers = 1;
    cfg->server.shutdown_grace = std::chrono::milliseconds(1500);
    cfg->cache.enabled = true;
    cfg->cache.serve_range_from_cache = true;

    config::UpstreamConfig u;
    u.name = "origin";
    u.servers = {config::EndpointAddr{"127.0.0.1", origin_port}};
    u.health_check_interval = std::chrono::milliseconds(60'000);
    cfg->upstreams.push_back(u);
    cfg->routes.push_back(config::RouteConfig{
        .host = "*", .prefix = "/", .upstream = "origin", .cache_enabled = true});

    Server server(cfg);
    ASSERT_OK(server.start());
    const uint16_t proxy_port = server.bound_port();

    TestClient c;
    ASSERT_TRUE(c.connect_to(proxy_port));

    // 1. Warm cache with full 200 response.
    {
        const auto r = c.request("GET /blob HTTP/1.1\r\nHost: range.local\r\n\r\n");
        EXPECT_EQ(r.status, 200u);
        EXPECT_EQ(r.body, full_body);
        EXPECT_EQ(blob_hits.load(), 1);
    }

    // 2. Single explicit byte range -> 206 Partial Content from cache.
    {
        const auto r = c.request(
            "GET /blob HTTP/1.1\r\nHost: range.local\r\nRange: bytes=0-9\r\n\r\n");
        EXPECT_EQ(r.status, 206u);
        EXPECT_EQ(r.header("Content-Range"), "bytes 0-9/36");
        EXPECT_EQ(r.header("Accept-Ranges"), "bytes");
        EXPECT_EQ(r.header("Content-Length"), "10");
        EXPECT_TRUE(r.header("Cache-Status").find("hit") != std::string::npos);
        EXPECT_EQ(r.body, "0123456789");
        EXPECT_EQ(blob_hits.load(), 1);
    }

    // 3. Open-ended range & suffix range -> 206 Partial Content from cache.
    {
        const auto r1 = c.request(
            "GET /blob HTTP/1.1\r\nHost: range.local\r\nRange: bytes=30-\r\n\r\n");
        EXPECT_EQ(r1.status, 206u);
        EXPECT_EQ(r1.header("Content-Range"), "bytes 30-35/36");
        EXPECT_EQ(r1.body, "UVWXYZ");

        const auto r2 = c.request(
            "GET /blob HTTP/1.1\r\nHost: range.local\r\nRange: bytes=-6\r\n\r\n");
        EXPECT_EQ(r2.status, 206u);
        EXPECT_EQ(r2.header("Content-Range"), "bytes 30-35/36");
        EXPECT_EQ(r2.body, "UVWXYZ");
        EXPECT_EQ(blob_hits.load(), 1);
    }

    // 4. Unsatisfiable range -> 416 Range Not Satisfiable with Content-Range: bytes */36.
    {
        const auto r = c.request(
            "GET /blob HTTP/1.1\r\nHost: range.local\r\nRange: bytes=100-200\r\n\r\n");
        EXPECT_EQ(r.status, 416u);
        EXPECT_EQ(r.header("Content-Range"), "bytes */36");
        EXPECT_EQ(r.header("Content-Length"), "0");
        EXPECT_TRUE(r.body.empty());
        EXPECT_EQ(blob_hits.load(), 1);
    }

    // 5. If-Range strong ETag match -> 206; weak ETag or mismatched ETag -> full 200!
    {
        const auto r_strong = c.request(
            "GET /blob HTTP/1.1\r\nHost: range.local\r\n"
            "Range: bytes=0-4\r\nIf-Range: \"blob-v1\"\r\n\r\n");
        EXPECT_EQ(r_strong.status, 206u);
        EXPECT_EQ(r_strong.body, "01234");

        const auto r_weak = c.request(
            "GET /blob HTTP/1.1\r\nHost: range.local\r\n"
            "Range: bytes=0-4\r\nIf-Range: W/\"blob-v1\"\r\n\r\n");
        EXPECT_EQ(r_weak.status, 200u);
        EXPECT_EQ(r_weak.body, full_body);

        const auto r_mismatch = c.request(
            "GET /blob HTTP/1.1\r\nHost: range.local\r\n"
            "Range: bytes=0-4\r\nIf-Range: \"other-etag\"\r\n\r\n");
        EXPECT_EQ(r_mismatch.status, 200u);
        EXPECT_EQ(r_mismatch.body, full_body);
        EXPECT_EQ(blob_hits.load(), 1);
    }

    // 6. If-Range HTTP-date match -> 206; mismatched date -> full 200!
    {
        const auto r_match = c.request(
            "GET /blob HTTP/1.1\r\nHost: range.local\r\n"
            "Range: bytes=10-14\r\nIf-Range: Wed, 21 Oct 2015 07:28:00 GMT\r\n\r\n");
        EXPECT_EQ(r_match.status, 206u);
        EXPECT_EQ(r_match.body, "ABCDE");

        const auto r_miss = c.request(
            "GET /blob HTTP/1.1\r\nHost: range.local\r\n"
            "Range: bytes=10-14\r\nIf-Range: Thu, 22 Oct 2015 07:28:00 GMT\r\n\r\n");
        EXPECT_EQ(r_miss.status, 200u);
        EXPECT_EQ(r_miss.body, full_body);
        EXPECT_EQ(blob_hits.load(), 1);

        // RFC 9110 §8.8.2.2 / §13.1.5: Last-Modified with Date - Last-Modified < 1s is a WEAK
        // validator and MUST serve full 200 rather than 206 on If-Range HTTP-date!
        const auto r_warm_weak = c.request("GET /weak-lm HTTP/1.1\r\nHost: range.local\r\n\r\n");
        EXPECT_EQ(r_warm_weak.status, 200u);
        const std::string weak_lm = r_warm_weak.header("Last-Modified");
        ASSERT_FALSE(weak_lm.empty());
        const auto r_weak_date = c.request(std::format(
            "GET /weak-lm HTTP/1.1\r\nHost: range.local\r\n"
            "Range: bytes=10-14\r\nIf-Range: {}\r\n\r\n", weak_lm));
        EXPECT_EQ(r_weak_date.status, 200u);
        EXPECT_EQ(r_weak_date.body, full_body);
    }

    // 7. only-if-cached + Range on cached 200 -> 206 (NOT 504); on uncached -> 504!
    {
        const auto r_hit = c.request(
            "GET /blob HTTP/1.1\r\nHost: range.local\r\n"
            "Cache-Control: only-if-cached\r\nRange: bytes=0-4\r\n\r\n");
        EXPECT_EQ(r_hit.status, 206u);
        EXPECT_EQ(r_hit.body, "01234");
        EXPECT_EQ(blob_hits.load(), 1);

        const auto r_miss = c.request(
            "GET /uncached-only HTTP/1.1\r\nHost: range.local\r\n"
            "Cache-Control: only-if-cached\r\nRange: bytes=0-4\r\n\r\n");
        EXPECT_EQ(r_miss.status, 504u);
        EXPECT_TRUE(r_miss.header("Cache-Status").find("only-if-cached") != std::string::npos);
    }

    // 8. Multi-range falls back cleanly to origin bypass!
    {
        const auto r = c.request(
            "GET /blob HTTP/1.1\r\nHost: range.local\r\nRange: bytes=0-3, 10-13\r\n\r\n");
        EXPECT_EQ(r.status, 200u);
        EXPECT_EQ(r.header("X-Origin-Range-Fallback"), "1");
        EXPECT_EQ(r.body, "origin-multi-range");
        EXPECT_EQ(blob_hits.load(), 2);
    }

    // 9. Cache miss with Range falls back cleanly to origin bypass (returning origin's 206).
    {
        const auto r = c.request(
            "GET /miss-range HTTP/1.1\r\nHost: range.local\r\nRange: bytes=0-3\r\n\r\n");
        EXPECT_EQ(r.status, 206u);
        EXPECT_EQ(r.header("Content-Range"), "bytes 0-3/36");
        EXPECT_EQ(r.body, "0123");
        EXPECT_EQ(miss_range_hits.load(), 1);
    }

    server.shutdown_gracefully();
    origin.stop();
}

TEST(ProxyLoopback, V30OptInWebSocket101TunnelAndDefaultRejection) {
    // Minimal loopback WebSocket echo origin supporting 101 upgrades and raw bidirectional echo.
    UniqueFd lfd(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
    ASSERT_TRUE(lfd.valid());
    int one = 1;
    (void)::setsockopt(lfd.get(), SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    sockaddr_in sin{};
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = 0;
    ASSERT_EQ(::bind(lfd.get(), reinterpret_cast<const sockaddr*>(&sin), sizeof(sin)), 0);
    ASSERT_EQ(::listen(lfd.get(), 16), 0);
    socklen_t slen = sizeof(sin);
    ASSERT_EQ(::getsockname(lfd.get(), reinterpret_cast<sockaddr*>(&sin), &slen), 0);
    const uint16_t origin_port = ntohs(sin.sin_port);

    std::atomic<bool> stop_origin{false};
    std::thread origin_thr([&]() {
        std::vector<std::thread> workers;
        while (!stop_origin.load(std::memory_order_acquire)) {
            struct pollfd pfd{.fd = lfd.get(), .events = POLLIN, .revents = 0};
            if (::poll(&pfd, 1, 30) <= 0) continue;
            const int cfd = ::accept4(lfd.get(), nullptr, nullptr, SOCK_CLOEXEC);
            if (cfd < 0) continue;
            workers.emplace_back([cfd, &stop_origin]() {
                UniqueFd guard(cfd);
                struct timeval tv{.tv_sec = 3, .tv_usec = 0};
                (void)::setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
                (void)::setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

                std::string buf;
                char tmp[4096];
                while (buf.find("\r\n\r\n") == std::string::npos) {
                    const ssize_t n = ::recv(cfd, tmp, sizeof(tmp), 0);
                    if (n <= 0) return;
                    buf.append(tmp, static_cast<size_t>(n));
                }
                const size_t hend = buf.find("\r\n\r\n");
                const std::string head = buf.substr(0, hend);
                const std::string trailing = buf.substr(hend + 4);

                auto send_all = [&](std::string_view sv) -> bool {
                    size_t off = 0;
                    while (off < sv.size()) {
                        const ssize_t n = ::send(cfd, sv.data() + off, sv.size() - off, MSG_NOSIGNAL);
                        if (n <= 0) return false;
                        off += static_cast<size_t>(n);
                    }
                    return true;
                };

                if (head.find("GET /force-101 ") != std::string::npos) {
                    (void)send_all(
                        "HTTP/1.1 101 Switching Protocols\r\n"
                        "Upgrade: websocket\r\n"
                        "Connection: Upgrade\r\n\r\n");
                    return;
                }
                if (head.find("GET /ws-denied ") != std::string::npos) {
                    const bool saw_upgrade =
                        (head.find("Upgrade:") != std::string::npos ||
                         head.find("Sec-WebSocket-Key:") != std::string::npos);
                    const std::string body = saw_upgrade ? "UPGRADE-LEAKED" : "upgrade-stripped";
                    const std::string resp = std::format(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.size(), body);
                    (void)send_all(resp);
                    return;
                }
                if (head.find("GET /ws ") != std::string::npos &&
                    head.find("Upgrade: websocket") != std::string::npos &&
                    head.find("Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==") != std::string::npos) {
                    // Emit 101 head + coalesced greeting bytes + echo any trailing + subsequent bytes!
                    if (!send_all(
                            "HTTP/1.1 101 Switching Protocols\r\n"
                            "Upgrade: websocket\r\n"
                            "Connection: Upgrade\r\n"
                            "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"
                            "WS-HELLO:")) {
                        return;
                    }
                    if (!trailing.empty() && !send_all(trailing)) return;
                    while (!stop_origin.load(std::memory_order_acquire)) {
                        struct pollfd epfd{.fd = cfd, .events = POLLIN, .revents = 0};
                        const int prc = ::poll(&epfd, 1, 50);
                        if (prc == 0) continue;
                        if (prc < 0) break;
                        const ssize_t n = ::recv(cfd, tmp, sizeof(tmp), 0);
                        if (n <= 0) break;
                        if (!send_all(std::string_view(tmp, static_cast<size_t>(n)))) break;
                    }
                }
            });
        }
        for (auto& w : workers) {
            if (w.joinable()) w.join();
        }
    });

    auto cfg = std::make_shared<config::Config>();
    cfg->server.listen = config::EndpointAddr{"127.0.0.1", 0};
    cfg->server.workers = 1;
    cfg->server.shutdown_grace = std::chrono::milliseconds(1500);
    cfg->cache.enabled = true;

    config::UpstreamConfig u;
    u.name = "origin";
    u.servers = {config::EndpointAddr{"127.0.0.1", origin_port}};
    u.health_check_interval = std::chrono::milliseconds(60'000);
    cfg->upstreams.push_back(u);

    cfg->routes.push_back(config::RouteConfig{
        .host = "*",
        .prefix = "/ws",
        .upstream = "origin",
        .cache_enabled = false,
        .allow_websocket = true,
    });
    cfg->routes.push_back(config::RouteConfig{
        .host = "*",
        .prefix = "/",
        .upstream = "origin",
        .cache_enabled = false,
        .allow_websocket = false,
    });

    Server server(cfg);
    ASSERT_OK(server.start());
    const uint16_t proxy_port = server.bound_port();

    // 1. Opt-in WebSocket tunnel on /ws (allow_websocket = true): 101 + bidirectional echo!
    {
        UniqueFd fd(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
        ASSERT_TRUE(fd.valid());
        struct timeval tv{.tv_sec = 5, .tv_usec = 0};
        (void)::setsockopt(fd.get(), SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        (void)::setsockopt(fd.get(), SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        sockaddr_in psin{};
        psin.sin_family = AF_INET;
        psin.sin_port = htons(proxy_port);
        psin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        ASSERT_EQ(::connect(fd.get(), reinterpret_cast<const sockaddr*>(&psin), sizeof(psin)), 0);

        auto send_all = [&](std::string_view sv) -> bool {
            size_t off = 0;
            while (off < sv.size()) {
                const ssize_t n = ::send(fd.get(), sv.data() + off, sv.size() - off, MSG_NOSIGNAL);
                if (n <= 0) return false;
                off += static_cast<size_t>(n);
            }
            return true;
        };

        // Send HTTP/1.1 Upgrade request + pipelined initial WS bytes in one write!
        const std::string upgrade_req =
            "GET /ws HTTP/1.1\r\n"
            "Host: ws.local\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
            "ping-1";
        ASSERT_TRUE(send_all(upgrade_req));

        std::string rx;
        char rbuf[4096];
        while (rx.find("\r\n\r\n") == std::string::npos) {
            const ssize_t n = ::recv(fd.get(), rbuf, sizeof(rbuf), 0);
            ASSERT_GT(n, 0);
            rx.append(rbuf, static_cast<size_t>(n));
        }
        const size_t hend = rx.find("\r\n\r\n");
        const std::string resp_head = rx.substr(0, hend);
        std::string tunnel_rx = rx.substr(hend + 4);

        EXPECT_TRUE(resp_head.find("HTTP/1.1 101 Switching Protocols") != std::string::npos);
        EXPECT_TRUE(resp_head.find("Upgrade: websocket") != std::string::npos);
        EXPECT_TRUE(resp_head.find("Connection: Upgrade") != std::string::npos);
        EXPECT_TRUE(resp_head.find("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=") !=
                    std::string::npos);

        const std::string expected_init = "WS-HELLO:ping-1";
        while (tunnel_rx.size() < expected_init.size()) {
            const ssize_t n = ::recv(fd.get(), rbuf, sizeof(rbuf), 0);
            ASSERT_GT(n, 0);
            tunnel_rx.append(rbuf, static_cast<size_t>(n));
        }
        EXPECT_EQ(tunnel_rx.substr(0, expected_init.size()), expected_init);
        tunnel_rx.erase(0, expected_init.size());

        // Exercise >64 KiB backpressured bidirectional tunnel echo (96 KiB payload)!
        std::string big_payload(96u * 1024u, '\0');
        for (size_t i = 0; i < big_payload.size(); ++i) {
            big_payload[i] = static_cast<char>('a' + (i % 26));
        }
        std::thread sender([&]() { (void)send_all(big_payload); });
        while (tunnel_rx.size() < big_payload.size()) {
            const ssize_t n = ::recv(fd.get(), rbuf, sizeof(rbuf), 0);
            ASSERT_GT(n, 0);
            tunnel_rx.append(rbuf, static_cast<size_t>(n));
        }
        sender.join();
        EXPECT_EQ(tunnel_rx, big_payload);
        (void)::shutdown(fd.get(), SHUT_WR);
    }

    // 2. Default allow_websocket=false strips Upgrade/Sec-WebSocket-* on /ws-denied.
    {
        TestClient c;
        ASSERT_TRUE(c.connect_to(proxy_port));
        const auto r = c.request(
            "GET /ws-denied HTTP/1.1\r\n"
            "Host: ws.local\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n");
        EXPECT_EQ(r.status, 200u);
        EXPECT_EQ(r.body, "upgrade-stripped");
    }

    // 3. Default allow_websocket=false rejects unsolicited upstream 101 as 502 Bad Gateway.
    {
        TestClient c;
        ASSERT_TRUE(c.connect_to(proxy_port));
        const auto r = c.request("GET /force-101 HTTP/1.1\r\nHost: ws.local\r\n\r\n");
        EXPECT_EQ(r.status, 502u);
    }

    server.shutdown_gracefully();
    stop_origin.store(true, std::memory_order_release);
    origin_thr.join();
}

TEST(ProxyLoopback, V301WsAcceptVerificationAndCleanEpollHupDrain) {
    // v3.0.1 (#204 #2, #3):
    // 1. Upstream 101 with missing or wrong Sec-WebSocket-Accept MUST be rejected with 502.
    // 2. Upstream 101 strips Connection-nominated hop-by-hop headers (preserving Sec-WebSocket-*).
    // 3. Upstream sending burst + tail bytes and closing immediately (EPOLLIN|EPOLLHUP under
    //    client backpressure) drains every tail byte cleanly without data loss or CPU spin.
    auto listen_res = net::create_listen_socket(
        config::EndpointAddr{.host = "127.0.0.1", .port = 0}, /*reuseport=*/false, 128);
    ASSERT_OK(listen_res);
    UniqueFd origin_listen = std::move(*listen_res);
    const uint16_t origin_port = net::get_bound_port(origin_listen.get());
    ASSERT_GT(origin_port, 0u);

    const std::string burst_tail = std::string(48u * 1024u, 'Z') + "WS-TAIL-EOF-MARKER";
    std::atomic<bool> stop_origin{false};
    std::thread origin_thr([&]() {
        std::vector<std::thread> workers;
        while (!stop_origin.load(std::memory_order_acquire)) {
            struct pollfd pfd{.fd = origin_listen.get(), .events = POLLIN, .revents = 0};
            if (::poll(&pfd, 1, 20) <= 0) continue;
            int cfd = ::accept4(origin_listen.get(), nullptr, nullptr, SOCK_CLOEXEC);
            if (cfd < 0) continue;
            workers.emplace_back([cfd, &burst_tail]() {
                UniqueFd guard(cfd);
                struct timeval tv{.tv_sec = 3, .tv_usec = 0};
                (void)::setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
                (void)::setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
                std::string buf;
                char tmp[4096];
                while (buf.find("\r\n\r\n") == std::string::npos) {
                    const ssize_t n = ::recv(cfd, tmp, sizeof(tmp), 0);
                    if (n <= 0) return;
                    buf.append(tmp, static_cast<size_t>(n));
                }
                auto send_all = [&](std::string_view sv) {
                    size_t off = 0;
                    while (off < sv.size()) {
                        const ssize_t n = ::send(cfd, sv.data() + off, sv.size() - off, MSG_NOSIGNAL);
                        if (n <= 0) return;
                        off += static_cast<size_t>(n);
                    }
                };
                if (buf.find("GET /ws/bad-accept ") != std::string::npos) {
                    send_all(
                        "HTTP/1.1 101 Switching Protocols\r\n"
                        "Upgrade: websocket\r\n"
                        "Connection: Upgrade\r\n"
                        "Sec-WebSocket-Accept: WRONGACCEPTVALUE00000000000=\r\n\r\n");
                    return;
                }
                if (buf.find("GET /ws/no-accept ") != std::string::npos) {
                    send_all(
                        "HTTP/1.1 101 Switching Protocols\r\n"
                        "Upgrade: websocket\r\n"
                        "Connection: Upgrade\r\n\r\n");
                    return;
                }
                if (buf.find("GET /ws/hup-drain ") != std::string::npos) {
                    send_all(
                        "HTTP/1.1 101 Switching Protocols\r\n"
                        "Upgrade: websocket\r\n"
                        "Connection: Upgrade, X-Hop-Secret\r\n"
                        "X-Hop-Secret: must-be-stripped\r\n"
                        "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n");
                    send_all(burst_tail);
                    // Close immediately to trigger EPOLLIN|EPOLLHUP on proxy upstream FD!
                    return;
                }
            });
        }
        for (auto& w : workers) {
            if (w.joinable()) w.join();
        }
    });

    auto cfg = std::make_shared<config::Config>();
    cfg->server.listen = config::EndpointAddr{"127.0.0.1", 0};
    cfg->server.workers = 1;
    cfg->server.shutdown_grace = std::chrono::milliseconds(1500);
    config::UpstreamConfig u;
    u.name = "origin";
    u.servers = {config::EndpointAddr{"127.0.0.1", origin_port}};
    u.health_check_interval = std::chrono::milliseconds(60'000);
    cfg->upstreams.push_back(u);
    cfg->routes.push_back(config::RouteConfig{
        .host = "*",
        .prefix = "/ws",
        .upstream = "origin",
        .cache_enabled = false,
        .allow_websocket = true,
    });

    Server server(cfg);
    ASSERT_OK(server.start());
    const uint16_t proxy_port = server.bound_port();

    // 1. Mismatched Sec-WebSocket-Accept -> 502 Bad Gateway.
    {
        TestClient c;
        ASSERT_TRUE(c.connect_to(proxy_port));
        const auto r = c.request(
            "GET /ws/bad-accept HTTP/1.1\r\nHost: ws.local\r\n"
            "Upgrade: websocket\r\nConnection: Upgrade\r\n"
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n");
        EXPECT_EQ(r.status, 502u);
    }

    // 2. Missing Sec-WebSocket-Accept -> 502 Bad Gateway.
    {
        TestClient c;
        ASSERT_TRUE(c.connect_to(proxy_port));
        const auto r = c.request(
            "GET /ws/no-accept HTTP/1.1\r\nHost: ws.local\r\n"
            "Upgrade: websocket\r\nConnection: Upgrade\r\n"
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n");
        EXPECT_EQ(r.status, 502u);
    }

    // 3. Valid 101 strips Connection-nominated X-Hop-Secret and drains full burst + tail after HUP.
    {
        UniqueFd fd(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
        ASSERT_TRUE(fd.valid());
        struct timeval tv{.tv_sec = 5, .tv_usec = 0};
        (void)::setsockopt(fd.get(), SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        sockaddr_in psin{};
        psin.sin_family = AF_INET;
        psin.sin_port = htons(proxy_port);
        psin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        ASSERT_EQ(::connect(fd.get(), reinterpret_cast<const sockaddr*>(&psin), sizeof(psin)), 0);

        const std::string req =
            "GET /ws/hup-drain HTTP/1.1\r\nHost: ws.local\r\n"
            "Upgrade: websocket\r\nConnection: Upgrade\r\n"
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n";
        ASSERT_EQ(::send(fd.get(), req.data(), req.size(), MSG_NOSIGNAL),
                  static_cast<ssize_t>(req.size()));

        // Pause briefly so origin finishes sending + closes (EPOLLHUP) while client delays reading.
        std::this_thread::sleep_for(std::chrono::milliseconds(60));

        std::string rx;
        char rbuf[4096];
        while (true) {
            const ssize_t n = ::recv(fd.get(), rbuf, sizeof(rbuf), 0);
            if (n <= 0) break;
            rx.append(rbuf, static_cast<size_t>(n));
        }
        const size_t hend = rx.find("\r\n\r\n");
        ASSERT_NE(hend, std::string::npos);
        const std::string resp_head = rx.substr(0, hend);
        const std::string payload = rx.substr(hend + 4);
        EXPECT_NE(resp_head.find("HTTP/1.1 101 Switching Protocols"), std::string::npos);
        EXPECT_NE(resp_head.find("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo="),
                  std::string::npos);
        EXPECT_EQ(resp_head.find("X-Hop-Secret"), std::string::npos);
        EXPECT_EQ(payload, burst_tail);
    }

    server.shutdown_gracefully();
    stop_origin.store(true, std::memory_order_release);
    origin_thr.join();
}

TEST(ProxyLoopback, V302WsTunnelOver64KiBWithEpollHupDrainsTailBytes) {
    // v3.0.2 (#226 #1): Upstream sending >64 KiB (exceeding upstream_read_buf kHighWater) and
    // closing immediately (EPOLLHUP) MUST schedule schedule_deferred_tunnel_drain() after Step 4
    // frees buffer space so every unread tail byte drains cleanly without stalling until TunnelIdle.
    auto listen_res = net::create_listen_socket(
        config::EndpointAddr{.host = "127.0.0.1", .port = 0}, /*reuseport=*/false, 128);
    ASSERT_OK(listen_res);
    UniqueFd origin_listen = std::move(*listen_res);
    const uint16_t origin_port = net::get_bound_port(origin_listen.get());
    ASSERT_GT(origin_port, 0u);

    const std::string burst_tail = std::string(192u * 1024u, 'Q') + "WS-V302-TAIL-EOF-MARKER";
    std::atomic<bool> stop_origin{false};
    std::thread origin_thr([&]() {
        std::vector<std::thread> workers;
        while (!stop_origin.load(std::memory_order_acquire)) {
            struct pollfd pfd{.fd = origin_listen.get(), .events = POLLIN, .revents = 0};
            if (::poll(&pfd, 1, 20) <= 0) continue;
            int cfd = ::accept4(origin_listen.get(), nullptr, nullptr, SOCK_CLOEXEC);
            if (cfd < 0) continue;
            workers.emplace_back([cfd, &burst_tail]() {
                UniqueFd guard(cfd);
                struct timeval tv{.tv_sec = 5, .tv_usec = 0};
                (void)::setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
                (void)::setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
                std::string buf;
                char tmp[4096];
                while (buf.find("\r\n\r\n") == std::string::npos) {
                    const ssize_t n = ::recv(cfd, tmp, sizeof(tmp), 0);
                    if (n <= 0) return;
                    buf.append(tmp, static_cast<size_t>(n));
                }
                auto send_all = [&](std::string_view sv) {
                    size_t off = 0;
                    while (off < sv.size()) {
                        const ssize_t n = ::send(cfd, sv.data() + off, sv.size() - off, MSG_NOSIGNAL);
                        if (n <= 0) return;
                        off += static_cast<size_t>(n);
                    }
                };
                send_all(
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n");
                send_all(burst_tail);
                // Close immediately to trigger EPOLLHUP while >64 KiB remains buffered in kernel!
            });
        }
        for (auto& w : workers) {
            if (w.joinable()) w.join();
        }
    });

    auto cfg = std::make_shared<config::Config>();
    cfg->server.listen = config::EndpointAddr{"127.0.0.1", 0};
    cfg->server.workers = 1;
    cfg->server.shutdown_grace = std::chrono::milliseconds(1500);
    cfg->limits.client_idle_timeout = std::chrono::milliseconds(5000);
    config::UpstreamConfig u;
    u.name = "origin";
    u.servers = {config::EndpointAddr{"127.0.0.1", origin_port}};
    u.health_check_interval = std::chrono::milliseconds(60'000);
    u.body_timeout = std::chrono::milliseconds(5000);
    cfg->upstreams.push_back(u);
    cfg->routes.push_back(config::RouteConfig{
        .host = "*",
        .prefix = "/ws",
        .upstream = "origin",
        .cache_enabled = false,
        .allow_websocket = true,
    });

    Server server(cfg);
    ASSERT_OK(server.start());
    const uint16_t proxy_port = server.bound_port();

    {
        UniqueFd fd(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
        ASSERT_TRUE(fd.valid());
        struct timeval tv{.tv_sec = 4, .tv_usec = 0};
        (void)::setsockopt(fd.get(), SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        sockaddr_in psin{};
        psin.sin_family = AF_INET;
        psin.sin_port = htons(proxy_port);
        psin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        ASSERT_EQ(::connect(fd.get(), reinterpret_cast<const sockaddr*>(&psin), sizeof(psin)), 0);

        const std::string req =
            "GET /ws/big-hup HTTP/1.1\r\nHost: ws.local\r\n"
            "Upgrade: websocket\r\nConnection: Upgrade\r\n"
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n";
        ASSERT_EQ(::send(fd.get(), req.data(), req.size(), MSG_NOSIGNAL),
                  static_cast<ssize_t>(req.size()));

        // Pause briefly so origin finishes writing 192 KiB + closes (EPOLLHUP) while
        // upstream_read_buf (64 KiB) fills up and client delays reading.
        std::this_thread::sleep_for(std::chrono::milliseconds(60));

        const auto t0 = std::chrono::steady_clock::now();
        std::string rx;
        rx.reserve(burst_tail.size() + 256);
        char rbuf[4096];
        while (true) {
            const ssize_t n = ::recv(fd.get(), rbuf, sizeof(rbuf), 0);
            if (n <= 0) break;
            rx.append(rbuf, static_cast<size_t>(n));
        }
        const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                    std::chrono::steady_clock::now() - t0)
                                    .count();
        EXPECT_LT(elapsed_ms, 2500);
        const size_t hend = rx.find("\r\n\r\n");
        ASSERT_NE(hend, std::string::npos);
        const std::string payload = rx.substr(hend + 4);
        EXPECT_EQ(payload.size(), burst_tail.size());
        EXPECT_EQ(payload, burst_tail);
    }

    server.shutdown_gracefully();
    stop_origin.store(true, std::memory_order_release);
    origin_thr.join();
}

TEST(ProxyLoopback, V301ShieldStreamingChunkedMaxContentLengthAnd404AndIpv6Acl) {
    // v3.0.1 (#203 #1, #3, #4):
    // 1. Chunked POST exceeding shield.rules.max_content_length MUST be blocked during streaming.
    // 2. Shield rules & RPS limits execute BEFORE 404 No Route (preventing 404 bypass floods).
    // 3. IPv6 /128 ACL matches accurately under default ipv6_prefix_len = 64.
    std::atomic<int> origin_hits{0};
    MockOrigin origin([&](const ParsedHead&, std::string_view) {
        origin_hits.fetch_add(1, std::memory_order_relaxed);
        return std::string(
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok");
    });
    const uint16_t origin_port = origin.start();
    ASSERT_GT(origin_port, 0u);

    auto cfg = std::make_shared<config::Config>();
    cfg->server.listen = config::EndpointAddr{"127.0.0.1", 0};
    cfg->server.workers = 1;
    cfg->server.shutdown_grace = std::chrono::milliseconds(1500);
    cfg->cache.enabled = false;
    cfg->shield.enabled = true;
    cfg->shield.mode = config::ShieldMode::Enforce;

    config::ShieldRuleConfig body_rule;
    body_rule.name = "small_upload";
    body_rule.route_prefix = "/upload";
    body_rule.max_content_length = 16;
    body_rule.status = 403;
    cfg->shield.rules.push_back(std::move(body_rule));

    config::ShieldRuleConfig ua_rule;
    ua_rule.name = "block_bad_bot";
    ua_rule.user_agent_contains = {"evilbot"};
    ua_rule.status = 403;
    cfg->shield.rules.push_back(std::move(ua_rule));

    config::UpstreamConfig u;
    u.name = "origin";
    u.servers = {config::EndpointAddr{"127.0.0.1", origin_port}};
    u.health_check_interval = std::chrono::milliseconds(60'000);
    cfg->upstreams.push_back(u);
    cfg->routes.push_back(config::RouteConfig{
        .host = "app.local",
        .prefix = "/upload",
        .upstream = "origin",
        .cache_enabled = false,
    });

    Server server(cfg);
    ASSERT_OK(server.start());
    const uint16_t proxy_port = server.bound_port();

    // 1. Chunked POST <= 16 bytes succeeds; chunked POST > 16 bytes is blocked by Shield (403)!
    {
        TestClient c;
        ASSERT_TRUE(c.connect_to(proxy_port));
        const auto ok_r = c.request(
            "POST /upload HTTP/1.1\r\nHost: app.local\r\n"
            "Transfer-Encoding: chunked\r\n\r\n"
            "5\r\nhello\r\n0\r\n\r\n");
        EXPECT_EQ(ok_r.status, 200u);
        EXPECT_EQ(origin_hits.load(), 1);
    }
    {
        TestClient c;
        ASSERT_TRUE(c.connect_to(proxy_port));
        const auto blk_r = c.request(
            "POST /upload HTTP/1.1\r\nHost: app.local\r\n"
            "Transfer-Encoding: chunked\r\n\r\n"
            "18\r\n012345678901234567890123\r\n0\r\n\r\n");
        EXPECT_EQ(blk_r.status, 403u);
        EXPECT_EQ(origin_hits.load(), 1);
    }

    // 2. Unmatched route (would otherwise 404) MUST be blocked with 403 by Shield first!
    {
        TestClient c;
        ASSERT_TRUE(c.connect_to(proxy_port));
        const auto r403 = c.request(
            "GET /no-such-route HTTP/1.1\r\nHost: unknown.local\r\n"
            "User-Agent: EvilBot/1.0\r\n\r\n");
        EXPECT_EQ(r403.status, 403u);

        const auto r404 = c.request(
            "GET /no-such-route HTTP/1.1\r\nHost: unknown.local\r\n"
            "User-Agent: GoodClient/1.0\r\n\r\n");
        EXPECT_EQ(r404.status, 404u);
    }

    server.shutdown_gracefully();

    // 3. IPv6 /128 ACL under default ipv6_prefix_len = 64: ::1/128 MUST be denied at accept!
    auto v6_cfg = std::make_shared<config::Config>();
    v6_cfg->server.listen = config::EndpointAddr{"::1", 0};
    v6_cfg->server.workers = 1;
    v6_cfg->server.shutdown_grace = std::chrono::milliseconds(1500);
    v6_cfg->shield.enabled = true;
    v6_cfg->shield.mode = config::ShieldMode::Enforce;
    v6_cfg->shield.ipv6_prefix_len = 64;
    auto cidr_v6 = config::parse_cidr("::1/128");
    ASSERT_OK(cidr_v6);
    v6_cfg->shield.ip_denylist = {*cidr_v6};
    v6_cfg->upstreams.push_back(u);
    v6_cfg->routes.push_back(config::RouteConfig{
        .host = "*",
        .prefix = "/",
        .upstream = "origin",
        .cache_enabled = false,
    });
    Server v6_server(v6_cfg);
    if (auto sr = v6_server.start(); sr) {
        UniqueFd v6_fd(::socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0));
        ASSERT_TRUE(v6_fd.valid());
        struct timeval tv{.tv_sec = 2, .tv_usec = 0};
        (void)::setsockopt(v6_fd.get(), SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        sockaddr_in6 sin6{};
        sin6.sin6_family = AF_INET6;
        sin6.sin6_port = htons(v6_server.bound_port());
        sin6.sin6_addr = in6addr_loopback;
        if (::connect(v6_fd.get(), reinterpret_cast<const sockaddr*>(&sin6), sizeof(sin6)) == 0) {
            const std::string req = "GET / HTTP/1.1\r\nHost: v6.local\r\n\r\n";
            (void)::send(v6_fd.get(), req.data(), req.size(), MSG_NOSIGNAL);
            char rx_byte = 0;
            // Denied at accept() -> immediate EOF/reset (<= 0) and shield_ip_denied incremented!
            EXPECT_LE(::recv(v6_fd.get(), &rx_byte, 1, 0), 0);
            EXPECT_GE(v6_server.stats_snapshot().shield_ip_denied, 1u);
        }
        v6_server.shutdown_gracefully();
    }
}
