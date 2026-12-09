#include "test_framework.hpp"

#include "config/config.hpp"
#include "net/socket.hpp"
#include "net/transport.hpp"
#include "proxy/server.hpp"
#include "util/unique_fd.hpp"

#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <format>
#include <memory>
#include <poll.h>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

using namespace httpccache;

namespace {

// Lightweight multi-behavior HTTP/1.1 mock origin for FSM partial-I/O fault testing.
class FaultMockOrigin {
public:
    FaultMockOrigin() = default;
    ~FaultMockOrigin() { stop(); }

    bool start() {
        auto lfd = net::create_listen_socket(config::EndpointAddr{"127.0.0.1", 0}, false, 64);
        if (!lfd) return false;
        lfd_ = std::move(*lfd);
        port_ = net::get_bound_port(lfd_.get());
        stop_.store(false, std::memory_order_relaxed);
        thr_ = std::jthread([this]() { serve(); });
        return port_ > 0;
    }

    void stop() {
        stop_.store(true, std::memory_order_relaxed);
        if (thr_.joinable()) thr_.join();
        lfd_.reset();
    }

    [[nodiscard]] uint16_t port() const noexcept { return port_; }
    [[nodiscard]] uint64_t requests_seen() const noexcept { return reqs_.load(std::memory_order_acquire); }

    std::atomic<bool> fail_next_reused_conn{false};

private:
    static bool send_all(int fd, std::string_view sv) {
        size_t off = 0;
        while (off < sv.size()) {
            const ssize_t n = ::send(fd, sv.data() + off, sv.size() - off, MSG_NOSIGNAL);
            if (n > 0) {
                off += static_cast<size_t>(n);
            } else if (n < 0 && errno == EINTR) {
                continue;
            } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                struct pollfd pfd{.fd = fd, .events = POLLOUT, .revents = 0};
                (void)::poll(&pfd, 1, 200);
            } else {
                return false;
            }
        }
        return true;
    }

    static bool read_until(int fd, std::string& buf, std::string_view delim, int timeout_ms = 2000) {
        auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
        while (buf.find(delim) == std::string::npos) {
            if (std::chrono::steady_clock::now() >= deadline) return false;
            struct pollfd pfd{.fd = fd, .events = POLLIN, .revents = 0};
            const int prc = ::poll(&pfd, 1, 50);
            if (prc <= 0) continue;
            char tmp[2048];
            const ssize_t n = ::recv(fd, tmp, sizeof(tmp), 0);
            if (n > 0) {
                buf.append(tmp, static_cast<size_t>(n));
            } else if (n == 0) {
                return false;
            } else if (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK) {
                return false;
            }
        }
        return true;
    }

    void handle_conn(UniqueFd cfd) {
        std::string buf;
        int conn_reqs = 0;
        while (!stop_.load(std::memory_order_relaxed)) {
            if (!read_until(cfd.get(), buf, "\r\n\r\n", 1000)) {
                return;
            }
            if (conn_reqs > 0 && fail_next_reused_conn.exchange(false, std::memory_order_acq_rel)) {
                // Abruptly close stale pooled connection to trigger retry path!
                return;
            }
            ++conn_reqs;
            const size_t hend = buf.find("\r\n\r\n");
            const std::string head = buf.substr(0, hend + 4);
            buf.erase(0, hend + 4);

            const size_t sp1 = head.find(' ');
            const size_t sp2 = (sp1 != std::string::npos) ? head.find(' ', sp1 + 1) : std::string::npos;
            if (sp1 == std::string::npos || sp2 == std::string::npos) return;
            const std::string method = head.substr(0, sp1);
            const std::string path = head.substr(sp1 + 1, sp2 - sp1 - 1);

            const bool is_chunked = (head.find("Transfer-Encoding: chunked") != std::string::npos ||
                                     head.find("transfer-encoding: chunked") != std::string::npos);
            const bool has_expect = (head.find("Expect: 100-continue") != std::string::npos ||
                                     head.find("expect: 100-continue") != std::string::npos);
            size_t cl = 0;
            if (const size_t clp = head.find("Content-Length:"); clp != std::string::npos) {
                cl = static_cast<size_t>(std::strtoull(head.c_str() + clp + 15, nullptr, 10));
            }

            if (path == "/early-403") {
                reqs_.fetch_add(1, std::memory_order_release);
                // Reply immediately BEFORE reading request body (GAP-MED-06)
                (void)send_all(cfd.get(),
                               "HTTP/1.1 403 Forbidden\r\nContent-Length: 9\r\n"
                               "Cache-Control: no-store\r\nConnection: keep-alive\r\n\r\nforbidden");
                return;
            }
            if (path == "/early-403-big") {
                reqs_.fetch_add(1, std::memory_order_release);
                // CONF-MED-03: >= 4096B early 403 response followed by close() with unread body -> TCP RST!
                const std::string body(5000, 'E');
                const std::string r = std::format(
                    "HTTP/1.1 403 Forbidden\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.size(), body);
                (void)send_all(cfd.get(), r);
                return;
            }
            if (path == "/early-413-huge") {
                reqs_.fetch_add(1, std::memory_order_release);
                // V161-MED-03: >64 KiB (96 KiB) early 413 response + close() with unread body -> RST
                // while client_write_buf_ is backpressured!
                const std::string body(98304, 'R');
                const std::string r = std::format(
                    "HTTP/1.1 413 Payload Too Large\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.size(), body);
                (void)send_all(cfd.get(), r);
                return;
            }

            if (has_expect) {
                if (!send_all(cfd.get(), "HTTP/1.1 100 Continue\r\n\r\n")) return;
                if (path == "/expect-early-413") {
                    reqs_.fetch_add(1, std::memory_order_release);
                    // V164-MED-02: Wait for first body bytes after 100 Continue, then reject
                    // mid-upload with 413 + close (RST) while unread request body remains!
                    auto dl = std::chrono::steady_clock::now() + std::chrono::milliseconds(1500);
                    while (buf.empty() && std::chrono::steady_clock::now() < dl) {
                        struct pollfd pfd{.fd = cfd.get(), .events = POLLIN, .revents = 0};
                        if (::poll(&pfd, 1, 50) <= 0) continue;
                        char tmp[256];
                        const ssize_t n = ::recv(cfd.get(), tmp, sizeof(tmp), 0);
                        if (n > 0) buf.append(tmp, static_cast<size_t>(n));
                        else if (n == 0) return;
                    }
                    const std::string body(4096, 'X');
                    const std::string r = std::format(
                        "HTTP/1.1 413 Payload Too Large\r\nContent-Length: {}\r\n"
                        "Connection: close\r\n\r\n{}",
                        body.size(), body);
                    (void)send_all(cfd.get(), r);
                    return;
                }
            }

            if (is_chunked) {
                if (!read_until(cfd.get(), buf, "0\r\n\r\n", 1500)) return;
                const size_t cend = buf.find("0\r\n\r\n");
                buf.erase(0, cend + 5);
            } else if (cl > 0) {
                auto dl = std::chrono::steady_clock::now() + std::chrono::milliseconds(1500);
                while (buf.size() < cl && std::chrono::steady_clock::now() < dl) {
                    struct pollfd pfd{.fd = cfd.get(), .events = POLLIN, .revents = 0};
                    if (::poll(&pfd, 1, 50) <= 0) continue;
                    char tmp[2048];
                    const ssize_t n = ::recv(cfd.get(), tmp, sizeof(tmp), 0);
                    if (n > 0) buf.append(tmp, static_cast<size_t>(n));
                    else if (n == 0) return;
                }
                if (buf.size() < cl) return;
                buf.erase(0, cl);
            }

            const uint64_t hit = reqs_.fetch_add(1, std::memory_order_release) + 1;
            if (path == "/head-huge") {
                // GAP-MED-07: HEAD with huge Content-Length (50 MiB >> max_object_bytes)
                std::string r = "HTTP/1.1 200 OK\r\nContent-Length: 52428800\r\n"
                                "Cache-Control: public, max-age=60\r\nETag: \"huge1\"\r\n\r\n";
                if (!send_all(cfd.get(), r)) return;
            } else if (path == "/oversized-stream") {
                // Chunked response larger than max_object_bytes (8 KiB) with ETag "big1"
                std::string hdr = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n"
                                  "Cache-Control: public, max-age=60\r\nETag: \"big1\"\r\n\r\n";
                if (!send_all(cfd.get(), hdr)) return;
                const std::string chunk_data(4096, 'B');
                const std::string chunk_wire = std::format("{:x}\r\n{}\r\n", chunk_data.size(), chunk_data);
                for (int i = 0; i < 4; ++i) {
                    if (!send_all(cfd.get(), chunk_wire)) return;
                }
                if (!send_all(cfd.get(), "0\r\n\r\n")) return;
            } else if (path.starts_with("/item")) {
                const std::string body = std::format("val-{}-{}", path, hit);
                std::string r = std::format(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nCache-Control: public, max-age=60\r\n"
                    "ETag: \"e-{}\"\r\n\r\n",
                    body.size(), hit);
                if (method != "HEAD") r.append(body);
                if (!send_all(cfd.get(), r)) return;
            } else {
                const std::string body = std::format("ok-{}", hit);
                std::string r = std::format(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nCache-Control: no-store\r\n\r\n",
                    body.size());
                if (method != "HEAD") r.append(body);
                if (!send_all(cfd.get(), r)) return;
            }
        }
    }

    void serve() {
        std::vector<std::jthread> workers;
        while (!stop_.load(std::memory_order_relaxed)) {
            struct pollfd pfd{.fd = lfd_.get(), .events = POLLIN, .revents = 0};
            if (::poll(&pfd, 1, 20) <= 0) continue;
            std::string peer;
            auto c = net::accept_nonblocking(lfd_.get(), peer);
            if (!c || !c->valid()) continue;
            workers.emplace_back([this, fd = std::move(*c)]() mutable { handle_conn(std::move(fd)); });
        }
    }

    UniqueFd lfd_;
    uint16_t port_{0};
    std::atomic<bool> stop_{false};
    std::atomic<uint64_t> reqs_{0};
    std::jthread thr_;
};

UniqueFd connect_blocking(uint16_t port) {
    auto ep = net::resolve_endpoint(config::EndpointAddr{"127.0.0.1", port});
    if (!ep) return {};
    UniqueFd fd(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
    if (!fd.valid()) return {};
    if (::connect(fd.get(), reinterpret_cast<const struct sockaddr*>(&ep->addr), ep->len) != 0) {
        return {};
    }
    return fd;
}

bool send_blocking(int fd, std::string_view sv) {
    size_t off = 0;
    while (off < sv.size()) {
        const ssize_t n = ::send(fd, sv.data() + off, sv.size() - off, MSG_NOSIGNAL);
        if (n > 0) off += static_cast<size_t>(n);
        else if (n < 0 && errno == EINTR) continue;
        else return false;
    }
    return true;
}

struct ParsedClientResp {
    int status{0};
    std::string headers;
    std::string body;
};

bool read_http_response(int fd, std::string& buf, ParsedClientResp& out, bool head_only = false) {
    auto dl = std::chrono::steady_clock::now() + std::chrono::milliseconds(5000);
    auto fill = [&]() -> bool {
        if (std::chrono::steady_clock::now() >= dl) return false;
        struct pollfd pfd{.fd = fd, .events = POLLIN, .revents = 0};
        if (::poll(&pfd, 1, 50) <= 0) return true;
        char tmp[4096];
        const ssize_t n = ::recv(fd, tmp, sizeof(tmp), 0);
        if (n > 0) {
            buf.append(tmp, static_cast<size_t>(n));
            return true;
        }
        return false;
    };

    while (buf.find("\r\n\r\n") == std::string::npos) {
        if (!fill()) return false;
    }
    const size_t hend = buf.find("\r\n\r\n");
    out.headers = buf.substr(0, hend);
    buf.erase(0, hend + 4);

    const size_t sp = out.headers.find(' ');
    if (sp == std::string::npos) return false;
    out.status = std::atoi(out.headers.c_str() + sp + 1);
    out.body.clear();

    if (head_only || out.status == 204 || out.status == 304 || (out.status >= 100 && out.status < 200)) {
        return true;
    }

    if (out.headers.find("Transfer-Encoding: chunked") != std::string::npos ||
        out.headers.find("transfer-encoding: chunked") != std::string::npos) {
        while (true) {
            while (buf.find("\r\n") == std::string::npos) {
                if (!fill()) return false;
            }
            const size_t le = buf.find("\r\n");
            const size_t sz = static_cast<size_t>(std::strtoull(buf.substr(0, le).c_str(), nullptr, 16));
            buf.erase(0, le + 2);
            if (sz == 0) {
                while (buf.size() < 2) {
                    if (!fill()) return false;
                }
                buf.erase(0, 2);
                return true;
            }
            while (buf.size() < sz + 2) {
                if (!fill()) return false;
            }
            out.body.append(buf, 0, sz);
            buf.erase(0, sz + 2);
        }
    }

    size_t cl = 0;
    if (const size_t p = out.headers.find("Content-Length:"); p != std::string::npos) {
        cl = static_cast<size_t>(std::strtoull(out.headers.c_str() + p + 15, nullptr, 10));
    }
    while (buf.size() < cl) {
        if (!fill()) return false;
    }
    out.body = buf.substr(0, cl);
    buf.erase(0, cl);
    return true;
}

std::shared_ptr<const config::Config> make_fsm_config(uint16_t origin_port) {
    const std::string toml = std::format(R"(
[server]
listen = "127.0.0.1:0"
workers = 1
reuseport = false
shutdown_grace = "2s"
log_level = "error"

[limits]
max_request_body_bytes = "4KiB"
client_header_timeout = "2s"
client_body_timeout = "2s"
client_write_timeout = "2s"
client_idle_timeout = "5s"

[cache]
enabled = true
max_object_bytes = "8KiB"
max_inflight_fetch_bytes = "32KiB"

[cache.l0]
enabled = true
max_bytes_per_worker = "256KiB"
max_object_bytes = "8KiB"

[cache.l1]
max_bytes = "1MiB"
shards = 4

[[upstreams]]
name = "origin"
servers = ["127.0.0.1:{}"]
health_check_interval = "60s"

[[routes]]
host = "*"
prefix = "/"
upstream = "origin"
)",
                                         origin_port);
    auto parsed = config::parse_config_string(toml);
    return std::make_shared<const config::Config>(std::move(*parsed));
}

struct FaultGuard {
    ~FaultGuard() { net::global_fault_injector().reset(); }
};

} // namespace

TEST(ClientConnFSM, OneBytePartialIoKeepAliveCacheAndPipelinedHalfClose) {
    FaultGuard fg;
    FaultMockOrigin origin;
    ASSERT_TRUE(origin.start());

    auto& fi = net::global_fault_injector();
    fi.reset();
    fi.max_read_bytes.store(7, std::memory_order_relaxed);
    fi.max_write_bytes.store(5, std::memory_order_relaxed);
    fi.read_wouldblock_every.store(4, std::memory_order_relaxed);
    fi.write_wouldblock_every.store(3, std::memory_order_relaxed);
    fi.enabled.store(true, std::memory_order_release);

    proxy::Server srv(make_fsm_config(origin.port()));
    ASSERT_OK(srv.start());

    // 1. Keep-alive miss -> L1 hit -> L0 hit -> HEAD on GET -> POST invalidate -> fresh miss
    {
        UniqueFd c = connect_blocking(srv.bound_port());
        ASSERT_TRUE(c.valid());
        std::string rbuf;
        ParsedClientResp r;

        ASSERT_TRUE(send_blocking(c.get(), "GET /item1 HTTP/1.1\r\nHost: a.com\r\n\r\n"));
        ASSERT_TRUE(read_http_response(c.get(), rbuf, r));
        EXPECT_EQ(r.status, 200);
        const std::string first_body = r.body;

        // 2nd & 3rd GET -> L1 hit & L0 promote/hit
        for (int i = 0; i < 2; ++i) {
            ASSERT_TRUE(send_blocking(c.get(), "GET /item1 HTTP/1.1\r\nHost: a.com\r\n\r\n"));
            ASSERT_TRUE(read_http_response(c.get(), rbuf, r));
            EXPECT_EQ(r.status, 200);
            EXPECT_EQ(r.body, first_body);
        }

        // HEAD served from cached GET
        ASSERT_TRUE(send_blocking(c.get(), "HEAD /item1 HTTP/1.1\r\nHost: a.com\r\n\r\n"));
        ASSERT_TRUE(read_http_response(c.get(), rbuf, r, /*head_only=*/true));
        EXPECT_EQ(r.status, 200);

        // POST invalidates /item1
        ASSERT_TRUE(send_blocking(c.get(), "POST /item1 HTTP/1.1\r\nHost: a.com\r\nContent-Length: 3\r\n\r\nabc"));
        ASSERT_TRUE(read_http_response(c.get(), rbuf, r));
        EXPECT_EQ(r.status, 200);

        // Next GET must miss & fetch fresh value from origin
        ASSERT_TRUE(send_blocking(c.get(), "GET /item1 HTTP/1.1\r\nHost: a.com\r\n\r\n"));
        ASSERT_TRUE(read_http_response(c.get(), rbuf, r));
        EXPECT_EQ(r.status, 200);
        EXPECT_NE(r.body, first_body);
    }

    // 2. GAP-MED-05: 3 pipelined requests + immediate SHUT_WR must deliver ALL 3 responses!
    {
        UniqueFd c = connect_blocking(srv.bound_port());
        ASSERT_TRUE(c.valid());
        const std::string pipe =
            "GET /item1 HTTP/1.1\r\nHost: a.com\r\n\r\n"
            "GET /item1 HTTP/1.1\r\nHost: a.com\r\n\r\n"
            "GET /item1 HTTP/1.1\r\nHost: a.com\r\n\r\n";
        ASSERT_TRUE(send_blocking(c.get(), pipe));
        ASSERT_EQ(::shutdown(c.get(), SHUT_WR), 0);

        std::string rbuf;
        for (int i = 0; i < 3; ++i) {
            ParsedClientResp r;
            ASSERT_TRUE(read_http_response(c.get(), rbuf, r));
            EXPECT_EQ(r.status, 200);
        }
    }

    srv.shutdown_gracefully();
}

TEST(ClientConnFSM, Upload413ZeroByteChunkRetryEarly403Expect100AndHeadHuge) {
    FaultGuard fg;
    FaultMockOrigin origin;
    ASSERT_TRUE(origin.start());

    auto& fi = net::global_fault_injector();
    fi.reset();
    fi.max_read_bytes.store(13, std::memory_order_relaxed);
    fi.max_write_bytes.store(11, std::memory_order_relaxed);
    fi.read_wouldblock_every.store(5, std::memory_order_relaxed);
    fi.write_wouldblock_every.store(3, std::memory_order_relaxed);
    fi.enabled.store(true, std::memory_order_release);

    proxy::Server srv(make_fsm_config(origin.port()));
    ASSERT_OK(srv.start());

    // 1. GAP-HIGH-01: Chunked upload exceeding 4 KiB triggers 413 under write WouldBlock without corruption
    {
        UniqueFd c = connect_blocking(srv.bound_port());
        ASSERT_TRUE(c.valid());
        std::string req = "POST /up HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: chunked\r\n\r\n";
        req += std::format("1400\r\n{}\r\n0\r\n\r\n", std::string(5120, 'X'));
        (void)send_blocking(c.get(), req);
        std::string rbuf;
        ParsedClientResp r;
        ASSERT_TRUE(read_http_response(c.get(), rbuf, r));
        EXPECT_EQ(r.status, 413);
    }

    // 2. GAP-HIGH-02 + GAP-HIGH-03: Warm pool socket, fail next reuse on 0-byte chunked PUT -> retries with 0\r\n\r\n!
    {
        UniqueFd c = connect_blocking(srv.bound_port());
        ASSERT_TRUE(c.valid());
        std::string rbuf;
        ParsedClientResp r;
        ASSERT_TRUE(send_blocking(c.get(), "GET /warm HTTP/1.1\r\nHost: a.com\r\n\r\n"));
        ASSERT_TRUE(read_http_response(c.get(), rbuf, r));
        EXPECT_EQ(r.status, 200);

        origin.fail_next_reused_conn.store(true, std::memory_order_release);
        ASSERT_TRUE(send_blocking(
            c.get(), "PUT /zchunk HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"));
        ASSERT_TRUE(read_http_response(c.get(), rbuf, r));
        EXPECT_EQ(r.status, 200);
    }

    // 3. GAP-MED-06: Early 403 while client hasn't finished sending body -> clean 403 + Connection: close
    {
        UniqueFd c = connect_blocking(srv.bound_port());
        ASSERT_TRUE(c.valid());
        ASSERT_TRUE(send_blocking(
            c.get(), "POST /early-403 HTTP/1.1\r\nHost: a.com\r\nContent-Length: 2048\r\n\r\npartial"));
        std::string rbuf;
        ParsedClientResp r;
        ASSERT_TRUE(read_http_response(c.get(), rbuf, r));
        EXPECT_EQ(r.status, 403);
        EXPECT_EQ(r.body, "forbidden");
    }

    // 4. SEC3-HIGH-02: Expect: 100-continue under 11-byte write faults -> clean 100 + 200
    {
        UniqueFd c = connect_blocking(srv.bound_port());
        ASSERT_TRUE(c.valid());
        ASSERT_TRUE(send_blocking(
            c.get(), "POST /exp HTTP/1.1\r\nHost: a.com\r\nExpect: 100-continue\r\nContent-Length: 4\r\n\r\n"));
        std::string rbuf;
        ParsedClientResp r100;
        ASSERT_TRUE(read_http_response(c.get(), rbuf, r100));
        EXPECT_EQ(r100.status, 100);
        ASSERT_TRUE(send_blocking(c.get(), "data"));
        ParsedClientResp r200;
        ASSERT_TRUE(read_http_response(c.get(), rbuf, r200));
        EXPECT_EQ(r200.status, 200);
    }

    // 5. GAP-MED-07: HEAD with Content-Length: 52428800 (>> 8 KiB max_object_bytes) caches cleanly!
    {
        const uint64_t before = origin.requests_seen();
        UniqueFd c = connect_blocking(srv.bound_port());
        ASSERT_TRUE(c.valid());
        std::string rbuf;
        ParsedClientResp r1, r2;
        ASSERT_TRUE(send_blocking(c.get(), "HEAD /head-huge HTTP/1.1\r\nHost: a.com\r\n\r\n"));
        ASSERT_TRUE(read_http_response(c.get(), rbuf, r1, /*head_only=*/true));
        EXPECT_EQ(r1.status, 200);
        ASSERT_TRUE(send_blocking(c.get(), "HEAD /head-huge HTTP/1.1\r\nHost: a.com\r\n\r\n"));
        ASSERT_TRUE(read_http_response(c.get(), rbuf, r2, /*head_only=*/true));
        EXPECT_EQ(r2.status, 200);
        EXPECT_EQ(origin.requests_seen(), before + 1); // 2nd HEAD served from cache!
    }

    // 6. SEC4-HIGH-01: Oversized streaming response with matching If-None-Match -> clean 304, 0 trailing body!
    {
        UniqueFd c = connect_blocking(srv.bound_port());
        ASSERT_TRUE(c.valid());
        std::string rbuf;
        ParsedClientResp r1, r2;
        ASSERT_TRUE(send_blocking(
            c.get(), "GET /oversized-stream HTTP/1.1\r\nHost: a.com\r\nIf-None-Match: \"big1\"\r\n\r\n"));
        ASSERT_TRUE(read_http_response(c.get(), rbuf, r1));
        EXPECT_EQ(r1.status, 304);
        // Same keep-alive socket must remain cleanly framed for a follow-up request!
        ASSERT_TRUE(send_blocking(c.get(), "GET /item2 HTTP/1.1\r\nHost: a.com\r\n\r\n"));
        ASSERT_TRUE(read_http_response(c.get(), rbuf, r2));
        EXPECT_EQ(r2.status, 200);
    }

    // 7. CONF-MED-02: Stale pooled-socket retry on keep-alive GET preserves Connection: keep-alive!
    {
        UniqueFd c = connect_blocking(srv.bound_port());
        ASSERT_TRUE(c.valid());
        std::string rbuf;
        ParsedClientResp r1, r2, r3;
        ASSERT_TRUE(send_blocking(c.get(), "GET /warm2 HTTP/1.1\r\nHost: a.com\r\n\r\n"));
        ASSERT_TRUE(read_http_response(c.get(), rbuf, r1));
        EXPECT_EQ(r1.status, 200);

        origin.fail_next_reused_conn.store(true, std::memory_order_release);
        ASSERT_TRUE(send_blocking(c.get(), "GET /retry-ka HTTP/1.1\r\nHost: a.com\r\n\r\n"));
        ASSERT_TRUE(read_http_response(c.get(), rbuf, r2));
        EXPECT_EQ(r2.status, 200);
        EXPECT_TRUE(r2.headers.find("Connection: keep-alive") != std::string::npos);

        // Same client socket must remain open for a 3rd request!
        ASSERT_TRUE(send_blocking(c.get(), "GET /after-retry HTTP/1.1\r\nHost: a.com\r\n\r\n"));
        ASSERT_TRUE(read_http_response(c.get(), rbuf, r3));
        EXPECT_EQ(r3.status, 200);
    }

    // 8. CONF-MED-03: >= 4096B early 403 + immediate TCP RST delivered intact as 403 (not 502)!
    {
        UniqueFd c = connect_blocking(srv.bound_port());
        ASSERT_TRUE(c.valid());
        ASSERT_TRUE(send_blocking(
            c.get(),
            "POST /early-403-big HTTP/1.1\r\nHost: a.com\r\nContent-Length: 4096\r\n\r\npartial"));
        std::string rbuf;
        ParsedClientResp r;
        ASSERT_TRUE(read_http_response(c.get(), rbuf, r));
        EXPECT_EQ(r.status, 403);
        EXPECT_EQ(r.body.size(), 5000u);
    }

    // 9. CONF-HIGH-01: Range + Cache-Control: only-if-cached with request body must NOT desync
    // client keep-alive framing or smuggle the body as a second HTTP request!
    {
        UniqueFd c = connect_blocking(srv.bound_port());
        ASSERT_TRUE(c.valid());
        const std::string smuggled = "GET /smuggled HTTP/1.1\r\nHost: a.com\r\n\r\n";
        const std::string req = std::format(
            "GET /item2 HTTP/1.1\r\nHost: a.com\r\nRange: bytes=0-0\r\n"
            "Cache-Control: only-if-cached\r\nContent-Length: {}\r\n\r\n{}",
            smuggled.size(), smuggled);
        ASSERT_TRUE(send_blocking(c.get(), req));
        std::string rbuf;
        ParsedClientResp r;
        ASSERT_TRUE(read_http_response(c.get(), rbuf, r));
        EXPECT_EQ(r.status, 504);
        EXPECT_TRUE(r.headers.find("Connection: close") != std::string::npos);
        // Socket must be closed (no second response for smuggled body!)
        ParsedClientResp r_extra;
        EXPECT_FALSE(read_http_response(c.get(), rbuf, r_extra));
    }

    // 10. V161-MED-03 + V163-HIGH-01: >64 KiB (96 KiB) RST-terminated early response under slow
    //     client backpressure (pausing 100ms before reading) must NOT busy-spin on EPOLLERR/EPOLLHUP
    //     and must deliver all 98,304 bytes cleanly without truncation!
    {
        // Temporarily lift tiny 11B/13B caps so 96 KiB triggers real >64 KiB client backpressure
        // quickly without hitting the 2s test write timeout.
        fi.max_read_bytes.store(0, std::memory_order_relaxed);
        fi.max_write_bytes.store(2048, std::memory_order_relaxed);
        fi.read_wouldblock_every.store(0, std::memory_order_relaxed);
        fi.write_wouldblock_every.store(2, std::memory_order_relaxed);

        UniqueFd c = connect_blocking(srv.bound_port());
        ASSERT_TRUE(c.valid());
        ASSERT_TRUE(send_blocking(
            c.get(),
            "POST /early-413-huge HTTP/1.1\r\nHost: a.com\r\nContent-Length: 4096\r\n\r\npartial-upload-bytes"));
        // Pause before draining so proxy sits in backpressured EPOLLERR/EPOLLHUP state cleanly.
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        std::string rbuf;
        ParsedClientResp r;
        ASSERT_TRUE(read_http_response(c.get(), rbuf, r));
        EXPECT_EQ(r.status, 413);
        EXPECT_EQ(r.body.size(), 98304u);
    }

    // 11. V164-MED-02: Expect: 100-continue followed by mid-upload early 413 + RST must drain
    //     the origin 413 response on EPIPE/ECONNRESET instead of returning 502!
    {
        fi.max_read_bytes.store(0, std::memory_order_relaxed);
        fi.max_write_bytes.store(0, std::memory_order_relaxed);
        fi.read_wouldblock_every.store(0, std::memory_order_relaxed);
        fi.write_wouldblock_every.store(0, std::memory_order_relaxed);

        UniqueFd c = connect_blocking(srv.bound_port());
        ASSERT_TRUE(c.valid());
        ASSERT_TRUE(send_blocking(
            c.get(),
            "POST /expect-early-413 HTTP/1.1\r\nHost: a.com\r\n"
            "Expect: 100-continue\r\nContent-Length: 4096\r\n\r\n"));
        std::string rbuf;
        ParsedClientResp r100;
        ASSERT_TRUE(read_http_response(c.get(), rbuf, r100));
        EXPECT_EQ(r100.status, 100);

        // Send initial body byte so origin replies 413 + close (RST), then keep writing remaining
        // upload bytes so send_to_upstream() hits EPIPE/ECONNRESET while upstream_resp_bytes_received
        // is already true from 100 Continue.
        ASSERT_TRUE(send_blocking(c.get(), "U"));
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
        const std::string rest(4095, 'U');
        (void)send_blocking(c.get(), rest);

        ParsedClientResp r413;
        ASSERT_TRUE(read_http_response(c.get(), rbuf, r413));
        EXPECT_EQ(r413.status, 413);
        EXPECT_EQ(r413.body.size(), 4096u);
    }

    srv.shutdown_gracefully();
}

namespace {

// Mock async TLS-like Transport for end-to-end Worker + ClientConn testing:
// - 2-step async handshake (WantWrite -> WantRead -> Ok)
// - Cross-interest injection (WantWrite on 1st read, WantRead on 1st writev)
// - Buffered decrypted bytes (has_pending_read_bytes() == true across 1-byte reads)
// - Optional ALPN protocol for Wave C handoff verification.
class AsyncMockTlsTransport final : public net::Transport {
public:
    AsyncMockTlsTransport(UniqueFd fd,
                          std::string alpn,
                          bool handshake_needs_read,
                          bool inject_cross_interest,
                          std::atomic<bool>* write_want_read_signaled = nullptr) noexcept
        : inner_(std::move(fd)),
          alpn_(std::move(alpn)),
          hs_needs_read_(handshake_needs_read),
          inject_cross_(inject_cross_interest),
          write_want_read_signaled_(write_want_read_signaled) {}

    [[nodiscard]] int fd() const noexcept override { return inner_.fd(); }
    void set_fd(UniqueFd fd) noexcept override { inner_.set_fd(std::move(fd)); }
    [[nodiscard]] UniqueFd release_fd() noexcept override { return inner_.release_fd(); }

    [[nodiscard]] net::IoResult handshake() noexcept override {
        if (hs_done_) return net::IoResult::ok(0);
        if (hs_step_ == 0) {
            ++hs_step_;
            return net::IoResult::want_write();
        }
        if (hs_needs_read_ && hs_step_ == 1) {
            ++hs_step_;
            return net::IoResult::want_read();
        }
        hs_done_ = true;
        return net::IoResult::ok(0);
    }
    [[nodiscard]] bool handshake_done() const noexcept override { return hs_done_; }
    [[nodiscard]] std::string_view alpn_protocol() const noexcept override { return alpn_; }
    [[nodiscard]] bool has_pending_read_bytes() const noexcept override {
        return pending_off_ < pending_buf_.size();
    }
    [[nodiscard]] bool is_tls() const noexcept override { return true; }

    [[nodiscard]] net::IoResult read(std::span<std::byte> dst) noexcept override {
        if (inject_cross_ && !did_read_want_write_) {
            did_read_want_write_ = true;
            return net::IoResult::want_write();
        }
        if (pending_off_ < pending_buf_.size()) {
            const size_t avail = pending_buf_.size() - pending_off_;
            const size_t n = std::min<size_t>({avail, dst.size(), 16});
            std::memcpy(dst.data(), pending_buf_.data() + pending_off_, n);
            pending_off_ += n;
            if (pending_off_ == pending_buf_.size()) {
                pending_buf_.clear();
                pending_off_ = 0;
            }
            return net::IoResult::ok(n);
        }
        std::byte tmp[1024];
        const auto io = inner_.read(std::span<std::byte>{tmp, sizeof(tmp)});
        if (io.status != net::IoStatus::Ok || io.bytes == 0) {
            return io;
        }
        const size_t take = std::min<size_t>({io.bytes, dst.size(), 16});
        std::memcpy(dst.data(), tmp, take);
        if (take < io.bytes) {
            pending_buf_.assign(tmp + take, tmp + io.bytes);
            pending_off_ = 0;
        }
        return net::IoResult::ok(take);
    }

    [[nodiscard]] net::IoResult writev(std::span<const struct iovec> iovs) noexcept override {
        if (inject_cross_ && !did_write_want_read_) {
            did_write_want_read_ = true;
            if (write_want_read_signaled_) {
                write_want_read_signaled_->store(true, std::memory_order_release);
            }
            return net::IoResult::want_read();
        }
        return inner_.writev(iovs);
    }

    void shutdown_write() noexcept override { inner_.shutdown_write(); }
    void close() noexcept override { inner_.close(); }

private:
    net::PlainTcpTransport inner_;
    std::string alpn_;
    bool hs_needs_read_{true};
    bool inject_cross_{false};
    std::atomic<bool>* write_want_read_signaled_{nullptr};
    int hs_step_{0};
    bool hs_done_{false};
    bool did_read_want_write_{false};
    bool did_write_want_read_{false};
    std::vector<std::byte> pending_buf_;
    size_t pending_off_{0};
};

} // namespace

TEST(ClientConnFSM, AsyncTlsHandshakeCrossInterestPendingBytesAndAlpnHandoff) {
    FaultGuard fg;
    FaultMockOrigin origin;
    ASSERT_TRUE(origin.start());

    auto cfg = make_fsm_config(origin.port());
    auto snap = proxy::build_runtime_snapshot(cfg, nullptr);
    ASSERT_OK(snap);
    cache::CacheManager cache_mgr(cfg->cache, SystemClock::instance());
    ASSERT_OK(cache_mgr.start());

    WorkerStats stats{};
    proxy::Worker worker(0, cache_mgr, stats, *snap);

    std::atomic<int> alpn_handoff_count{0};
    std::string handed_alpn;
    worker.set_alpn_handoff_handler(
        [&](proxy::Worker&, std::string_view alpn, std::unique_ptr<net::Transport> tr,
            std::string) -> bool {
            handed_alpn = std::string(alpn);
            alpn_handoff_count.fetch_add(1, std::memory_order_release);
            return tr != nullptr && tr->handshake_done();
        });

    // Inject mock upstream TLS transport factory (async WantWrite -> Ok handshake + pending-bytes drain).
    worker.set_upstream_transport_factory(
        [](UniqueFd fd, const config::UpstreamConfig&,
           const upstream::BackendInfo&) -> std::unique_ptr<net::Transport> {
            return std::make_unique<AsyncMockTlsTransport>(
                std::move(fd), "http/1.1", /*handshake_needs_read=*/false,
                /*inject_cross_interest=*/false);
        });

    ASSERT_OK(worker.bind_listener(config::EndpointAddr{"127.0.0.1", 0}, false, 64));
    const uint16_t port = worker.bound_port();
    ASSERT_GT(port, 0u);

    std::atomic<bool> next_alpn_h2{false};
    std::atomic<bool> write_want_read_hit{false};
    worker.set_client_transport_factory(
        [&](UniqueFd fd, const proxy::RuntimeSnapshot&) -> std::unique_ptr<net::Transport> {
            const bool h2 = next_alpn_h2.load(std::memory_order_acquire);
            return std::make_unique<AsyncMockTlsTransport>(
                std::move(fd), h2 ? "h2" : "http/1.1", /*handshake_needs_read=*/true,
                /*inject_cross_interest=*/!h2, &write_want_read_hit);
        });

    ASSERT_OK(worker.start());

    // 1. HTTP/1.1 over mock async TLS transport (client & upstream handshakes + cross-interest +
    //    buffered pending_read_bytes drain + keep-alive L0/L1 hit!)
    {
        UniqueFd c = connect_blocking(port);
        ASSERT_TRUE(c.valid());
        ASSERT_TRUE(send_blocking(c.get(), "GET /item-tls HTTP/1.1\r\nHost: a.com\r\n\r\n"));
        // Wait for ClientConn's 1st writev() to return WantRead, then send req #2 to fire EPOLLIN
        // and prove ClientConn retries flush_to_client() on EPOLLIN without spinning or stalling!
        for (int i = 0; i < 200 && !write_want_read_hit.load(std::memory_order_acquire); ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
        EXPECT_TRUE(write_want_read_hit.load(std::memory_order_acquire));
        ASSERT_TRUE(send_blocking(c.get(), "GET /item-tls HTTP/1.1\r\nHost: a.com\r\n\r\n"));

        std::string rbuf;
        ParsedClientResp r1, r2;
        ASSERT_TRUE(read_http_response(c.get(), rbuf, r1));
        EXPECT_EQ(r1.status, 200);
        ASSERT_TRUE(read_http_response(c.get(), rbuf, r2));
        EXPECT_EQ(r2.status, 200);
        EXPECT_EQ(r1.body, r2.body);
    }

    // 2. ALPN "h2" handoff triggers Wave C hook cleanly after client handshake completes!
    {
        next_alpn_h2.store(true, std::memory_order_release);
        UniqueFd c = connect_blocking(port);
        ASSERT_TRUE(c.valid());
        // Trigger client EPOLLIN for step 1 WantRead of mock handshake
        ASSERT_TRUE(send_blocking(c.get(), "P"));
        for (int i = 0; i < 100 && alpn_handoff_count.load(std::memory_order_acquire) == 0; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        EXPECT_EQ(alpn_handoff_count.load(std::memory_order_acquire), 1);
        EXPECT_EQ(handed_alpn, "h2");
    }

    const MonotonicNs now_ns = SystemClock::instance().now_mono().time_since_epoch().count();
    worker.request_drain(now_ns + 500'000'000LL);
    worker.join();
    cache_mgr.shutdown();
}
