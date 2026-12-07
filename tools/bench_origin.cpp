#include "net/reactor.hpp"
#include "net/signal_watcher.hpp"
#include "net/socket.hpp"
#include "util/unique_fd.hpp"

#include <atomic>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <format>
#include <memory>
#include <string>
#include <string_view>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <unordered_map>
#include <vector>

namespace {

using namespace httpccache;

struct OriginOptions {
    uint16_t port{18080};
    uint32_t workers{4};
    size_t payload_bytes{1024};
    uint32_t delay_ms{0};
    uint32_t ttl_s{300};
};

struct Conn {
    uint64_t id{0};
    UniqueFd fd;
    net::FdToken tok;
    net::TimerHandle delay_timer;
    std::string rx;
    const std::string* tx_ptr{nullptr};
    size_t tx_off{0};
    bool waiting_delay{false};
};

class OriginWorker {
public:
    OriginWorker(const OriginOptions& opts,
                 const std::string& get_resp,
                 const std::string& post_resp,
                 std::atomic<uint64_t>& total_reqs)
        : opts_(opts), get_resp_(get_resp), post_resp_(post_resp), total_reqs_(total_reqs) {}

    bool start() {
        auto lfd = net::create_listen_socket(
            config::EndpointAddr{.host = "127.0.0.1", .port = opts_.port},
            /*reuseport=*/true, 4096);
        if (!lfd) return false;
        listen_fd_ = std::move(*lfd);
        if (!reactor_.init()) return false;

        reactor_.set_wakeup_handler([this]() {
            if (stop_flag_.load(std::memory_order_acquire)) {
                reactor_.remove_fd(listen_tok_);
                listen_fd_.reset();
                for (auto& [_, c] : conns_) {
                    reactor_.cancel_timer(c->delay_timer);
                    reactor_.remove_fd(c->tok);
                }
                conns_.clear();
                reactor_.stop();
            }
        });

        auto tok = reactor_.add_fd(listen_fd_.get(), EPOLLIN, [this](uint32_t) { on_accept(); });
        if (!tok) return false;
        listen_tok_ = *tok;
        thread_ = std::jthread([this]() { reactor_.run(); });
        return true;
    }

    void stop() {
        stop_flag_.store(true, std::memory_order_release);
        reactor_.notify_wakeup();
        if (thread_.joinable()) thread_.join();
    }

private:
    void on_accept() {
        for (int i = 0; i < 64; ++i) {
            std::string peer;
            auto cfd = net::accept_nonblocking(listen_fd_.get(), peer);
            if (!cfd || !cfd->valid()) break;

            auto c = std::make_unique<Conn>();
            c->id = next_id_++;
            c->fd = std::move(*cfd);
            const uint64_t cid = c->id;
            auto tok = reactor_.add_fd(c->fd.get(), EPOLLIN | EPOLLRDHUP,
                                       [this, cid](uint32_t ev) { on_conn(cid, ev); });
            if (!tok) continue;
            c->tok = *tok;
            conns_.emplace(cid, std::move(c));
        }
    }

    void close_conn(uint64_t cid) {
        auto it = conns_.find(cid);
        if (it == conns_.end()) return;
        reactor_.cancel_timer(it->second->delay_timer);
        reactor_.remove_fd(it->second->tok);
        conns_.erase(it);
    }

    void flush_conn(Conn& c) {
        while (c.tx_ptr && c.tx_off < c.tx_ptr->size()) {
            const ssize_t n = ::send(c.fd.get(), c.tx_ptr->data() + c.tx_off,
                                     c.tx_ptr->size() - c.tx_off, MSG_NOSIGNAL);
            if (n > 0) {
                c.tx_off += static_cast<size_t>(n);
            } else if (n < 0 && errno == EINTR) {
                continue;
            } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                reactor_.mod_fd(c.tok, EPOLLIN | EPOLLOUT | EPOLLRDHUP);
                return;
            } else {
                close_conn(c.id);
                return;
            }
        }
        c.tx_ptr = nullptr;
        c.tx_off = 0;
        reactor_.mod_fd(c.tok, EPOLLIN | EPOLLRDHUP);
    }

    void process_requests(Conn& c) {
        while (!c.tx_ptr && !c.waiting_delay) {
            const size_t pos = c.rx.find("\r\n\r\n");
            if (pos == std::string::npos) return;
            const bool is_post = c.rx.starts_with("POST ");
            const bool is_health = c.rx.starts_with("GET /healthz ");
            c.rx.erase(0, pos + 4);
            if (!is_health) {
                total_reqs_.fetch_add(1, std::memory_order_relaxed);
            }

            const std::string* resp = is_post ? &post_resp_ : &get_resp_;
            if (opts_.delay_ms > 0 && !is_health) {
                c.waiting_delay = true;
                const uint64_t cid = c.id;
                c.delay_timer = reactor_.schedule_after(
                    std::chrono::milliseconds(opts_.delay_ms), [this, cid, resp]() {
                        auto it = conns_.find(cid);
                        if (it == conns_.end()) return;
                        auto& conn = *it->second;
                        conn.waiting_delay = false;
                        conn.tx_ptr = resp;
                        conn.tx_off = 0;
                        flush_conn(conn);
                        if (conns_.contains(cid)) {
                            process_requests(*conns_[cid]);
                        }
                    });
                return;
            }
            c.tx_ptr = resp;
            c.tx_off = 0;
            flush_conn(c);
            if (!conns_.contains(c.id)) return;
        }
    }

    void on_conn(uint64_t cid, uint32_t ev) {
        auto it = conns_.find(cid);
        if (it == conns_.end()) return;
        auto& c = *it->second;

        if ((ev & EPOLLERR) != 0u) {
            close_conn(cid);
            return;
        }
        if ((ev & EPOLLOUT) != 0u && c.tx_ptr) {
            flush_conn(c);
            if (!conns_.contains(cid)) return;
        }
        if ((ev & (EPOLLIN | EPOLLRDHUP | EPOLLHUP)) != 0u) {
            char buf[4096];
            while (true) {
                const ssize_t n = ::read(c.fd.get(), buf, sizeof(buf));
                if (n > 0) {
                    c.rx.append(buf, static_cast<size_t>(n));
                } else if (n == 0) {
                    close_conn(cid);
                    return;
                } else if (errno == EINTR) {
                    continue;
                } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    break;
                } else {
                    close_conn(cid);
                    return;
                }
            }
            process_requests(c);
        }
    }

    const OriginOptions& opts_;
    const std::string& get_resp_;
    const std::string& post_resp_;
    std::atomic<uint64_t>& total_reqs_;

    net::Reactor reactor_;
    UniqueFd listen_fd_;
    net::FdToken listen_tok_;
    std::atomic<bool> stop_flag_{false};
    uint64_t next_id_{1};
    std::unordered_map<uint64_t, std::unique_ptr<Conn>> conns_;
    std::jthread thread_;
};

} // namespace

int main(int argc, char** argv) {
    OriginOptions opts;
    for (int i = 1; i < argc; ++i) {
        std::string_view arg(argv[i]);
        if (arg == "--port" && i + 1 < argc) opts.port = static_cast<uint16_t>(std::atoi(argv[++i]));
        else if (arg == "--workers" && i + 1 < argc) opts.workers = static_cast<uint32_t>(std::atoi(argv[++i]));
        else if (arg == "--payload-bytes" && i + 1 < argc) opts.payload_bytes = static_cast<size_t>(std::atoll(argv[++i]));
        else if (arg == "--delay-ms" && i + 1 < argc) opts.delay_ms = static_cast<uint32_t>(std::atoi(argv[++i]));
        else if (arg == "--ttl" && i + 1 < argc) opts.ttl_s = static_cast<uint32_t>(std::atoi(argv[++i]));
    }

    net::block_daemon_signals();
    net::SignalWatcher watcher;
    if (!watcher.init()) return 1;

    const std::string body(opts.payload_bytes, 'X');
    const std::string get_resp = std::format(
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: application/octet-stream\r\n"
        "Cache-Control: public, max-age={}\r\n"
        "Content-Length: {}\r\n"
        "Connection: keep-alive\r\n\r\n{}",
        opts.ttl_s, body.size(), body);

    const std::string post_resp =
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok";

    std::atomic<uint64_t> total_reqs{0};
    std::vector<std::unique_ptr<OriginWorker>> workers;
    for (uint32_t i = 0; i < opts.workers; ++i) {
        auto w = std::make_unique<OriginWorker>(opts, get_resp, post_resp, total_reqs);
        if (!w->start()) {
            std::fprintf(stderr, "bench_origin failed to start worker %u\n", i);
            return 1;
        }
        workers.push_back(std::move(w));
    }

    net::Reactor main_r;
    if (!main_r.init()) return 1;
    auto tok = main_r.add_fd(watcher.fd(), EPOLLIN, [&watcher, &main_r](uint32_t) {
        while (const auto sig = watcher.read_signal()) {
            if (*sig == SIGTERM || *sig == SIGINT) {
                main_r.stop();
                break;
            }
        }
    });
    if (!tok) return 1;
    main_r.run();

    for (auto& w : workers) w->stop();
    std::printf("{\"origin_requests\": %llu}\n",
                static_cast<unsigned long long>(total_reqs.load(std::memory_order_relaxed)));
    std::fflush(stdout);
    return 0;
}
