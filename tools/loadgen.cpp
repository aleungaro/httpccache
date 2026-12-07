#include "net/socket.hpp"
#include "util/clock.hpp"
#include "util/unique_fd.hpp"

#include <algorithm>
#include <atomic>
#include <barrier>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <format>
#include <string>
#include <string_view>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace {

using namespace httpccache;

enum class Mode : uint8_t { Fixed = 0, Zipf, Herd, Mixed };

struct LoadOptions {
    std::string host{"127.0.0.1"};
    uint16_t port{8080};
    uint32_t threads{4};
    uint32_t conns{64};
    uint32_t duration_s{5};
    uint32_t warmup_s{1};
    uint32_t keys{1000};
    uint32_t herd_rounds{5};
    Mode mode{Mode::Fixed};
};

struct ThreadResult {
    uint64_t requests{0};
    uint64_t status_2xx{0};
    uint64_t errors{0};
    uint64_t bytes_rx{0};
    uint64_t cache_hits{0};
    uint64_t cache_l2_hits{0};
    uint64_t cache_collapsed{0};
    uint64_t cache_misses{0};
    std::vector<uint32_t> latencies_us;
};

struct ZipfSampler {
    std::vector<double> cdf;

    explicit ZipfSampler(uint32_t n, double s = 1.0) {
        cdf.resize(n);
        double sum = 0.0;
        for (uint32_t i = 0; i < n; ++i) {
            sum += 1.0 / std::pow(static_cast<double>(i + 1), s);
            cdf[i] = sum;
        }
        for (double& v : cdf) v /= sum;
    }

    uint32_t sample(uint64_t& rng) const noexcept {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        const double u = static_cast<double>(rng & 0xFFFFFFFFULL) / 4294967296.0;
        const auto it = std::lower_bound(cdf.begin(), cdf.end(), u);
        const size_t idx = static_cast<size_t>(std::distance(cdf.begin(), it));
        return static_cast<uint32_t>(std::min(idx, cdf.size() - 1));
    }
};

struct ClientSlot {
    UniqueFd fd;
    std::string tx;
    size_t tx_off{0};
    std::string rx;
    bool head_parsed{false};
    uint16_t status{0};
    size_t body_needed{0};
    size_t body_got{0};
    bool is_hit{false};
    bool is_l2{false};
    bool is_collapsed{false};
    bool is_miss{false};
    MonotonicNs req_start_ns{0};
    bool connected{false};
};

std::string build_req(Mode mode, uint32_t key_id, bool is_post) {
    if (is_post) {
        return std::format("POST /obj/{} HTTP/1.1\r\nHost: bench.local\r\nContent-Length: 0\r\n"
                           "Connection: keep-alive\r\n\r\n",
                           key_id);
    }
    if (mode == Mode::Herd) {
        return std::format("GET /herd/{} HTTP/1.1\r\nHost: bench.local\r\nConnection: keep-alive\r\n\r\n",
                           key_id);
    }
    return std::format("GET /obj/{} HTTP/1.1\r\nHost: bench.local\r\nConnection: keep-alive\r\n\r\n",
                       key_id);
}

void parse_response_headers(ClientSlot& s, std::string_view head) {
    s.status = 0;
    s.body_needed = 0;
    s.is_hit = false;
    s.is_l2 = false;
    s.is_collapsed = false;
    s.is_miss = false;

    const size_t first_eol = head.find("\r\n");
    const std::string_view sline = head.substr(0, first_eol);
    if (sline.size() >= 12) {
        s.status = static_cast<uint16_t>(std::atoi(std::string(sline.substr(9, 3)).c_str()));
    }

    size_t pos = (first_eol == std::string_view::npos) ? head.size() : first_eol + 2;
    while (pos < head.size()) {
        const size_t eol = head.find("\r\n", pos);
        const std::string_view ln =
            (eol == std::string_view::npos) ? head.substr(pos) : head.substr(pos, eol - pos);
        if (const size_t colon = ln.find(':'); colon != std::string_view::npos) {
            const std::string_view k = ln.substr(0, colon);
            std::string_view v = ln.substr(colon + 1);
            while (!v.empty() && (v.front() == ' ' || v.front() == '\t')) v.remove_prefix(1);
            if (k.size() == 14 && (k == "Content-Length" || k == "content-length")) {
                s.body_needed = static_cast<size_t>(std::atoll(std::string(v).c_str()));
            } else if (k.size() == 12 && (k == "Cache-Status" || k == "cache-status")) {
                if (v.find("l2-hit") != std::string_view::npos) {
                    s.is_l2 = true;
                    s.is_hit = true;
                } else if (v.find("; hit") != std::string_view::npos) {
                    s.is_hit = true;
                } else if (v.find("fwd=miss") != std::string_view::npos) {
                    s.is_miss = true;
                }
                if (v.find("collapsed") != std::string_view::npos) {
                    s.is_collapsed = true;
                }
            }
        }
        if (eol == std::string_view::npos) break;
        pos = eol + 2;
    }
}

void run_steady_worker(uint32_t tid,
                       const LoadOptions& opts,
                       const net::ResolvedAddr& addr,
                       const ZipfSampler& zipf,
                       ThreadResult& res) {
    const uint32_t my_conns = std::max<uint32_t>(1, opts.conns / opts.threads);
    UniqueFd epfd(::epoll_create1(EPOLL_CLOEXEC));
    if (!epfd.valid()) return;

    std::vector<ClientSlot> slots(my_conns);
    uint64_t rng = 0x9e3779b97f4a7c15ULL ^ (static_cast<uint64_t>(tid + 1) * 0xbf58476d1ce4e5b9ULL);

    auto pick_request = [&]() -> std::string {
        if (opts.mode == Mode::Fixed) return build_req(opts.mode, 0, false);
        const uint32_t kid = zipf.sample(rng);
        const bool is_post = (opts.mode == Mode::Mixed) && ((rng % 20ULL) == 0ULL);
        return build_req(opts.mode, kid, is_post);
    };

    auto open_slot = [&](size_t idx) {
        auto& s = slots[idx];
        s.fd.reset();
        s.rx.clear();
        s.head_parsed = false;
        s.body_got = 0;
        bool imm = false;
        auto fd = net::connect_nonblocking(addr, imm);
        if (!fd) {
            ++res.errors;
            return;
        }
        s.fd = std::move(*fd);
        s.connected = imm;
        s.tx = pick_request();
        s.tx_off = 0;
        s.req_start_ns = SystemClock::instance().now_mono_ns();
        struct epoll_event ev{};
        ev.events = EPOLLOUT | EPOLLIN | EPOLLRDHUP;
        ev.data.u64 = idx;
        (void)::epoll_ctl(epfd.get(), EPOLL_CTL_ADD, s.fd.get(), &ev);
    };

    for (size_t i = 0; i < my_conns; ++i) open_slot(i);

    const MonotonicNs start_ns = SystemClock::instance().now_mono_ns();
    const MonotonicNs measure_start_ns =
        start_ns + static_cast<MonotonicNs>(opts.warmup_s) * 1'000'000'000LL;
    const MonotonicNs end_ns =
        measure_start_ns + static_cast<MonotonicNs>(opts.duration_s) * 1'000'000'000LL;

    res.latencies_us.reserve(250'000);
    struct epoll_event events[256];
    char rbuf[16384];

    while (true) {
        const MonotonicNs now = SystemClock::instance().now_mono_ns();
        if (now >= end_ns) break;

        const int n = ::epoll_wait(epfd.get(), events, 256, 20);
        if (n <= 0) continue;

        const MonotonicNs tick_now = SystemClock::instance().now_mono_ns();
        const bool measuring = (tick_now >= measure_start_ns && tick_now < end_ns);

        for (int i = 0; i < n; ++i) {
            const size_t idx = static_cast<size_t>(events[i].data.u64);
            auto& s = slots[idx];
            const uint32_t ev = events[i].events;

            if ((ev & EPOLLERR) != 0u) {
                if (measuring) ++res.errors;
                open_slot(idx);
                continue;
            }

            if ((ev & EPOLLOUT) != 0u) {
                if (!s.connected) {
                    if (net::check_connect_error(s.fd.get()) != 0) {
                        if (measuring) ++res.errors;
                        open_slot(idx);
                        continue;
                    }
                    s.connected = true;
                }
                while (s.tx_off < s.tx.size()) {
                    const ssize_t w = ::send(s.fd.get(), s.tx.data() + s.tx_off,
                                             s.tx.size() - s.tx_off, MSG_NOSIGNAL);
                    if (w > 0) {
                        s.tx_off += static_cast<size_t>(w);
                    } else if (w < 0 && errno == EINTR) {
                        continue;
                    } else if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                        break;
                    } else {
                        if (measuring) ++res.errors;
                        open_slot(idx);
                        break;
                    }
                }
                if (s.fd.valid() && s.tx_off == s.tx.size()) {
                    struct epoll_event mod{};
                    mod.events = EPOLLIN | EPOLLRDHUP;
                    mod.data.u64 = idx;
                    (void)::epoll_ctl(epfd.get(), EPOLL_CTL_MOD, s.fd.get(), &mod);
                }
            }

            if (s.fd.valid() && (ev & (EPOLLIN | EPOLLRDHUP | EPOLLHUP)) != 0u) {
                bool closed = false;
                while (true) {
                    const ssize_t r = ::read(s.fd.get(), rbuf, sizeof(rbuf));
                    if (r > 0) {
                        if (measuring) res.bytes_rx += static_cast<uint64_t>(r);
                        s.rx.append(rbuf, static_cast<size_t>(r));
                    } else if (r == 0) {
                        closed = true;
                        break;
                    } else if (errno == EINTR) {
                        continue;
                    } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
                        break;
                    } else {
                        closed = true;
                        break;
                    }
                }

                bool completed = false;
                if (!s.head_parsed) {
                    if (const size_t sep = s.rx.find("\r\n\r\n"); sep != std::string::npos) {
                        parse_response_headers(s, std::string_view(s.rx.data(), sep));
                        s.rx.erase(0, sep + 4);
                        s.head_parsed = true;
                        s.body_got = 0;
                    }
                }
                if (s.head_parsed) {
                    const size_t take = std::min(s.rx.size(), s.body_needed - s.body_got);
                    s.rx.erase(0, take);
                    s.body_got += take;
                    if (s.body_got == s.body_needed) {
                        completed = true;
                    }
                }

                if (completed) {
                    if (measuring) {
                        ++res.requests;
                        if (s.status >= 200 && s.status < 300) ++res.status_2xx;
                        else ++res.errors;
                        if (s.is_hit) ++res.cache_hits;
                        if (s.is_l2) ++res.cache_l2_hits;
                        if (s.is_collapsed) ++res.cache_collapsed;
                        if (s.is_miss) ++res.cache_misses;
                        const MonotonicNs lat_ns =
                            std::max<MonotonicNs>(0, SystemClock::instance().now_mono_ns() - s.req_start_ns);
                        if (res.latencies_us.size() < 500'000) {
                            res.latencies_us.push_back(static_cast<uint32_t>(lat_ns / 1000LL));
                        }
                    }
                    if (closed) {
                        open_slot(idx);
                    } else {
                        s.head_parsed = false;
                        s.body_got = 0;
                        s.tx = pick_request();
                        s.tx_off = 0;
                        s.req_start_ns = SystemClock::instance().now_mono_ns();
                        // Optimistic immediate send
                        while (s.tx_off < s.tx.size()) {
                            const ssize_t w = ::send(s.fd.get(), s.tx.data() + s.tx_off,
                                                     s.tx.size() - s.tx_off, MSG_NOSIGNAL);
                            if (w > 0) s.tx_off += static_cast<size_t>(w);
                            else break;
                        }
                        if (s.tx_off < s.tx.size()) {
                            struct epoll_event mod{};
                            mod.events = EPOLLIN | EPOLLOUT | EPOLLRDHUP;
                            mod.data.u64 = idx;
                            (void)::epoll_ctl(epfd.get(), EPOLL_CTL_MOD, s.fd.get(), &mod);
                        }
                    }
                } else if (closed) {
                    if (measuring) ++res.errors;
                    open_slot(idx);
                }
            }
        }
    }
}

void run_herd_benchmark(const LoadOptions& opts,
                        const net::ResolvedAddr& addr,
                        ThreadResult& total) {
    const uint32_t c_count = opts.conns;
    std::barrier sync_bar(c_count);
    std::vector<ThreadResult> per_conn(c_count);

    {
        std::vector<std::jthread> threads;
        threads.reserve(c_count);
        for (uint32_t i = 0; i < c_count; ++i) {
            threads.emplace_back([&, i]() {
                UniqueFd fd(::socket(addr.addr.ss_family, SOCK_STREAM | SOCK_CLOEXEC, 0));
                if (!fd.valid()) {
                    for (uint32_t r = 0; r < opts.herd_rounds; ++r) sync_bar.arrive_and_wait();
                    return;
                }
                struct timeval tv{.tv_sec = 5, .tv_usec = 0};
                (void)::setsockopt(fd.get(), SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
                (void)::setsockopt(fd.get(), SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
                if (::connect(fd.get(), reinterpret_cast<const struct sockaddr*>(&addr.addr),
                              addr.len) != 0) {
                    ++per_conn[i].errors;
                    for (uint32_t r = 0; r < opts.herd_rounds; ++r) sync_bar.arrive_and_wait();
                    return;
                }

                std::string rx;
                char buf[4096];
                for (uint32_t round = 0; round < opts.herd_rounds; ++round) {
                    const std::string req = build_req(Mode::Herd, round, false);
                    sync_bar.arrive_and_wait();
                    const MonotonicNs t0 = SystemClock::instance().now_mono_ns();
                    if (::send(fd.get(), req.data(), req.size(), MSG_NOSIGNAL) <= 0) {
                        ++per_conn[i].errors;
                        continue;
                    }
                    ClientSlot s;
                    while (true) {
                        if (!s.head_parsed) {
                            if (const size_t sep = rx.find("\r\n\r\n"); sep != std::string::npos) {
                                parse_response_headers(s, std::string_view(rx.data(), sep));
                                rx.erase(0, sep + 4);
                                s.head_parsed = true;
                                s.body_got = 0;
                            }
                        }
                        if (s.head_parsed) {
                            const size_t take = std::min(rx.size(), s.body_needed - s.body_got);
                            rx.erase(0, take);
                            s.body_got += take;
                            if (s.body_got == s.body_needed) break;
                        }
                        const ssize_t n = ::recv(fd.get(), buf, sizeof(buf), 0);
                        if (n <= 0) {
                            ++per_conn[i].errors;
                            break;
                        }
                        per_conn[i].bytes_rx += static_cast<uint64_t>(n);
                        rx.append(buf, static_cast<size_t>(n));
                    }
                    const MonotonicNs t1 = SystemClock::instance().now_mono_ns();
                    if (s.head_parsed && s.status >= 200 && s.status < 300) {
                        ++per_conn[i].requests;
                        ++per_conn[i].status_2xx;
                        if (s.is_hit) ++per_conn[i].cache_hits;
                        if (s.is_collapsed) ++per_conn[i].cache_collapsed;
                        if (s.is_miss) ++per_conn[i].cache_misses;
                        per_conn[i].latencies_us.push_back(static_cast<uint32_t>((t1 - t0) / 1000LL));
                    }
                }
            });
        }
    }

    for (auto& pr : per_conn) {
        total.requests += pr.requests;
        total.status_2xx += pr.status_2xx;
        total.errors += pr.errors;
        total.bytes_rx += pr.bytes_rx;
        total.cache_hits += pr.cache_hits;
        total.cache_collapsed += pr.cache_collapsed;
        total.cache_misses += pr.cache_misses;
        total.latencies_us.insert(total.latencies_us.end(),
                                  pr.latencies_us.begin(), pr.latencies_us.end());
    }
}

uint32_t percentile(const std::vector<uint32_t>& sorted, double p) noexcept {
    if (sorted.empty()) return 0;
    const size_t idx = std::min(
        sorted.size() - 1,
        static_cast<size_t>(std::floor(p * static_cast<double>(sorted.size()))));
    return sorted[idx];
}

} // namespace

int main(int argc, char** argv) {
    LoadOptions opts;
    for (int i = 1; i < argc; ++i) {
        std::string_view arg(argv[i]);
        if (arg == "--host" && i + 1 < argc) opts.host = argv[++i];
        else if (arg == "--port" && i + 1 < argc) opts.port = static_cast<uint16_t>(std::atoi(argv[++i]));
        else if (arg == "--threads" && i + 1 < argc) opts.threads = static_cast<uint32_t>(std::atoi(argv[++i]));
        else if (arg == "--conns" && i + 1 < argc) opts.conns = static_cast<uint32_t>(std::atoi(argv[++i]));
        else if (arg == "--duration-s" && i + 1 < argc) opts.duration_s = static_cast<uint32_t>(std::atoi(argv[++i]));
        else if (arg == "--warmup-s" && i + 1 < argc) opts.warmup_s = static_cast<uint32_t>(std::atoi(argv[++i]));
        else if (arg == "--keys" && i + 1 < argc) opts.keys = static_cast<uint32_t>(std::atoi(argv[++i]));
        else if (arg == "--herd-rounds" && i + 1 < argc) opts.herd_rounds = static_cast<uint32_t>(std::atoi(argv[++i]));
        else if (arg == "--mode" && i + 1 < argc) {
            std::string_view m(argv[++i]);
            if (m == "fixed") opts.mode = Mode::Fixed;
            else if (m == "zipf") opts.mode = Mode::Zipf;
            else if (m == "herd") opts.mode = Mode::Herd;
            else if (m == "mixed") opts.mode = Mode::Mixed;
        }
    }

    auto addr = net::resolve_endpoint(config::EndpointAddr{.host = opts.host, .port = opts.port});
    if (!addr) {
        std::fprintf(stderr, "loadgen resolve failed: %s\n", addr.error().format().c_str());
        return 1;
    }

    ThreadResult total;
    const MonotonicNs wall_t0 = SystemClock::instance().now_mono_ns();

    if (opts.mode == Mode::Herd) {
        run_herd_benchmark(opts, *addr, total);
    } else {
        ZipfSampler zipf(std::max<uint32_t>(1, opts.keys));
        std::vector<ThreadResult> results(opts.threads);
        {
            std::vector<std::jthread> threads;
            threads.reserve(opts.threads);
            for (uint32_t t = 0; t < opts.threads; ++t) {
                threads.emplace_back([&, t]() {
                    run_steady_worker(t, opts, *addr, zipf, results[t]);
                });
            }
        }
        for (auto& r : results) {
            total.requests += r.requests;
            total.status_2xx += r.status_2xx;
            total.errors += r.errors;
            total.bytes_rx += r.bytes_rx;
            total.cache_hits += r.cache_hits;
            total.cache_l2_hits += r.cache_l2_hits;
            total.cache_collapsed += r.cache_collapsed;
            total.cache_misses += r.cache_misses;
            total.latencies_us.insert(total.latencies_us.end(),
                                      r.latencies_us.begin(), r.latencies_us.end());
        }
    }

    const MonotonicNs wall_t1 = SystemClock::instance().now_mono_ns();
    const double measured_s =
        (opts.mode == Mode::Herd)
            ? std::max(0.001, static_cast<double>(wall_t1 - wall_t0) / 1e9)
            : static_cast<double>(std::max<uint32_t>(1, opts.duration_s));

    std::sort(total.latencies_us.begin(), total.latencies_us.end());
    const double rps = static_cast<double>(total.requests) / measured_s;
    const double mb_s = (static_cast<double>(total.bytes_rx) / (1024.0 * 1024.0)) / measured_s;

    std::printf(
        "{\"requests\": %llu, \"status_2xx\": %llu, \"errors\": %llu, "
        "\"rps\": %.1f, \"mb_s\": %.2f, "
        "\"p50_us\": %u, \"p95_us\": %u, \"p99_us\": %u, \"p999_us\": %u, \"max_us\": %u, "
        "\"cache_hits\": %llu, \"cache_l2_hits\": %llu, \"cache_collapsed\": %llu, \"cache_misses\": %llu}\n",
        static_cast<unsigned long long>(total.requests),
        static_cast<unsigned long long>(total.status_2xx),
        static_cast<unsigned long long>(total.errors),
        rps, mb_s,
        percentile(total.latencies_us, 0.50),
        percentile(total.latencies_us, 0.95),
        percentile(total.latencies_us, 0.99),
        percentile(total.latencies_us, 0.999),
        total.latencies_us.empty() ? 0u : total.latencies_us.back(),
        static_cast<unsigned long long>(total.cache_hits),
        static_cast<unsigned long long>(total.cache_l2_hits),
        static_cast<unsigned long long>(total.cache_collapsed),
        static_cast<unsigned long long>(total.cache_misses));
    return 0;
}
