#include "config/config.hpp"
#include "net/signal_watcher.hpp"
#include "net/socket.hpp"
#ifdef HTTPCCACHE_ENABLE_TLS
#include "net/tls_context.hpp"
#include "net/tls_transport.hpp"
#endif
#include "proxy/server.hpp"
#include "util/logger.hpp"

#include <array>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <memory>
#include <optional>
#include <poll.h>
#include <span>
#include <string>
#include <string_view>
#include <sys/uio.h>
#if defined(__linux__)
#include <sys/prctl.h>
#endif

namespace {

void print_usage() {
    std::fprintf(stderr,
                 "Usage: httpccache [options]\n"
                 "  -c, --config <path>                Path to TOML configuration file\n"
                 "      --check-config <path>          Validate configuration file and exit\n"
                 "      --healthcheck <h:p>            TCP connect probe to <host:port> (0=ok, 1=fail)\n"
                 "      --healthcheck-https <h:p> <p>  HTTPS/mTLS GET probe (optional --cert/--key/--ca)\n"
                 "      --log-level <level>            Override log level (debug|info|warn|error)\n"
                 "      --version                      Print version and exit\n"
                 "  -h, --help                         Show this help\n");
}

int run_healthcheck(std::string_view target) {
    auto ep = httpccache::config::parse_endpoint(target, /*allow_zero_port=*/false);
    if (!ep) {
        std::fprintf(stderr, "Healthcheck invalid target '%.*s': %s\n",
                     static_cast<int>(target.size()), target.data(), ep.error().message.c_str());
        return 1;
    }
    auto resolved_all = httpccache::net::resolve_endpoint_all(*ep);
    if (!resolved_all || resolved_all->empty()) {
        std::fprintf(stderr, "Healthcheck resolve failed: %s\n",
                     resolved_all ? "no addresses returned" : resolved_all.error().message.c_str());
        return 1;
    }

    // #61 LOW-02: Try all resolved addresses (e.g. ::1 and 127.0.0.1 for dual-stack localhost)
    // within a bounded 1500ms total deadline.
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(1500);
    for (const auto& addr : *resolved_all) {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) {
            break;
        }
        bool connected = false;
        auto fd = httpccache::net::connect_nonblocking(addr, connected);
        if (!fd) {
            continue;
        }
        if (connected) {
            return 0;
        }
        const auto rem_ms = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
        const int timeout_ms = static_cast<int>(std::max<int64_t>(1, rem_ms));
        struct pollfd pfd{};
        pfd.fd = fd->get();
        pfd.events = POLLOUT;
        int prc = 0;
        do {
            prc = ::poll(&pfd, 1, timeout_ms);
        } while (prc < 0 && errno == EINTR);
        if (prc > 0 && httpccache::net::check_connect_error(fd->get()) == 0) {
            return 0;
        }
    }
    return 1;
}

int run_healthcheck_https(std::string_view target,
                          std::string_view path,
                          std::string_view cert_path,
                          std::string_view key_path,
                          std::string_view ca_path) {
#ifndef HTTPCCACHE_ENABLE_TLS
    (void)target;
    (void)path;
    (void)cert_path;
    (void)key_path;
    (void)ca_path;
    std::fprintf(stderr,
                 "Healthcheck HTTPS requires TLS support; rebuild with -DHTTPCCACHE_ENABLE_TLS=ON\n");
    return 1;
#else
    // v3.0.2 (#228 #3): Ignore SIGPIPE so peer resets during SSL_connect()/SSL_write() return
    // clean I/O errors and allow failover to remaining resolved addresses instead of exit 141.
    std::signal(SIGPIPE, SIG_IGN);

    if (path.empty() || path.front() != '/' ||
        path.find_first_of("\r\n \t") != std::string_view::npos) {
        std::fprintf(stderr, "Healthcheck HTTPS invalid path '%.*s'\n",
                     static_cast<int>(path.size()), path.data());
        return 1;
    }
    auto ep = httpccache::config::parse_endpoint(target, /*allow_zero_port=*/false);
    if (!ep) {
        std::fprintf(stderr, "Healthcheck HTTPS invalid target '%.*s': %s\n",
                     static_cast<int>(target.size()), target.data(), ep.error().message.c_str());
        return 1;
    }
    auto resolved_all = httpccache::net::resolve_endpoint_all(*ep);
    if (!resolved_all || resolved_all->empty()) {
        std::fprintf(stderr, "Healthcheck HTTPS resolve failed: %s\n",
                     resolved_all ? "no addresses returned" : resolved_all.error().message.c_str());
        return 1;
    }

    httpccache::config::UpstreamConfig ucfg;
    ucfg.name = "healthcheck-https";
    ucfg.tls = true;
    ucfg.tls_verify = true;
    if (!ca_path.empty()) {
        ucfg.tls_ca_file.assign(ca_path);
    }
    if (!cert_path.empty()) {
        ucfg.tls_client_cert.assign(cert_path);
        ucfg.tls_client_key.assign(key_path);
    }
    auto cli_ctx = httpccache::net::TlsClientContext::create(ucfg, {"http/1.1"});
    if (!cli_ctx) {
        std::fprintf(stderr, "Healthcheck HTTPS TLS context failed: %s\n",
                     cli_ctx.error().message.c_str());
        return 1;
    }

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(2500);
    auto wait_fd = [&](int fd, short events) -> bool {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) return false;
        const auto rem_ms =
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
        const int timeout_ms = static_cast<int>(std::max<int64_t>(1, rem_ms));
        struct pollfd pfd{};
        pfd.fd = fd;
        pfd.events = events;
        int prc = 0;
        do {
            prc = ::poll(&pfd, 1, timeout_ms);
        } while (prc < 0 && errno == EINTR);
        return prc > 0;
    };

    const std::string host_header =
        (ep->port != 443u)
            ? ep->to_string()
            : (ep->host.find(':') != std::string::npos ? ("[" + ep->host + "]") : ep->host);
    std::string req;
    req.reserve(path.size() + host_header.size() + 64);
    req.append("GET ");
    req.append(path);
    req.append(" HTTP/1.1\r\nHost: ");
    req.append(host_header);
    req.append("\r\nConnection: close\r\n\r\n");

    for (const auto& addr : *resolved_all) {
        if (std::chrono::steady_clock::now() >= deadline) {
            break;
        }
        bool connected = false;
        auto fd = httpccache::net::connect_nonblocking(addr, connected);
        if (!fd) {
            continue;
        }
        if (!connected) {
            if (!wait_fd(fd->get(), POLLOUT) ||
                httpccache::net::check_connect_error(fd->get()) != 0) {
                continue;
            }
        }
        auto tls = httpccache::net::TlsTransport::create_client(std::move(*fd), *cli_ctx, ep->host);
        if (!tls) {
            continue;
        }
        bool hs_ok = false;
        while (std::chrono::steady_clock::now() < deadline) {
            const auto io = (*tls)->handshake();
            if (io.status == httpccache::net::IoStatus::Ok && (*tls)->handshake_done()) {
                hs_ok = true;
                break;
            }
            if (io.status == httpccache::net::IoStatus::WantRead ||
                io.status == httpccache::net::IoStatus::WouldBlock) {
                if (!wait_fd((*tls)->fd(), POLLIN)) break;
            } else if (io.status == httpccache::net::IoStatus::WantWrite) {
                if (!wait_fd((*tls)->fd(), POLLOUT)) break;
            } else {
                break;
            }
        }
        if (!hs_ok) {
            continue;
        }

        size_t sent = 0;
        while (sent < req.size() && std::chrono::steady_clock::now() < deadline) {
            struct iovec iov{};
            iov.iov_base = const_cast<char*>(req.data() + sent);
            iov.iov_len = req.size() - sent;
            const auto io = (*tls)->writev(std::span<const struct iovec>{&iov, 1});
            if (io.status == httpccache::net::IoStatus::Ok) {
                sent += io.bytes;
            } else if (io.status == httpccache::net::IoStatus::WantRead) {
                if (!wait_fd((*tls)->fd(), POLLIN)) break;
            } else if (io.status == httpccache::net::IoStatus::WantWrite ||
                       io.status == httpccache::net::IoStatus::WouldBlock) {
                if (!wait_fd((*tls)->fd(), POLLOUT)) break;
            } else {
                break;
            }
        }
        if (sent < req.size()) {
            continue;
        }

        std::string resp;
        resp.reserve(256);
        std::array<std::byte, 512> buf{};
        while (resp.size() < 1024 && resp.find("\r\n") == std::string::npos &&
               std::chrono::steady_clock::now() < deadline) {
            const auto io = (*tls)->read(buf);
            if (io.status == httpccache::net::IoStatus::Ok) {
                if (io.bytes == 0) break;
                resp.append(reinterpret_cast<const char*>(buf.data()), io.bytes);
            } else if (io.status == httpccache::net::IoStatus::WantRead ||
                       io.status == httpccache::net::IoStatus::WouldBlock) {
                if (!wait_fd((*tls)->fd(), POLLIN)) break;
            } else if (io.status == httpccache::net::IoStatus::WantWrite) {
                if (!wait_fd((*tls)->fd(), POLLOUT)) break;
            } else {
                break;
            }
        }

        const size_t eol = resp.find("\r\n");
        if (eol != std::string::npos) {
            const std::string_view status_line = std::string_view(resp).substr(0, eol);
            if ((status_line.starts_with("HTTP/1.1 ") || status_line.starts_with("HTTP/1.0 ")) &&
                status_line.size() >= 12 &&
                (status_line.size() == 12 || status_line[12] == ' ')) {
                uint16_t code = 0;
                const auto [p, ec] =
                    std::from_chars(status_line.data() + 9, status_line.data() + 12, code);
                if (ec == std::errc{} && p == status_line.data() + 12 &&
                    code >= 200 && code <= 299) {
                    return 0;
                }
            }
        }
    }
    return 1;
#endif
}

} // namespace

int main(int argc, char** argv) {
    // V167-HIGH-01: Top-level try/catch ensures Itanium ABI Phase-1 search finds a handler so
    // Phase-2 stack unwinding reliably runs StartupRollbackGuard and Server::~Server().
    try {
    std::string config_path;
    std::string healthcheck_target;
    std::string healthcheck_https_target;
    std::string healthcheck_https_path;
    std::string healthcheck_cert;
    std::string healthcheck_key;
    std::string healthcheck_ca;
    bool has_config_flag = false;
    bool has_healthcheck_flag = false;
    bool has_healthcheck_https_flag = false;
    bool check_only = false;
    std::optional<httpccache::LogLevel> log_level_override;

    for (int i = 1; i < argc; ++i) {
        const std::string_view arg(argv[i]);
        if (arg == "-h" || arg == "--help") {
            print_usage();
            return 0;
        }
        if (arg == "--version") {
#if defined(HTTPCCACHE_ENABLE_TLS) && defined(HTTPCCACHE_ENABLE_H2)
            std::printf("httpccache 3.0.2+tls+h2 (C++23, Linux epoll, OpenSSL TLS, nghttp2 HTTP/2)\n");
#elif defined(HTTPCCACHE_ENABLE_TLS)
            std::printf("httpccache 3.0.2+tls (C++23, Linux epoll, OpenSSL TLS)\n");
#else
            std::printf("httpccache 3.0.2 (C++23, zero-dep Linux epoll)\n");
#endif
            return 0;
        }
        if (arg == "-c" || arg == "--config") {
            if (i + 1 >= argc) {
                std::fprintf(stderr, "Missing value for %s\n", argv[i]);
                print_usage();
                return 2;
            }
            if (check_only) {
                std::fprintf(stderr, "Error: --config cannot be combined with --check-config\n");
                return 2;
            }
            config_path = argv[++i];
            has_config_flag = true;
        } else if (arg == "--check-config") {
            if (i + 1 >= argc) {
                std::fprintf(stderr, "Missing value for %s\n", argv[i]);
                print_usage();
                return 2;
            }
            if (has_config_flag) {
                std::fprintf(stderr, "Error: --check-config cannot be combined with --config\n");
                return 2;
            }
            config_path = argv[++i];
            check_only = true;
        } else if (arg == "--healthcheck") {
            if (i + 1 >= argc) {
                std::fprintf(stderr, "Missing value for %s\n", argv[i]);
                print_usage();
                return 2;
            }
            healthcheck_target = argv[++i];
            has_healthcheck_flag = true;
        } else if (arg == "--healthcheck-https") {
            if (i + 2 >= argc) {
                std::fprintf(stderr, "Missing <host:port> <path> for %s\n", argv[i]);
                print_usage();
                return 2;
            }
            healthcheck_https_target = argv[++i];
            healthcheck_https_path = argv[++i];
            has_healthcheck_https_flag = true;
        } else if (arg == "--cert") {
            if (i + 1 >= argc) {
                std::fprintf(stderr, "Missing value for %s\n", argv[i]);
                print_usage();
                return 2;
            }
            healthcheck_cert = argv[++i];
        } else if (arg == "--key") {
            if (i + 1 >= argc) {
                std::fprintf(stderr, "Missing value for %s\n", argv[i]);
                print_usage();
                return 2;
            }
            healthcheck_key = argv[++i];
        } else if (arg == "--ca") {
            if (i + 1 >= argc) {
                std::fprintf(stderr, "Missing value for %s\n", argv[i]);
                print_usage();
                return 2;
            }
            healthcheck_ca = argv[++i];
        } else if (arg == "--log-level") {
            if (i + 1 >= argc) {
                std::fprintf(stderr, "Missing value for %s\n", argv[i]);
                print_usage();
                return 2;
            }
            const std::string_view lvl_sv(argv[++i]);
            auto parsed = httpccache::parse_log_level(lvl_sv);
            if (!parsed) {
                std::fprintf(stderr, "Invalid --log-level '%s' (expected debug|info|warn|error)\n",
                             argv[i]);
                return 2;
            }
            log_level_override = *parsed;
        } else {
            std::fprintf(stderr, "Unknown argument: %s\n", argv[i]);
            print_usage();
            return 2;
        }
    }

    if (has_healthcheck_flag && has_healthcheck_https_flag) {
        std::fprintf(stderr, "Error: --healthcheck cannot be combined with --healthcheck-https\n");
        return 2;
    }
    if (!has_healthcheck_https_flag &&
        (!healthcheck_cert.empty() || !healthcheck_key.empty() || !healthcheck_ca.empty())) {
        std::fprintf(stderr, "Error: --cert/--key/--ca require --healthcheck-https\n");
        return 2;
    }
    if (healthcheck_cert.empty() != healthcheck_key.empty()) {
        std::fprintf(stderr, "Error: --cert and --key must be specified together\n");
        return 2;
    }

    if (has_healthcheck_flag) {
        if (has_config_flag || check_only) {
            std::fprintf(stderr, "Error: --healthcheck cannot be combined with --config/--check-config\n");
            return 2;
        }
        return run_healthcheck(healthcheck_target);
    }

    if (has_healthcheck_https_flag) {
        if (has_config_flag || check_only) {
            std::fprintf(
                stderr,
                "Error: --healthcheck-https cannot be combined with --config/--check-config\n");
            return 2;
        }
        return run_healthcheck_https(healthcheck_https_target, healthcheck_https_path,
                                     healthcheck_cert, healthcheck_key, healthcheck_ca);
    }

    if (config_path.empty()) {
        std::fprintf(stderr, "Error: --config <path> is required.\n");
        print_usage();
        return 2;
    }

    auto cfg_res = httpccache::config::load_config_file(config_path);
    if (!cfg_res) {
        std::fprintf(stderr, "Configuration error: %s\n", cfg_res.error().format().c_str());
        return 1;
    }

    const httpccache::LogLevel file_log_level = cfg_res->server.log_level;
    if (log_level_override) {
        cfg_res->server.log_level = *log_level_override;
    }

    if (check_only) {
        std::printf("Configuration OK: %s\n", config_path.c_str());
        return 0;
    }

    // Block control signals & SIGPIPE BEFORE spawning any background/worker/async-logger threads.
    httpccache::net::block_daemon_signals();

    // Apply configured log level early so startup warnings respect log_level / --log-level.
    httpccache::Logger::instance().set_level(cfg_res->server.log_level);

#if defined(__linux__) && !defined(__SANITIZE_ADDRESS__) && !defined(__SANITIZE_THREAD__)
    if (cfg_res->server.disable_core_dumps) {
        if (::prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0) {
            httpccache::log_warn("security", "prctl(PR_SET_DUMPABLE, 0) failed errno={}", errno);
        }
    }
#endif

    for (const auto& u : cfg_res->upstreams) {
        if (u.tls && !u.tls_verify) {
            httpccache::log_warn(
                "security",
                "upstream '{}' has tls=true with tls_verify=false; TLS certificate verification "
                "is disabled (vulnerable to MITM)",
                u.name);
        }
    }

    if (cfg_res->server.allowed_hosts.empty()) {
        for (const auto& r : cfg_res->routes) {
            if (r.host == "*") {
                httpccache::log_warn(
                    "security",
                    "wildcard route (host=\"*\") configured with empty server.allowed_hosts; "
                    "set server.allowed_hosts to prevent arbitrary Host-header cache-key churn");
                break;
            }
        }
    }

    if (cfg_res->admin.enabled && cfg_res->admin.auth_token.empty()) {
        const std::string_view ah = cfg_res->admin.listen.host;
        const bool is_loopback =
            ah == "127.0.0.1" || ah == "::1" || ah == "localhost" || ah.starts_with("127.");
        if (!is_loopback) {
            httpccache::log_warn(
                "security",
                "admin server enabled on non-loopback address '{}' with empty admin.auth_token; "
                "/purge will return 403 and /metrics will be exposed without authentication",
                cfg_res->admin.listen.to_string());
        }
    }

    auto cfg = std::make_shared<const httpccache::config::Config>(std::move(*cfg_res));
    httpccache::proxy::Server server(
        std::move(cfg), config_path, log_level_override, file_log_level);

    if (auto r = server.start(); !r) {
        httpccache::log_error("main", "failed to start server: {}", r.error().format());
        return 1;
    }

    if (auto r = server.run_signal_loop(); !r) {
        httpccache::log_error("main", "signal loop failed: {}", r.error().format());
        return 1;
    }

    return 0;
    } catch (const std::exception& ex) {
        std::fprintf(stderr, "Fatal error: %s\n", ex.what());
        return 1;
    } catch (...) {
        std::fprintf(stderr, "Fatal error: unknown exception\n");
        return 1;
    }
}
