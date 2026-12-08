#include "config/config.hpp"
#include "net/signal_watcher.hpp"
#include "proxy/server.hpp"
#include "util/logger.hpp"

#include <cstdio>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

namespace {

void print_usage() {
    std::fprintf(stderr,
                 "Usage: httpccache [options]\n"
                 "  -c, --config <path>         Path to TOML configuration file\n"
                 "      --check-config <path>   Validate configuration file and exit\n"
                 "      --log-level <level>     Override log level (debug|info|warn|error)\n"
                 "      --version               Print version and exit\n"
                 "  -h, --help                  Show this help\n");
}

} // namespace

int main(int argc, char** argv) {
    std::string config_path;
    bool check_only = false;
    std::optional<httpccache::LogLevel> log_level_override;

    for (int i = 1; i < argc; ++i) {
        const std::string_view arg(argv[i]);
        if (arg == "-h" || arg == "--help") {
            print_usage();
            return 0;
        }
        if (arg == "--version") {
            std::printf("httpccache 1.5.0 (C++23, zero-dep Linux epoll)\n");
            return 0;
        }
        if (arg == "-c" || arg == "--config") {
            if (i + 1 >= argc) {
                std::fprintf(stderr, "Missing value for %s\n", argv[i]);
                print_usage();
                return 2;
            }
            config_path = argv[++i];
        } else if (arg == "--check-config") {
            if (i + 1 >= argc) {
                std::fprintf(stderr, "Missing value for %s\n", argv[i]);
                print_usage();
                return 2;
            }
            config_path = argv[++i];
            check_only = true;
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

    // Block control signals & SIGPIPE BEFORE spawning any background/worker threads.
    httpccache::net::block_daemon_signals();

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
}
