#include "config/config.hpp"
#include "net/signal_watcher.hpp"
#include "proxy/server.hpp"
#include "util/logger.hpp"

#include <cstdio>
#include <memory>
#include <string>
#include <string_view>

namespace {

void print_usage() {
    std::fprintf(stderr,
                 "Usage: httpccache [options]\n"
                 "  -c, --config <path>         Path to TOML configuration file\n"
                 "      --check-config <path>   Validate configuration file and exit\n"
                 "      --version               Print version and exit\n"
                 "  -h, --help                  Show this help\n");
}

} // namespace

int main(int argc, char** argv) {
    std::string config_path;
    bool check_only = false;

    for (int i = 1; i < argc; ++i) {
        const std::string_view arg(argv[i]);
        if (arg == "-h" || arg == "--help") {
            print_usage();
            return 0;
        }
        if (arg == "--version") {
            std::printf("httpccache 0.5.0 (C++23, zero-dep Linux epoll)\n");
            return 0;
        }
        if ((arg == "-c" || arg == "--config") && i + 1 < argc) {
            config_path = argv[++i];
        } else if (arg == "--check-config" && i + 1 < argc) {
            config_path = argv[++i];
            check_only = true;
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

    if (check_only) {
        std::printf("Configuration OK: %s\n", config_path.c_str());
        return 0;
    }

    // Block control signals & SIGPIPE BEFORE spawning any background/worker threads.
    httpccache::net::block_daemon_signals();

    auto cfg = std::make_shared<const httpccache::config::Config>(std::move(*cfg_res));
    httpccache::proxy::Server server(std::move(cfg), config_path);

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
