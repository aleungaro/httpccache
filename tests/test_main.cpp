#include "test_framework.hpp"

#include <chrono>
#include <csignal>
#include <cstdio>
#include <format>
#include <string>
#include <string_view>
#include <unistd.h>

namespace {

struct RunnerOptions {
    std::string filter;
    bool list_only{false};
    bool fail_fast{false};
    bool verbose{false};
    bool color{::isatty(STDOUT_FILENO) == 1};
};

RunnerOptions parse_args(int argc, char** argv) {
    RunnerOptions opts;
    for (int i = 1; i < argc; ++i) {
        std::string_view arg(argv[i]);
        if (arg == "--list") {
            opts.list_only = true;
        } else if (arg == "--fail-fast") {
            opts.fail_fast = true;
        } else if (arg == "--verbose" || arg == "-v") {
            opts.verbose = true;
        } else if (arg == "--no-color") {
            opts.color = false;
        } else if (arg.starts_with("--filter=")) {
            opts.filter = std::string(arg.substr(9));
        } else if (arg == "--filter" && i + 1 < argc) {
            opts.filter = argv[++i];
        }
    }
    return opts;
}

} // namespace

int main(int argc, char** argv) {
    // Match production server (src/main.cpp): ignore SIGPIPE so OpenSSL socket BIO
    // write()/SSL_shutdown() racing with peer close returns EPIPE instead of killing the runner.
    std::signal(SIGPIPE, SIG_IGN);

    const RunnerOptions opts = parse_args(argc, argv);
    const auto& tests = httpccache::test::registry();

    const char* c_green = opts.color ? "\033[32m" : "";
    const char* c_red = opts.color ? "\033[31m" : "";
    const char* c_dim = opts.color ? "\033[2m" : "";
    const char* c_reset = opts.color ? "\033[0m" : "";

    size_t executed = 0;
    size_t passed = 0;
    size_t failed = 0;

    const auto suite_start = std::chrono::steady_clock::now();

    for (const auto& tc : tests) {
        const std::string full_name = std::format("{}.{}", tc.suite, tc.name);
        if (!opts.filter.empty() && full_name.find(opts.filter) == std::string::npos) {
            continue;
        }

        if (opts.list_only) {
            std::printf("%s\n", full_name.c_str());
            continue;
        }

        ++executed;
        httpccache::test::TestContext ctx;
        const auto t0 = std::chrono::steady_clock::now();
        tc.fn(ctx);
        const auto t1 = std::chrono::steady_clock::now();
        const double elapsed_ms =
            std::chrono::duration<double, std::milli>(t1 - t0).count();

        if (!ctx.failed()) {
            ++passed;
            if (opts.verbose) {
                std::printf("%s[  OK  ]%s %s %s(%.2f ms)%s\n",
                            c_green, c_reset, full_name.c_str(), c_dim, elapsed_ms, c_reset);
            }
        } else {
            ++failed;
            std::printf("%s[ FAIL ]%s %s %s(%.2f ms)%s\n",
                        c_red, c_reset, full_name.c_str(), c_dim, elapsed_ms, c_reset);
            for (const auto& f : ctx.failures) {
                std::printf("  %s:%u: check failed: %s\n",
                            f.file.c_str(), f.line, f.expression.c_str());
                if (!f.detail.empty()) {
                    std::printf("%s\n", f.detail.c_str());
                }
            }
            if (opts.fail_fast) {
                break;
            }
        }
    }

    if (opts.list_only) {
        return 0;
    }

    const auto suite_end = std::chrono::steady_clock::now();
    const double total_ms =
        std::chrono::duration<double, std::milli>(suite_end - suite_start).count();

    if (failed == 0) {
        std::printf("%s[PASSED]%s %zu/%zu tests in %.2f ms\n",
                    c_green, c_reset, passed, executed, total_ms);
        return 0;
    }

    std::printf("%s[FAILED]%s %zu/%zu passed, %zu failed in %.2f ms\n",
                c_red, c_reset, passed, executed, failed, total_ms);
    return 1;
}
