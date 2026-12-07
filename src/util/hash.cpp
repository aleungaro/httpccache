#include "util/hash.hpp"

#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <mutex>
#include <sys/random.h>
#include <unistd.h>

namespace httpccache {

namespace {

std::once_flag g_key_once;
std::atomic<uint64_t> g_k0{0};
std::atomic<uint64_t> g_k1{0};

void init_process_key() noexcept {
    uint64_t raw[2]{0, 0};
    auto* bytes = reinterpret_cast<std::byte*>(raw);
    size_t filled = 0;
    while (filled < sizeof(raw)) {
        const ssize_t n = ::getrandom(bytes + filled, sizeof(raw) - filled, 0);
        if (n > 0) {
            filled += static_cast<size_t>(n);
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            // Fallback if getrandom is unavailable in a restricted environment.
            const auto now = static_cast<uint64_t>(
                std::chrono::steady_clock::now().time_since_epoch().count());
            const auto pid = static_cast<uint64_t>(::getpid());
            const auto addr = reinterpret_cast<uintptr_t>(&g_key_once);
            raw[0] = mix64(now, pid);
            raw[1] = mix64(addr, now ^ 0x9e3779b97f4a7c15ULL);
            break;
        }
    }
    g_k0.store(raw[0], std::memory_order_relaxed);
    g_k1.store(raw[1], std::memory_order_release);
}

} // namespace

SipHashKey process_hash_key() noexcept {
    std::call_once(g_key_once, init_process_key);
    return SipHashKey{
        .k0 = g_k0.load(std::memory_order_acquire),
        .k1 = g_k1.load(std::memory_order_acquire),
    };
}

void set_process_hash_key_for_test(SipHashKey key) noexcept {
    std::call_once(g_key_once, init_process_key);
    g_k0.store(key.k0, std::memory_order_relaxed);
    g_k1.store(key.k1, std::memory_order_release);
}

} // namespace httpccache
