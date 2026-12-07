#include "util/hash.hpp"

#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <sys/random.h>
#include <unistd.h>

namespace httpccache {

namespace {

struct ProcessKeyState {
    std::atomic<uint64_t> k0{0};
    std::atomic<uint64_t> k1{0};

    ProcessKeyState() noexcept {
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
                const auto now = static_cast<uint64_t>(
                    std::chrono::steady_clock::now().time_since_epoch().count());
                const auto pid = static_cast<uint64_t>(::getpid());
                const auto addr = reinterpret_cast<uintptr_t>(this);
                raw[0] = mix64(now, pid);
                raw[1] = mix64(addr, now ^ 0x9e3779b97f4a7c15ULL);
                break;
            }
        }
        k0.store(raw[0], std::memory_order_relaxed);
        k1.store(raw[1], std::memory_order_relaxed);
    }
};

// Initialized once before main() — zero std::call_once overhead on every hash64() call.
ProcessKeyState g_key_state;

[[nodiscard]] uint32_t crc32c_update_sw(uint32_t crc,
                                        std::span<const std::byte> data) noexcept {
    uint32_t state = ~crc;
    for (const std::byte b : data) {
        const uint8_t idx = static_cast<uint8_t>((state ^ std::to_integer<uint8_t>(b)) & 0xFFu);
        state = detail::kCrc32cTable[idx] ^ (state >> 8);
    }
    return ~state;
}

#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
__attribute__((target("sse4.2")))
[[nodiscard]] uint32_t crc32c_update_sse42(uint32_t crc,
                                           std::span<const std::byte> data) noexcept {
    uint64_t state = ~crc;
    const std::byte* p = data.data();
    size_t n = data.size();

    while (n >= 8) {
        uint64_t word = 0;
        std::memcpy(&word, p, sizeof(word));
        state = __builtin_ia32_crc32di(state, word);
        p += 8;
        n -= 8;
    }
    uint32_t state32 = static_cast<uint32_t>(state);
    while (n > 0) {
        state32 = __builtin_ia32_crc32qi(state32, std::to_integer<uint8_t>(*p));
        ++p;
        --n;
    }
    return ~state32;
}

const bool g_has_sse42 = []() noexcept -> bool {
    __builtin_cpu_init();
    return __builtin_cpu_supports("sse4.2") != 0;
}();
#endif

} // namespace

SipHashKey process_hash_key() noexcept {
    return SipHashKey{
        .k0 = g_key_state.k0.load(std::memory_order_relaxed),
        .k1 = g_key_state.k1.load(std::memory_order_relaxed),
    };
}

void set_process_hash_key_for_test(SipHashKey key) noexcept {
    g_key_state.k0.store(key.k0, std::memory_order_relaxed);
    g_key_state.k1.store(key.k1, std::memory_order_relaxed);
}

uint32_t crc32c_update(uint32_t crc, std::span<const std::byte> data) noexcept {
#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
    if (g_has_sse42) {
        return crc32c_update_sse42(crc, data);
    }
#endif
    return crc32c_update_sw(crc, data);
}

} // namespace httpccache
