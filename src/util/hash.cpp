#include "util/hash.hpp"

#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <mutex>
#include <sys/random.h>
#include <unistd.h>

namespace httpccache {

namespace {

bool fill_from_urandom(std::byte* out, size_t len) noexcept {
    const int fd = ::open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    size_t got = 0;
    while (got < len) {
        const ssize_t n = ::read(fd, out + got, len - got);
        if (n > 0) {
            got += static_cast<size_t>(n);
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            break;
        }
    }
    ::close(fd);
    return got == len;
}

void seed_process_key_locked() noexcept {
    if (detail::g_inline_hash_key.initialized.load(std::memory_order_relaxed)) {
        return;
    }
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
            break;
        }
    }
    if (filled < sizeof(raw) && !fill_from_urandom(bytes, sizeof(raw))) {
        const auto now = static_cast<uint64_t>(
            std::chrono::steady_clock::now().time_since_epoch().count());
        const auto pid = static_cast<uint64_t>(::getpid());
        const auto addr = reinterpret_cast<uintptr_t>(&raw);
        raw[0] = mix64(now, pid);
        raw[1] = mix64(addr, now ^ 0x9e3779b97f4a7c15ULL);
    }
    detail::g_inline_hash_key.k0.store(raw[0], std::memory_order_relaxed);
    detail::g_inline_hash_key.k1.store(raw[1], std::memory_order_relaxed);
    detail::g_inline_hash_key.initialized.store(true, std::memory_order_release);
}

std::once_flag g_key_init_once;

#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
// PERF3-H6: Compile-time GF(2) shift-combine LUTs for 3-way parallel SSE4.2 CRC32C.
// Each 3-way stripe processes 3 * 512 = 1536 bytes across 3 independent crc32di pipelines
// (hiding the 3-cycle crc32di latency -> ~3x throughput on 2 KiB+ L2 records).
constexpr size_t kCrc32cStripeBytes = 512;

consteval uint32_t gf2_matrix_times(const std::array<uint32_t, 32>& mat, uint32_t vec) noexcept {
    uint32_t sum = 0;
    for (size_t i = 0; vec != 0u; ++i, vec >>= 1) {
        if ((vec & 1u) != 0u) {
            sum ^= mat[i];
        }
    }
    return sum;
}

consteval std::array<uint32_t, 32> gf2_matrix_square(const std::array<uint32_t, 32>& mat) noexcept {
    std::array<uint32_t, 32> out{};
    for (size_t i = 0; i < 32; ++i) {
        out[i] = gf2_matrix_times(mat, mat[i]);
    }
    return out;
}

// Compute the 32x32 GF(2) operator advancing a raw CRC32C register through `nbytes` zero bytes.
consteval std::array<uint32_t, 32> make_crc32c_zero_matrix(size_t nbytes) noexcept {
    // Operator for 1 zero bit (reflected Castagnoli polynomial 0x82F63B78).
    std::array<uint32_t, 32> odd{};
    odd[0] = 0x82F63B78u;
    for (size_t i = 1; i < 32; ++i) {
        odd[i] = 1u << (i - 1);
    }
    // 1 zero byte = 8 zero bits -> square 3 times.
    std::array<uint32_t, 32> step = gf2_matrix_square(gf2_matrix_square(gf2_matrix_square(odd)));
    std::array<uint32_t, 32> acc{};
    for (size_t i = 0; i < 32; ++i) {
        acc[i] = 1u << i; // identity
    }
    size_t rem = nbytes;
    while (rem > 0) {
        if ((rem & 1u) != 0u) {
            std::array<uint32_t, 32> next{};
            for (size_t i = 0; i < 32; ++i) {
                next[i] = gf2_matrix_times(step, acc[i]);
            }
            acc = next;
        }
        rem >>= 1;
        if (rem > 0) {
            step = gf2_matrix_square(step);
        }
    }
    return acc;
}

using CrcShiftLut = std::array<std::array<uint32_t, 256>, 4>;

consteval CrcShiftLut make_crc32c_shift_lut(size_t nbytes) noexcept {
    const auto mat = make_crc32c_zero_matrix(nbytes);
    CrcShiftLut lut{};
    for (size_t byte_idx = 0; byte_idx < 4; ++byte_idx) {
        for (uint32_t v = 0; v < 256; ++v) {
            lut[byte_idx][v] = gf2_matrix_times(mat, v << (byte_idx * 8));
        }
    }
    return lut;
}

inline constexpr CrcShiftLut kCrcShift1x = make_crc32c_shift_lut(kCrc32cStripeBytes);
inline constexpr CrcShiftLut kCrcShift2x = make_crc32c_shift_lut(2 * kCrc32cStripeBytes);

[[nodiscard]] inline uint32_t apply_crc_shift(const CrcShiftLut& lut, uint32_t crc) noexcept {
    return lut[0][crc & 0xFFu] ^
           lut[1][(crc >> 8) & 0xFFu] ^
           lut[2][(crc >> 16) & 0xFFu] ^
           lut[3][(crc >> 24) & 0xFFu];
}

__attribute__((target("sse4.2")))
[[nodiscard]] uint32_t crc32c_update_sse42(uint32_t crc,
                                           std::span<const std::byte> data) noexcept {
    uint64_t state = ~crc;
    const std::byte* p = data.data();
    size_t n = data.size();

    constexpr size_t kThreeStripes = 3 * kCrc32cStripeBytes;
    while (n >= kThreeStripes) {
        uint64_t c0 = state;
        uint64_t c1 = 0;
        uint64_t c2 = 0;
        const std::byte* p0 = p;
        const std::byte* p1 = p + kCrc32cStripeBytes;
        const std::byte* p2 = p + 2 * kCrc32cStripeBytes;
        for (size_t i = 0; i < kCrc32cStripeBytes; i += 8) {
            uint64_t w0 = 0;
            uint64_t w1 = 0;
            uint64_t w2 = 0;
            std::memcpy(&w0, p0 + i, sizeof(w0));
            std::memcpy(&w1, p1 + i, sizeof(w1));
            std::memcpy(&w2, p2 + i, sizeof(w2));
            c0 = __builtin_ia32_crc32di(c0, w0);
            c1 = __builtin_ia32_crc32di(c1, w1);
            c2 = __builtin_ia32_crc32di(c2, w2);
        }
        state = apply_crc_shift(kCrcShift2x, static_cast<uint32_t>(c0)) ^
                apply_crc_shift(kCrcShift1x, static_cast<uint32_t>(c1)) ^
                static_cast<uint32_t>(c2);
        p += kThreeStripes;
        n -= kThreeStripes;
    }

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

[[nodiscard]] bool cpu_has_sse42() noexcept {
    static const bool supported = []() noexcept -> bool {
        __builtin_cpu_init();
        return __builtin_cpu_supports("sse4.2") != 0;
    }();
    return supported;
}
#endif

} // namespace

uint32_t crc32c_update_sw(uint32_t crc, std::span<const std::byte> data) noexcept {
    uint32_t state = ~crc;
    for (const std::byte b : data) {
        const uint8_t idx = static_cast<uint8_t>((state ^ std::to_integer<uint8_t>(b)) & 0xFFu);
        state = detail::kCrc32cTable[idx] ^ (state >> 8);
    }
    return ~state;
}

namespace detail {
void init_process_hash_key_once() noexcept {
    std::call_once(g_key_init_once, seed_process_key_locked);
}
} // namespace detail

void set_process_hash_key_for_test(SipHashKey key) noexcept {
    detail::init_process_hash_key_once();
    detail::g_inline_hash_key.k0.store(key.k0, std::memory_order_relaxed);
    detail::g_inline_hash_key.k1.store(key.k1, std::memory_order_relaxed);
    detail::g_inline_hash_key.initialized.store(true, std::memory_order_release);
}

uint32_t crc32c_update(uint32_t crc, std::span<const std::byte> data) noexcept {
#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
    if (cpu_has_sse42()) {
        return crc32c_update_sse42(crc, data);
    }
#endif
    return crc32c_update_sw(crc, data);
}

} // namespace httpccache
