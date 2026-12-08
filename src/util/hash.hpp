#pragma once

#include <array>
#include <atomic>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <string_view>

namespace httpccache {

struct SipHashKey {
    uint64_t k0{0};
    uint64_t k1{0};
};

// Templated SipHash-c-d (Aumasson & Bernstein) for DoS-resistant hash tables.
template <int C, int D>
[[nodiscard]] inline uint64_t siphash_cd(std::span<const std::byte> data,
                                         SipHashKey key) noexcept {
    auto sipround = [](uint64_t& v0, uint64_t& v1, uint64_t& v2, uint64_t& v3) noexcept {
        v0 += v1;
        v1 = std::rotl(v1, 13);
        v1 ^= v0;
        v0 = std::rotl(v0, 32);
        v2 += v3;
        v3 = std::rotl(v3, 16);
        v3 ^= v2;
        v0 += v3;
        v3 = std::rotl(v3, 21);
        v3 ^= v0;
        v2 += v1;
        v1 = std::rotl(v1, 17);
        v1 ^= v2;
        v2 = std::rotl(v2, 32);
    };

    auto load_le64 = [](const std::byte* p) noexcept -> uint64_t {
        uint64_t v = 0;
        if constexpr (std::endian::native == std::endian::little) {
            std::memcpy(&v, p, sizeof(v));
        } else {
            for (size_t i = 0; i < 8; ++i) {
                v |= static_cast<uint64_t>(std::to_integer<uint8_t>(p[i])) << (i * 8);
            }
        }
        return v;
    };

    uint64_t v0 = 0x736f6d6570736575ULL ^ key.k0;
    uint64_t v1 = 0x646f72616e646f6dULL ^ key.k1;
    uint64_t v2 = 0x6c7967656e657261ULL ^ key.k0;
    uint64_t v3 = 0x7465646279746573ULL ^ key.k1;

    const size_t len = data.size();
    const size_t full_blocks = len / 8;
    const std::byte* ptr = data.data();

    for (size_t i = 0; i < full_blocks; ++i) {
        const uint64_t m = load_le64(ptr + i * 8);
        v3 ^= m;
        for (int r = 0; r < C; ++r) sipround(v0, v1, v2, v3);
        v0 ^= m;
    }

    uint64_t b = static_cast<uint64_t>(len & 0xFFu) << 56;
    const std::byte* tail = ptr + full_blocks * 8;
    const size_t rem = len & 7u;
    for (size_t i = 0; i < rem; ++i) {
        b |= static_cast<uint64_t>(std::to_integer<uint8_t>(tail[i])) << (i * 8);
    }

    v3 ^= b;
    for (int r = 0; r < C; ++r) sipround(v0, v1, v2, v3);
    v0 ^= b;

    v2 ^= 0xFFULL;
    for (int r = 0; r < D; ++r) sipround(v0, v1, v2, v3);

    return v0 ^ v1 ^ v2 ^ v3;
}

[[nodiscard]] inline uint64_t siphash24(std::span<const std::byte> data,
                                        SipHashKey key) noexcept {
    return siphash_cd<2, 4>(data, key);
}

[[nodiscard]] inline uint64_t siphash24(std::string_view sv, SipHashKey key) noexcept {
    return siphash_cd<2, 4>(std::as_bytes(std::span<const char>{sv.data(), sv.size()}), key);
}

[[nodiscard]] inline uint64_t siphash13(std::span<const std::byte> data,
                                        SipHashKey key) noexcept {
    return siphash_cd<1, 3>(data, key);
}

[[nodiscard]] inline uint64_t siphash13(std::string_view sv, SipHashKey key) noexcept {
    return siphash_cd<1, 3>(std::as_bytes(std::span<const char>{sv.data(), sv.size()}), key);
}

namespace detail {
struct alignas(64) InlineProcessKey {
    std::atomic<uint64_t> k0{0};
    std::atomic<uint64_t> k1{0};
    std::atomic<bool> initialized{false};
};
inline InlineProcessKey g_inline_hash_key{};
void init_process_hash_key_once() noexcept;
} // namespace detail

// Per-process CSPRNG-seeded SipHash key (initialized via Linux getrandom(2)).
// Fast path: 1 relaxed bool load + 2 relaxed u64 loads inline (0 out-of-line calls, 0 SIOF).
[[nodiscard]] inline SipHashKey process_hash_key() noexcept {
    if (!detail::g_inline_hash_key.initialized.load(std::memory_order_acquire)) [[unlikely]] {
        detail::init_process_hash_key_once();
    }
    return SipHashKey{
        .k0 = detail::g_inline_hash_key.k0.load(std::memory_order_relaxed),
        .k1 = detail::g_inline_hash_key.k1.load(std::memory_order_relaxed),
    };
}
void set_process_hash_key_for_test(SipHashKey key) noexcept;

// PERF3-M2: Keyed SipHash-1-3 for DoS-resistant hash tables (2x fewer compression rounds).
[[nodiscard]] inline uint64_t hash64(std::span<const std::byte> data) noexcept {
    return siphash13(data, process_hash_key());
}

[[nodiscard]] inline uint64_t hash64(std::string_view sv) noexcept {
    return siphash13(sv, process_hash_key());
}

// 64-bit mixing helper (SplitMix64 finalizer) for combining independent hashes.
[[nodiscard]] constexpr uint64_t mix64(uint64_t a, uint64_t b) noexcept {
    uint64_t x = a ^ (b + 0x9e3779b97f4a7c15ULL + (a << 6) + (a >> 2));
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}

struct TransparentStringHash {
    using is_transparent = void;

    [[nodiscard]] size_t operator()(std::string_view sv) const noexcept {
        return static_cast<size_t>(hash64(sv));
    }
};

struct TransparentStringEqual {
    using is_transparent = void;

    [[nodiscard]] bool operator()(std::string_view a, std::string_view b) const noexcept {
        return a == b;
    }
};

namespace detail {

consteval std::array<uint32_t, 256> make_crc32c_table() noexcept {
    std::array<uint32_t, 256> table{};
    for (uint32_t i = 0; i < 256; ++i) {
        uint32_t c = i;
        for (int k = 0; k < 8; ++k) {
            c = (c & 1u) != 0u ? (0x82F63B78u ^ (c >> 1)) : (c >> 1);
        }
        table[i] = c;
    }
    return table;
}

inline constexpr auto kCrc32cTable = make_crc32c_table();

} // namespace detail

// Incremental CRC32C (Castagnoli, RFC 3720). Pass 0 as initial crc.
// Uses 3-way parallel hardware SSE4.2 CRC32 instructions on x86_64 when available, else consteval LUT.
[[nodiscard]] uint32_t crc32c_update(uint32_t crc,
                                     std::span<const std::byte> data) noexcept;
[[nodiscard]] uint32_t crc32c_update_sw(uint32_t crc,
                                        std::span<const std::byte> data) noexcept;

[[nodiscard]] inline uint32_t crc32c(std::span<const std::byte> data) noexcept {
    return crc32c_update(0u, data);
}

[[nodiscard]] inline uint32_t crc32c(std::string_view sv) noexcept {
    return crc32c_update(0u, std::as_bytes(std::span<const char>{sv.data(), sv.size()}));
}

} // namespace httpccache
