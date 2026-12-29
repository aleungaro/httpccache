#pragma once

#include <cstddef>
#include <string>

#if defined(__linux__) && defined(__GLIBC__) && \
    (__GLIBC__ > 2 || (__GLIBC__ == 2 && __GLIBC_MINOR__ >= 25))
#include <strings.h>
#define HTTPCCACHE_HAS_EXPLICIT_BZERO 1
#endif

namespace httpccache::util {

// Zero sensitive memory in a way the compiler will not optimize away (dead-store elimination safe).
inline void secure_zero(void* ptr, size_t len) noexcept {
    if (ptr == nullptr || len == 0) {
        return;
    }
#ifdef HTTPCCACHE_HAS_EXPLICIT_BZERO
    ::explicit_bzero(ptr, len);
#else
    volatile unsigned char* p = static_cast<volatile unsigned char*>(ptr);
    for (size_t i = 0; i < len; ++i) {
        p[i] = 0;
    }
#if defined(__GNUC__) || defined(__clang__)
    __asm__ __volatile__("" : : "r"(ptr) : "memory");
#endif
#endif
}

inline void secure_zero_string(std::string& s) noexcept {
    const size_t cap = s.capacity();
    if (cap > 0) {
        s.resize(cap, '\0');
        secure_zero(s.data(), cap);
    }
    s.clear();
}

struct SecureZeroStringGuard {
    std::string& target;
    ~SecureZeroStringGuard() noexcept { secure_zero_string(target); }
};

struct SecureZeroBufferGuard {
    void* ptr{nullptr};
    size_t len{0};
    ~SecureZeroBufferGuard() noexcept { secure_zero(ptr, len); }
};

} // namespace httpccache::util

namespace httpccache {
using util::secure_zero;
using util::secure_zero_string;
} // namespace httpccache
