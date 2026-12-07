#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <string>
#include <string_view>

namespace httpccache {

[[nodiscard]] constexpr char ascii_lower(char c) noexcept {
    if (c >= 'A' && c <= 'Z') {
        return static_cast<char>(c - 'A' + 'a');
    }
    return c;
}

[[nodiscard]] inline std::string ascii_to_lower(std::string_view sv) {
    std::string out;
    out.resize(sv.size());
    for (size_t i = 0; i < sv.size(); ++i) {
        out[i] = ascii_lower(sv[i]);
    }
    return out;
}

[[nodiscard]] constexpr bool ascii_iequals(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    for (size_t i = 0; i < a.size(); ++i) {
        if (ascii_lower(a[i]) != ascii_lower(b[i])) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] constexpr bool ascii_istarts_with(std::string_view s,
                                                std::string_view prefix) noexcept {
    if (s.size() < prefix.size()) {
        return false;
    }
    return ascii_iequals(s.substr(0, prefix.size()), prefix);
}

// RFC 9110 §5.6.3: OWS = *( SP / HTAB )
[[nodiscard]] constexpr bool is_ows(char c) noexcept {
    return c == ' ' || c == '\t';
}

[[nodiscard]] constexpr std::string_view trim_ows(std::string_view sv) noexcept {
    size_t start = 0;
    while (start < sv.size() && is_ows(sv[start])) {
        ++start;
    }
    size_t end = sv.size();
    while (end > start && is_ows(sv[end - 1])) {
        --end;
    }
    return sv.substr(start, end - start);
}

namespace detail {

consteval std::array<bool, 256> make_tchar_table() noexcept {
    std::array<bool, 256> table{};
    for (unsigned char c = '0'; c <= '9'; ++c) table[c] = true;
    for (unsigned char c = 'A'; c <= 'Z'; ++c) table[c] = true;
    for (unsigned char c = 'a'; c <= 'z'; ++c) table[c] = true;
    constexpr std::string_view specials = "!#$%&'*+-.^_`|~";
    for (char ch : specials) {
        table[static_cast<unsigned char>(ch)] = true;
    }
    return table;
}

inline constexpr auto kTcharTable = make_tchar_table();

} // namespace detail

// RFC 9110 §5.6.2: tchar
[[nodiscard]] constexpr bool is_tchar(char c) noexcept {
    return detail::kTcharTable[static_cast<unsigned char>(c)];
}

[[nodiscard]] constexpr bool is_vchar(char c) noexcept {
    const auto u = static_cast<unsigned char>(c);
    return u >= 0x21 && u <= 0x7E;
}

[[nodiscard]] constexpr bool is_obs_text(char c) noexcept {
    return static_cast<unsigned char>(c) >= 0x80;
}

[[nodiscard]] constexpr bool is_ascii_digit(char c) noexcept {
    return c >= '0' && c <= '9';
}

[[nodiscard]] constexpr std::optional<uint8_t> hex_value(char c) noexcept {
    if (c >= '0' && c <= '9') return static_cast<uint8_t>(c - '0');
    if (c >= 'a' && c <= 'f') return static_cast<uint8_t>(10 + (c - 'a'));
    if (c >= 'A' && c <= 'F') return static_cast<uint8_t>(10 + (c - 'A'));
    return std::nullopt;
}

// Strict unsigned decimal integer: [0-9]+ only, no sign, no whitespace, overflow-checked.
[[nodiscard]] constexpr std::optional<uint64_t> parse_uint64_strict(std::string_view sv) noexcept {
    if (sv.empty()) {
        return std::nullopt;
    }
    uint64_t val = 0;
    constexpr uint64_t kMaxDiv10 = std::numeric_limits<uint64_t>::max() / 10;
    constexpr uint64_t kMaxMod10 = std::numeric_limits<uint64_t>::max() % 10;
    for (char c : sv) {
        if (!is_ascii_digit(c)) {
            return std::nullopt;
        }
        const auto digit = static_cast<uint64_t>(c - '0');
        if (val > kMaxDiv10 || (val == kMaxDiv10 && digit > kMaxMod10)) {
            return std::nullopt;
        }
        val = val * 10 + digit;
    }
    return val;
}

// Strict unsigned hexadecimal integer: [0-9a-fA-F]+ only, overflow-checked.
[[nodiscard]] constexpr std::optional<uint64_t> parse_hex_uint64_strict(std::string_view sv) noexcept {
    if (sv.empty()) {
        return std::nullopt;
    }
    uint64_t val = 0;
    for (char c : sv) {
        const auto d = hex_value(c);
        if (!d) {
            return std::nullopt;
        }
        if (val > (std::numeric_limits<uint64_t>::max() >> 4)) {
            return std::nullopt;
        }
        val = (val << 4) | static_cast<uint64_t>(*d);
    }
    return val;
}

} // namespace httpccache
