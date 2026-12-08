#include "config/units.hpp"

#include "util/string_util.hpp"

#include <arpa/inet.h>
#include <cstring>
#include <format>
#include <limits>

namespace httpccache::config {

namespace {

Result<uint64_t> checked_mul(uint64_t a, uint64_t b, std::string_view orig) {
    if (b != 0 && a > std::numeric_limits<uint64_t>::max() / b) {
        return std::unexpected(
            Error::make(ErrorCode::Overflow, std::format("value '{}' overflows uint64", orig)));
    }
    return a * b;
}

void apply_prefix_mask(std::array<uint8_t, 16>& bytes, size_t addr_len, uint8_t prefix_len) noexcept {
    const size_t full_bytes = prefix_len / 8;
    const uint8_t rem_bits = static_cast<uint8_t>(prefix_len % 8);
    if (full_bytes < addr_len) {
        if (rem_bits > 0) {
            const auto mask = static_cast<uint8_t>(0xFFu << (8u - rem_bits));
            bytes[full_bytes] = static_cast<uint8_t>(bytes[full_bytes] & mask);
        } else {
            bytes[full_bytes] = 0;
        }
        for (size_t i = full_bytes + 1; i < addr_len; ++i) {
            bytes[i] = 0;
        }
    }
    for (size_t i = addr_len; i < bytes.size(); ++i) {
        bytes[i] = 0;
    }
}

} // namespace

Result<uint64_t> parse_byte_size(std::string_view sv) {
    if (sv.empty()) {
        return std::unexpected(Error::make(ErrorCode::ConfigError, "empty byte size"));
    }

    size_t idx = 0;
    while (idx < sv.size() && is_ascii_digit(sv[idx])) {
        ++idx;
    }
    if (idx == 0) {
        return std::unexpected(
            Error::make(ErrorCode::ConfigError, std::format("invalid byte size '{}'", sv)));
    }

    const auto num = parse_uint64_strict(sv.substr(0, idx));
    if (!num) {
        return std::unexpected(
            Error::make(ErrorCode::Overflow, std::format("byte size '{}' overflows uint64", sv)));
    }

    const std::string_view unit = sv.substr(idx);
    uint64_t mult = 1;
    if (unit.empty() || unit == "B") {
        mult = 1ULL;
    } else if (unit == "KB") {
        mult = 1'000ULL;
    } else if (unit == "KiB") {
        mult = 1024ULL;
    } else if (unit == "MB") {
        mult = 1'000'000ULL;
    } else if (unit == "MiB") {
        mult = 1024ULL * 1024ULL;
    } else if (unit == "GB") {
        mult = 1'000'000'000ULL;
    } else if (unit == "GiB") {
        mult = 1024ULL * 1024ULL * 1024ULL;
    } else if (unit == "TB") {
        mult = 1'000'000'000'000ULL;
    } else if (unit == "TiB") {
        mult = 1024ULL * 1024ULL * 1024ULL * 1024ULL;
    } else {
        return std::unexpected(Error::make(
            ErrorCode::ConfigError, std::format("unknown byte unit '{}' in '{}'", unit, sv)));
    }

    return checked_mul(*num, mult, sv);
}

Result<uint64_t> parse_byte_size(const TomlValue& val) {
    if (val.is_int()) {
        const int64_t v = val.as_int();
        if (v < 0) {
            return std::unexpected(Error::make_at(
                ErrorCode::ConfigError, val.line, val.col, "byte size cannot be negative"));
        }
        return static_cast<uint64_t>(v);
    }
    if (val.is_string()) {
        auto res = parse_byte_size(val.as_string());
        if (!res) {
            return std::unexpected(
                Error::make_at(res.error().code, val.line, val.col, res.error().message));
        }
        return res;
    }
    return std::unexpected(Error::make_at(
        ErrorCode::ConfigError, val.line, val.col, "expected byte size string or integer"));
}

Result<std::chrono::milliseconds> parse_duration_ms(std::string_view sv) {
    if (sv.empty()) {
        return std::unexpected(Error::make(ErrorCode::ConfigError, "empty duration"));
    }

    size_t idx = 0;
    while (idx < sv.size() && is_ascii_digit(sv[idx])) {
        ++idx;
    }
    if (idx == 0) {
        return std::unexpected(
            Error::make(ErrorCode::ConfigError, std::format("invalid duration '{}'", sv)));
    }

    const auto num = parse_uint64_strict(sv.substr(0, idx));
    if (!num) {
        return std::unexpected(
            Error::make(ErrorCode::Overflow, std::format("duration '{}' overflows", sv)));
    }

    const std::string_view unit = sv.substr(idx);
    uint64_t mult_ms = 0;
    if (unit == "ms") {
        mult_ms = 1ULL;
    } else if (unit == "s") {
        mult_ms = 1'000ULL;
    } else if (unit == "m") {
        mult_ms = 60'000ULL;
    } else if (unit == "h") {
        mult_ms = 3'600'000ULL;
    } else {
        return std::unexpected(Error::make(
            ErrorCode::ConfigError, std::format("unknown duration unit '{}' in '{}'", unit, sv)));
    }

    auto total = checked_mul(*num, mult_ms, sv);
    if (!total) return std::unexpected(total.error());

    // Cap configured durations at 365 days so ms -> ns arithmetic cannot signed-overflow int64_t.
    constexpr uint64_t kMaxDurationMs = 365ULL * 24ULL * 3600ULL * 1000ULL;
    if (*total > kMaxDurationMs) {
        return std::unexpected(
            Error::make(ErrorCode::Overflow, std::format("duration '{}' exceeds 365d limit", sv)));
    }
    return std::chrono::milliseconds{static_cast<std::chrono::milliseconds::rep>(*total)};
}

Result<std::chrono::milliseconds> parse_duration_ms(const TomlValue& val) {
    if (!val.is_string()) {
        return std::unexpected(Error::make_at(
            ErrorCode::ConfigError, val.line, val.col, "expected duration string (e.g. '15s')"));
    }
    auto res = parse_duration_ms(val.as_string());
    if (!res) {
        return std::unexpected(
            Error::make_at(res.error().code, val.line, val.col, res.error().message));
    }
    return res;
}

bool CidrPrefix::matches_ip(std::string_view ip) const noexcept {
    if (ip.empty() || ip.size() >= INET6_ADDRSTRLEN || ip.find('\0') != std::string_view::npos) {
        return false;
    }
    char buf[INET6_ADDRSTRLEN]{};
    std::memcpy(buf, ip.data(), ip.size());

    std::array<uint8_t, 16> raw{};
    if (!is_ipv6) {
        if (::inet_pton(AF_INET, buf, raw.data()) != 1) {
            // SEC2-HIGH-09: Unwrap IPv4-mapped IPv6 addresses (::ffff:a.b.c.d) for IPv4 CIDRs.
            std::array<uint8_t, 16> v6{};
            if (::inet_pton(AF_INET6, buf, v6.data()) != 1) {
                return false;
            }
            static constexpr std::array<uint8_t, 12> kV4MappedPrefix{
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF};
            if (std::memcmp(v6.data(), kV4MappedPrefix.data(), 12) != 0) {
                return false;
            }
            std::memcpy(raw.data(), v6.data() + 12, 4);
        }
        apply_prefix_mask(raw, 4, prefix_len);
        return std::memcmp(raw.data(), network.data(), 4) == 0;
    }

    if (::inet_pton(AF_INET6, buf, raw.data()) != 1) {
        return false;
    }
    apply_prefix_mask(raw, 16, prefix_len);
    return std::memcmp(raw.data(), network.data(), 16) == 0;
}

Result<CidrPrefix> parse_cidr(std::string_view sv) {
    const size_t slash = sv.find('/');
    const std::string_view addr_sv = (slash == std::string_view::npos) ? sv : sv.substr(0, slash);
    if (addr_sv.empty() || addr_sv.size() >= INET6_ADDRSTRLEN ||
        addr_sv.find('\0') != std::string_view::npos) {
        return std::unexpected(
            Error::make(ErrorCode::ConfigError, std::format("invalid CIDR address '{}'", sv)));
    }

    char buf[INET6_ADDRSTRLEN]{};
    std::memcpy(buf, addr_sv.data(), addr_sv.size());

    CidrPrefix out{};
    size_t addr_len = 4;
    uint8_t max_bits = 32;
    if (::inet_pton(AF_INET, buf, out.network.data()) == 1) {
        out.is_ipv6 = false;
        addr_len = 4;
        max_bits = 32;
    } else if (::inet_pton(AF_INET6, buf, out.network.data()) == 1) {
        out.is_ipv6 = true;
        addr_len = 16;
        max_bits = 128;
    } else {
        return std::unexpected(
            Error::make(ErrorCode::ConfigError, std::format("invalid IP in CIDR '{}'", sv)));
    }

    if (slash == std::string_view::npos) {
        out.prefix_len = max_bits;
    } else {
        const auto bits = parse_uint64_strict(sv.substr(slash + 1));
        if (!bits || *bits > max_bits) {
            return std::unexpected(Error::make(
                ErrorCode::ConfigError, std::format("invalid prefix length in CIDR '{}'", sv)));
        }
        out.prefix_len = static_cast<uint8_t>(*bits);
    }

    apply_prefix_mask(out.network, addr_len, out.prefix_len);

    // SEC3-INFO-02: Normalize IPv4-mapped IPv6 CIDRs (::ffff:a.b.c.d/96..128) to IPv4 so
    // configured IPv4-mapped CIDRs also match plain IPv4 peer strings.
    if (out.is_ipv6 && out.prefix_len >= 96) {
        static constexpr std::array<uint8_t, 12> kV4MappedPrefix{
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF};
        if (std::memcmp(out.network.data(), kV4MappedPrefix.data(), 12) == 0) {
            std::array<uint8_t, 16> v4_net{};
            std::memcpy(v4_net.data(), out.network.data() + 12, 4);
            out.network = v4_net;
            out.is_ipv6 = false;
            out.prefix_len = static_cast<uint8_t>(out.prefix_len - 96);
            apply_prefix_mask(out.network, 4, out.prefix_len);
        }
    }
    return out;
}

std::string EndpointAddr::to_string() const {
    if (host.find(':') != std::string::npos) {
        return std::format("[{}]:{}", host, port);
    }
    return std::format("{}:{}", host, port);
}

Result<EndpointAddr> parse_endpoint(std::string_view sv, bool allow_zero_port) {
    if (sv.empty()) {
        return std::unexpected(Error::make(ErrorCode::ConfigError, "empty endpoint"));
    }

    std::string_view host_sv;
    std::string_view port_sv;

    if (sv.front() == '[') {
        const size_t close = sv.find(']');
        if (close == std::string_view::npos || close + 2 >= sv.size() || sv[close + 1] != ':') {
            return std::unexpected(Error::make(
                ErrorCode::ConfigError, std::format("invalid IPv6 endpoint '{}'", sv)));
        }
        host_sv = sv.substr(1, close - 1);
        port_sv = sv.substr(close + 2);
    } else {
        const size_t colon = sv.rfind(':');
        if (colon == std::string_view::npos || sv.find(':') != colon) {
            return std::unexpected(Error::make(
                ErrorCode::ConfigError, std::format("invalid endpoint '{}' (expected host:port)", sv)));
        }
        host_sv = sv.substr(0, colon);
        port_sv = sv.substr(colon + 1);
    }

    if (host_sv.empty()) {
        return std::unexpected(
            Error::make(ErrorCode::ConfigError, std::format("empty host in endpoint '{}'", sv)));
    }
    for (char c : host_sv) {
        const auto u = static_cast<unsigned char>(c);
        if (u <= 0x20 || u == 0x7F || c == '/' || c == '@') {
            return std::unexpected(Error::make(
                ErrorCode::ConfigError, std::format("invalid host character in '{}'", sv)));
        }
    }

    const auto port_num = parse_uint64_strict(port_sv);
    if (!port_num || *port_num > 65535ULL || (!allow_zero_port && *port_num == 0)) {
        return std::unexpected(
            Error::make(ErrorCode::ConfigError, std::format("invalid port in endpoint '{}'", sv)));
    }

    return EndpointAddr{.host = ascii_to_lower(host_sv), .port = static_cast<uint16_t>(*port_num)};
}

} // namespace httpccache::config
