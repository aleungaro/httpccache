#pragma once

#include "config/toml_parser.hpp"
#include "util/error.hpp"

#include <array>
#include <chrono>
#include <cstdint>
#include <string>
#include <string_view>

namespace httpccache::config {

// Parse human-readable byte sizes: "512MiB", "4GiB", "64KiB", "1000KB", "4096B", or raw uint64.
[[nodiscard]] Result<uint64_t> parse_byte_size(std::string_view sv);
[[nodiscard]] Result<uint64_t> parse_byte_size(const TomlValue& val);

// Parse human-readable durations: "500ms", "15s", "5m", "24h".
[[nodiscard]] Result<std::chrono::milliseconds> parse_duration_ms(std::string_view sv);
[[nodiscard]] Result<std::chrono::milliseconds> parse_duration_ms(const TomlValue& val);

// Parsed IPv4 or IPv6 CIDR prefix for trusted proxy matching.
struct CidrPrefix {
    bool is_ipv6{false};
    uint8_t prefix_len{0};
    std::array<uint8_t, 16> network{}; // IPv4 uses bytes [0..3], masked cleanly

    [[nodiscard]] bool matches_ip(std::string_view ip) const noexcept;
    [[nodiscard]] bool operator==(const CidrPrefix&) const noexcept = default;
};

[[nodiscard]] Result<CidrPrefix> parse_cidr(std::string_view sv);

// Parsed host:port or [ipv6]:port endpoint.
struct EndpointAddr {
    std::string host;
    uint16_t port{0};

    [[nodiscard]] std::string to_string() const;
    [[nodiscard]] bool operator==(const EndpointAddr&) const noexcept = default;
};

[[nodiscard]] Result<EndpointAddr> parse_endpoint(std::string_view sv, bool allow_zero_port = false);

} // namespace httpccache::config
