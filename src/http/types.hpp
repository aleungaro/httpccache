#pragma once

#include "util/string_util.hpp"

#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace httpccache::http {

enum class Method : uint8_t {
    Get = 0,
    Head,
    Post,
    Put,
    Delete,
    Patch,
    Options,
    Trace,
    Connect,
    Other,
};

[[nodiscard]] constexpr Method parse_method(std::string_view sv) noexcept {
    if (sv == "GET")     return Method::Get;
    if (sv == "HEAD")    return Method::Head;
    if (sv == "POST")    return Method::Post;
    if (sv == "PUT")     return Method::Put;
    if (sv == "DELETE")  return Method::Delete;
    if (sv == "PATCH")   return Method::Patch;
    if (sv == "OPTIONS") return Method::Options;
    if (sv == "TRACE")   return Method::Trace;
    if (sv == "CONNECT") return Method::Connect;
    return Method::Other;
}

[[nodiscard]] constexpr std::string_view to_string(Method m) noexcept {
    switch (m) {
        case Method::Get:     return "GET";
        case Method::Head:    return "HEAD";
        case Method::Post:    return "POST";
        case Method::Put:     return "PUT";
        case Method::Delete:  return "DELETE";
        case Method::Patch:   return "PATCH";
        case Method::Options: return "OPTIONS";
        case Method::Trace:   return "TRACE";
        case Method::Connect: return "CONNECT";
        case Method::Other:   return "OTHER";
    }
    return "OTHER";
}

[[nodiscard]] constexpr bool is_safe_method(Method m) noexcept {
    return m == Method::Get || m == Method::Head || m == Method::Options || m == Method::Trace;
}

[[nodiscard]] constexpr bool is_idempotent_method(Method m) noexcept {
    return is_safe_method(m) || m == Method::Put || m == Method::Delete;
}

[[nodiscard]] constexpr bool is_cacheable_method(Method m) noexcept {
    return m == Method::Get || m == Method::Head;
}

struct Slice {
    uint32_t off{0};
    uint32_t len{0};

    [[nodiscard]] constexpr bool empty() const noexcept { return len == 0; }

    [[nodiscard]] constexpr std::string_view view(std::string_view base) const noexcept {
        return base.substr(off, len);
    }
};

struct HeaderField {
    Slice name;
    Slice value; // OWS trimmed
};

struct OwnedHeader {
    std::string name;
    std::string value;

    [[nodiscard]] bool operator==(const OwnedHeader&) const noexcept = default;
};

enum class BodyFraming : uint8_t {
    None = 0,
    ContentLength,
    Chunked,
    CloseDelimited,
};

enum class TargetForm : uint8_t {
    Origin = 0,
    Absolute,
    Asterisk,
    Authority,
};

enum class ParseError : uint16_t {
    None = 0,
    BadRequest = 400,
    MethodNotAllowed = 405,
    PayloadTooLarge = 413,
    UriTooLong = 414,
    ExpectationFailed = 417,
    HeaderFieldsTooLarge = 431,
    NotImplemented = 501,
    BadGateway = 502,
    VersionNotSupported = 505,
};

struct ParsedHead {
    // Request start-line fields
    Method method{Method::Other};
    Slice method_raw;
    TargetForm target_form{TargetForm::Origin};
    Slice raw_target;
    Slice path;
    Slice query;
    Slice absolute_scheme;
    Slice absolute_authority;

    // Response start-line fields
    uint16_t status_code{0};
    Slice reason;

    // Shared metadata
    uint8_t minor_version{1}; // 0 or 1
    std::vector<HeaderField> headers;

    BodyFraming framing{BodyFraming::None};
    uint64_t content_length{0};
    bool has_content_length{false};
    bool has_transfer_encoding{false};
    bool keep_alive{true};
    bool connection_close{false};
    bool connection_keep_alive{false};
    bool expect_100_continue{false};
    Slice host; // Validated single Host header value (requests)

    [[nodiscard]] std::optional<std::string_view> find_header(
        std::string_view base, std::string_view name) const noexcept {
        for (const auto& h : headers) {
            if (ascii_iequals(h.name.view(base), name)) {
                return h.value.view(base);
            }
        }
        return std::nullopt;
    }

    [[nodiscard]] bool has_header(std::string_view base, std::string_view name) const noexcept {
        return find_header(base, name).has_value();
    }

    [[nodiscard]] std::vector<std::string_view> all_headers(
        std::string_view base, std::string_view name) const {
        std::vector<std::string_view> out;
        for (const auto& h : headers) {
            if (ascii_iequals(h.name.view(base), name)) {
                out.push_back(h.value.view(base));
            }
        }
        return out;
    }
};

} // namespace httpccache::http
