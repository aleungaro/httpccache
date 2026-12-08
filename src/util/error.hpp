#pragma once

#include <cstdint>
#include <cstring>
#include <expected>
#include <format>
#include <string>
#include <string_view>

namespace httpccache {

enum class ErrorCode : uint16_t {
    None = 0,
    IoError,
    InvalidArgument,
    OutOfRange,
    Overflow,
    BufferFull,
    ParseError,
    ConfigError,
    NotFound,
    Timeout,
    Closed,
    ProtocolError,
    LimitExceeded,
    InternalError,
};

constexpr std::string_view to_string(ErrorCode code) noexcept {
    switch (code) {
        case ErrorCode::None:            return "None";
        case ErrorCode::IoError:         return "IoError";
        case ErrorCode::InvalidArgument: return "InvalidArgument";
        case ErrorCode::OutOfRange:      return "OutOfRange";
        case ErrorCode::Overflow:        return "Overflow";
        case ErrorCode::BufferFull:      return "BufferFull";
        case ErrorCode::ParseError:      return "ParseError";
        case ErrorCode::ConfigError:     return "ConfigError";
        case ErrorCode::NotFound:        return "NotFound";
        case ErrorCode::Timeout:         return "Timeout";
        case ErrorCode::Closed:          return "Closed";
        case ErrorCode::ProtocolError:   return "ProtocolError";
        case ErrorCode::LimitExceeded:   return "LimitExceeded";
        case ErrorCode::InternalError:   return "InternalError";
    }
    return "Unknown";
}

struct Error {
    ErrorCode code{ErrorCode::None};
    int sys_errno{0};
    std::string message;
    uint32_t line{0};
    uint32_t column{0};

    [[nodiscard]] static Error make(ErrorCode c, std::string msg) {
        return Error{.code = c, .sys_errno = 0, .message = std::move(msg), .line = 0, .column = 0};
    }

    [[nodiscard]] static Error make_at(ErrorCode c, uint32_t ln, uint32_t col, std::string msg) {
        return Error{.code = c, .sys_errno = 0, .message = std::move(msg), .line = ln, .column = col};
    }

    [[nodiscard]] static Error from_errno(int err, std::string_view context) {
        char buf[128]{};
        const char* desc = nullptr;
        auto res = ::strerror_r(err, buf, sizeof(buf));
        if constexpr (std::is_same_v<decltype(res), char*>) {
            desc = res;
        } else {
            desc = (res == 0) ? buf : "unknown";
        }
        std::string msg = context.empty()
                              ? std::format("{} (errno={})", desc ? desc : "unknown", err)
                              : std::format("{}: {} (errno={})", context, desc ? desc : "unknown", err);
        return Error{.code = ErrorCode::IoError, .sys_errno = err, .message = std::move(msg)};
    }

    [[nodiscard]] std::string format() const {
        if (line > 0) {
            return std::format("[{}] line {}:{}: {}", to_string(code), line, column, message);
        }
        return std::format("[{}] {}", to_string(code), message);
    }
};

template <typename T>
using Result = std::expected<T, Error>;

using VoidResult = std::expected<void, Error>;

} // namespace httpccache

template <>
struct std::formatter<httpccache::Error> : std::formatter<std::string> {
    auto format(const httpccache::Error& err, std::format_context& ctx) const {
        return std::formatter<std::string>::format(err.format(), ctx);
    }
};
