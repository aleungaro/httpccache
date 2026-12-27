#pragma once

#include <cstdint>
#include <string_view>

namespace httpccache::http {

enum class RangeStatus : uint8_t {
    None = 0,
    Satisfiable,
    Unsatisfiable,
    UnsupportedMultiOrSyntax,
};

struct ByteRangeResult {
    RangeStatus status{RangeStatus::None};
    uint64_t start{0};
    uint64_t end{0};
    uint64_t total_len{0};

    [[nodiscard]] constexpr uint64_t content_length() const noexcept {
        return (status == RangeStatus::Satisfiable) ? (end - start + 1) : 0;
    }
};

// RFC 9110 §14.1.2 single byte-range parser (pure, zero-alloc, overflow-safe).
// Handles "bytes=start-end", "bytes=start-", and "bytes=-suffix".
// Clamps end to total_len - 1; rejects total_len == 0, start >= total_len, or suffix == 0
// as Unsatisfiable; returns UnsupportedMultiOrSyntax on multi-range, non-bytes units, or
// malformed/overflowing syntax so callers can fall back cleanly to origin.
[[nodiscard]] ByteRangeResult parse_single_byte_range(std::string_view range_header,
                                                      uint64_t total_len) noexcept;

// RFC 9110 §13.1.5 If-Range evaluator (pure, zero-alloc).
// Returns true iff the range request should be honored (serve 206/416);
// returns false iff the full 200 representation should be served instead.
// - If trimmed if_range_val starts with '"' (strong ETag only — NEVER weak W/"..."),
//   compares exact strong equality with cached_etag.
// - Otherwise parses HTTP-date and compares exact equality with cached_last_modified.
[[nodiscard]] bool evaluate_if_range(std::string_view if_range_val,
                                     std::string_view cached_etag,
                                     std::string_view cached_last_modified) noexcept;

} // namespace httpccache::http
