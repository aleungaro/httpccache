#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace httpccache::http {

// Parse RFC 9110 §5.6.7 HTTP-date (IMF-fixdate, obsolete RFC 850, or ANSI C asctime)
// into Unix epoch seconds (UTC). Pure arithmetic, thread-safe, locale-independent.
[[nodiscard]] std::optional<int64_t> parse_http_date(std::string_view sv) noexcept;

// Format Unix epoch seconds (UTC) as canonical IMF-fixdate (e.g. "Sun, 06 Nov 1994 08:49:37 GMT").
[[nodiscard]] std::string format_http_date(int64_t epoch_s);

} // namespace httpccache::http
