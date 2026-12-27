#include "http/range.hpp"

#include "http/cache_control.hpp"
#include "http/date.hpp"
#include "util/string_util.hpp"

namespace httpccache::http {

ByteRangeResult parse_single_byte_range(std::string_view range_header,
                                        uint64_t total_len) noexcept {
    const std::string_view trimmed = trim_ows(range_header);
    if (trimmed.empty()) {
        return ByteRangeResult{.status = RangeStatus::None, .total_len = total_len};
    }

    const size_t eq = trimmed.find('=');
    if (eq == std::string_view::npos) {
        return ByteRangeResult{.status = RangeStatus::UnsupportedMultiOrSyntax,
                               .total_len = total_len};
    }
    const std::string_view unit = trimmed.substr(0, eq);
    if (!ascii_iequals(unit, "bytes")) {
        return ByteRangeResult{.status = RangeStatus::UnsupportedMultiOrSyntax,
                               .total_len = total_len};
    }

    const std::string_view range_set = trim_ows(trimmed.substr(eq + 1));
    if (range_set.empty() || range_set.find(',') != std::string_view::npos) {
        return ByteRangeResult{.status = RangeStatus::UnsupportedMultiOrSyntax,
                               .total_len = total_len};
    }

    const size_t dash = range_set.find('-');
    if (dash == std::string_view::npos || range_set.find('-', dash + 1) != std::string_view::npos) {
        return ByteRangeResult{.status = RangeStatus::UnsupportedMultiOrSyntax,
                               .total_len = total_len};
    }

    const std::string_view first_sv = range_set.substr(0, dash);
    const std::string_view last_sv = range_set.substr(dash + 1);
    if (first_sv.empty() && last_sv.empty()) {
        return ByteRangeResult{.status = RangeStatus::UnsupportedMultiOrSyntax,
                               .total_len = total_len};
    }

    // Suffix byte-range: bytes=-<suffix>
    if (first_sv.empty()) {
        const auto suffix = parse_uint64_strict(last_sv);
        if (!suffix) {
            return ByteRangeResult{.status = RangeStatus::UnsupportedMultiOrSyntax,
                                   .total_len = total_len};
        }
        if (*suffix == 0 || total_len == 0) {
            return ByteRangeResult{.status = RangeStatus::Unsatisfiable, .total_len = total_len};
        }
        const uint64_t take = (*suffix >= total_len) ? total_len : *suffix;
        return ByteRangeResult{
            .status = RangeStatus::Satisfiable,
            .start = total_len - take,
            .end = total_len - 1,
            .total_len = total_len,
        };
    }

    // Int range: bytes=<start>- or bytes=<start>-<end>
    const auto start = parse_uint64_strict(first_sv);
    if (!start) {
        return ByteRangeResult{.status = RangeStatus::UnsupportedMultiOrSyntax,
                               .total_len = total_len};
    }

    if (last_sv.empty()) {
        if (total_len == 0 || *start >= total_len) {
            return ByteRangeResult{.status = RangeStatus::Unsatisfiable, .total_len = total_len};
        }
        return ByteRangeResult{
            .status = RangeStatus::Satisfiable,
            .start = *start,
            .end = total_len - 1,
            .total_len = total_len,
        };
    }

    const auto last = parse_uint64_strict(last_sv);
    if (!last || *last < *start) {
        return ByteRangeResult{.status = RangeStatus::UnsupportedMultiOrSyntax,
                               .total_len = total_len};
    }
    if (total_len == 0 || *start >= total_len) {
        return ByteRangeResult{.status = RangeStatus::Unsatisfiable, .total_len = total_len};
    }
    const uint64_t clamped_end = (*last >= total_len) ? (total_len - 1) : *last;
    return ByteRangeResult{
        .status = RangeStatus::Satisfiable,
        .start = *start,
        .end = clamped_end,
        .total_len = total_len,
    };
}

bool evaluate_if_range(std::string_view if_range_val,
                       std::string_view cached_etag,
                       std::string_view cached_last_modified,
                       std::optional<int64_t> cached_date_s) noexcept {
    const std::string_view val = trim_ows(if_range_val);
    if (val.empty()) {
        return false;
    }
    // RFC 9110 §13.1.5: Strong entity-tag starts with '"' (never weak W/"...").
    if (val.front() == '"') {
        return etag_strong_match(val, cached_etag);
    }
    // Otherwise HTTP-date: must parse cleanly, satisfy RFC 9110 §8.8.2.2 / §13.1.5 strong
    // Last-Modified requirement (Date - Last-Modified >= 1s), and exactly match Last-Modified.
    const auto req_date = parse_http_date(val);
    if (!req_date) {
        return false;
    }
    const auto cached_lm = parse_http_date(cached_last_modified);
    if (!cached_lm) {
        return false;
    }
    if (!cached_date_s || *cached_date_s <= *cached_lm) {
        return false;
    }
    return *req_date == *cached_lm;
}

} // namespace httpccache::http
