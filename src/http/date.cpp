#include "http/date.hpp"

#include "util/string_util.hpp"

#include <array>
#include <format>

namespace httpccache::http {

namespace {

constexpr std::array<std::string_view, 7> kDayNames = {
    "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"};

constexpr std::array<std::string_view, 7> kLongDayNames = {
    "Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"};

constexpr std::array<std::string_view, 12> kMonthNames = {
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};

bool is_leap_year(int64_t y) noexcept {
    return (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0);
}

int days_in_month(int64_t y, int m) noexcept {
    constexpr std::array<int, 12> kDays = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    if (m < 1 || m > 12) return 0;
    if (m == 2 && is_leap_year(y)) return 29;
    return kDays[static_cast<size_t>(m - 1)];
}

// Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
int64_t days_from_civil(int64_t y, unsigned m, unsigned d) noexcept {
    y -= (m <= 2) ? 1 : 0;
    const int64_t era = (y >= 0 ? y : y - 399) / 400;
    const auto yoe = static_cast<unsigned>(y - era * 400);
    const unsigned doy = (153 * (m + (m > 2 ? static_cast<unsigned>(-3) : 9u)) + 2) / 5 + d - 1;
    const unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + static_cast<int64_t>(doe) - 719468;
}

struct CivilDate {
    int64_t year;
    unsigned month;
    unsigned day;
};

CivilDate civil_from_days(int64_t z) noexcept {
    z += 719468;
    const int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    const auto doe = static_cast<unsigned>(z - era * 146097);
    const unsigned yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    int64_t y = static_cast<int64_t>(yoe) + era * 400;
    const unsigned doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const unsigned mp = (5 * doy + 2) / 153;
    const unsigned d = doy - (153 * mp + 2) / 5 + 1;
    const unsigned m = mp + (mp < 10 ? 3u : static_cast<unsigned>(-9));
    y += (m <= 2) ? 1 : 0;
    return CivilDate{.year = y, .month = m, .day = d};
}

std::optional<int> parse_month(std::string_view sv) noexcept {
    for (size_t i = 0; i < kMonthNames.size(); ++i) {
        if (sv == kMonthNames[i]) {
            return static_cast<int>(i + 1);
        }
    }
    return std::nullopt;
}

bool is_valid_short_day(std::string_view sv) noexcept {
    for (auto d : kDayNames) {
        if (sv == d) return true;
    }
    return false;
}

bool is_valid_long_day(std::string_view sv) noexcept {
    for (auto d : kLongDayNames) {
        if (sv == d) return true;
    }
    return false;
}

std::optional<int> parse_fixed_digits(std::string_view sv) noexcept {
    const auto v = parse_uint64_strict(sv);
    if (!v || *v > 9999ULL) return std::nullopt;
    return static_cast<int>(*v);
}

std::optional<int64_t> build_epoch(int year, int month, int day, int hh, int mm, int ss) noexcept {
    if (year < 1900 || year > 9999) return std::nullopt;
    if (month < 1 || month > 12) return std::nullopt;
    if (day < 1 || day > days_in_month(year, month)) return std::nullopt;
    if (hh < 0 || hh > 23 || mm < 0 || mm > 59 || ss < 0 || ss > 60) return std::nullopt;
    if (ss == 60) ss = 59; // Clamp leap second cleanly

    const int64_t days = days_from_civil(year, static_cast<unsigned>(month), static_cast<unsigned>(day));
    return days * 86400LL + static_cast<int64_t>(hh) * 3600LL +
           static_cast<int64_t>(mm) * 60LL + static_cast<int64_t>(ss);
}

std::optional<int64_t> parse_hms(std::string_view sv, int& hh, int& mm, int& ss) noexcept {
    if (sv.size() != 8 || sv[2] != ':' || sv[5] != ':') return std::nullopt;
    const auto h = parse_fixed_digits(sv.substr(0, 2));
    const auto m = parse_fixed_digits(sv.substr(3, 2));
    const auto s = parse_fixed_digits(sv.substr(6, 2));
    if (!h || !m || !s) return std::nullopt;
    hh = *h;
    mm = *m;
    ss = *s;
    return 0;
}

// 1. IMF-fixdate: "Sun, 06 Nov 1994 08:49:37 GMT" (exact 29 chars)
std::optional<int64_t> parse_imf_fixdate(std::string_view sv) noexcept {
    if (sv.size() != 29) return std::nullopt;
    if (!is_valid_short_day(sv.substr(0, 3))) return std::nullopt;
    if (sv[3] != ',' || sv[4] != ' ' || sv[7] != ' ' || sv[11] != ' ' ||
        sv[16] != ' ' || sv[25] != ' ' || sv.substr(26, 3) != "GMT") {
        return std::nullopt;
    }
    const auto day = parse_fixed_digits(sv.substr(5, 2));
    const auto mon = parse_month(sv.substr(8, 3));
    const auto year = parse_fixed_digits(sv.substr(12, 4));
    int hh = 0, mm = 0, ss = 0;
    if (!day || !mon || !year || !parse_hms(sv.substr(17, 8), hh, mm, ss)) {
        return std::nullopt;
    }
    return build_epoch(*year, *mon, *day, hh, mm, ss);
}

// 2. Obsolete RFC 850: "Sunday, 06-Nov-94 08:49:37 GMT"
std::optional<int64_t> parse_rfc850(std::string_view sv) noexcept {
    const size_t comma = sv.find(',');
    if (comma == std::string_view::npos || !is_valid_long_day(sv.substr(0, comma))) {
        return std::nullopt;
    }
    const std::string_view rest = sv.substr(comma + 1);
    // Expected: " DD-Mon-YY HH:MM:SS GMT" (23 chars)
    if (rest.size() != 23 || rest[0] != ' ' || rest[3] != '-' || rest[7] != '-' ||
        rest[10] != ' ' || rest[19] != ' ' || rest.substr(20, 3) != "GMT") {
        return std::nullopt;
    }
    const auto day = parse_fixed_digits(rest.substr(1, 2));
    const auto mon = parse_month(rest.substr(4, 3));
    const auto yy = parse_fixed_digits(rest.substr(8, 2));
    int hh = 0, mm = 0, ss = 0;
    if (!day || !mon || !yy || !parse_hms(rest.substr(11, 8), hh, mm, ss)) {
        return std::nullopt;
    }
    const int year = (*yy >= 70) ? (1900 + *yy) : (2000 + *yy);
    return build_epoch(year, *mon, *day, hh, mm, ss);
}

// 3. ANSI C asctime(): "Sun Nov  6 08:49:37 1994" (exact 24 chars)
std::optional<int64_t> parse_asctime(std::string_view sv) noexcept {
    if (sv.size() != 24) return std::nullopt;
    if (!is_valid_short_day(sv.substr(0, 3))) return std::nullopt;
    if (sv[3] != ' ' || sv[7] != ' ' || sv[10] != ' ' || sv[19] != ' ') {
        return std::nullopt;
    }
    const auto mon = parse_month(sv.substr(4, 3));
    std::string_view day_sv = sv.substr(8, 2);
    if (day_sv[0] == ' ') day_sv = day_sv.substr(1);
    const auto day = parse_fixed_digits(day_sv);
    const auto year = parse_fixed_digits(sv.substr(20, 4));
    int hh = 0, mm = 0, ss = 0;
    if (!mon || !day || !year || !parse_hms(sv.substr(11, 8), hh, mm, ss)) {
        return std::nullopt;
    }
    return build_epoch(*year, *mon, *day, hh, mm, ss);
}

} // namespace

std::optional<int64_t> parse_http_date(std::string_view sv) noexcept {
    sv = trim_ows(sv);
    if (auto r = parse_imf_fixdate(sv)) return r;
    if (auto r = parse_rfc850(sv)) return r;
    if (auto r = parse_asctime(sv)) return r;
    return std::nullopt;
}

std::string format_http_date(int64_t epoch_s) {
    int64_t days = epoch_s / 86400LL;
    int64_t rem = epoch_s % 86400LL;
    if (rem < 0) {
        rem += 86400LL;
        --days;
    }

    // 1970-01-01 was Thursday (index 4).
    const int64_t wday_raw = (days + 4) % 7;
    const size_t wday = static_cast<size_t>(wday_raw < 0 ? wday_raw + 7 : wday_raw);
    const CivilDate cd = civil_from_days(days);
    const int64_t hh = rem / 3600;
    const int64_t mm = (rem % 3600) / 60;
    const int64_t ss = rem % 60;

    return std::format("{}, {:02d} {} {:04d} {:02d}:{:02d}:{:02d} GMT",
                       kDayNames[wday], cd.day, kMonthNames[cd.month - 1], cd.year, hh, mm, ss);
}

} // namespace httpccache::http
