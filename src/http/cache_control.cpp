#include "http/cache_control.hpp"

#include "util/hash.hpp"
#include "util/string_util.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <unordered_set>

namespace httpccache::http {

namespace {

// GAP-MED-04: Parse RFC 9111 §1.2.2 delta-seconds (1*DIGIT). Returns kMaxDeltaSeconds on
// all-digit overflow, std::nullopt only on empty/non-digit input.
std::optional<int64_t> parse_delta_seconds_rfc(std::string_view raw) noexcept {
    if (raw.empty()) return std::nullopt;
    bool all_digits = true;
    for (char c : raw) {
        if (c < '0' || c > '9') {
            all_digits = false;
            break;
        }
    }
    if (!all_digits) return std::nullopt;
    const auto parsed = parse_uint64_strict(raw);
    if (!parsed || *parsed > static_cast<uint64_t>(kMaxDeltaSeconds)) {
        return kMaxDeltaSeconds;
    }
    return static_cast<int64_t>(*parsed);
}

int64_t parse_delta_seconds_fail_closed(std::string_view raw) noexcept {
    return parse_delta_seconds_rfc(raw).value_or(0);
}

void merge_min(std::optional<int64_t>& dst, int64_t val) noexcept {
    if (!dst || val < *dst) {
        dst = val;
    }
}

void parse_single_cc_header(std::string_view sv, CacheControl& out) {
    size_t pos = 0;
    const size_t n = sv.size();

    while (pos < n) {
        while (pos < n && (is_ows(sv[pos]) || sv[pos] == ',')) {
            ++pos;
        }
        if (pos >= n) break;

        const size_t name_start = pos;
        while (pos < n && sv[pos] != '=' && sv[pos] != ',' && !is_ows(sv[pos])) {
            ++pos;
        }
        const std::string_view name = sv.substr(name_start, pos - name_start);

        while (pos < n && is_ows(sv[pos])) ++pos;

        bool has_val = false;
        std::string val_storage;
        std::string_view val;

        if (pos < n && sv[pos] == '=') {
            has_val = true;
            ++pos;
            while (pos < n && is_ows(sv[pos])) ++pos;

            if (pos < n && sv[pos] == '"') {
                ++pos;
                bool closed = false;
                while (pos < n) {
                    if (sv[pos] == '"') {
                        closed = true;
                        ++pos;
                        break;
                    }
                    if (sv[pos] == '\\' && pos + 1 < n) {
                        ++pos;
                    }
                    val_storage.push_back(sv[pos++]);
                }
                if (!closed) {
                    // Fail closed on unterminated quote so subsequent directives aren't swallowed.
                    out.no_store = true;
                    out.no_cache = true;
                    return;
                }
                val = val_storage;
            } else {
                const size_t vs = pos;
                while (pos < n && sv[pos] != ',' && !is_ows(sv[pos])) {
                    ++pos;
                }
                val = sv.substr(vs, pos - vs);
            }
        }

        while (pos < n && is_ows(sv[pos])) ++pos;
        // If another token immediately follows without a comma (e.g. "max-age=60 private"),
        // do NOT swallow it — let the next loop iteration parse it rather than dropping private/no-store.
        if (pos < n && sv[pos] == ',') {
            ++pos;
        }

        if (name.empty()) continue;

        if (ascii_iequals(name, "no-store")) {
            out.no_store = true;
        } else if (ascii_iequals(name, "no-cache")) {
            out.no_cache = true;
        } else if (ascii_iequals(name, "private")) {
            out.is_private = true;
        } else if (ascii_iequals(name, "public")) {
            out.is_public = true;
        } else if (ascii_iequals(name, "must-revalidate")) {
            out.must_revalidate = true;
        } else if (ascii_iequals(name, "proxy-revalidate")) {
            out.proxy_revalidate = true;
        } else if (ascii_iequals(name, "only-if-cached")) {
            out.only_if_cached = true;
        } else if (ascii_iequals(name, "no-transform")) {
            out.no_transform = true;
        } else if (ascii_iequals(name, "max-age")) {
            merge_min(out.max_age, has_val ? parse_delta_seconds_fail_closed(val) : 0);
        } else if (ascii_iequals(name, "s-maxage")) {
            merge_min(out.s_maxage, has_val ? parse_delta_seconds_fail_closed(val) : 0);
        } else if (ascii_iequals(name, "min-fresh")) {
            if (has_val) {
                if (const auto parsed = parse_delta_seconds_rfc(val)) {
                    if (!out.min_fresh || *parsed > *out.min_fresh) {
                        out.min_fresh = *parsed;
                    }
                }
            }
        } else if (ascii_iequals(name, "max-stale")) {
            out.has_max_stale = true;
            if (has_val) {
                if (const auto parsed = parse_delta_seconds_rfc(val)) {
                    merge_min(out.max_stale, *parsed);
                } else {
                    merge_min(out.max_stale, 0);
                }
            }
        } else if (ascii_iequals(name, "stale-while-revalidate")) {
            merge_min(out.stale_while_revalidate,
                      has_val ? parse_delta_seconds_fail_closed(val) : 0);
        } else if (ascii_iequals(name, "stale-if-error")) {
            merge_min(out.stale_if_error,
                      has_val ? parse_delta_seconds_fail_closed(val) : 0);
        }
    }
}

void parse_single_surrogate_control_header(std::string_view sv, CacheControl& out) {
    size_t pos = 0;
    const size_t n = sv.size();

    while (pos < n) {
        while (pos < n && (is_ows(sv[pos]) || sv[pos] == ',')) {
            ++pos;
        }
        if (pos >= n) break;

        const size_t name_start = pos;
        while (pos < n && sv[pos] != '=' && sv[pos] != ',' && !is_ows(sv[pos])) {
            ++pos;
        }
        const std::string_view name = sv.substr(name_start, pos - name_start);

        while (pos < n && is_ows(sv[pos])) ++pos;

        bool has_val = false;
        std::string val_storage;
        std::string_view val;

        if (pos < n && sv[pos] == '=') {
            has_val = true;
            ++pos;
            while (pos < n && is_ows(sv[pos])) ++pos;

            if (pos < n && sv[pos] == '"') {
                ++pos;
                bool closed = false;
                while (pos < n) {
                    if (sv[pos] == '"') {
                        closed = true;
                        ++pos;
                        break;
                    }
                    if (sv[pos] == '\\' && pos + 1 < n) {
                        ++pos;
                    }
                    val_storage.push_back(sv[pos++]);
                }
                if (!closed) {
                    // Fail closed on unterminated quote so subsequent directives aren't swallowed.
                    out.no_store = true;
                    return;
                }
                val = val_storage;
            } else {
                const size_t vs = pos;
                while (pos < n && sv[pos] != ',' && !is_ows(sv[pos])) {
                    ++pos;
                }
                val = sv.substr(vs, pos - vs);
            }
        }

        while (pos < n && is_ows(sv[pos])) ++pos;
        if (pos < n && sv[pos] == ',') {
            ++pos;
        }

        if (name.empty()) continue;

        if (ascii_iequals(name, "no-store") || ascii_iequals(name, "no-store-remote")) {
            out.no_store = true;
        } else if (ascii_iequals(name, "private")) {
            out.is_private = true;
        } else if (ascii_iequals(name, "no-cache")) {
            out.no_cache = true;
        } else if (ascii_iequals(name, "must-revalidate")) {
            out.must_revalidate = true;
        } else if (ascii_iequals(name, "proxy-revalidate")) {
            out.proxy_revalidate = true;
        } else if (ascii_iequals(name, "max-age")) {
            merge_min(out.max_age, has_val ? parse_delta_seconds_fail_closed(val) : 0);
        } else if (ascii_iequals(name, "stale-while-revalidate")) {
            merge_min(out.stale_while_revalidate,
                      has_val ? parse_delta_seconds_fail_closed(val) : 0);
        } else if (ascii_iequals(name, "stale-if-error")) {
            merge_min(out.stale_if_error,
                      has_val ? parse_delta_seconds_fail_closed(val) : 0);
        }
    }
}

bool is_sf_key_start(char c) noexcept {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '*';
}

bool is_sf_key_char(char c) noexcept {
    return is_sf_key_start(c) || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.';
}

bool is_sf_token_char(char c) noexcept {
    return is_tchar(c) || c == ':' || c == '/';
}

bool is_base64_char(char c) noexcept {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
           c == '+' || c == '/' || c == '=';
}

enum class SfBareKind : uint8_t {
    Integer = 0,
    Decimal,
    String,
    Token,
    ByteSeq,
    Boolean,
};

struct SfBareItem {
    SfBareKind kind{SfBareKind::Token};
    std::string_view raw{};
    bool bool_val{true};
};

// Parse an RFC 8941 §4.2.3.1 bare item starting at sv[pos], advancing pos past the item.
bool parse_sf_bare_item(std::string_view sv, size_t& pos, SfBareItem& out) noexcept {
    const size_t n = sv.size();
    if (pos >= n) return false;
    const char c = sv[pos];

    // 1. Boolean: ?0 or ?1
    if (c == '?') {
        if (pos + 1 >= n) return false;
        const char b = sv[pos + 1];
        if (b != '0' && b != '1') return false;
        out.kind = SfBareKind::Boolean;
        out.raw = sv.substr(pos, 2);
        out.bool_val = (b == '1');
        pos += 2;
        return true;
    }

    // 2. String: "..." with RFC 8941 §3.3.3 printable ASCII & \\ / \" escapes
    if (c == '"') {
        const size_t start = pos;
        ++pos;
        while (pos < n) {
            const unsigned char u = static_cast<unsigned char>(sv[pos]);
            if (sv[pos] == '"') {
                ++pos;
                out.kind = SfBareKind::String;
                out.raw = sv.substr(start, pos - start);
                return true;
            }
            if (sv[pos] == '\\') {
                if (pos + 1 >= n) return false;
                const char esc = sv[pos + 1];
                if (esc != '"' && esc != '\\') return false;
                pos += 2;
                continue;
            }
            if (u < 0x20u || u > 0x7Eu) return false;
            ++pos;
        }
        return false; // Unterminated string
    }

    // 3. Byte sequence: :<base64>:
    if (c == ':') {
        const size_t start = pos;
        ++pos;
        while (pos < n && sv[pos] != ':') {
            if (!is_base64_char(sv[pos])) return false;
            ++pos;
        }
        if (pos >= n || sv[pos] != ':') return false;
        ++pos;
        out.kind = SfBareKind::ByteSeq;
        out.raw = sv.substr(start, pos - start);
        return true;
    }

    // 4. Integer or Decimal: ["-"] 1*DIGIT ["." 1*3DIGIT]
    if (c == '-' || is_ascii_digit(c)) {
        const size_t start = pos;
        if (c == '-') ++pos;
        const size_t int_start = pos;
        while (pos < n && is_ascii_digit(sv[pos])) ++pos;
        if (pos == int_start) return false; // Bare '-' without digits
        if (pos < n && sv[pos] == '.') {
            ++pos;
            const size_t frac_start = pos;
            while (pos < n && is_ascii_digit(sv[pos])) ++pos;
            const size_t frac_len = pos - frac_start;
            if (frac_len == 0 || frac_len > 3) return false;
            out.kind = SfBareKind::Decimal;
        } else {
            out.kind = SfBareKind::Integer;
        }
        out.raw = sv.substr(start, pos - start);
        return true;
    }

    // 5. Token: (ALPHA / "*") *(tchar / ":" / "/")
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '*') {
        const size_t start = pos;
        ++pos;
        while (pos < n && is_sf_token_char(sv[pos])) ++pos;
        out.kind = SfBareKind::Token;
        out.raw = sv.substr(start, pos - start);
        return true;
    }

    return false;
}

// Parse RFC 8941 §4.2.3.2 parameters: *( ";" *SP param-key [ "=" bare-item ] )
bool parse_sf_parameters(std::string_view sv, size_t& pos) noexcept {
    const size_t n = sv.size();
    while (pos < n && sv[pos] == ';') {
        ++pos;
        while (pos < n && sv[pos] == ' ') ++pos;
        if (pos >= n || !is_sf_key_start(sv[pos])) return false;
        ++pos;
        while (pos < n && is_sf_key_char(sv[pos])) ++pos;
        if (pos < n && sv[pos] == '=') {
            ++pos;
            SfBareItem param_val;
            if (!parse_sf_bare_item(sv, pos, param_val)) return false;
        }
    }
    return true;
}

// Parse RFC 8941 §4.2.1.2 inner list: "(" *( *SP bare-item parameters ) *SP ")" parameters
bool parse_sf_inner_list(std::string_view sv, size_t& pos) noexcept {
    const size_t n = sv.size();
    if (pos >= n || sv[pos] != '(') return false;
    ++pos;
    while (pos < n) {
        while (pos < n && sv[pos] == ' ') ++pos;
        if (pos >= n) return false;
        if (sv[pos] == ')') {
            ++pos;
            return parse_sf_parameters(sv, pos);
        }
        SfBareItem elem;
        if (!parse_sf_bare_item(sv, pos, elem)) return false;
        if (!parse_sf_parameters(sv, pos)) return false;
        if (pos >= n) return false;
        if (sv[pos] != ' ' && sv[pos] != ')') return false;
    }
    return false;
}

bool parse_single_cdn_cc_header(std::string_view sv, CacheControl& out, size_t& member_count) {
    sv = trim_ows(sv);
    if (sv.empty()) {
        return true;
    }
    size_t pos = 0;
    const size_t n = sv.size();

    while (pos < n) {
        if (!is_sf_key_start(sv[pos])) {
            return false;
        }
        const size_t key_start = pos;
        ++pos;
        while (pos < n && is_sf_key_char(sv[pos])) {
            ++pos;
        }
        const std::string_view name = sv.substr(key_start, pos - key_start);

        bool has_explicit_val = false;
        bool is_inner_list = false;
        SfBareItem item{};

        if (pos < n && sv[pos] == '=') {
            has_explicit_val = true;
            ++pos;
            if (pos >= n) return false;
            if (sv[pos] == '(') {
                is_inner_list = true;
                if (!parse_sf_inner_list(sv, pos)) return false;
            } else {
                if (!parse_sf_bare_item(sv, pos, item)) return false;
                if (!parse_sf_parameters(sv, pos)) return false;
            }
        } else {
            // Bare dictionary member (boolean true) with optional ;param=val parameters
            if (!parse_sf_parameters(sv, pos)) return false;
        }

        ++member_count;

        const bool bool_directive_true =
            !has_explicit_val || is_inner_list ||
            item.kind != SfBareKind::Boolean || item.bool_val;

        if (ascii_iequals(name, "no-store")) {
            if (bool_directive_true) out.no_store = true;
        } else if (ascii_iequals(name, "no-cache")) {
            if (bool_directive_true) out.no_cache = true;
        } else if (ascii_iequals(name, "private")) {
            if (bool_directive_true) out.is_private = true;
        } else if (ascii_iequals(name, "public")) {
            if (bool_directive_true) out.is_public = true;
        } else if (ascii_iequals(name, "must-revalidate")) {
            if (bool_directive_true) out.must_revalidate = true;
        } else if (ascii_iequals(name, "proxy-revalidate")) {
            if (bool_directive_true) out.proxy_revalidate = true;
        } else if (ascii_iequals(name, "no-transform")) {
            if (bool_directive_true) out.no_transform = true;
        } else if (ascii_iequals(name, "max-age")) {
            const int64_t v = (has_explicit_val && !is_inner_list &&
                               item.kind == SfBareKind::Integer)
                                  ? parse_delta_seconds_fail_closed(item.raw)
                                  : 0;
            merge_min(out.max_age, v);
        } else if (ascii_iequals(name, "s-maxage")) {
            const int64_t v = (has_explicit_val && !is_inner_list &&
                               item.kind == SfBareKind::Integer)
                                  ? parse_delta_seconds_fail_closed(item.raw)
                                  : 0;
            merge_min(out.s_maxage, v);
        } else if (ascii_iequals(name, "stale-while-revalidate")) {
            const int64_t v = (has_explicit_val && !is_inner_list &&
                               item.kind == SfBareKind::Integer)
                                  ? parse_delta_seconds_fail_closed(item.raw)
                                  : 0;
            merge_min(out.stale_while_revalidate, v);
        } else if (ascii_iequals(name, "stale-if-error")) {
            const int64_t v = (has_explicit_val && !is_inner_list &&
                               item.kind == SfBareKind::Integer)
                                  ? parse_delta_seconds_fail_closed(item.raw)
                                  : 0;
            merge_min(out.stale_if_error, v);
        }

        while (pos < n && is_ows(sv[pos])) ++pos;
        if (pos == n) {
            break;
        }
        if (sv[pos] != ',') {
            return false;
        }
        ++pos;
        while (pos < n && is_ows(sv[pos])) ++pos;
        if (pos == n) {
            return false; // Trailing comma is invalid in RFC 8941
        }
    }
    return true;
}

struct ParsedETag {
    bool weak{false};
    std::string_view opaque_tag; // includes surrounding quotes: "..."
};

std::optional<ParsedETag> parse_etag(std::string_view sv) noexcept {
    sv = trim_ows(sv);
    bool weak = false;
    if (sv.starts_with("W/")) {
        weak = true;
        sv.remove_prefix(2);
    }
    if (sv.size() < 2 || sv.front() != '"' || sv.back() != '"') {
        return std::nullopt;
    }
    // GAP-MED-03: Enforce RFC 9110 §8.8.3 etagc = %x21 / %x23-7E / obs-text inside quotes.
    for (size_t i = 1; i + 1 < sv.size(); ++i) {
        const auto u = static_cast<unsigned char>(sv[i]);
        if (!(u == 0x21 || (u >= 0x23 && u <= 0x7E) || u >= 0x80)) {
            return std::nullopt;
        }
    }
    return ParsedETag{.weak = weak, .opaque_tag = sv};
}

bool match_etag_list(std::span<const std::string_view> header_values,
                     std::string_view stored_etag,
                     bool strong) noexcept {
    // GAP-MED-03 + V161-LOW-05: RFC 9110 §13.1.1/§13.1.2 & §5.3: sole "*" matches any existing
    // representation even when stored_etag is empty, and "*" mixed with other entity-tags is
    // rejected identically across both single-line ("*, \"a\"") and multi-line headers.
    bool saw_star = false;
    bool saw_non_star = false;
    for (std::string_view hv : header_values) {
        size_t pos = 0;
        const size_t n = hv.size();
        while (pos < n) {
            while (pos < n && (is_ows(hv[pos]) || hv[pos] == ',')) ++pos;
            if (pos >= n) break;
            const size_t start = pos;
            bool in_quotes = false;
            while (pos < n) {
                if (hv[pos] == '"') {
                    in_quotes = !in_quotes;
                } else if (hv[pos] == ',' && !in_quotes) {
                    break;
                }
                ++pos;
            }
            if (in_quotes) {
                return false; // Unbalanced quote
            }
            const std::string_view item = trim_ows(hv.substr(start, pos - start));
            if (item.empty()) continue;
            if (item == "*") {
                saw_star = true;
            } else {
                saw_non_star = true;
            }
        }
    }
    if (saw_star) {
        return !saw_non_star;
    }

    const auto stored = parse_etag(stored_etag);
    if (!stored) {
        return false;
    }

    for (std::string_view hv : header_values) {
        size_t pos = 0;
        const size_t n = hv.size();
        while (pos < n) {
            while (pos < n && (is_ows(hv[pos]) || hv[pos] == ',')) ++pos;
            if (pos >= n) break;

            const size_t start = pos;
            bool in_quotes = false;
            while (pos < n) {
                if (hv[pos] == '"') {
                    in_quotes = !in_quotes;
                } else if (hv[pos] == ',' && !in_quotes) {
                    break;
                }
                ++pos;
            }
            if (in_quotes) {
                return false; // Unbalanced quote
            }

            const std::string_view item = trim_ows(hv.substr(start, pos - start));
            if (item == "*") {
                continue; // Invalid inside a comma-separated list
            }
            // PERF-V1612: Compare against already-parsed *stored instead of re-parsing stored_etag.
            if (const auto pa = parse_etag(item); pa.has_value()) {
                if (strong) {
                    if (!pa->weak && !stored->weak && pa->opaque_tag == stored->opaque_tag) {
                        return true;
                    }
                } else if (pa->opaque_tag == stored->opaque_tag) {
                    return true;
                }
            }
        }
    }
    return false;
}

std::string fold_ows_outside_quotes(std::string_view sv) {
    sv = trim_ows(sv);
    std::string out;
    out.reserve(sv.size());
    bool in_quotes = false;
    bool prev_space = false;

    for (size_t i = 0; i < sv.size(); ++i) {
        const char c = sv[i];
        if (in_quotes) {
            out.push_back(c);
            if (c == '\\' && i + 1 < sv.size()) {
                out.push_back(sv[++i]);
            } else if (c == '"') {
                in_quotes = false;
            }
            prev_space = false;
        } else if (is_ows(c)) {
            if (!prev_space) {
                out.push_back(' ');
                prev_space = true;
            }
        } else {
            if (c == '"') in_quotes = true;
            out.push_back(c);
            prev_space = false;
        }
    }
    return out;
}

// Parse q-value like "0", "0.000", "0.5", "1", "1.0" -> returns true if explicitly zero.
bool parse_q_is_zero(std::string_view q_val, bool& valid) noexcept {
    valid = false;
    q_val = trim_ows(q_val);
    if (q_val.empty()) return false;
    if (q_val == "0") {
        valid = true;
        return true;
    }
    if (q_val == "1") {
        valid = true;
        return false;
    }
    if (q_val.starts_with("1.")) {
        if (q_val.size() > 5) return false;
        for (size_t i = 2; i < q_val.size(); ++i) {
            if (q_val[i] != '0') return false;
        }
        valid = true;
        return false;
    }
    if (q_val.starts_with("0.")) {
        if (q_val.size() > 5) return false;
        bool all_zero = true;
        for (size_t i = 2; i < q_val.size(); ++i) {
            if (!is_ascii_digit(q_val[i])) return false;
            if (q_val[i] != '0') all_zero = false;
        }
        valid = true;
        return all_zero;
    }
    return false;
}

std::optional<std::string> try_canonicalize_accept_encoding(std::string_view joined) {
    // GAP-MED-02: Track seen codings & q=0 exclusions so contradictory duplicates ("gzip, gzip;q=0")
    // and distinct exclusions ("gzip;q=0" vs "br;q=0" vs "" vs "identity") NEVER collide!
    bool has_br = false, seen_br = false;
    bool has_zstd = false, seen_zstd = false;
    bool has_gzip = false, seen_gzip = false;
    bool has_deflate = false, seen_deflate = false;
    bool seen_identity = false;
    bool any_q_zero = false;
    bool any_coding = false;

    size_t pos = 0;
    while (pos < joined.size()) {
        const size_t comma = joined.find(',', pos);
        const std::string_view part = trim_ows(
            comma == std::string_view::npos ? joined.substr(pos)
                                            : joined.substr(pos, comma - pos));
        if (!part.empty()) {
            any_coding = true;
            const size_t semi = part.find(';');
            const std::string_view coding = trim_ows(
                semi == std::string_view::npos ? part : part.substr(0, semi));
            bool q_zero = false;
            if (semi != std::string_view::npos) {
                const std::string_view param = trim_ows(part.substr(semi + 1));
                if (!ascii_istarts_with(param, "q=")) {
                    return std::nullopt; // Non-standard parameter -> fallback
                }
                bool q_valid = false;
                q_zero = parse_q_is_zero(param.substr(2), q_valid);
                if (!q_valid) {
                    return std::nullopt;
                }
            }
            if (q_zero) any_q_zero = true;

            if (coding == "*") {
                return std::nullopt; // Wildcard -> preserve folded raw value
            }
            if (ascii_iequals(coding, "identity")) {
                if (seen_identity || q_zero) return std::nullopt;
                seen_identity = true;
            } else if (ascii_iequals(coding, "br")) {
                if (seen_br) return std::nullopt;
                seen_br = true;
                if (!q_zero) has_br = true;
            } else if (ascii_iequals(coding, "zstd")) {
                if (seen_zstd) return std::nullopt;
                seen_zstd = true;
                if (!q_zero) has_zstd = true;
            } else if (ascii_iequals(coding, "gzip") || ascii_iequals(coding, "x-gzip")) {
                if (seen_gzip) return std::nullopt;
                seen_gzip = true;
                if (!q_zero) has_gzip = true;
            } else if (ascii_iequals(coding, "deflate")) {
                if (seen_deflate) return std::nullopt;
                seen_deflate = true;
                if (!q_zero) has_deflate = true;
            } else {
                return std::nullopt; // Unknown coding -> preserve folded raw value
            }
        }
        if (comma == std::string_view::npos) break;
        pos = comma + 1;
    }

    if (!any_coding) {
        return std::string{}; // Explicit empty Accept-Encoding
    }

    std::string out;
    auto push = [&](std::string_view enc) {
        if (!out.empty()) out += ", ";
        out += enc;
    };
    if (has_br) push("br");
    if (has_zstd) push("zstd");
    if (has_gzip) push("gzip");
    if (has_deflate) push("deflate");
    if (out.empty()) {
        if (any_q_zero) {
            return std::nullopt; // Preserve distinct q=0 exclusions ("gzip;q=0" vs "br;q=0")
        }
        if (seen_identity) {
            return std::string("identity"); // Distinguish "identity" from empty ""
        }
    }
    return out;
}

} // namespace

CacheControl parse_cache_control(std::span<const std::string_view> values) {
    CacheControl out;
    for (std::string_view v : values) {
        parse_single_cc_header(v, out);
    }
    return out;
}

CacheControl parse_cache_control(std::string_view single_value) {
    const std::array<std::string_view, 1> arr{single_value};
    return parse_cache_control(arr);
}

std::optional<CacheControl> parse_cdn_cache_control(std::span<const std::string_view> values) {
    CacheControl out;
    size_t member_count = 0;
    for (std::string_view v : values) {
        if (!parse_single_cdn_cc_header(v, out, member_count)) {
            return std::nullopt;
        }
    }
    if (member_count == 0) {
        return std::nullopt;
    }
    return out;
}

std::optional<CacheControl> parse_cdn_cache_control(std::string_view single_value) {
    const std::array<std::string_view, 1> arr{single_value};
    return parse_cdn_cache_control(arr);
}

CacheControl parse_surrogate_control(std::span<const std::string_view> values) {
    CacheControl out;
    for (std::string_view v : values) {
        parse_single_surrogate_control_header(v, out);
    }
    return out;
}

CacheControl parse_surrogate_control(std::string_view single_value) {
    const std::array<std::string_view, 1> arr{single_value};
    return parse_surrogate_control(arr);
}

std::vector<std::string> parse_surrogate_keys(std::span<const std::string_view> values,
                                              uint32_t max_tags,
                                              uint32_t max_len) {
    std::vector<std::string> out;
    if (max_tags == 0 || max_len == 0 || values.empty()) {
        return out;
    }
    // PERF-02: Stack-backed linear dedup for <=32 tags avoids heap unordered_set allocation.
    constexpr size_t kLinearDedupCap = 32;
    std::array<std::string_view, kLinearDedupCap> linear_seen{};
    size_t linear_n = 0;
    std::optional<std::unordered_set<std::string_view, TransparentStringHash, TransparentStringEqual>>
        seen;

    for (std::string_view hv : values) {
        size_t pos = 0;
        const size_t n = hv.size();
        while (pos < n && out.size() < max_tags) {
            while (pos < n && is_ows(hv[pos])) {
                ++pos;
            }
            if (pos >= n) break;
            const size_t start = pos;
            while (pos < n && !is_ows(hv[pos])) {
                ++pos;
            }
            const std::string_view tok = hv.substr(start, pos - start);
            if (tok.empty() || tok.size() > max_len) {
                continue;
            }
            bool valid = true;
            for (char c : tok) {
                const auto u = static_cast<unsigned char>(c);
                if (u < 0x20 || u == 0x7F) {
                    valid = false;
                    break;
                }
            }
            if (!valid) {
                continue;
            }
            if (!seen) {
                bool dup = false;
                for (size_t i = 0; i < linear_n; ++i) {
                    if (linear_seen[i] == tok) {
                        dup = true;
                        break;
                    }
                }
                if (!dup) {
                    out.emplace_back(tok);
                    if (linear_n < kLinearDedupCap) {
                        linear_seen[linear_n++] = tok;
                    } else {
                        seen.emplace();
                        seen->reserve(std::min<size_t>(max_tags, 64));
                        for (size_t i = 0; i < linear_n; ++i) {
                            seen->insert(linear_seen[i]);
                        }
                        seen->insert(tok);
                    }
                }
            } else if (seen->insert(tok).second) {
                out.emplace_back(tok);
            }
        }
        if (out.size() >= max_tags) {
            break;
        }
    }
    return out;
}

std::vector<std::string> parse_surrogate_keys(std::string_view single_value,
                                              uint32_t max_tags,
                                              uint32_t max_len) {
    const std::array<std::string_view, 1> arr{single_value};
    return parse_surrogate_keys(arr, max_tags, max_len);
}

bool etag_strong_match(std::string_view a, std::string_view b) noexcept {
    const auto pa = parse_etag(a);
    const auto pb = parse_etag(b);
    if (!pa || !pb || pa->weak || pb->weak) {
        return false;
    }
    return pa->opaque_tag == pb->opaque_tag;
}

bool etag_weak_match(std::string_view a, std::string_view b) noexcept {
    const auto pa = parse_etag(a);
    const auto pb = parse_etag(b);
    if (!pa || !pb) {
        return false;
    }
    return pa->opaque_tag == pb->opaque_tag;
}

bool if_none_match_matches(std::span<const std::string_view> header_values,
                           std::string_view stored_etag) noexcept {
    return match_etag_list(header_values, stored_etag, /*strong=*/false);
}

bool if_match_matches(std::span<const std::string_view> header_values,
                      std::string_view stored_etag) noexcept {
    return match_etag_list(header_values, stored_etag, /*strong=*/true);
}

ParsedVary parse_vary_header(std::span<const std::string_view> values) {
    ParsedVary out;
    for (std::string_view hv : values) {
        size_t pos = 0;
        while (pos < hv.size()) {
            const size_t comma = hv.find(',', pos);
            const std::string_view tok = trim_ows(
                comma == std::string_view::npos ? hv.substr(pos) : hv.substr(pos, comma - pos));
            if (tok == "*") {
                out.is_star = true;
                out.fields.clear();
                return out;
            }
            if (!tok.empty()) {
                // GAP-LOW-02: Fail closed to Vary: * if any Vary field-name contains invalid tchar.
                for (char c : tok) {
                    if (!is_tchar(c)) {
                        out.is_star = true;
                        out.fields.clear();
                        return out;
                    }
                }
                out.fields.push_back(ascii_to_lower(tok));
            }
            if (comma == std::string_view::npos) break;
            pos = comma + 1;
        }
    }
    std::sort(out.fields.begin(), out.fields.end());
    out.fields.erase(std::unique(out.fields.begin(), out.fields.end()), out.fields.end());
    return out;
}

std::string canonicalize_vary_value(std::string_view header_name_lower,
                                    std::span<const std::string_view> values) {
    const std::string_view sep = (header_name_lower == "cookie") ? "; " : ", ";
    std::string joined;
    for (size_t i = 0; i < values.size(); ++i) {
        if (i > 0) joined += sep;
        joined += fold_ows_outside_quotes(values[i]);
    }
    if (header_name_lower == "accept-encoding") {
        if (auto canon = try_canonicalize_accept_encoding(joined)) {
            return *canon;
        }
    }
    return joined;
}

void format_cache_status_into(std::string& out, const CacheStatusInfo& info) {
    out.clear();
    if (out.capacity() < 96) {
        out.reserve(96);
    }
    auto append_i = [&](auto v) {
        char buf[32];
        auto [ptr, ec] = std::to_chars(buf, buf + sizeof(buf), v);
        if (ec == std::errc{}) out.append(buf, ptr);
    };
    out.append(info.proxy_name);
    if (info.hit) {
        out.append("; hit");
        if (info.ttl_s) {
            out.append("; ttl=");
            append_i(*info.ttl_s);
        }
    } else if (!info.fwd.empty()) {
        out.append("; fwd=");
        out.append(info.fwd);
        if (info.fwd_status) {
            out.append("; fwd-status=");
            append_i(*info.fwd_status);
        }
    }
    if (info.collapsed) {
        out.append("; collapsed");
    }
    if (info.stored) {
        out.append("; stored");
    }
    if (!info.detail.empty()) {
        out.append("; detail=\"");
        // GAP-LOW-05: Escape '\\' and '"' per RFC 8941 §3.3.3 sf-string.
        for (char c : info.detail) {
            if (c == '\\' || c == '"') out.push_back('\\');
            out.push_back(c);
        }
        out.push_back('"');
    }
}

std::string format_cache_status(const CacheStatusInfo& info) {
    std::string out;
    format_cache_status_into(out, info);
    return out;
}

} // namespace httpccache::http
