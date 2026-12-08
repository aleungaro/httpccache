#include "http/cache_control.hpp"

#include "util/string_util.hpp"

#include <algorithm>
#include <array>
#include <charconv>

namespace httpccache::http {

namespace {

int64_t parse_delta_seconds_fail_closed(std::string_view raw) noexcept {
    const auto parsed = parse_uint64_strict(raw);
    if (!parsed) {
        return 0; // Fail closed on malformed delta-seconds
    }
    if (*parsed > static_cast<uint64_t>(kMaxDeltaSeconds)) {
        return kMaxDeltaSeconds;
    }
    return static_cast<int64_t>(*parsed);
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
                const auto parsed = parse_uint64_strict(val);
                if (parsed) {
                    const int64_t clamped = *parsed > static_cast<uint64_t>(kMaxDeltaSeconds)
                                                ? kMaxDeltaSeconds
                                                : static_cast<int64_t>(*parsed);
                    if (!out.min_fresh || clamped > *out.min_fresh) {
                        out.min_fresh = clamped;
                    }
                }
            }
        } else if (ascii_iequals(name, "max-stale")) {
            out.has_max_stale = true;
            if (has_val) {
                const auto parsed = parse_uint64_strict(val);
                if (parsed) {
                    const int64_t clamped = *parsed > static_cast<uint64_t>(kMaxDeltaSeconds)
                                                ? kMaxDeltaSeconds
                                                : static_cast<int64_t>(*parsed);
                    merge_min(out.max_stale, clamped);
                } else {
                    merge_min(out.max_stale, 0);
                }
            }
        }
    }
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
    return ParsedETag{.weak = weak, .opaque_tag = sv};
}

bool match_etag_list(std::span<const std::string_view> header_values,
                     std::string_view stored_etag,
                     bool strong) noexcept {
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

            const std::string_view item = trim_ows(hv.substr(start, pos - start));
            if (item == "*") {
                return true;
            }
            if (strong ? etag_strong_match(item, stored_etag)
                       : etag_weak_match(item, stored_etag)) {
                return true;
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
    bool has_br = false;
    bool has_zstd = false;
    bool has_gzip = false;
    bool has_deflate = false;

    size_t pos = 0;
    while (pos < joined.size()) {
        const size_t comma = joined.find(',', pos);
        const std::string_view part = trim_ows(
            comma == std::string_view::npos ? joined.substr(pos)
                                            : joined.substr(pos, comma - pos));
        if (!part.empty()) {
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

            if (coding == "*") {
                return std::nullopt; // Wildcard -> preserve folded raw value
            }
            if (ascii_iequals(coding, "identity")) {
                if (q_zero) return std::nullopt; // Explicit identity;q=0 -> fallback
            } else if (ascii_iequals(coding, "br")) {
                if (!q_zero) has_br = true;
            } else if (ascii_iequals(coding, "zstd")) {
                if (!q_zero) has_zstd = true;
            } else if (ascii_iequals(coding, "gzip") || ascii_iequals(coding, "x-gzip")) {
                if (!q_zero) has_gzip = true;
            } else if (ascii_iequals(coding, "deflate")) {
                if (!q_zero) has_deflate = true;
            } else {
                return std::nullopt; // Unknown coding -> preserve folded raw value
            }
        }
        if (comma == std::string_view::npos) break;
        pos = comma + 1;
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
        out.append(info.detail);
        out.push_back('"');
    }
}

std::string format_cache_status(const CacheStatusInfo& info) {
    std::string out;
    format_cache_status_into(out, info);
    return out;
}

} // namespace httpccache::http
