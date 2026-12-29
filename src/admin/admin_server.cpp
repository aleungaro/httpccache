#include "admin/admin_server.hpp"

#include "http/parser.hpp"
#include "http/serializer.hpp"
#include "net/socket.hpp"
#include "net/transport.hpp"
#ifdef HTTPCCACHE_ENABLE_TLS
#include "net/tls_transport.hpp"
#endif
#include "util/hash.hpp"
#include "util/logger.hpp"
#include "util/secure_zero.hpp"
#include "util/stats.hpp"
#include "util/string_util.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <cerrno>
#include <cstring>
#include <format>
#include <iterator>
#include <netinet/in.h>
#include <optional>
#include <sys/epoll.h>
#include <sys/uio.h>
#include <unordered_set>
#include <utility>

namespace httpccache::admin {

namespace {

constexpr size_t kAdminMaxRequestLineBytes = 4 * 1024;
constexpr size_t kAdminMaxTotalHeadBytes = kAdminMaxRequestLineBytes + AdminServer::kMaxHeaderBytes;

[[nodiscard]] std::string_view admin_reason_phrase(uint16_t status) noexcept {
    if (status == 401) {
        return "Unauthorized";
    }
    if (status == 429) {
        return "Too Many Requests";
    }
    return http::default_reason_phrase(status);
}

// Canonicalize peer IP via inet_pton for admin per-IP rate limiting:
// - IPv4 and IPv4-mapped IPv6 (both dotted "::ffff:10.0.0.1" and hex "::ffff:a00:1")
//   normalize to canonical IPv4 "/32" text (e.g. "10.0.0.1").
// - Native IPv6 addresses are masked to /64 and formatted canonically ("2001:db8:a:b::/64")
//   so rotating host bits inside one /64 cannot bypass auth-failure or purge rate limits.
// - Non-IP fallback strings (e.g. "-") are returned as-is.
[[nodiscard]] std::string_view canonicalize_rate_limit_ip(
    std::string_view peer_ip,
    char (&out_buf)[INET6_ADDRSTRLEN + 4]) noexcept {
    if (peer_ip.empty()) {
        return "-";
    }
    if (peer_ip.size() >= 2 && peer_ip.front() == '[' && peer_ip.back() == ']') {
        peer_ip = peer_ip.substr(1, peer_ip.size() - 2);
    }
    if (peer_ip.empty() || peer_ip.size() >= INET6_ADDRSTRLEN ||
        peer_ip.find('\0') != std::string_view::npos) {
        return peer_ip.empty() ? std::string_view{"-"} : peer_ip;
    }

    char in_buf[INET6_ADDRSTRLEN]{};
    std::memcpy(in_buf, peer_ip.data(), peer_ip.size());

    struct in_addr addr4{};
    if (::inet_pton(AF_INET, in_buf, &addr4) == 1) {
        if (::inet_ntop(AF_INET, &addr4, out_buf, sizeof(out_buf)) != nullptr) {
            return std::string_view{out_buf};
        }
        return peer_ip;
    }

    struct in6_addr addr6{};
    if (::inet_pton(AF_INET6, in_buf, &addr6) == 1) {
        static constexpr std::array<uint8_t, 12> kV4MappedPrefix = {
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF,
        };
        if (std::memcmp(addr6.s6_addr, kV4MappedPrefix.data(), kV4MappedPrefix.size()) == 0) {
            std::memcpy(&addr4, addr6.s6_addr + 12, 4);
            if (::inet_ntop(AF_INET, &addr4, out_buf, sizeof(out_buf)) != nullptr) {
                return std::string_view{out_buf};
            }
            return peer_ip;
        }
        // Mask native IPv6 to /64 (zero lower 64 interface-identifier bits).
        std::memset(addr6.s6_addr + 8, 0, 8);
        if (::inet_ntop(AF_INET6, &addr6, out_buf, INET6_ADDRSTRLEN) != nullptr) {
            const size_t len = std::strlen(out_buf);
            std::memcpy(out_buf + len, "/64", 4);
            return std::string_view{out_buf, len + 3};
        }
    }

    return peer_ip;
}

// Constant-time byte comparison that prevents timing side channels on bearer token verification.
[[nodiscard]] bool constant_time_equals(std::string_view provided,
                                        std::string_view expected) noexcept {
    const size_t p_len = provided.size();
    const size_t e_len = expected.size();
    volatile uint8_t diff = (p_len == e_len) ? 0u : 1u;
    for (size_t i = 0; i < e_len; ++i) {
        const uint8_t ca = (i < p_len) ? static_cast<uint8_t>(provided[i]) : 0u;
        const uint8_t cb = static_cast<uint8_t>(expected[i]);
        diff = static_cast<uint8_t>(diff | static_cast<uint8_t>(ca ^ cb));
    }
    return diff == 0u;
}

// Escape Prometheus text exposition 0.0.4 label values: backslash, double-quote, and newline.
void append_escaped_prom_label(std::string& out, std::string_view value) {
    for (char c : value) {
        switch (c) {
            case '\\': out.append("\\\\"); break;
            case '"':  out.append("\\\""); break;
            case '\n': out.append("\\n");  break;
            default:   out.push_back(c);   break;
        }
    }
}

[[nodiscard]] bool contains_control_chars(std::string_view sv) noexcept {
    for (char c : sv) {
        const auto uc = static_cast<unsigned char>(c);
        if (uc < 0x20u || uc == 0x7Fu) {
            return true;
        }
    }
    return false;
}

// RFC 3986 percent-decoding for query parameter values (keeps '+' literal; rejects NUL/CR/LF).
[[nodiscard]] std::optional<std::string> percent_decode_param(std::string_view raw) {
    std::string out;
    out.reserve(raw.size());
    for (size_t i = 0; i < raw.size(); ++i) {
        char c = raw[i];
        if (c == '%') {
            if (i + 2 >= raw.size()) {
                return std::nullopt;
            }
            const auto hi = hex_value(raw[i + 1]);
            const auto lo = hex_value(raw[i + 2]);
            if (!hi || !lo) {
                return std::nullopt;
            }
            c = static_cast<char>((static_cast<unsigned int>(*hi) << 4u) |
                                  static_cast<unsigned int>(*lo));
            i += 2;
        }
        const auto uc = static_cast<unsigned char>(c);
        if (uc < 0x20u || uc == 0x7Fu) {
            return std::nullopt;
        }
        out.push_back(c);
    }
    return out;
}

[[nodiscard]] bool is_valid_origin_form_uri(std::string_view uri) noexcept {
    if (uri.empty() || uri.size() > AdminServer::kMaxPurgeUriBytes || uri.front() != '/') {
        return false;
    }
    for (char c : uri) {
        const auto uc = static_cast<unsigned char>(c);
        if (uc <= 0x20u || uc == 0x7Fu) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] bool is_valid_origin_form_prefix(std::string_view prefix) noexcept {
    return is_valid_origin_form_uri(prefix);
}

[[nodiscard]] bool is_valid_purge_tag(std::string_view tag) noexcept {
    if (tag.empty() || tag.size() > AdminServer::kMaxPurgeUriBytes) {
        return false;
    }
    for (char c : tag) {
        const auto uc = static_cast<unsigned char>(c);
        if (uc <= 0x20u || uc == 0x7Fu) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] std::optional<std::string> normalize_purge_scheme(std::string_view raw) {
    if (ascii_iequals(raw, "http")) {
        return std::string("http");
    }
    if (ascii_iequals(raw, "https")) {
        return std::string("https");
    }
    return std::nullopt;
}

[[nodiscard]] std::optional<bool> parse_purge_mode(std::string_view raw) noexcept {
    if (ascii_iequals(raw, "hard")) {
        return false;
    }
    if (ascii_iequals(raw, "soft")) {
        return true;
    }
    return std::nullopt;
}

// Strict, zero-dependency RFC 8259 JSON object parser tailored to the POST /purge batch schema:
// {"mode":"hard"|"soft","scheme":"http"|"https","host":"...","urls":[...],"prefixes":[...],"tags":[...]}
class BatchPurgeJsonParser {
public:
    explicit BatchPurgeJsonParser(std::string_view src) noexcept : src_(src) {}

    [[nodiscard]] bool parse(BatchPurgeRequest& out) {
        skip_ws();
        if (pos_ >= src_.size() || src_[pos_] != '{') {
            return fail("invalid_json", "invalid JSON: expected top-level object\n");
        }
        ++pos_;
        skip_ws();

        bool seen_mode = false;
        bool seen_scheme = false;
        bool seen_host = false;
        bool seen_urls = false;
        bool seen_prefixes = false;
        bool seen_tags = false;

        std::unordered_set<std::string, TransparentStringHash, TransparentStringEqual> seen_url_set;
        std::unordered_set<std::string, TransparentStringHash, TransparentStringEqual>
            seen_prefix_set;
        std::unordered_set<std::string, TransparentStringHash, TransparentStringEqual> seen_tag_set;

        if (pos_ < src_.size() && src_[pos_] == '}') {
            ++pos_;
        } else {
            while (true) {
                skip_ws();
                if (pos_ >= src_.size() || src_[pos_] != '"') {
                    return fail("invalid_json", "invalid JSON: expected object key string\n");
                }
                std::string key;
                if (!parse_string(key)) {
                    return false;
                }
                skip_ws();
                if (pos_ >= src_.size() || src_[pos_] != ':') {
                    return fail("invalid_json", "invalid JSON: expected ':' after key\n");
                }
                ++pos_;
                skip_ws();

                if (key == "mode") {
                    if (seen_mode) {
                        return fail("duplicate_json_key", "duplicate 'mode' key in JSON batch\n");
                    }
                    seen_mode = true;
                    std::string val;
                    if (!parse_string(val)) {
                        return false;
                    }
                    auto mode = parse_purge_mode(val);
                    if (!mode) {
                        return fail("invalid_mode", "invalid mode: expected hard or soft\n");
                    }
                    out.soft = *mode;
                } else if (key == "scheme") {
                    if (seen_scheme) {
                        return fail("duplicate_json_key", "duplicate 'scheme' key in JSON batch\n");
                    }
                    seen_scheme = true;
                    std::string val;
                    if (!parse_string(val)) {
                        return false;
                    }
                    auto scheme = normalize_purge_scheme(val);
                    if (!scheme) {
                        return fail("invalid_scheme", "invalid scheme: expected http or https\n");
                    }
                    out.scheme = std::move(*scheme);
                } else if (key == "host") {
                    if (seen_host) {
                        return fail("duplicate_json_key", "duplicate 'host' key in JSON batch\n");
                    }
                    seen_host = true;
                    std::string val;
                    if (!parse_string(val)) {
                        return false;
                    }
                    if (val.empty() || contains_control_chars(val)) {
                        return fail("invalid_host", "invalid purge host in JSON batch\n");
                    }
                    out.host = std::move(val);
                } else if (key == "urls") {
                    if (seen_urls) {
                        return fail("duplicate_json_key", "duplicate 'urls' key in JSON batch\n");
                    }
                    seen_urls = true;
                    if (!parse_string_array(out.urls, seen_url_set, out.raw_ops,
                                            is_valid_origin_form_uri, "invalid_uri",
                                            "invalid URI in JSON batch: must be origin-form "
                                            "starting with '/' without whitespace (max 4096 bytes)\n")) {
                        return false;
                    }
                } else if (key == "prefixes") {
                    if (seen_prefixes) {
                        return fail("duplicate_json_key",
                                    "duplicate 'prefixes' key in JSON batch\n");
                    }
                    seen_prefixes = true;
                    if (!parse_string_array(out.prefixes, seen_prefix_set, out.raw_ops,
                                            is_valid_origin_form_prefix, "invalid_prefix",
                                            "invalid prefix in JSON batch: must be origin-form "
                                            "starting with '/' without whitespace (max 4096 bytes)\n",
                                            AdminServer::kMaxPurgeBatchPrefixes,
                                            "too_many_batch_prefixes",
                                            "batch purge exceeds maximum 16 prefixes\n")) {
                        return false;
                    }
                } else if (key == "tags") {
                    if (seen_tags) {
                        return fail("duplicate_json_key", "duplicate 'tags' key in JSON batch\n");
                    }
                    seen_tags = true;
                    if (!parse_string_array(out.tags, seen_tag_set, out.raw_ops,
                                            is_valid_purge_tag, "invalid_tag",
                                            "invalid tag in JSON batch\n")) {
                        return false;
                    }
                } else {
                    return fail("unknown_json_key", "unknown key in JSON purge batch\n");
                }

                skip_ws();
                if (pos_ >= src_.size()) {
                    return fail("invalid_json", "invalid JSON: unterminated object\n");
                }
                if (src_[pos_] == '}') {
                    ++pos_;
                    break;
                }
                if (src_[pos_] == ',') {
                    ++pos_;
                    continue;
                }
                return fail("invalid_json", "invalid JSON: expected ',' or '}'\n");
            }
        }

        skip_ws();
        if (pos_ != src_.size()) {
            return fail("trailing_garbage", "invalid JSON: trailing content after object\n");
        }
        return true;
    }

    [[nodiscard]] std::string_view error_reason() const noexcept { return error_reason_; }
    [[nodiscard]] std::string_view error_message() const noexcept { return error_message_; }

private:
    void skip_ws() noexcept {
        while (pos_ < src_.size()) {
            const char c = src_[pos_];
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
                ++pos_;
            } else {
                break;
            }
        }
    }

    bool fail(std::string_view reason, std::string_view msg) {
        error_reason_.assign(reason);
        error_message_.assign(msg);
        return false;
    }

    static bool append_utf8(std::string& out, uint32_t cp) {
        if (cp <= 0x7Fu) {
            out.push_back(static_cast<char>(cp));
            return true;
        }
        if (cp <= 0x7FFu) {
            out.push_back(static_cast<char>(0xC0u | (cp >> 6u)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
            return true;
        }
        if (cp <= 0xFFFFu) {
            out.push_back(static_cast<char>(0xE0u | (cp >> 12u)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 6u) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
            return true;
        }
        if (cp <= 0x10FFFFu) {
            out.push_back(static_cast<char>(0xF0u | (cp >> 18u)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 12u) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 6u) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
            return true;
        }
        return false;
    }

    [[nodiscard]] std::optional<uint16_t> parse_hex4() noexcept {
        if (pos_ + 4 > src_.size()) {
            return std::nullopt;
        }
        uint16_t val = 0;
        for (size_t i = 0; i < 4; ++i) {
            const auto d = hex_value(src_[pos_ + i]);
            if (!d) {
                return std::nullopt;
            }
            val = static_cast<uint16_t>((val << 4u) | *d);
        }
        pos_ += 4;
        return val;
    }

    [[nodiscard]] bool parse_string(std::string& out) {
        out.clear();
        if (pos_ >= src_.size() || src_[pos_] != '"') {
            return fail("invalid_json", "invalid JSON: expected string\n");
        }
        ++pos_;
        while (pos_ < src_.size()) {
            const unsigned char uc = static_cast<unsigned char>(src_[pos_]);
            if (uc == '"') {
                ++pos_;
                return true;
            }
            if (uc < 0x20u || uc == 0x7Fu) {
                return fail("control_char", "invalid JSON: control character in string\n");
            }
            if (uc == '\\') {
                ++pos_;
                if (pos_ >= src_.size()) {
                    return fail("invalid_json", "invalid JSON: unterminated escape sequence\n");
                }
                const char esc = src_[pos_++];
                switch (esc) {
                    case '"':  out.push_back('"');  break;
                    case '\\': out.push_back('\\'); break;
                    case '/':  out.push_back('/');  break;
                    case 'b':  out.push_back('\b'); break;
                    case 'f':  out.push_back('\f'); break;
                    case 'n':  out.push_back('\n'); break;
                    case 'r':  out.push_back('\r'); break;
                    case 't':  out.push_back('\t'); break;
                    case 'u': {
                        const auto u1 = parse_hex4();
                        if (!u1) {
                            return fail("invalid_json", "invalid JSON: bad \\u escape\n");
                        }
                        uint32_t cp = *u1;
                        if (cp >= 0xDC00u && cp <= 0xDFFFu) {
                            return fail("invalid_json", "invalid JSON: unpaired low surrogate\n");
                        }
                        if (cp >= 0xD800u && cp <= 0xDBFFu) {
                            if (pos_ + 2 > src_.size() || src_[pos_] != '\\' ||
                                src_[pos_ + 1] != 'u') {
                                return fail("invalid_json",
                                            "invalid JSON: unpaired high surrogate\n");
                            }
                            pos_ += 2;
                            const auto u2 = parse_hex4();
                            if (!u2 || *u2 < 0xDC00u || *u2 > 0xDFFFu) {
                                return fail("invalid_json",
                                            "invalid JSON: invalid surrogate pair\n");
                            }
                            cp = 0x10000u + ((cp - 0xD800u) << 10u) +
                                 (static_cast<uint32_t>(*u2) - 0xDC00u);
                        }
                        if (cp < 0x20u || cp == 0x7Fu) {
                            return fail("control_char",
                                        "invalid JSON: escaped control character not allowed\n");
                        }
                        if (!append_utf8(out, cp)) {
                            return fail("invalid_json", "invalid JSON: invalid unicode scalar\n");
                        }
                        break;
                    }
                    default:
                        return fail("invalid_json", "invalid JSON: unknown escape sequence\n");
                }
                continue;
            }
            if (uc < 0x80u) {
                out.push_back(static_cast<char>(uc));
                ++pos_;
                continue;
            }
            // Validate multi-byte UTF-8 sequences per RFC 8259 / RFC 3629.
            if (uc >= 0xC2u && uc <= 0xDFu) {
                if (pos_ + 2 > src_.size()) {
                    return fail("invalid_json", "invalid JSON: truncated UTF-8\n");
                }
                const auto b1 = static_cast<unsigned char>(src_[pos_ + 1]);
                if ((b1 & 0xC0u) != 0x80u) {
                    return fail("invalid_json", "invalid JSON: malformed UTF-8\n");
                }
                out.append(src_.substr(pos_, 2));
                pos_ += 2;
            } else if (uc >= 0xE0u && uc <= 0xEFu) {
                if (pos_ + 3 > src_.size()) {
                    return fail("invalid_json", "invalid JSON: truncated UTF-8\n");
                }
                const auto b1 = static_cast<unsigned char>(src_[pos_ + 1]);
                const auto b2 = static_cast<unsigned char>(src_[pos_ + 2]);
                const bool b1_ok = (uc == 0xE0u) ? (b1 >= 0xA0u && b1 <= 0xBFu)
                                 : (uc == 0xEDu) ? (b1 >= 0x80u && b1 <= 0x9Fu)
                                                 : ((b1 & 0xC0u) == 0x80u);
                if (!b1_ok || (b2 & 0xC0u) != 0x80u) {
                    return fail("invalid_json", "invalid JSON: malformed UTF-8\n");
                }
                out.append(src_.substr(pos_, 3));
                pos_ += 3;
            } else if (uc >= 0xF0u && uc <= 0xF4u) {
                if (pos_ + 4 > src_.size()) {
                    return fail("invalid_json", "invalid JSON: truncated UTF-8\n");
                }
                const auto b1 = static_cast<unsigned char>(src_[pos_ + 1]);
                const auto b2 = static_cast<unsigned char>(src_[pos_ + 2]);
                const auto b3 = static_cast<unsigned char>(src_[pos_ + 3]);
                const bool b1_ok = (uc == 0xF0u) ? (b1 >= 0x90u && b1 <= 0xBFu)
                                 : (uc == 0xF4u) ? (b1 >= 0x80u && b1 <= 0x8Fu)
                                                 : ((b1 & 0xC0u) == 0x80u);
                if (!b1_ok || (b2 & 0xC0u) != 0x80u || (b3 & 0xC0u) != 0x80u) {
                    return fail("invalid_json", "invalid JSON: malformed UTF-8\n");
                }
                out.append(src_.substr(pos_, 4));
                pos_ += 4;
            } else {
                return fail("invalid_json", "invalid JSON: invalid UTF-8 lead byte\n");
            }
        }
        return fail("invalid_json", "invalid JSON: unterminated string\n");
    }

    template <typename Validator>
    [[nodiscard]] bool parse_string_array(
        std::vector<std::string>& out,
        std::unordered_set<std::string, TransparentStringHash, TransparentStringEqual>& seen,
        size_t& raw_ops,
        Validator&& validator,
        std::string_view invalid_reason,
        std::string_view invalid_msg,
        size_t max_unique_elems = AdminServer::kMaxPurgeBatchOps,
        std::string_view too_many_unique_reason = {},
        std::string_view too_many_unique_msg = {}) {
        if (pos_ >= src_.size() || src_[pos_] != '[') {
            return fail("invalid_json", "invalid JSON: expected array\n");
        }
        ++pos_;
        skip_ws();
        if (pos_ < src_.size() && src_[pos_] == ']') {
            ++pos_;
            return true;
        }
        while (true) {
            skip_ws();
            if (pos_ >= src_.size() || src_[pos_] != '"') {
                return fail("invalid_json", "invalid JSON: array elements must be strings\n");
            }
            std::string elem;
            if (!parse_string(elem)) {
                return false;
            }
            ++raw_ops;
            if (raw_ops > AdminServer::kMaxPurgeBatchOps) {
                return fail("too_many_batch_ops",
                            "batch purge exceeds maximum 256 operations\n");
            }
            if (!validator(elem)) {
                return fail(invalid_reason, invalid_msg);
            }
            if (!seen.contains(elem)) {
                if (out.size() >= max_unique_elems) {
                    return fail(too_many_unique_reason, too_many_unique_msg);
                }
                seen.insert(elem);
                out.push_back(std::move(elem));
            }
            skip_ws();
            if (pos_ >= src_.size()) {
                return fail("invalid_json", "invalid JSON: unterminated array\n");
            }
            if (src_[pos_] == ']') {
                ++pos_;
                return true;
            }
            if (src_[pos_] == ',') {
                ++pos_;
                continue;
            }
            return fail("invalid_json", "invalid JSON: expected ',' or ']'\n");
        }
    }

    std::string_view src_;
    size_t pos_{0};
    std::string error_reason_;
    std::string error_message_;
};

struct PairViewHash {
    size_t operator()(const std::pair<std::string_view, std::string_view>& p) const noexcept {
        const size_t h1 = std::hash<std::string_view>{}(p.first);
        const size_t h2 = std::hash<std::string_view>{}(p.second);
        return h1 ^ (h2 + 0x9e3779b97f4a7c15ULL + (h1 << 6) + (h1 >> 2));
    }
};

// Returns false if adding unique tokens would exceed AdminServer::kMaxPurgeTagsPerRequest.
[[nodiscard]] bool append_unique_whitespace_tokens(
    std::string_view raw,
    std::vector<std::string>& out,
    std::unordered_set<std::string, TransparentStringHash, TransparentStringEqual>& seen) {
    size_t i = 0;
    while (i < raw.size()) {
        while (i < raw.size() && is_ows(raw[i])) {
            ++i;
        }
        const size_t start = i;
        while (i < raw.size() && !is_ows(raw[i])) {
            ++i;
        }
        if (i > start) {
            const std::string_view tok = raw.substr(start, i - start);
            if (!seen.contains(tok)) {
                if (out.size() >= AdminServer::kMaxPurgeTagsPerRequest) {
                    return false;
                }
                std::string owned(tok);
                seen.insert(owned);
                out.push_back(std::move(owned));
            }
        }
    }
    return true;
}

[[nodiscard]] http::ParserLimits make_admin_parser_limits() noexcept {
    http::ParserLimits limits{};
    limits.max_request_line_bytes = kAdminMaxRequestLineBytes;
    limits.max_header_bytes = AdminServer::kMaxHeaderBytes;
    limits.max_single_header_bytes = AdminServer::kMaxHeaderBytes;
    limits.max_headers_count = 64;
    limits.max_chunk_ext_bytes = 256;
    limits.max_trailer_bytes = 1024;
    limits.reject_dot_segments = true;
    return limits;
}

} // namespace

BatchPurgeParseResult parse_batch_purge_json(std::string_view src, BatchPurgeRequest& out) {
    out = BatchPurgeRequest{};
    BatchPurgeJsonParser parser(src);
    if (!parser.parse(out)) {
        return BatchPurgeParseResult{
            .ok = false,
            .error_reason = std::string(parser.error_reason()),
            .error_message = std::string(parser.error_message()),
        };
    }
    return BatchPurgeParseResult{.ok = true};
}

std::optional<std::string> percent_decode_admin_param(std::string_view raw) {
    return percent_decode_param(raw);
}

bool is_valid_admin_origin_uri(std::string_view uri) noexcept {
    return is_valid_origin_form_uri(uri);
}

bool is_valid_admin_purge_tag(std::string_view tag) noexcept {
    return is_valid_purge_tag(tag);
}

std::optional<std::string> normalize_admin_purge_scheme(std::string_view raw) {
    return normalize_purge_scheme(raw);
}

std::optional<bool> parse_admin_purge_mode(std::string_view raw) noexcept {
    return parse_purge_mode(raw);
}

JsonContentType classify_json_content_type(std::string_view raw) noexcept {
    const std::string_view trimmed = trim_ows(raw);
    const size_t semi = trimmed.find(';');
    const std::string_view media =
        trim_ows(semi == std::string_view::npos ? trimmed : trimmed.substr(0, semi));
    if (!ascii_iequals(media, "application/json")) {
        return JsonContentType::NotJson;
    }
    if (semi == std::string_view::npos) {
        return JsonContentType::ValidJson;
    }
    std::string_view params = trimmed.substr(semi + 1);
    while (!params.empty()) {
        const size_t next_semi = params.find(';');
        const std::string_view param =
            trim_ows(next_semi == std::string_view::npos ? params : params.substr(0, next_semi));
        if (!param.empty()) {
            const size_t eq = param.find('=');
            if (eq != std::string_view::npos) {
                const std::string_view k = trim_ows(param.substr(0, eq));
                std::string_view v = trim_ows(param.substr(eq + 1));
                if (v.size() >= 2 && v.front() == '"' && v.back() == '"') {
                    v = v.substr(1, v.size() - 2);
                }
                if (ascii_iequals(k, "charset") && !ascii_iequals(v, "utf-8")) {
                    return JsonContentType::InvalidCharset;
                }
            }
        }
        if (next_semi == std::string_view::npos) {
            break;
        }
        params = params.substr(next_semi + 1);
    }
    return JsonContentType::ValidJson;
}

bool verify_bearer_auth_headers(std::span<const std::string_view> auth_headers,
                                std::string_view expected_token) noexcept {
    if (auth_headers.size() != 1) {
        return false;
    }
    const std::string_view auth_val = trim_ows(auth_headers[0]);
    constexpr std::string_view kBearerPrefix = "Bearer ";
    if (!ascii_istarts_with(auth_val, kBearerPrefix)) {
        return false;
    }
    const std::string_view provided_token = auth_val.substr(kBearerPrefix.size());
    return constant_time_equals(provided_token, expected_token);
}

struct AdminServer::AdminConn {
    enum class State : uint8_t {
        TlsHandshake = 0,
        ReadingHead,
        ReadingBody,
        Writing,
    };

    uint64_t id{0};
    std::unique_ptr<net::Transport> transport;
    std::string peer_ip;
    net::FdToken fd_tok{};
    net::TimerHandle timeout_timer{};
    http::HttpParser parser;
    std::string raw_head_buf;
    State state{State::ReadingHead};
    size_t body_bytes_read{0};
    bool buffer_body{false};
    std::string body_buf;
    std::string write_buf;
    size_t write_offset{0};
    bool sent_100_continue{false};
    bool read_wants_write{false};
    bool write_wants_read{false};
    bool closed{false};

    AdminConn(uint64_t conn_id, std::unique_ptr<net::Transport> tr, std::string peer)
        : id(conn_id),
          transport(std::move(tr)),
          peer_ip(std::move(peer)),
          parser(http::HttpParser::Mode::Request, make_admin_parser_limits()),
          state(transport && !transport->handshake_done() ? State::TlsHandshake
                                                          : State::ReadingHead) {
        // Pre-reserve max head buffer + 1 read chunk so multi-read requests carrying
        // Authorization: Bearer tokens never trigger unzeroed heap reallocations.
        raw_head_buf.reserve(kAdminMaxTotalHeadBytes + 4096);
    }

    void zeroize_sensitive_buffers() noexcept {
        // Clear parser view before wiping raw_head_buf so no view dangles.
        parser.reset(http::HttpParser::Mode::Request);
        if (!raw_head_buf.empty()) {
            util::secure_zero_string(raw_head_buf);
        }
    }

    ~AdminConn() noexcept {
        zeroize_sensitive_buffers();
    }
};

bool PerIpRateLimiter::try_consume(std::string_view peer_ip,
                                   uint32_t rate_per_sec,
                                   std::chrono::steady_clock::time_point now) {
    if (rate_per_sec == 0) {
        return true;
    }
    char key_buf[INET6_ADDRSTRLEN + 4]{};
    const std::string_view key = canonicalize_rate_limit_ip(peer_ip, key_buf);
    const double cap = static_cast<double>(rate_per_sec);

    if (auto it = map_.find(key); it != map_.end()) {
        auto list_it = it->second;
        const double elapsed_s = std::chrono::duration<double>(now - list_it->last_refill).count();
        if (elapsed_s > 0.0) {
            list_it->tokens = std::min(cap, list_it->tokens + elapsed_s * cap);
            list_it->last_refill = now;
        }
        lru_.splice(lru_.begin(), lru_, list_it);
        if (list_it->tokens < 1.0) {
            return false;
        }
        list_it->tokens -= 1.0;
        return true;
    }

    while (map_.size() >= max_ips_ && !lru_.empty()) {
        map_.erase(lru_.back().ip);
        lru_.pop_back();
    }

    std::string owned_key(key);
    lru_.push_front(Entry{
        .ip = owned_key,
        .tokens = cap - 1.0,
        .last_refill = now,
    });
    try {
        map_.emplace(std::move(owned_key), lru_.begin());
    } catch (...) {
        lru_.pop_front();
        throw;
    }
    return true;
}

AdminServer::AdminServer(config::AdminConfig cfg, proxy::AdminHooks hooks)
    : cfg_(std::move(cfg)),
      hooks_(std::move(hooks)),
      auth_token_(cfg_.auth_token),
      readiness_policy_(cfg_.readiness_policy) {
    // Wipe duplicate copy in cfg_ immediately so only auth_token_ holds secret material.
    secure_zero_string(cfg_.auth_token);
}

AdminServer::~AdminServer() {
    stop();
    {
        std::scoped_lock lk(auth_mu_);
        secure_zero_string(auth_token_);
    }
    secure_zero_string(cfg_.auth_token);
}

VoidResult AdminServer::start() {
    if (started_.load(std::memory_order_acquire)) {
        return {};
    }

    struct RollbackGuard {
        AdminServer& self;
        bool armed{true};
        ~RollbackGuard() noexcept {
            if (!armed) return;
            self.shutdown_connections();
            self.reactor_.reset();
#ifdef HTTPCCACHE_ENABLE_TLS
            {
                std::scoped_lock lk(self.tls_mu_);
                self.tls_ctx_.reset();
                self.tls_cert_not_after_epoch_.store(0, std::memory_order_release);
            }
#endif
            self.bound_port_.store(0, std::memory_order_release);
            self.stop_requested_.store(false, std::memory_order_release);
            self.started_.store(false, std::memory_order_release);
        }
    } guard{*this};

    stop_requested_.store(false, std::memory_order_release);
    closed_ids_.clear();
    closed_ids_.reserve(kMaxConnections * 2);
    needs_full_reap_ = false;
    conns_.clear();
    active_conn_count_ = 0;
    purge_rate_limiter_.clear();
    auth_fail_rate_limiter_.clear();

    if (cfg_.tls_enabled) {
#ifdef HTTPCCACHE_ENABLE_TLS
        config::ServerTlsConfig tls_cfg;
        tls_cfg.enabled = true;
        tls_cfg.cert_file = cfg_.tls_cert_file;
        tls_cfg.key_file = cfg_.tls_key_file;
        tls_cfg.min_version = "1.3";
        tls_cfg.client_ca_file = cfg_.tls_client_ca_file;
        tls_cfg.crl_file = cfg_.tls_crl_file;
        tls_cfg.require_client_cert = !cfg_.tls_client_ca_file.empty();
        tls_cfg.http2 = false;
        tls_cfg.session_tickets = false;

        auto ctx = net::TlsServerContext::create(tls_cfg, {"http/1.1"});
        if (!ctx) {
            return std::unexpected(std::move(ctx.error()));
        }
        update_tls_context(std::move(*ctx));
#else
        return std::unexpected(Error::make(
            ErrorCode::ConfigError,
            "admin.tls_enabled=true requires a build with HTTPCCACHE_ENABLE_TLS=ON"));
#endif
    }

    reactor_ = std::make_unique<net::Reactor>();
    if (auto r = reactor_->init(); !r) {
        return r;
    }

    auto lfd = net::create_listen_socket(
        cfg_.listen, /*reuseport=*/false, static_cast<int>(kMaxConnections));
    if (!lfd) {
        return std::unexpected(lfd.error());
    }
    listen_fd_ = std::move(*lfd);

    const uint16_t port = net::get_bound_port(listen_fd_.get());
    bound_port_.store(port, std::memory_order_release);

    auto ltok = reactor_->add_fd(listen_fd_.get(), EPOLLIN, [this](uint32_t) { on_accept(); });
    if (!ltok) {
        return std::unexpected(ltok.error());
    }
    listen_tok_ = *ltok;

    reactor_->set_wakeup_handler([this]() {
        if (stop_requested_.load(std::memory_order_acquire)) {
            shutdown_connections();
            reactor_->stop();
        }
    });
    reactor_->set_post_tick_handler([this]() noexcept { reap_closed_conns(); });

    thread_ = std::jthread([this]() { run_loop(); });
    started_.store(true, std::memory_order_release);
    guard.armed = false;

    log_info("admin", "admin_server started listen={}:{} tls={}",
             cfg_.listen.host, port, cfg_.tls_enabled ? "on" : "off");
    return {};
}

void AdminServer::stop() noexcept {
    if (!started_.load(std::memory_order_acquire)) {
        return;
    }
    stop_requested_.store(true, std::memory_order_release);
    if (reactor_) {
        reactor_->notify_wakeup();
    }
    try {
        if (thread_.joinable()) {
            thread_.join();
        }
    } catch (...) {
    }
    shutdown_connections();
    reactor_.reset();
    started_.store(false, std::memory_order_release);
#ifdef HTTPCCACHE_ENABLE_TLS
    update_tls_context(nullptr);
#endif
    bound_port_.store(0, std::memory_order_release);
}

void AdminServer::update_auth_token(std::string_view token) {
    std::scoped_lock lk(auth_mu_);
    util::secure_zero_string(auth_token_);
    auth_token_.assign(token);
}

#ifdef HTTPCCACHE_ENABLE_TLS
void AdminServer::update_tls_context(std::shared_ptr<const net::TlsServerContext> ctx) {
    if (!ctx && cfg_.tls_enabled && started_.load(std::memory_order_acquire)) {
        log_error("admin", "admin_tls_context_update_rejected reason=null_context_while_tls_enabled");
        return;
    }
    std::scoped_lock lk(tls_mu_);
    const int64_t expiry = ctx ? ctx->cert_not_after_epoch() : int64_t{0};
    tls_ctx_ = std::move(ctx);
    tls_cert_not_after_epoch_.store(expiry, std::memory_order_release);
}

int64_t AdminServer::tls_cert_not_after_epoch() const noexcept {
    return tls_cert_not_after_epoch_.load(std::memory_order_acquire);
}
#endif

std::string AdminServer::copy_auth_token() const {
    std::scoped_lock lk(auth_mu_);
    return auth_token_;
}

void AdminServer::run_loop() {
    while (!stop_requested_.load(std::memory_order_acquire)) {
        try {
            reactor_->run();
            break;
        } catch (const std::exception& ex) {
            try {
                log_error("admin", "admin_loop exception={}", ex.what());
            } catch (...) {
            }
        } catch (...) {
        }
    }
    shutdown_connections();
}

void AdminServer::shutdown_connections() noexcept {
    if (reactor_) {
        reactor_->cancel_timer(accept_resume_timer_);
        reactor_->remove_fd(listen_tok_);
    } else {
        accept_resume_timer_ = net::TimerHandle{};
        listen_tok_ = net::FdToken{};
    }
    listen_fd_.reset();

    for (auto& [id, conn] : conns_) {
        if (!conn) continue;
        conn->closed = true;
        if (reactor_) {
            reactor_->cancel_timer(conn->timeout_timer);
            reactor_->remove_fd(conn->fd_tok);
        }
        if (conn->transport) {
            conn->transport->close();
        }
    }
    conns_.clear();
    closed_ids_.clear();
    needs_full_reap_ = false;
    active_conn_count_ = 0;
}

void AdminServer::reap_closed_conns() noexcept {
    if (!closed_ids_.empty()) {
        for (uint64_t id : closed_ids_) {
            conns_.erase(id);
        }
        closed_ids_.clear();
    }
    if (needs_full_reap_) {
        std::erase_if(conns_, [](const auto& kv) noexcept {
            return !kv.second || kv.second->closed;
        });
        needs_full_reap_ = false;
    }
}

void AdminServer::close_conn(AdminConn& conn) noexcept {
    if (conn.closed) {
        return;
    }
    conn.closed = true;
    conn.zeroize_sensitive_buffers();
    if (active_conn_count_ > 0) {
        --active_conn_count_;
    }
    if (reactor_) {
        reactor_->cancel_timer(conn.timeout_timer);
        reactor_->remove_fd(conn.fd_tok);
    }
    if (conn.transport) {
        conn.transport->close();
    }
    if (closed_ids_.size() < closed_ids_.capacity()) {
        closed_ids_.push_back(conn.id);
    } else {
        try {
            closed_ids_.push_back(conn.id);
        } catch (...) {
            needs_full_reap_ = true;
        }
    }
}

void AdminServer::on_accept() {
    if (!listen_fd_.valid() || stop_requested_.load(std::memory_order_acquire)) {
        return;
    }

    constexpr size_t kMaxAcceptBatch = 64;
    std::string peer_ip;
    for (size_t i = 0; i < kMaxAcceptBatch; ++i) {
        auto acc = net::accept_nonblocking(listen_fd_.get(), peer_ip);
        if (!acc) {
            log_warn("admin", "accept_failed error={}", acc.error().message);
            if (acc.error().sys_errno == EMFILE || acc.error().sys_errno == ENFILE) {
                // #61 LOW-03: Schedule backoff timer BEFORE muting listen_tok_ so OOM in
                // schedule_after() cannot leave the admin listener permanently muted.
                auto new_timer = reactor_->schedule_after(
                    std::chrono::milliseconds(100), [this]() {
                        accept_resume_timer_ = net::TimerHandle{};
                        if (listen_tok_.valid() && !stop_requested_.load(std::memory_order_acquire)) {
                            reactor_->mod_fd(listen_tok_, EPOLLIN);
                        }
                    });
                reactor_->cancel_timer(accept_resume_timer_);
                accept_resume_timer_ = new_timer;
                reactor_->mod_fd(listen_tok_, 0);
            }
            break;
        }
        if (!acc->valid()) {
            break;
        }

        if (active_conn_count_ >= kMaxConnections) {
            log_warn("admin", "admin_connection_limit_reached max={} peer={}",
                     kMaxConnections, peer_ip);
            continue; // UniqueFd closes immediately on scope exit
        }

        std::unique_ptr<net::Transport> transport;
        if (cfg_.tls_enabled) {
#ifdef HTTPCCACHE_ENABLE_TLS
            std::shared_ptr<const net::TlsServerContext> active_tls_ctx;
            {
                std::scoped_lock lk(tls_mu_);
                active_tls_ctx = tls_ctx_;
            }
            if (!active_tls_ctx) {
                log_error("admin", "admin_tls_context_missing peer={} action=drop",
                          peer_ip.empty() ? std::string_view{"-"} : std::string_view{peer_ip});
                continue; // Fail closed: never downgrade TLS-enabled listener to plaintext
            }
            auto tls = net::TlsTransport::create_server(std::move(*acc), std::move(active_tls_ctx));
            if (!tls) {
                log_warn("admin", "admin_tls_create_failed peer={} error={}",
                         peer_ip, tls.error().message);
                continue;
            }
            transport = std::move(*tls);
#else
            log_error("admin", "admin_tls_unsupported peer={} action=drop",
                      peer_ip.empty() ? std::string_view{"-"} : std::string_view{peer_ip});
            continue;
#endif
        } else {
            transport = std::make_unique<net::PlainTcpTransport>(std::move(*acc));
        }

        const uint64_t id = next_conn_id_++;
        auto conn = std::make_unique<AdminConn>(id, std::move(transport), peer_ip);
        AdminConn* raw = conn.get();

        auto tok = reactor_->add_fd(
            raw->transport->fd(), EPOLLIN,
            [this, raw](uint32_t ev) { on_conn_event(*raw, ev); });
        if (!tok) {
            log_warn("admin", "admin_add_fd_failed error={}", tok.error().message);
            continue;
        }
        raw->fd_tok = *tok;

        try {
            raw->timeout_timer = reactor_->schedule_after(kConnTimeout, [this, raw]() {
                raw->timeout_timer = net::TimerHandle{};
                if (!raw->closed) {
                    close_conn(*raw);
                }
            });
            conns_.emplace(id, std::move(conn));
            ++active_conn_count_;
        } catch (...) {
            reactor_->cancel_timer(raw->timeout_timer);
            reactor_->remove_fd(raw->fd_tok);
            raw->transport->close();
            break;
        }
    }
}

void AdminServer::on_conn_handshake(AdminConn& conn) {
    const net::IoResult hr = conn.transport->handshake();
    switch (hr.status) {
        case net::IoStatus::Ok:
            conn.state = AdminConn::State::ReadingHead;
            reactor_->mod_fd(conn.fd_tok, EPOLLIN);
            on_conn_read(conn);
            return;
        case net::IoStatus::WouldBlock:
        case net::IoStatus::WantRead:
            reactor_->mod_fd(conn.fd_tok, EPOLLIN);
            return;
        case net::IoStatus::WantWrite:
            reactor_->mod_fd(conn.fd_tok, EPOLLOUT);
            return;
        case net::IoStatus::Eof:
        case net::IoStatus::Error:
            log_warn("admin", "admin_tls_handshake_failed peer={}",
                     conn.peer_ip.empty() ? std::string_view{"-"} : std::string_view{conn.peer_ip});
            close_conn(conn);
            return;
    }
}

void AdminServer::on_conn_event(AdminConn& conn, uint32_t events) {
    if (conn.closed) {
        return;
    }

    if (conn.state == AdminConn::State::TlsHandshake) {
        if ((events & EPOLLERR) != 0u ||
            ((events & EPOLLHUP) != 0u && (events & EPOLLIN) == 0u)) {
            log_warn("admin", "admin_tls_handshake_failed peer={}",
                     conn.peer_ip.empty() ? std::string_view{"-"} : std::string_view{conn.peer_ip});
            close_conn(conn);
            return;
        }
        on_conn_handshake(conn);
        return;
    }

    if (conn.state == AdminConn::State::Writing) {
        if ((events & EPOLLERR) != 0u ||
            ((events & EPOLLHUP) != 0u && !conn.write_wants_read)) {
            close_conn(conn);
            return;
        }
        if ((events & EPOLLOUT) != 0u ||
            (conn.write_wants_read && (events & (EPOLLIN | EPOLLHUP)) != 0u)) {
            conn.write_wants_read = false;
            on_conn_write(conn);
        }
        if (!conn.closed && (events & (EPOLLERR | EPOLLHUP)) != 0u) {
            close_conn(conn);
        }
        return;
    }

    if (!conn.write_buf.empty() &&
        ((events & EPOLLOUT) != 0u ||
         (conn.write_wants_read && (events & (EPOLLIN | EPOLLHUP)) != 0u))) {
        conn.write_wants_read = false;
        flush_interim_write(conn);
        if (conn.closed || conn.write_wants_read) {
            if (!conn.closed && (events & (EPOLLERR | EPOLLHUP)) != 0u) {
                close_conn(conn);
            }
            return;
        }
    }

    bool ran_read = false;
    if ((events & (EPOLLIN | EPOLLHUP | EPOLLERR)) != 0u ||
        (conn.read_wants_write && (events & EPOLLOUT) != 0u)) {
        conn.read_wants_write = false;
        ran_read = true;
        on_conn_read(conn);
    }

    if (!ran_read && !conn.closed && conn.state != AdminConn::State::Writing &&
        !conn.read_wants_write && !conn.write_wants_read &&
        conn.transport->has_pending_read_bytes()) {
        on_conn_read(conn);
    }

    if (!conn.closed && conn.state != AdminConn::State::Writing &&
        (events & (EPOLLERR | EPOLLHUP)) != 0u) {
        close_conn(conn);
    }
}

void AdminServer::on_conn_read(AdminConn& conn) {
    std::array<std::byte, 4096> buf{};
    util::SecureZeroBufferGuard stack_buf_guard{buf.data(), 0};

    while (!conn.closed && conn.state != AdminConn::State::Writing) {
        const net::IoResult rd = conn.transport->read(buf);
        switch (rd.status) {
            case net::IoStatus::Ok:
                break;
            case net::IoStatus::WouldBlock:
            case net::IoStatus::WantRead: {
                conn.read_wants_write = false;
                uint32_t mask = EPOLLIN;
                if (!conn.write_buf.empty() && !conn.write_wants_read) {
                    mask |= EPOLLOUT;
                }
                reactor_->mod_fd(conn.fd_tok, mask);
                return;
            }
            case net::IoStatus::WantWrite:
                conn.read_wants_write = true;
                reactor_->mod_fd(conn.fd_tok, EPOLLOUT);
                return;
            case net::IoStatus::Eof:
            case net::IoStatus::Error:
                close_conn(conn);
                return;
        }

        std::span<const std::byte> data(buf.data(), rd.bytes);

        if (conn.state == AdminConn::State::ReadingHead) {
            stack_buf_guard.len = std::max(stack_buf_guard.len, rd.bytes);
            const size_t prev_len = conn.raw_head_buf.size();
            conn.raw_head_buf.append(reinterpret_cast<const char*>(data.data()), data.size());
            const std::string_view raw_sv(conn.raw_head_buf);

            const bool has_end_of_head =
                raw_sv.find("\r\n\r\n") != std::string_view::npos ||
                raw_sv.find("\n\n") != std::string_view::npos;

            bool has_bare_lf = false;
            for (size_t i = prev_len; i < raw_sv.size(); ++i) {
                if (raw_sv[i] == '\n' && (i == 0 || raw_sv[i - 1] != '\r')) {
                    has_bare_lf = true;
                    break;
                }
            }

            const size_t first_lf = raw_sv.find('\n');
            if (first_lf == std::string_view::npos &&
                raw_sv.size() > kAdminMaxRequestLineBytes + 1u) {
                send_response(conn, 414, "text/plain; charset=utf-8",
                              std::format("{}\n", admin_reason_phrase(414)));
                return;
            }
            const bool total_oversized = raw_sv.size() > kAdminMaxTotalHeadBytes;
            if (!has_end_of_head && !has_bare_lf && !total_oversized) {
                continue;
            }

            const auto head_span = std::as_bytes(
                std::span<const char>{conn.raw_head_buf.data(), conn.raw_head_buf.size()});
            const auto res = conn.parser.consume_head_zero_copy(head_span);
            switch (res.status) {
                case http::HttpParser::StepStatus::NeedMore:
                    continue;
                case http::HttpParser::StepStatus::Error: {
                    const uint16_t status = (res.error == http::ParseError::None)
                                                ? uint16_t{400}
                                                : static_cast<uint16_t>(res.error);
                    const std::string_view extra =
                        (status == 405) ? std::string_view{"Allow: GET, HEAD, POST\r\n"}
                                        : std::string_view{};
                    send_response(conn, status, "text/plain; charset=utf-8",
                                  std::format("{}\n", admin_reason_phrase(status)),
                                  /*head_only=*/false, extra);
                    return;
                }
                case http::HttpParser::StepStatus::HeadComplete:
                case http::HttpParser::StepStatus::BodyComplete:
                    data = head_span.subspan(res.consumed);
                    break;
            }

            const auto& head = conn.parser.head();
            const std::string_view head_base = conn.parser.head_buf();
            const std::string_view req_path =
                head.path.empty() ? std::string_view{"/"} : head.path.view(head_base);
            conn.buffer_body = (head.method == http::Method::Post && req_path == "/purge");
            if (head.framing == http::BodyFraming::ContentLength) {
                if (head.content_length > kMaxBodyBytes) {
                    send_response(conn, 413, "text/plain; charset=utf-8",
                                  "payload too large\n");
                    return;
                }
                if (head.content_length == 0) {
                    dispatch_request(conn);
                    return;
                }
                if (conn.buffer_body) {
                    conn.body_buf.reserve(static_cast<size_t>(head.content_length));
                }
                conn.state = AdminConn::State::ReadingBody;
            } else if (head.framing == http::BodyFraming::Chunked) {
                conn.state = AdminConn::State::ReadingBody;
            } else {
                dispatch_request(conn);
                return;
            }
        }

        if (conn.state == AdminConn::State::ReadingBody) {
            bool body_too_large = false;
            const auto res = conn.parser.consume_body(
                data, [&](std::span<const std::byte> chunk) -> bool {
                    if (chunk.size() > kMaxBodyBytes - conn.body_bytes_read) {
                        body_too_large = true;
                        return false;
                    }
                    conn.body_bytes_read += chunk.size();
                    if (conn.buffer_body && !chunk.empty()) {
                        conn.body_buf.append(reinterpret_cast<const char*>(chunk.data()),
                                             chunk.size());
                    }
                    return true;
                });

            if (body_too_large) {
                send_response(conn, 413, "text/plain; charset=utf-8", "payload too large\n");
                return;
            }

            switch (res.status) {
                case http::HttpParser::StepStatus::NeedMore:
                case http::HttpParser::StepStatus::HeadComplete:
                    if (conn.parser.head().expect_100_continue && !conn.sent_100_continue) {
                        // #61 LOW-03: Send interim 100 Continue so clients like curl (>1 KiB body)
                        // do not stall for 1s waiting before sending the request body.
                        conn.sent_100_continue = true;
                        conn.write_buf = "HTTP/1.1 100 Continue\r\n\r\n";
                        conn.write_offset = 0;
                        flush_interim_write(conn);
                        if (conn.closed || conn.write_wants_read) {
                            return;
                        }
                    }
                    continue;
                case http::HttpParser::StepStatus::BodyComplete:
                    dispatch_request(conn);
                    return;
                case http::HttpParser::StepStatus::Error: {
                    const uint16_t status = (res.error == http::ParseError::None)
                                                ? uint16_t{400}
                                                : static_cast<uint16_t>(res.error);
                    send_response(conn, status, "text/plain; charset=utf-8",
                                  std::format("{}\n", admin_reason_phrase(status)));
                    return;
                }
            }
        }
    }
}

void AdminServer::on_conn_write(AdminConn& conn) {
    while (!conn.closed && conn.write_offset < conn.write_buf.size()) {
        struct iovec iv{};
        iv.iov_base = conn.write_buf.data() + conn.write_offset;
        iv.iov_len = conn.write_buf.size() - conn.write_offset;

        const net::IoResult wr = conn.transport->writev(std::span<const struct iovec>{&iv, 1});
        switch (wr.status) {
            case net::IoStatus::Ok:
                conn.write_offset += wr.bytes;
                if (wr.bytes == 0) {
                    conn.write_wants_read = false;
                    reactor_->mod_fd(conn.fd_tok, EPOLLOUT);
                    return;
                }
                break;
            case net::IoStatus::WouldBlock:
            case net::IoStatus::WantWrite:
                conn.write_wants_read = false;
                reactor_->mod_fd(conn.fd_tok, EPOLLOUT);
                return;
            case net::IoStatus::WantRead:
                conn.write_wants_read = true;
                reactor_->mod_fd(conn.fd_tok, EPOLLIN);
                return;
            case net::IoStatus::Eof:
            case net::IoStatus::Error:
                close_conn(conn);
                return;
        }
    }

    if (!conn.closed && conn.write_offset >= conn.write_buf.size()) {
        conn.transport->shutdown_write();
        close_conn(conn);
    }
}

void AdminServer::flush_interim_write(AdminConn& conn) {
    while (!conn.closed && conn.write_offset < conn.write_buf.size()) {
        struct iovec iv{};
        iv.iov_base = conn.write_buf.data() + conn.write_offset;
        iv.iov_len = conn.write_buf.size() - conn.write_offset;

        const net::IoResult wr = conn.transport->writev(std::span<const struct iovec>{&iv, 1});
        switch (wr.status) {
            case net::IoStatus::Ok:
                conn.write_offset += wr.bytes;
                if (wr.bytes == 0) {
                    conn.write_wants_read = false;
                    reactor_->mod_fd(conn.fd_tok, EPOLLIN | EPOLLOUT);
                    return;
                }
                break;
            case net::IoStatus::WouldBlock:
            case net::IoStatus::WantWrite:
                conn.write_wants_read = false;
                reactor_->mod_fd(conn.fd_tok, EPOLLIN | EPOLLOUT);
                return;
            case net::IoStatus::WantRead:
                conn.write_wants_read = true;
                reactor_->mod_fd(conn.fd_tok, EPOLLIN);
                return;
            case net::IoStatus::Eof:
            case net::IoStatus::Error:
                close_conn(conn);
                return;
        }
    }

    if (!conn.closed) {
        conn.write_wants_read = false;
        conn.write_buf.clear();
        conn.write_offset = 0;
        reactor_->mod_fd(conn.fd_tok, conn.read_wants_write ? EPOLLOUT : EPOLLIN);
    }
}

void AdminServer::send_response(AdminConn& conn,
                                uint16_t status,
                                std::string_view content_type,
                                std::string_view body,
                                bool head_only,
                                std::string_view extra_headers) {
    conn.state = AdminConn::State::Writing;
    // Preserve any partially-flushed interim 100 Continue prefix to keep the HTTP/1.1 stream valid.
    if (conn.write_offset == 0 || conn.write_offset >= conn.write_buf.size()) {
        conn.write_offset = 0;
        conn.write_buf.clear();
    }
    conn.write_buf.reserve(conn.write_buf.size() + 256 + extra_headers.size() +
                           (head_only ? 0u : body.size()));

    std::format_to(std::back_inserter(conn.write_buf),
                   "HTTP/1.1 {} {}\r\n"
                   "Content-Type: {}\r\n"
                   "Content-Length: {}\r\n",
                   status, admin_reason_phrase(status), content_type, body.size());
    if (!extra_headers.empty()) {
        conn.write_buf.append(extra_headers);
    }
    conn.write_buf.append("Connection: close\r\n\r\n");
    if (!head_only) {
        conn.write_buf.append(body);
    }

    on_conn_write(conn);
}

void AdminServer::dispatch_request(AdminConn& conn) {
    const auto& head = conn.parser.head();
    const std::string_view base = conn.parser.head_buf();
    const std::string_view path = head.path.empty() ? std::string_view{"/"} : head.path.view(base);
    const http::Method method = head.method;
    const bool is_head = (method == http::Method::Head);
    const bool is_get_or_head = (method == http::Method::Get || is_head);

    if (path == "/healthz") {
        if (!is_get_or_head) {
            send_response(conn, 405, "text/plain; charset=utf-8", "method not allowed\n",
                          false, "Allow: GET, HEAD\r\n");
            return;
        }
        handle_healthz(conn, is_head);
        return;
    }

    if (path == "/readyz") {
        if (!is_get_or_head) {
            send_response(conn, 405, "text/plain; charset=utf-8", "method not allowed\n",
                          false, "Allow: GET, HEAD\r\n");
            return;
        }
        handle_readyz(conn, is_head);
        return;
    }

    if (path == "/metrics") {
        if (!is_get_or_head) {
            send_response(conn, 405, "text/plain; charset=utf-8", "method not allowed\n",
                          false, "Allow: GET, HEAD\r\n");
            return;
        }
        handle_metrics(conn, is_head);
        return;
    }

    if (path == "/purge") {
        if (method != http::Method::Post) {
            send_response(conn, 405, "text/plain; charset=utf-8", "method not allowed\n",
                          is_head, "Allow: POST\r\n");
            return;
        }
        handle_purge(conn);
        return;
    }

    send_response(conn, 404, "text/plain; charset=utf-8", "not found\n", is_head);
}

bool AdminServer::try_consume_rate_limit(std::string_view peer_ip) noexcept {
    try {
        return purge_rate_limiter_.try_consume(peer_ip, cfg_.purge_rate_limit_per_sec);
    } catch (...) {
        return false;
    }
}

bool AdminServer::try_consume_auth_fail_rate_limit(std::string_view peer_ip) noexcept {
    try {
        return auth_fail_rate_limiter_.try_consume(peer_ip, cfg_.purge_rate_limit_per_sec);
    } catch (...) {
        return false;
    }
}

AdminServer::AuthStatus AdminServer::verify_bearer_auth(const AdminConn& conn) const {
    std::string expected_token = copy_auth_token();
    util::SecureZeroStringGuard expected_guard{expected_token};
    if (expected_token.empty()) {
        return AuthStatus::Disabled;
    }

    const auto& head = conn.parser.head();
    const std::string_view base = conn.parser.head_buf();

    const auto auth_headers = head.all_headers(base, "Authorization");
    if (!verify_bearer_auth_headers(auth_headers, expected_token)) {
        return AuthStatus::Unauthorized;
    }
    return AuthStatus::Ok;
}

void AdminServer::handle_healthz(AdminConn& conn, bool head_only) {
    if (hooks_.workers_healthy && !hooks_.workers_healthy()) {
        send_response(conn, 503, "text/plain; charset=utf-8", "unhealthy workers\n", head_only);
        return;
    }
    send_response(conn, 200, "text/plain; charset=utf-8", "ok\n", head_only);
}

void AdminServer::handle_readyz(AdminConn& conn, bool head_only) {
    const bool draining = hooks_.is_draining ? hooks_.is_draining() : false;
    if (draining) {
        send_response(conn, 503, "text/plain; charset=utf-8", "draining\n", head_only);
        return;
    }

    if (hooks_.workers_healthy && !hooks_.workers_healthy()) {
        send_response(conn, 503, "text/plain; charset=utf-8", "unhealthy workers\n", head_only);
        return;
    }

    if (hooks_.readiness_ok) {
        if (!hooks_.readiness_ok()) {
            send_response(conn, 503, "text/plain; charset=utf-8", "not ready\n", head_only);
            return;
        }
        send_response(conn, 200, "text/plain; charset=utf-8", "ready\n", head_only);
        return;
    }

    const config::ReadinessPolicy policy = readiness_policy_.load(std::memory_order_acquire);
    if (policy == config::ReadinessPolicy::DrainOnly) {
        send_response(conn, 200, "text/plain; charset=utf-8", "ready\n", head_only);
        return;
    }

    if (policy == config::ReadinessPolicy::AnyCluster) {
        if (hooks_.has_healthy_backend) {
            if (!hooks_.has_healthy_backend()) {
                send_response(conn, 503, "text/plain; charset=utf-8", "no healthy backends\n",
                              head_only);
                return;
            }
        } else if (hooks_.backend_health) {
            const std::vector<proxy::BackendHealthMetric> backends = hooks_.backend_health();
            if (!backends.empty()) {
                bool any_up = false;
                for (const auto& b : backends) {
                    if (b.up) {
                        any_up = true;
                        break;
                    }
                }
                if (!any_up) {
                    send_response(conn, 503, "text/plain; charset=utf-8", "no healthy backends\n",
                                  head_only);
                    return;
                }
            }
        }
        send_response(conn, 200, "text/plain; charset=utf-8", "ready\n", head_only);
        return;
    }

    if (policy == config::ReadinessPolicy::AllClusters && hooks_.all_clusters_healthy) {
        if (!hooks_.all_clusters_healthy()) {
            send_response(conn, 503, "text/plain; charset=utf-8", "unhealthy upstream cluster\n",
                          head_only);
            return;
        }
    } else if (hooks_.backend_health) {
        const std::vector<proxy::BackendHealthMetric> backends = hooks_.backend_health();
        if (!backends.empty()) {
            const bool only_required = (policy == config::ReadinessPolicy::RequiredClusters);
            std::unordered_map<std::string_view, bool> cluster_up;
            cluster_up.reserve(backends.size());
            for (const auto& b : backends) {
                if (only_required && !b.required) {
                    continue;
                }
                auto& up = cluster_up[b.cluster];
                if (b.up) {
                    up = true;
                }
            }
            for (const auto& [cluster, up] : cluster_up) {
                (void)cluster;
                if (!up) {
                    send_response(conn, 503, "text/plain; charset=utf-8", "no healthy backends\n",
                                  head_only);
                    return;
                }
            }
        }
    } else if (hooks_.has_healthy_backend) {
        if (!hooks_.has_healthy_backend()) {
            send_response(conn, 503, "text/plain; charset=utf-8", "no healthy backends\n",
                          head_only);
            return;
        }
    }

    send_response(conn, 200, "text/plain; charset=utf-8", "ready\n", head_only);
}

void AdminServer::handle_metrics(AdminConn& conn, bool head_only) {
    if (cfg_.require_metrics_auth) {
        const std::string_view peer =
            conn.peer_ip.empty() ? std::string_view{"-"} : std::string_view{conn.peer_ip};
        const AuthStatus auth = verify_bearer_auth(conn);
        if (auth != AuthStatus::Ok) {
            if (!try_consume_auth_fail_rate_limit(peer)) {
                log_warn("admin_audit", "action=metrics result=rate_limited peer={}", peer);
                send_response(conn, 429, "text/plain; charset=utf-8", "too many requests\n",
                              head_only, "Retry-After: 1\r\n");
                return;
            }
            if (auth == AuthStatus::Disabled) {
                log_warn("admin_audit", "action=metrics result=auth_disabled peer={}", peer);
                send_response(conn, 403, "text/plain; charset=utf-8",
                              "metrics auth required: auth_token not configured\n", head_only);
                return;
            }
            log_warn("admin_audit", "action=metrics result=auth_failed peer={}", peer);
            send_response(conn, 401, "text/plain; charset=utf-8", "unauthorized\n", head_only,
                          "WWW-Authenticate: Bearer realm=\"httpccache-admin\"\r\n");
            return;
        }
    }

    const std::string body = format_prometheus_metrics();
    send_response(conn, 200, "text/plain; version=0.0.4; charset=utf-8", body, head_only);
}

std::string AdminServer::format_prometheus_metrics() const {
    const StatsSnapshot stats =
        hooks_.aggregate_stats ? hooks_.aggregate_stats() : StatsSnapshot{};
    const proxy::CacheMetrics cache =
        hooks_.cache_metrics ? hooks_.cache_metrics() : proxy::CacheMetrics{};
    const std::vector<proxy::BackendHealthMetric> backends =
        hooks_.backend_health ? hooks_.backend_health()
                              : std::vector<proxy::BackendHealthMetric>{};

    std::string out;
    out.reserve(4096 + backends.size() * 96);

    auto emit = [&](std::string_view text) { out.append(text); };

    emit("# HELP httpccache_requests_total Total HTTP requests handled.\n"
         "# TYPE httpccache_requests_total counter\n");
    std::format_to(std::back_inserter(out), "httpccache_requests_total {}\n",
                   stats.requests_total);

    emit("# HELP httpccache_cache_hits_total Total cache hits by tier.\n"
         "# TYPE httpccache_cache_hits_total counter\n");
    std::format_to(std::back_inserter(out),
                   "httpccache_cache_hits_total{{tier=\"l0\"}} {}\n"
                   "httpccache_cache_hits_total{{tier=\"l1\"}} {}\n"
                   "httpccache_cache_hits_total{{tier=\"l2\"}} {}\n",
                   stats.l0_hits, stats.l1_hits, stats.l2_hits);

    emit("# HELP httpccache_cache_misses_total Total cache misses.\n"
         "# TYPE httpccache_cache_misses_total counter\n");
    std::format_to(std::back_inserter(out), "httpccache_cache_misses_total {}\n", stats.misses);

    emit("# HELP httpccache_revalidations_304_total Total 304 Not Modified revalidations.\n"
         "# TYPE httpccache_revalidations_304_total counter\n");
    std::format_to(std::back_inserter(out), "httpccache_revalidations_304_total {}\n",
                   stats.revalidations_304);

    emit("# HELP httpccache_coalesced_total Total requests coalesced via singleflight.\n"
         "# TYPE httpccache_coalesced_total counter\n");
    std::format_to(std::back_inserter(out), "httpccache_coalesced_total {}\n",
                   stats.coalesced_waiters);

    emit("# HELP httpccache_bypasses_total Total cache bypasses.\n"
         "# TYPE httpccache_bypasses_total counter\n");
    std::format_to(std::back_inserter(out), "httpccache_bypasses_total {}\n", stats.bypasses);

    emit("# HELP httpccache_invalidations_total Total unsafe-method cache invalidations.\n"
         "# TYPE httpccache_invalidations_total counter\n");
    std::format_to(std::back_inserter(out), "httpccache_invalidations_total {}\n",
                   stats.invalidations);

    emit("# HELP httpccache_stale_while_revalidate_hits_total Total stale-while-revalidate hits.\n"
         "# TYPE httpccache_stale_while_revalidate_hits_total counter\n");
    std::format_to(std::back_inserter(out), "httpccache_stale_while_revalidate_hits_total {}\n",
                   stats.stale_while_revalidate_hits);

    emit("# HELP httpccache_stale_if_error_hits_total Total stale-if-error hits.\n"
         "# TYPE httpccache_stale_if_error_hits_total counter\n");
    std::format_to(std::back_inserter(out), "httpccache_stale_if_error_hits_total {}\n",
                   stats.stale_if_error_hits);

    emit("# HELP httpccache_upstream_errors_total Total upstream errors.\n"
         "# TYPE httpccache_upstream_errors_total counter\n");
    std::format_to(std::back_inserter(out), "httpccache_upstream_errors_total {}\n",
                   stats.upstream_errors);

    emit("# HELP httpccache_upstream_timeouts_total Total upstream timeouts.\n"
         "# TYPE httpccache_upstream_timeouts_total counter\n");
    std::format_to(std::back_inserter(out), "httpccache_upstream_timeouts_total {}\n",
                   stats.upstream_timeouts);

    emit("# HELP httpccache_client_errors_total Total client errors.\n"
         "# TYPE httpccache_client_errors_total counter\n");
    std::format_to(std::back_inserter(out), "httpccache_client_errors_total {}\n",
                   stats.client_errors);

    emit("# HELP httpccache_evictions_total Total L1 S3-FIFO evictions by queue.\n"
         "# TYPE httpccache_evictions_total counter\n");
    std::format_to(std::back_inserter(out),
                   "httpccache_evictions_total{{queue=\"small\"}} {}\n"
                   "httpccache_evictions_total{{queue=\"main\"}} {}\n",
                   stats.l1_evictions_small, stats.l1_evictions_main);

    emit("# HELP httpccache_purge_requests_total Total admin purge requests processed.\n"
         "# TYPE httpccache_purge_requests_total counter\n");
    std::format_to(std::back_inserter(out), "httpccache_purge_requests_total {}\n",
                   stats.purge_requests);

    emit("# HELP httpccache_purge_evictions_total Total cache entries evicted by purge.\n"
         "# TYPE httpccache_purge_evictions_total counter\n");
    std::format_to(std::back_inserter(out), "httpccache_purge_evictions_total {}\n",
                   stats.purge_evictions);

    // Request duration histogram (running cumulative sums guarantee monotonicity under relaxed reads).
    emit("# HELP httpccache_request_duration_seconds Request handling latency in seconds.\n"
         "# TYPE httpccache_request_duration_seconds histogram\n");
    uint64_t cumulative = 0;
    for (size_t i = 0; i < stats::kLatencyBucketLabels.size(); ++i) {
        cumulative += stats.latency_buckets[i];
        std::format_to(std::back_inserter(out),
                       "httpccache_request_duration_seconds_bucket{{le=\"{}\"}} {}\n",
                       stats::kLatencyBucketLabels[i], cumulative);
    }
    const uint64_t sum_secs = stats.latency_sum_us / 1'000'000ULL;
    const uint64_t sum_rem_us = stats.latency_sum_us % 1'000'000ULL;
    std::format_to(std::back_inserter(out),
                   "httpccache_request_duration_seconds_sum {}.{:06d}\n"
                   "httpccache_request_duration_seconds_count {}\n",
                   sum_secs, sum_rem_us, cumulative);

    // Live gauges & L2 metrics.
    emit("# HELP httpccache_active_connections Current active client connections.\n"
         "# TYPE httpccache_active_connections gauge\n");
    std::format_to(std::back_inserter(out), "httpccache_active_connections {}\n",
                   stats.active_connections);

    emit("# HELP httpccache_idle_pool_connections Current idle upstream keep-alive connections.\n"
         "# TYPE httpccache_idle_pool_connections gauge\n");
    std::format_to(std::back_inserter(out), "httpccache_idle_pool_connections {}\n",
                   stats.idle_pool_connections);

    emit("# HELP httpccache_l1_bytes_used Current L1 in-memory cache bytes used.\n"
         "# TYPE httpccache_l1_bytes_used gauge\n");
    std::format_to(std::back_inserter(out), "httpccache_l1_bytes_used {}\n", cache.l1_bytes_used);

    emit("# HELP httpccache_l1_entries Current number of entries stored in L1 cache.\n"
         "# TYPE httpccache_l1_entries gauge\n");
    std::format_to(std::back_inserter(out), "httpccache_l1_entries {}\n", cache.l1_entries);

    emit("# HELP httpccache_inflight_fetch_bytes Current bytes buffered in inflight singleflight fetches.\n"
         "# TYPE httpccache_inflight_fetch_bytes gauge\n");
    std::format_to(std::back_inserter(out), "httpccache_inflight_fetch_bytes {}\n",
                   cache.inflight_fetch_bytes);

    emit("# HELP httpccache_l2_index_entries Current number of entries indexed in L2 disk cache.\n"
         "# TYPE httpccache_l2_index_entries gauge\n");
    std::format_to(std::back_inserter(out), "httpccache_l2_index_entries {}\n",
                   cache.l2_index_entries);

    emit("# HELP httpccache_l2_writes_completed_total Total completed L2 disk cache writes.\n"
         "# TYPE httpccache_l2_writes_completed_total counter\n");
    std::format_to(std::back_inserter(out), "httpccache_l2_writes_completed_total {}\n",
                   cache.l2_writes_completed);

    emit("# HELP httpccache_l2_write_drops_total Total dropped L2 disk cache writes.\n"
         "# TYPE httpccache_l2_write_drops_total counter\n");
    std::format_to(std::back_inserter(out), "httpccache_l2_write_drops_total {}\n",
                   cache.l2_write_drops);

    emit("# HELP httpccache_l2_read_sheds_total Total shed L2 disk cache reads.\n"
         "# TYPE httpccache_l2_read_sheds_total counter\n");
    std::format_to(std::back_inserter(out), "httpccache_l2_read_sheds_total {}\n",
                   cache.l2_read_sheds);

    emit("# HELP httpccache_upstream_backend_up Upstream backend health status (1=up, 0=down).\n"
         "# TYPE httpccache_upstream_backend_up gauge\n");
    // #61 MED-01: Deduplicate (cluster, backend) pairs so duplicate servers in config never break
    // Prometheus scrapes with "duplicate sample for timestamp".
    std::unordered_set<std::pair<std::string_view, std::string_view>, PairViewHash> seen_backends;
    seen_backends.reserve(backends.size());
    for (const auto& b : backends) {
        if (!seen_backends.emplace(b.cluster, b.backend).second) {
            continue;
        }
        out.append("httpccache_upstream_backend_up{cluster=\"");
        append_escaped_prom_label(out, b.cluster);
        out.append("\",backend=\"");
        append_escaped_prom_label(out, b.backend);
        out.append("\"} ");
        out.push_back(b.up ? '1' : '0');
        out.push_back('\n');
    }

    // v2.1.0 response status-class counters & specific error codes.
    emit("# HELP httpccache_responses_total Total HTTP responses sent by status class.\n"
         "# TYPE httpccache_responses_total counter\n");
    std::format_to(std::back_inserter(out),
                   "httpccache_responses_total{{status_class=\"2xx\"}} {}\n"
                   "httpccache_responses_total{{status_class=\"3xx\"}} {}\n"
                   "httpccache_responses_total{{status_class=\"4xx\"}} {}\n"
                   "httpccache_responses_total{{status_class=\"5xx\"}} {}\n",
                   stats.status_2xx, stats.status_3xx, stats.status_4xx, stats.status_5xx);

    emit("# HELP httpccache_responses_502_total Total 502 Bad Gateway responses sent.\n"
         "# TYPE httpccache_responses_502_total counter\n");
    std::format_to(std::back_inserter(out), "httpccache_responses_502_total {}\n",
                   stats.status_502);

    emit("# HELP httpccache_responses_504_total Total 504 Gateway Timeout responses sent.\n"
         "# TYPE httpccache_responses_504_total counter\n");
    std::format_to(std::back_inserter(out), "httpccache_responses_504_total {}\n",
                   stats.status_504);

    emit("# HELP httpccache_responses_429_total Total 429 Too Many Requests responses sent.\n"
         "# TYPE httpccache_responses_429_total counter\n");
    std::format_to(std::back_inserter(out), "httpccache_responses_429_total {}\n",
                   stats.status_429);

    // v2.1.0 split hit vs miss request latency histograms.
    emit("# HELP httpccache_request_duration_by_outcome_seconds "
         "Request handling latency in seconds split by cache outcome.\n"
         "# TYPE httpccache_request_duration_by_outcome_seconds histogram\n");
    auto emit_outcome_histogram = [&](std::string_view outcome,
                                      const std::array<uint64_t, kLatencyBucketCount>& buckets,
                                      uint64_t sum_us) {
        uint64_t cum = 0;
        for (size_t i = 0; i < stats::kLatencyBucketLabels.size(); ++i) {
            cum += buckets[i];
            std::format_to(
                std::back_inserter(out),
                "httpccache_request_duration_by_outcome_seconds_bucket{{outcome=\"{}\",le=\"{}\"}} {}\n",
                outcome, stats::kLatencyBucketLabels[i], cum);
        }
        const uint64_t secs = sum_us / 1'000'000ULL;
        const uint64_t rem_us = sum_us % 1'000'000ULL;
        std::format_to(
            std::back_inserter(out),
            "httpccache_request_duration_by_outcome_seconds_sum{{outcome=\"{}\"}} {}.{:06d}\n"
            "httpccache_request_duration_by_outcome_seconds_count{{outcome=\"{}\"}} {}\n",
            outcome, secs, rem_us, outcome, cum);
    };
    emit_outcome_histogram("hit", stats.hit_latency_buckets, stats.hit_latency_sum_us);
    emit_outcome_histogram("miss", stats.miss_latency_buckets, stats.miss_latency_sum_us);

    // v2.1.0 per-route & per-upstream counters (deduplicated & label-escaped).
    if (hooks_.route_names) {
        const std::vector<std::string> route_names = hooks_.route_names();
        const size_t route_count = std::min(route_names.size(), kMaxMetricRoutes);
        if (route_count > 0) {
            struct RouteAgg {
                std::string_view name;
                EntityStatsSnapshot agg;
            };
            std::vector<RouteAgg> routes;
            routes.reserve(route_count);
            std::unordered_map<std::string_view, size_t> route_idx_map;
            route_idx_map.reserve(route_count);
            for (size_t i = 0; i < route_count; ++i) {
                const std::string_view name = route_names[i];
                auto [it, inserted] = route_idx_map.emplace(name, routes.size());
                if (inserted) {
                    routes.push_back(RouteAgg{.name = name, .agg = stats.route_stats[i]});
                } else {
                    auto& dst = routes[it->second].agg;
                    dst.requests += stats.route_stats[i].requests;
                    dst.hits += stats.route_stats[i].hits;
                    dst.errors_5xx += stats.route_stats[i].errors_5xx;
                }
            }

            emit("# HELP httpccache_route_requests_total Total HTTP requests handled per route.\n"
                 "# TYPE httpccache_route_requests_total counter\n");
            for (const auto& r : routes) {
                out.append("httpccache_route_requests_total{route=\"");
                append_escaped_prom_label(out, r.name);
                std::format_to(std::back_inserter(out), "\"}} {}\n", r.agg.requests);
            }

            emit("# HELP httpccache_route_hits_total Total cache hits per route.\n"
                 "# TYPE httpccache_route_hits_total counter\n");
            for (const auto& r : routes) {
                out.append("httpccache_route_hits_total{route=\"");
                append_escaped_prom_label(out, r.name);
                std::format_to(std::back_inserter(out), "\"}} {}\n", r.agg.hits);
            }

            emit("# HELP httpccache_route_errors_5xx_total Total 5xx responses per route.\n"
                 "# TYPE httpccache_route_errors_5xx_total counter\n");
            for (const auto& r : routes) {
                out.append("httpccache_route_errors_5xx_total{route=\"");
                append_escaped_prom_label(out, r.name);
                std::format_to(std::back_inserter(out), "\"}} {}\n", r.agg.errors_5xx);
            }
        }
    }

    if (hooks_.upstream_names) {
        const std::vector<std::string> upstream_names = hooks_.upstream_names();
        const size_t upstream_count = std::min(upstream_names.size(), kMaxMetricUpstreams);
        if (upstream_count > 0) {
            struct UpstreamAgg {
                std::string_view name;
                EntityStatsSnapshot agg;
            };
            std::vector<UpstreamAgg> upstreams;
            upstreams.reserve(upstream_count);
            std::unordered_map<std::string_view, size_t> upstream_idx_map;
            upstream_idx_map.reserve(upstream_count);
            for (size_t i = 0; i < upstream_count; ++i) {
                const std::string_view name = upstream_names[i];
                auto [it, inserted] = upstream_idx_map.emplace(name, upstreams.size());
                if (inserted) {
                    upstreams.push_back(UpstreamAgg{.name = name, .agg = stats.upstream_stats[i]});
                } else {
                    auto& dst = upstreams[it->second].agg;
                    dst.requests += stats.upstream_stats[i].requests;
                    dst.hits += stats.upstream_stats[i].hits;
                    dst.errors_5xx += stats.upstream_stats[i].errors_5xx;
                }
            }

            emit("# HELP httpccache_upstream_requests_total Total requests dispatched per upstream.\n"
                 "# TYPE httpccache_upstream_requests_total counter\n");
            for (const auto& u : upstreams) {
                out.append("httpccache_upstream_requests_total{upstream=\"");
                append_escaped_prom_label(out, u.name);
                std::format_to(std::back_inserter(out), "\"}} {}\n", u.agg.requests);
            }

            emit("# HELP httpccache_upstream_errors_5xx_total Total 5xx responses per upstream.\n"
                 "# TYPE httpccache_upstream_errors_5xx_total counter\n");
            for (const auto& u : upstreams) {
                out.append("httpccache_upstream_errors_5xx_total{upstream=\"");
                append_escaped_prom_label(out, u.name);
                std::format_to(std::back_inserter(out), "\"}} {}\n", u.agg.errors_5xx);
            }
        }
    }

    // v2.1.0 H2 / TLS / abuse counters & gauges.
    emit("# HELP httpccache_active_h2_streams Current active HTTP/2 streams.\n"
         "# TYPE httpccache_active_h2_streams gauge\n");
    std::format_to(std::back_inserter(out), "httpccache_active_h2_streams {}\n",
                   stats.active_h2_streams);

    emit("# HELP httpccache_h2_stream_cap_rejects_total Total HTTP/2 streams rejected at worker cap.\n"
         "# TYPE httpccache_h2_stream_cap_rejects_total counter\n");
    std::format_to(std::back_inserter(out), "httpccache_h2_stream_cap_rejects_total {}\n",
                   stats.h2_stream_cap_rejects);

    emit("# HELP httpccache_per_ip_conn_rejects_total Total connections rejected by per-IP cap.\n"
         "# TYPE httpccache_per_ip_conn_rejects_total counter\n");
    std::format_to(std::back_inserter(out), "httpccache_per_ip_conn_rejects_total {}\n",
                   stats.per_ip_conn_rejects);

    emit("# HELP httpccache_h2_goaway_sent_total Total HTTP/2 GOAWAY frames sent.\n"
         "# TYPE httpccache_h2_goaway_sent_total counter\n");
    std::format_to(std::back_inserter(out), "httpccache_h2_goaway_sent_total {}\n",
                   stats.h2_goaway_sent);

    emit("# HELP httpccache_h2_rst_streams_total Total HTTP/2 abnormal RST_STREAM events.\n"
         "# TYPE httpccache_h2_rst_streams_total counter\n");
    std::format_to(std::back_inserter(out), "httpccache_h2_rst_streams_total {}\n",
                   stats.h2_rst_streams);

    emit("# HELP httpccache_tls_handshake_errors_total Total TLS handshake errors.\n"
         "# TYPE httpccache_tls_handshake_errors_total counter\n");
    std::format_to(std::back_inserter(out), "httpccache_tls_handshake_errors_total {}\n",
                   stats.tls_handshake_errors);

    // v2.4.0 native L7 shield counters.
    emit("# HELP httpccache_shield_ip_denied_total Total connections denied by shield IP denylist.\n"
         "# TYPE httpccache_shield_ip_denied_total counter\n");
    std::format_to(std::back_inserter(out), "httpccache_shield_ip_denied_total {}\n",
                   stats.shield_ip_denied);

    emit("# HELP httpccache_shield_rate_limited_total Total requests rate-limited by shield.\n"
         "# TYPE httpccache_shield_rate_limited_total counter\n");
    std::format_to(std::back_inserter(out), "httpccache_shield_rate_limited_total {}\n",
                   stats.shield_rate_limited);

    emit("# HELP httpccache_shield_tls_rate_limited_total Total TLS handshakes rate-limited by shield.\n"
         "# TYPE httpccache_shield_tls_rate_limited_total counter\n");
    std::format_to(std::back_inserter(out), "httpccache_shield_tls_rate_limited_total {}\n",
                   stats.shield_tls_rate_limited);

    emit("# HELP httpccache_shield_rule_blocked_total Total requests blocked by declarative shield rules.\n"
         "# TYPE httpccache_shield_rule_blocked_total counter\n");
    std::format_to(std::back_inserter(out), "httpccache_shield_rule_blocked_total {}\n",
                   stats.shield_rule_blocked);

    emit("# HELP httpccache_shield_shadow_matches_total Total shield matches in detect_only shadow mode.\n"
         "# TYPE httpccache_shield_shadow_matches_total counter\n");
    std::format_to(std::back_inserter(out), "httpccache_shield_shadow_matches_total {}\n",
                   stats.shield_shadow_matches);

    // v2.1.0 L2 observability (when l2_stats hook is installed).
    if (hooks_.l2_stats) {
        const proxy::AdminL2Stats l2 = hooks_.l2_stats();
        emit("# HELP httpccache_l2_io_errors_total Total L2 disk I/O errors.\n"
             "# TYPE httpccache_l2_io_errors_total counter\n");
        std::format_to(std::back_inserter(out), "httpccache_l2_io_errors_total {}\n",
                       l2.io_errors);

        emit("# HELP httpccache_l2_crc_errors_total Total L2 disk CRC32C/integrity errors.\n"
             "# TYPE httpccache_l2_crc_errors_total counter\n");
        std::format_to(std::back_inserter(out), "httpccache_l2_crc_errors_total {}\n",
                       l2.crc_errors);

        emit("# HELP httpccache_l2_tombstone_drops_total Total dropped L2 purge tombstones.\n"
             "# TYPE httpccache_l2_tombstone_drops_total counter\n");
        std::format_to(std::back_inserter(out), "httpccache_l2_tombstone_drops_total {}\n",
                       l2.tombstone_drops);

        emit("# HELP httpccache_l2_tag_index_bytes Current L2 surrogate-key tag index bytes.\n"
             "# TYPE httpccache_l2_tag_index_bytes gauge\n");
        std::format_to(std::back_inserter(out), "httpccache_l2_tag_index_bytes {}\n",
                       l2.tag_index_bytes);

        emit("# HELP httpccache_l2_tag_index_sheds_total Total L2 tag-index insertions shed at cap.\n"
             "# TYPE httpccache_l2_tag_index_sheds_total counter\n");
        std::format_to(std::back_inserter(out), "httpccache_l2_tag_index_sheds_total {}\n",
                       l2.tag_index_sheds);
    }

    // v2.1.0 logger drops, TLS cert expiry, and SIGHUP config reload status.
    const auto& logger = Logger::instance();
    emit("# HELP httpccache_logger_dropped_total Total log lines dropped by async logger queue.\n"
         "# TYPE httpccache_logger_dropped_total counter\n");
    std::format_to(std::back_inserter(out),
                   "httpccache_logger_dropped_total{{priority=\"normal\"}} {}\n"
                   "httpccache_logger_dropped_total{{priority=\"priority\"}} {}\n",
                   logger.dropped_normal_total(), logger.dropped_priority_total());

    const int64_t ingress_exp = hooks_.ingress_tls_cert_not_after_epoch
                                    ? hooks_.ingress_tls_cert_not_after_epoch()
                                    : int64_t{0};
    int64_t admin_exp = 0;
    if (hooks_.admin_tls_cert_not_after_epoch) {
        admin_exp = hooks_.admin_tls_cert_not_after_epoch();
    } else {
#ifdef HTTPCCACHE_ENABLE_TLS
        admin_exp = tls_cert_not_after_epoch();
#endif
    }
    int64_t cert_not_after = 0;
    if (hooks_.tls_cert_not_after_epoch) {
        cert_not_after = hooks_.tls_cert_not_after_epoch();
    } else if (ingress_exp > 0 && admin_exp > 0) {
        cert_not_after = std::min(ingress_exp, admin_exp);
    } else {
        cert_not_after = (ingress_exp > 0) ? ingress_exp : admin_exp;
    }
    emit("# HELP httpccache_tls_cert_not_after_seconds Earliest leaf TLS certificate expiration Unix timestamp across all planes.\n"
         "# TYPE httpccache_tls_cert_not_after_seconds gauge\n");
    std::format_to(std::back_inserter(out),
                   "httpccache_tls_cert_not_after_seconds {}\n",
                   cert_not_after);

    emit("# HELP httpccache_tls_plane_cert_not_after_seconds Leaf TLS certificate expiration Unix timestamp per TLS plane.\n"
         "# TYPE httpccache_tls_plane_cert_not_after_seconds gauge\n");
    std::format_to(std::back_inserter(out),
                   "httpccache_tls_plane_cert_not_after_seconds{{plane=\"ingress\"}} {}\n"
                   "httpccache_tls_plane_cert_not_after_seconds{{plane=\"admin\"}} {}\n",
                   ingress_exp, admin_exp);

    const bool reload_ok =
        hooks_.config_reload_success ? hooks_.config_reload_success() : true;
    emit("# HELP httpccache_config_reload_success Whether the last config reload succeeded (1=ok, 0=failed).\n"
         "# TYPE httpccache_config_reload_success gauge\n");
    std::format_to(std::back_inserter(out), "httpccache_config_reload_success {}\n",
                   reload_ok ? 1 : 0);

    const uint64_t reload_total =
        hooks_.config_reload_total ? hooks_.config_reload_total() : uint64_t{0};
    emit("# HELP httpccache_config_reload_total Total config reload attempts.\n"
         "# TYPE httpccache_config_reload_total counter\n");
    std::format_to(std::back_inserter(out), "httpccache_config_reload_total {}\n",
                   reload_total);

    return out;
}

void AdminServer::handle_purge(AdminConn& conn) {
    const std::string_view peer =
        conn.peer_ip.empty() ? std::string_view{"-"} : std::string_view{conn.peer_ip};

    // 1. Fail-closed bearer token authentication (constant-time comparison; never logs token).
    const AuthStatus auth = verify_bearer_auth(conn);
    if (auth != AuthStatus::Ok) {
        // Consume from dedicated per-IP unauthenticated auth-failure bucket so unauth floods
        // cannot starve authenticated POST /purge operators.
        if (!try_consume_auth_fail_rate_limit(peer)) {
            log_warn("admin_audit", "action=purge result=rate_limited peer={}", peer);
            send_response(conn, 429, "text/plain; charset=utf-8", "too many requests\n",
                          false, "Retry-After: 1\r\n");
            return;
        }
        if (auth == AuthStatus::Disabled) {
            log_warn("admin_audit", "action=purge result=auth_disabled peer={}", peer);
            send_response(conn, 403, "text/plain; charset=utf-8",
                          "purge disabled: auth_token not configured\n");
            return;
        }
        log_warn("admin_audit", "action=purge result=auth_failed peer={}", peer);
        send_response(conn, 401, "text/plain; charset=utf-8", "unauthorized\n",
                      false, "WWW-Authenticate: Bearer realm=\"httpccache-admin\"\r\n");
        return;
    }

    // 2. Per-IP token-bucket rate limiter for authenticated POST /purge requests.
    if (!try_consume_rate_limit(peer)) {
        log_warn("admin_audit", "action=purge result=rate_limited peer={}", peer);
        send_response(conn, 429, "text/plain; charset=utf-8", "too many requests\n",
                      false, "Retry-After: 1\r\n");
        return;
    }

    const auto& head = conn.parser.head();
    const std::string_view base = conn.parser.head_buf();

    auto reject_bad_purge = [&](std::string_view reason, std::string_view body) {
        log_warn("admin_audit", "action=purge result=bad_request peer={} reason={}", peer, reason);
        send_response(conn, 400, "text/plain; charset=utf-8", body);
    };

    // 3. Extract purge parameters from headers (X-Purge-Host, X-Purge-URI/X-Purge-URL,
    //    X-Purge-Prefix, X-Purge-Scheme, X-Purge-Mode, Surrogate-Key/X-Purge-Tag),
    //    query params (?host=&uri=&url=&prefix=&scheme=&mode=&tag=), or JSON batch body.
    std::optional<std::string> host_param;
    std::optional<std::string> uri_param;
    std::optional<std::string> prefix_param;
    std::optional<std::string> scheme_param;
    std::optional<bool> mode_param;
    std::vector<std::string> tag_params;
    std::unordered_set<std::string, TransparentStringHash, TransparentStringEqual> seen_tags;

    const auto ct_headers = head.all_headers(base, "Content-Type");
    if (ct_headers.size() > 1) {
        reject_bad_purge("duplicate_content_type", "duplicate Content-Type header\n");
        return;
    }
    bool is_json_ct = false;
    if (ct_headers.size() == 1) {
        const auto ct_kind = classify_json_content_type(ct_headers[0]);
        if (ct_kind == JsonContentType::InvalidCharset) {
            reject_bad_purge("unsupported_charset", "JSON Content-Type requires UTF-8 charset\n");
            return;
        }
        is_json_ct = (ct_kind == JsonContentType::ValidJson);
    }

    const auto x_hosts = head.all_headers(base, "X-Purge-Host");
    const auto x_uris = head.all_headers(base, "X-Purge-URI");
    const auto x_urls = head.all_headers(base, "X-Purge-URL");
    const auto x_prefixes = head.all_headers(base, "X-Purge-Prefix");
    const auto x_schemes = head.all_headers(base, "X-Purge-Scheme");
    const auto x_modes = head.all_headers(base, "X-Purge-Mode");
    if (x_hosts.size() > 1 || (x_uris.size() + x_urls.size()) > 1 || x_prefixes.size() > 1 ||
        x_schemes.size() > 1 || x_modes.size() > 1) {
        reject_bad_purge("duplicate_headers", "duplicate purge headers\n");
        return;
    }
    if (x_hosts.size() == 1) {
        const std::string_view v = trim_ows(x_hosts[0]);
        if (v.empty() || contains_control_chars(v)) {
            reject_bad_purge("invalid_host_header", "invalid X-Purge-Host\n");
            return;
        }
        host_param = std::string(v);
    }
    if (x_uris.size() == 1 || x_urls.size() == 1) {
        const std::string_view raw = (x_uris.size() == 1) ? x_uris[0] : x_urls[0];
        const std::string_view v = trim_ows(raw);
        if (v.empty() || contains_control_chars(v)) {
            reject_bad_purge("invalid_uri_header", "invalid X-Purge-URI\n");
            return;
        }
        uri_param = std::string(v);
    }
    if (x_prefixes.size() == 1) {
        const std::string_view v = trim_ows(x_prefixes[0]);
        if (v.empty() || contains_control_chars(v)) {
            reject_bad_purge("invalid_prefix_header", "invalid X-Purge-Prefix\n");
            return;
        }
        prefix_param = std::string(v);
    }
    if (x_schemes.size() == 1) {
        const std::string_view v = trim_ows(x_schemes[0]);
        auto norm_scheme = normalize_purge_scheme(v);
        if (!norm_scheme) {
            reject_bad_purge("invalid_scheme_header",
                             "invalid X-Purge-Scheme: expected http or https\n");
            return;
        }
        scheme_param = std::move(*norm_scheme);
    }
    if (x_modes.size() == 1) {
        const std::string_view v = trim_ows(x_modes[0]);
        auto parsed_mode = parse_purge_mode(v);
        if (!parsed_mode) {
            reject_bad_purge("invalid_mode_header",
                             "invalid X-Purge-Mode: expected hard or soft\n");
            return;
        }
        mode_param = *parsed_mode;
    }

    const auto sk_headers = head.all_headers(base, "Surrogate-Key");
    const auto x_tag_headers = head.all_headers(base, "X-Purge-Tag");
    if (!sk_headers.empty() && !x_tag_headers.empty()) {
        reject_bad_purge("conflicting_tag_headers",
                         "conflicting Surrogate-Key and X-Purge-Tag headers\n");
        return;
    }
    const auto& active_tag_headers = !sk_headers.empty() ? sk_headers : x_tag_headers;
    for (std::string_view sk : active_tag_headers) {
        for (char c : sk) {
            const auto uc = static_cast<unsigned char>(c);
            if ((uc < 0x20u && c != '\t') || uc == 0x7Fu) {
                reject_bad_purge("invalid_surrogate_key", "invalid Surrogate-Key\n");
                return;
            }
        }
        if (!append_unique_whitespace_tokens(sk, tag_params, seen_tags)) {
            reject_bad_purge("too_many_tags", "too many purge tags (max 128)\n");
            return;
        }
    }
    const bool saw_header_tag = !active_tag_headers.empty();
    bool saw_query_tag = false;

    // RFC 3986 query decoding: query values are percent-decoded once (e.g., %2F -> /, %2520 -> %20)
    // and then strictly validated (spaces/CTLs in decoded URI/prefix are rejected below with 400).
    // Duplicate or header-conflicting parameters are rejected with 400.
    const std::string_view query = head.query.view(base);
    if (!query.empty()) {
        size_t pos = 0;
        while (pos <= query.size()) {
            const size_t amp = query.find('&', pos);
            const std::string_view pair = (amp == std::string_view::npos)
                                              ? query.substr(pos)
                                              : query.substr(pos, amp - pos);
            if (!pair.empty()) {
                const size_t eq = pair.find('=');
                if (eq != std::string_view::npos) {
                    const std::string_view key = pair.substr(0, eq);
                    const std::string_view raw_val = pair.substr(eq + 1);
                    if (key == "host") {
                        if (host_param.has_value()) {
                            reject_bad_purge("duplicate_host",
                                             "duplicate or conflicting host parameter\n");
                            return;
                        }
                        auto decoded = percent_decode_param(raw_val);
                        if (!decoded || decoded->empty()) {
                            reject_bad_purge("invalid_host_query",
                                             "invalid host query parameter\n");
                            return;
                        }
                        host_param = std::move(*decoded);
                    } else if (key == "uri" || key == "url") {
                        if (uri_param.has_value()) {
                            reject_bad_purge("duplicate_uri",
                                             "duplicate or conflicting uri parameter\n");
                            return;
                        }
                        auto decoded = percent_decode_param(raw_val);
                        if (!decoded || decoded->empty()) {
                            reject_bad_purge("invalid_uri_query", "invalid uri query parameter\n");
                            return;
                        }
                        uri_param = std::move(*decoded);
                    } else if (key == "prefix") {
                        if (prefix_param.has_value()) {
                            reject_bad_purge("duplicate_prefix",
                                             "duplicate or conflicting prefix parameter\n");
                            return;
                        }
                        auto decoded = percent_decode_param(raw_val);
                        if (!decoded || decoded->empty()) {
                            reject_bad_purge("invalid_prefix_query",
                                             "invalid prefix query parameter\n");
                            return;
                        }
                        prefix_param = std::move(*decoded);
                    } else if (key == "scheme") {
                        if (scheme_param.has_value()) {
                            reject_bad_purge("duplicate_scheme",
                                             "duplicate or conflicting scheme parameter\n");
                            return;
                        }
                        auto decoded = percent_decode_param(raw_val);
                        auto norm_scheme = decoded ? normalize_purge_scheme(*decoded) : std::nullopt;
                        if (!norm_scheme) {
                            reject_bad_purge("invalid_scheme_query",
                                             "invalid scheme query parameter: expected http or https\n");
                            return;
                        }
                        scheme_param = std::move(*norm_scheme);
                    } else if (key == "mode") {
                        if (mode_param.has_value()) {
                            reject_bad_purge("duplicate_mode",
                                             "duplicate or conflicting mode parameter\n");
                            return;
                        }
                        auto decoded = percent_decode_param(raw_val);
                        auto parsed_mode = decoded ? parse_purge_mode(*decoded) : std::nullopt;
                        if (!parsed_mode) {
                            reject_bad_purge("invalid_mode_query",
                                             "invalid mode query parameter: expected hard or soft\n");
                            return;
                        }
                        mode_param = *parsed_mode;
                    } else if (key == "tag") {
                        if (saw_header_tag) {
                            reject_bad_purge("conflicting_tag",
                                             "conflicting Surrogate-Key header and tag query parameter\n");
                            return;
                        }
                        auto decoded = percent_decode_param(raw_val);
                        if (!decoded || decoded->empty()) {
                            reject_bad_purge("invalid_tag_query", "invalid tag query parameter\n");
                            return;
                        }
                        saw_query_tag = true;
                        if (!append_unique_whitespace_tokens(*decoded, tag_params, seen_tags)) {
                            reject_bad_purge("too_many_tags", "too many purge tags (max 128)\n");
                            return;
                        }
                    }
                }
            }
            if (amp == std::string_view::npos) {
                break;
            }
            pos = amp + 1;
        }
    }

    auto exec_purge_uri = [&](std::string_view scheme,
                              std::string_view host,
                              std::string_view uri,
                              bool soft) -> uint64_t {
        if (hooks_.purge_uri_mode) {
            return hooks_.purge_uri_mode(scheme, host, uri, soft);
        }
        if (!soft && hooks_.purge_uri) {
            return hooks_.purge_uri(host, uri, scheme);
        }
        return 0;
    };
    auto exec_purge_tag = [&](std::string_view tag, bool soft) -> uint64_t {
        if (hooks_.purge_tag_mode) {
            return hooks_.purge_tag_mode(tag, soft);
        }
        if (!soft && hooks_.purge_tag) {
            return hooks_.purge_tag(tag);
        }
        return 0;
    };
    auto exec_purge_prefix = [&](std::string_view scheme,
                                 std::string_view host,
                                 std::string_view prefix,
                                 bool soft) -> uint64_t {
        if (hooks_.purge_prefix_mode) {
            return hooks_.purge_prefix_mode(scheme, host, prefix, soft);
        }
        return 0;
    };

    const bool has_host = host_param.has_value();
    const bool has_uri = uri_param.has_value();
    const bool has_prefix = prefix_param.has_value();
    const bool has_scheme = scheme_param.has_value();
    const bool has_tags = !tag_params.empty();
    const bool has_any_single_target =
        has_host || has_uri || has_prefix || has_scheme || saw_header_tag || saw_query_tag;
    const bool has_body = !conn.body_buf.empty();

    // 4. JSON Batch POST /purge (Content-Type: application/json)
    if (is_json_ct) {
        if (has_any_single_target) {
            reject_bad_purge("mixed_batch_and_single",
                             "cannot mix JSON batch body with single-item purge parameters\n");
            return;
        }
        if (!has_body) {
            reject_bad_purge("empty_json_body", "empty JSON purge batch body\n");
            return;
        }

        BatchPurgeRequest batch;
        BatchPurgeJsonParser json_parser(conn.body_buf);
        if (!json_parser.parse(batch)) {
            reject_bad_purge(json_parser.error_reason(), json_parser.error_message());
            return;
        }

        if (batch.soft.has_value() && mode_param.has_value()) {
            reject_bad_purge("conflicting_mode",
                             "conflicting purge mode in JSON body and header/query\n");
            return;
        }
        const bool soft_mode = batch.soft.value_or(mode_param.value_or(false));
        const size_t total_ops = batch.urls.size() + batch.prefixes.size() + batch.tags.size();
        if (total_ops == 0) {
            reject_bad_purge("empty_batch",
                             "JSON purge batch must contain at least one url, prefix, or tag\n");
            return;
        }

        const bool needs_host = !batch.urls.empty() || !batch.prefixes.empty();
        if (needs_host && !batch.host.has_value()) {
            reject_bad_purge("missing_host",
                             "host is required when urls or prefixes are specified\n");
            return;
        }
        if (batch.scheme.has_value() && !batch.host.has_value()) {
            reject_bad_purge("scheme_without_host", "scheme parameter requires host\n");
            return;
        }
        if (batch.host.has_value()) {
            std::string norm_host_check;
            const std::string_view validation_scheme =
                batch.scheme.has_value() ? std::string_view{*batch.scheme}
                                         : std::string_view{"http"};
            if (!http::HttpParser::validate_and_normalize_host(
                    *batch.host, validation_scheme, norm_host_check)) {
                reject_bad_purge("invalid_host", "invalid purge host\n");
                return;
            }
        }

        if (hooks_.record_purge_request) {
            hooks_.record_purge_request();
        }

        const std::string_view scheme_arg =
            batch.scheme.has_value() ? std::string_view{*batch.scheme} : std::string_view{};
        uint64_t total_purged = 0;
        for (const auto& u : batch.urls) {
            total_purged += exec_purge_uri(scheme_arg, *batch.host, u, soft_mode);
        }
        for (const auto& p : batch.prefixes) {
            total_purged += exec_purge_prefix(scheme_arg, *batch.host, p, soft_mode);
        }
        for (const auto& t : batch.tags) {
            total_purged += exec_purge_tag(t, soft_mode);
        }

        const std::string_view mode_str = soft_mode ? "soft" : "hard";
        log_info("admin_audit",
                 "action=purge result=ok batch=1 peer={} mode={} ops={} affected={} purged={} "
                 "host={} urls={} prefixes={} tags={}",
                 peer,
                 mode_str,
                 total_ops,
                 total_purged,
                 total_purged,
                 batch.host.has_value() ? format_logfmt_value(*batch.host) : std::string("-"),
                 batch.urls.size(),
                 batch.prefixes.size(),
                 batch.tags.size());

        send_response(conn, 200, "application/json",
                      std::format("{{\"purged\":{},\"mode\":\"{}\",\"ops\":{}}}\n",
                                  total_purged, mode_str, total_ops));
        return;
    }

    // 5. Single-item purge (non-JSON body without header/query targets is rejected with 400).
    if (!has_any_single_target) {
        if (has_body) {
            reject_bad_purge(
                "non_json_body",
                "non-JSON request body without purge targets; set Content-Type: application/json "
                "for JSON batch purge\n");
            return;
        }
        reject_bad_purge(
            "missing_target",
            "missing purge target: provide X-Purge-Host+X-Purge-URI, X-Purge-Host+X-Purge-Prefix, "
            "Surrogate-Key, query params (?host=&uri= / ?host=&prefix= / ?tag=), or JSON batch\n");
        return;
    }

    // Reject conflicting or partial single-item target combinations.
    if (has_prefix && has_uri) {
        reject_bad_purge("conflicting_prefix_uri",
                         "cannot combine prefix purge with URI purge\n");
        return;
    }
    if (has_prefix && (has_tags || saw_header_tag || saw_query_tag)) {
        reject_bad_purge("conflicting_prefix_tag",
                         "cannot combine prefix purge with tag purge\n");
        return;
    }
    if (has_prefix && !has_host) {
        reject_bad_purge("prefix_without_host",
                         "both host and prefix are required for prefix purge\n");
        return;
    }
    if (has_uri && !has_host) {
        reject_bad_purge("partial_uri", "both host and uri are required for URI purge\n");
        return;
    }
    if (has_host && !has_uri && !has_prefix) {
        reject_bad_purge("partial_uri", "both host and uri (or prefix) are required for purge\n");
        return;
    }
    if (has_scheme && !has_host) {
        reject_bad_purge("scheme_without_uri",
                         "scheme parameter requires host and uri or prefix\n");
        return;
    }
    if (!has_host && !has_tags) {
        reject_bad_purge(
            "missing_target",
            "missing purge target: provide X-Purge-Host+X-Purge-URI, X-Purge-Host+X-Purge-Prefix, "
            "Surrogate-Key, or query params (?host=&uri= / ?host=&prefix= / ?tag=)\n");
        return;
    }

    if (has_uri && !is_valid_origin_form_uri(*uri_param)) {
        reject_bad_purge(
            "invalid_uri",
            "invalid purge URI: must be origin-form starting with '/' without whitespace "
            "(max 4096 bytes)\n");
        return;
    }
    if (has_prefix && !is_valid_origin_form_prefix(*prefix_param)) {
        reject_bad_purge(
            "invalid_prefix",
            "invalid purge prefix: must be origin-form starting with '/' without whitespace "
            "(max 4096 bytes)\n");
        return;
    }
    if (has_host) {
        std::string norm_host_check;
        const std::string_view validation_scheme =
            has_scheme ? std::string_view{*scheme_param} : std::string_view{"http"};
        if (!http::HttpParser::validate_and_normalize_host(
                *host_param, validation_scheme, norm_host_check)) {
            reject_bad_purge("invalid_host", "invalid purge host\n");
            return;
        }
    }

    if (hooks_.record_purge_request) {
        hooks_.record_purge_request();
    }

    const bool soft_mode = mode_param.value_or(false);
    const std::string_view scheme_arg =
        has_scheme ? std::string_view{*scheme_param} : std::string_view{};
    uint64_t total_purged = 0;
    size_t total_ops = 0;
    if (has_host && has_uri) {
        total_purged += exec_purge_uri(scheme_arg, *host_param, *uri_param, soft_mode);
        ++total_ops;
    }
    if (has_host && has_prefix) {
        total_purged += exec_purge_prefix(scheme_arg, *host_param, *prefix_param, soft_mode);
        ++total_ops;
    }
    if (has_tags) {
        for (const auto& tag : tag_params) {
            total_purged += exec_purge_tag(tag, soft_mode);
            ++total_ops;
        }
    }

    const std::string_view mode_str = soft_mode ? "soft" : "hard";
    log_info("admin_audit",
             "action=purge result=ok peer={} mode={} ops={} affected={} purged={} "
             "host={} uri={} prefix={} tags={}",
             peer,
             mode_str,
             total_ops,
             total_purged,
             total_purged,
             has_host ? format_logfmt_value(*host_param) : std::string("-"),
             has_uri ? format_safe_log_uri(*uri_param) : std::string("-"),
             has_prefix ? format_safe_log_uri(*prefix_param) : std::string("-"),
             tag_params.size());

    if (!mode_param.has_value() && !has_prefix) {
        send_response(conn, 200, "application/json",
                      std::format("{{\"purged\":{}}}\n", total_purged));
    } else {
        send_response(conn, 200, "application/json",
                      std::format("{{\"purged\":{},\"mode\":\"{}\",\"ops\":{}}}\n",
                                  total_purged, mode_str, total_ops));
    }
}

} // namespace httpccache::admin
