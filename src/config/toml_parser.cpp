#include "config/toml_parser.hpp"

#include "util/string_util.hpp"
#include "util/unique_fd.hpp"

#include <cerrno>
#include <cstdio>
#include <fcntl.h>
#include <limits>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

namespace httpccache::config {

namespace {

bool is_bare_key_char(char c) noexcept {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
           c == '_' || c == '-';
}

class Parser {
public:
    explicit Parser(std::string_view src) noexcept : src_(src) {}

    Result<TomlTable> parse() {
        TomlTable root;
        root.explicitly_defined = true;
        TomlTable* current = &root;

        while (!eof()) {
            skip_ws_and_comments();
            if (eof()) {
                break;
            }
            if (peek() == '\n') {
                advance();
                continue;
            }
            if (peek() == '\r') {
                if (auto r = consume_newline(); !r) return std::unexpected(r.error());
                continue;
            }

            if (peek() == '[') {
                auto tbl = parse_table_header(root);
                if (!tbl) return std::unexpected(tbl.error());
                current = *tbl;
            } else {
                if (auto r = parse_key_value(*current); !r) {
                    return std::unexpected(r.error());
                }
            }

            skip_inline_ws_and_comment();
            if (!eof()) {
                if (peek() == '\n' || peek() == '\r') {
                    if (auto r = consume_newline(); !r) return std::unexpected(r.error());
                } else {
                    return fail("unexpected trailing characters after statement");
                }
            }
        }

        return root;
    }

private:
    [[nodiscard]] bool eof() const noexcept { return pos_ >= src_.size(); }
    [[nodiscard]] char peek(size_t offset = 0) const noexcept {
        return (pos_ + offset < src_.size()) ? src_[pos_ + offset] : '\0';
    }

    char advance() noexcept {
        const char c = src_[pos_++];
        if (c == '\n') {
            ++line_;
            col_ = 1;
        } else {
            ++col_;
        }
        return c;
    }

    [[nodiscard]] std::unexpected<Error> fail(std::string msg) const {
        return std::unexpected(Error::make_at(ErrorCode::ConfigError, line_, col_, std::move(msg)));
    }

    [[nodiscard]] std::unexpected<Error> fail_at(uint32_t ln, uint32_t cl, std::string msg) const {
        return std::unexpected(Error::make_at(ErrorCode::ConfigError, ln, cl, std::move(msg)));
    }

    void skip_inline_ws() noexcept {
        while (!eof() && (peek() == ' ' || peek() == '\t')) {
            advance();
        }
    }

    void skip_inline_ws_and_comment() noexcept {
        skip_inline_ws();
        if (!eof() && peek() == '#') {
            while (!eof() && peek() != '\n' && peek() != '\r') {
                advance();
            }
        }
    }

    void skip_ws_and_comments() noexcept {
        while (!eof()) {
            if (peek() == ' ' || peek() == '\t' || peek() == '\n') {
                advance();
            } else if (peek() == '\r' && peek(1) == '\n') {
                advance();
                advance();
            } else if (peek() == '#') {
                while (!eof() && peek() != '\n' && peek() != '\r') {
                    advance();
                }
            } else {
                break;
            }
        }
    }

    VoidResult consume_newline() {
        if (peek() == '\r') {
            advance();
            if (eof() || peek() != '\n') {
                return fail("bare CR without LF");
            }
            advance();
            return {};
        }
        if (peek() == '\n') {
            advance();
            return {};
        }
        return fail("expected newline");
    }

    Result<std::string> parse_basic_string() {
        const uint32_t start_line = line_;
        const uint32_t start_col = col_;
        advance(); // consume '"'

        std::string out;
        while (!eof()) {
            const char c = advance();
            if (c == '"') {
                return out;
            }
            if (c == '\n' || c == '\r') {
                return fail_at(start_line, start_col, "unterminated basic string");
            }
            if (c == '\\') {
                if (eof()) {
                    return fail("unterminated escape sequence");
                }
                const char esc = advance();
                switch (esc) {
                    case '"':  out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case 'n':  out.push_back('\n'); break;
                    case 'r':  out.push_back('\r'); break;
                    case 't':  out.push_back('\t'); break;
                    default:
                        return fail(std::format("unsupported escape sequence '\\{}'", esc));
                }
            } else {
                const auto u = static_cast<unsigned char>(c);
                if ((u < 0x20 && c != '\t') || u == 0x7F) {
                    return fail("unescaped control character in string");
                }
                out.push_back(c);
            }
        }
        return fail_at(start_line, start_col, "unterminated basic string");
    }

    Result<std::string> parse_literal_string() {
        const uint32_t start_line = line_;
        const uint32_t start_col = col_;
        advance(); // consume '\''

        std::string out;
        while (!eof()) {
            const char c = advance();
            if (c == '\'') {
                return out;
            }
            if (c == '\n' || c == '\r') {
                return fail_at(start_line, start_col, "unterminated literal string");
            }
            const auto u = static_cast<unsigned char>(c);
            if ((u < 0x20 && c != '\t') || u == 0x7F) {
                return fail("control character in literal string");
            }
            out.push_back(c);
        }
        return fail_at(start_line, start_col, "unterminated literal string");
    }

    Result<std::string> parse_key_part() {
        skip_inline_ws();
        if (eof()) {
            return fail("expected key");
        }
        if (peek() == '"') {
            return parse_basic_string();
        }
        if (peek() == '\'') {
            return parse_literal_string();
        }
        const size_t start = pos_;
        while (!eof() && is_bare_key_char(peek())) {
            advance();
        }
        if (pos_ == start) {
            return fail(std::format("invalid key character '{}'", peek()));
        }
        return std::string(src_.substr(start, pos_ - start));
    }

    static constexpr uint32_t kMaxNestingDepth = 32;

    Result<std::vector<std::string>> parse_dotted_key() {
        std::vector<std::string> parts;
        while (true) {
            if (parts.size() >= kMaxNestingDepth) {
                return fail("dotted key nesting exceeds maximum depth (32)");
            }
            auto part = parse_key_part();
            if (!part) return std::unexpected(part.error());
            parts.push_back(std::move(*part));
            skip_inline_ws();
            if (!eof() && peek() == '.') {
                advance();
                continue;
            }
            break;
        }
        return parts;
    }

    Result<TomlTable*> parse_table_header(TomlTable& root) {
        const uint32_t hdr_line = line_;
        const uint32_t hdr_col = col_;
        advance(); // first '['

        bool is_array = false;
        if (!eof() && peek() == '[') {
            is_array = true;
            advance();
        }

        auto path = parse_dotted_key();
        if (!path) return std::unexpected(path.error());

        skip_inline_ws();
        if (eof() || peek() != ']') {
            return fail("expected ']' to close table header");
        }
        advance();
        if (is_array) {
            if (eof() || peek() != ']') {
                return fail("expected ']]' to close array-of-tables header");
            }
            advance();
        }

        TomlTable* cur = &root;
        for (size_t i = 0; i + 1 < path->size(); ++i) {
            const std::string& seg = (*path)[i];
            if (cur->values.contains(seg)) {
                return fail_at(hdr_line, hdr_col,
                               std::format("key '{}' already defined as a value", seg));
            }
            if (auto aot = cur->arrays_of_tables.find(seg); aot != cur->arrays_of_tables.end()) {
                cur = &aot->second.back();
                continue;
            }
            auto& child = cur->tables[seg];
            if (child.line == 1 && !child.explicitly_defined) {
                child.line = hdr_line;
                child.col = hdr_col;
            }
            cur = &child;
        }

        const std::string& leaf = path->back();
        if (cur->values.contains(leaf)) {
            return fail_at(hdr_line, hdr_col,
                           std::format("key '{}' already defined as a value", leaf));
        }

        if (is_array) {
            if (cur->tables.contains(leaf)) {
                return fail_at(hdr_line, hdr_col,
                               std::format("cannot redefine table '[{}]' as array '[[{}]]'",
                                           leaf, leaf));
            }
            auto& vec = cur->arrays_of_tables[leaf];
            TomlTable elem;
            elem.line = hdr_line;
            elem.col = hdr_col;
            elem.explicitly_defined = true;
            vec.push_back(std::move(elem));
            return &vec.back();
        }

        if (cur->arrays_of_tables.contains(leaf)) {
            return fail_at(hdr_line, hdr_col,
                           std::format("cannot redefine array '[[{}]]' as table '[{}]'",
                                       leaf, leaf));
        }
        auto& tbl = cur->tables[leaf];
        if (tbl.explicitly_defined) {
            return fail_at(hdr_line, hdr_col,
                           std::format("duplicate table header '[{}]'", leaf));
        }
        tbl.explicitly_defined = true;
        tbl.line = hdr_line;
        tbl.col = hdr_col;
        return &tbl;
    }

    VoidResult parse_key_value(TomlTable& table) {
        const uint32_t key_line = line_;
        const uint32_t key_col = col_;
        auto path = parse_dotted_key();
        if (!path) return std::unexpected(path.error());

        skip_inline_ws();
        if (eof() || peek() != '=') {
            return fail("expected '=' after key");
        }
        advance();
        skip_inline_ws();

        auto val = parse_value();
        if (!val) return std::unexpected(val.error());

        TomlTable* cur = &table;
        for (size_t i = 0; i + 1 < path->size(); ++i) {
            const std::string& seg = (*path)[i];
            if (cur->values.contains(seg) || cur->arrays_of_tables.contains(seg)) {
                return fail_at(key_line, key_col,
                               std::format("cannot traverse non-table key '{}'", seg));
            }
            auto& child = cur->tables[seg];
            if (!child.explicitly_defined) {
                child.line = key_line;
                child.col = key_col;
            }
            cur = &child;
        }

        const std::string& leaf = path->back();
        if (cur->values.contains(leaf) || cur->tables.contains(leaf) ||
            cur->arrays_of_tables.contains(leaf)) {
            return fail_at(key_line, key_col, std::format("duplicate key '{}'", leaf));
        }
        cur->values.emplace(leaf, std::move(*val));
        return {};
    }

    Result<TomlValue> parse_value() {
        skip_inline_ws();
        if (eof()) {
            return fail("expected value");
        }
        const uint32_t vline = line_;
        const uint32_t vcol = col_;
        const char c = peek();

        if (c == '"') {
            auto s = parse_basic_string();
            if (!s) return std::unexpected(s.error());
            return TomlValue{.data = std::move(*s), .line = vline, .col = vcol};
        }
        if (c == '\'') {
            auto s = parse_literal_string();
            if (!s) return std::unexpected(s.error());
            return TomlValue{.data = std::move(*s), .line = vline, .col = vcol};
        }
        if (c == '[') {
            return parse_array();
        }
        if (c == 't' || c == 'f') {
            return parse_bool();
        }
        if (c == '+' || c == '-' || is_ascii_digit(c)) {
            return parse_integer();
        }
        return fail(std::format("unexpected character '{}' in value", c));
    }

    Result<TomlValue> parse_bool() {
        const uint32_t vline = line_;
        const uint32_t vcol = col_;
        const size_t start = pos_;
        while (!eof() && ((peek() >= 'a' && peek() <= 'z') || (peek() >= 'A' && peek() <= 'Z'))) {
            advance();
        }
        const std::string_view token = src_.substr(start, pos_ - start);
        if (token == "true") {
            return TomlValue{.data = true, .line = vline, .col = vcol};
        }
        if (token == "false") {
            return TomlValue{.data = false, .line = vline, .col = vcol};
        }
        return fail_at(vline, vcol, std::format("invalid boolean token '{}'", token));
    }

    Result<TomlValue> parse_integer() {
        const uint32_t vline = line_;
        const uint32_t vcol = col_;
        const size_t start = pos_;

        bool negative = false;
        if (peek() == '+' || peek() == '-') {
            negative = (peek() == '-');
            advance();
        }

        if (eof() || !is_ascii_digit(peek())) {
            return fail_at(vline, vcol, "invalid integer literal");
        }

        std::string digits;
        bool prev_underscore = false;
        while (!eof()) {
            const char c = peek();
            if (is_ascii_digit(c)) {
                digits.push_back(c);
                prev_underscore = false;
                advance();
            } else if (c == '_') {
                if (digits.empty() || prev_underscore) {
                    return fail_at(vline, vcol, "invalid underscore placement in integer");
                }
                prev_underscore = true;
                advance();
            } else if (c == '.' || c == 'e' || c == 'E') {
                return fail_at(vline, vcol, "floating-point values are not supported in config");
            } else {
                break;
            }
        }

        if (prev_underscore || digits.empty()) {
            return fail_at(vline, vcol, "invalid trailing underscore in integer");
        }
        if (digits.size() > 1 && digits[0] == '0') {
            return fail_at(vline, vcol,
                           std::format("leading zeros not allowed in integer '{}'",
                                       src_.substr(start, pos_ - start)));
        }

        const auto mag = parse_uint64_strict(digits);
        if (!mag) {
            return fail_at(vline, vcol, "integer literal overflows 64-bit range");
        }

        constexpr uint64_t kMaxPos = static_cast<uint64_t>(std::numeric_limits<int64_t>::max());
        constexpr uint64_t kMaxNeg = kMaxPos + 1ULL;

        if (!negative) {
            if (*mag > kMaxPos) {
                return fail_at(vline, vcol, "integer literal overflows int64");
            }
            return TomlValue{.data = static_cast<int64_t>(*mag), .line = vline, .col = vcol};
        }

        if (*mag > kMaxNeg) {
            return fail_at(vline, vcol, "negative integer literal underflows int64");
        }
        if (*mag == kMaxNeg) {
            return TomlValue{.data = std::numeric_limits<int64_t>::min(), .line = vline, .col = vcol};
        }
        return TomlValue{.data = -static_cast<int64_t>(*mag), .line = vline, .col = vcol};
    }

    Result<TomlValue> parse_array() {
        if (array_depth_ >= kMaxNestingDepth) {
            return fail("array nesting exceeds maximum depth (32)");
        }
        ++array_depth_;
        const uint32_t vline = line_;
        const uint32_t vcol = col_;
        advance(); // consume '['

        std::vector<TomlValue> elems;
        while (true) {
            skip_ws_and_comments();
            if (eof()) {
                --array_depth_;
                return fail_at(vline, vcol, "unterminated array");
            }
            if (peek() == ']') {
                advance();
                break;
            }

            auto elem = parse_value();
            if (!elem) {
                --array_depth_;
                return std::unexpected(elem.error());
            }
            if (!elems.empty() && elem->data.index() != elems.front().data.index()) {
                --array_depth_;
                return fail_at(elem->line, elem->col, "mixed element types in array");
            }
            elems.push_back(std::move(*elem));

            skip_ws_and_comments();
            if (eof()) {
                --array_depth_;
                return fail_at(vline, vcol, "unterminated array");
            }
            if (peek() == ',') {
                advance();
                continue;
            }
            if (peek() == ']') {
                advance();
                break;
            }
            --array_depth_;
            return fail("expected ',' or ']' in array");
        }

        --array_depth_;
        return TomlValue{.data = std::move(elems), .line = vline, .col = vcol};
    }

    std::string_view src_;
    size_t pos_{0};
    uint32_t line_{1};
    uint32_t col_{1};
    uint32_t array_depth_{0};
};

} // namespace

Result<TomlTable> parse_toml(std::string_view input) {
    Parser parser(input);
    return parser.parse();
}

Result<TomlTable> parse_toml_file(std::string_view path) {
    const std::string path_str(path);
    UniqueFd fd(::open(path_str.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK));
    if (!fd.valid()) {
        return std::unexpected(Error::from_errno(errno, std::format("open config '{}'", path_str)));
    }

    struct stat st{};
    if (::fstat(fd.get(), &st) != 0) {
        return std::unexpected(Error::from_errno(errno, std::format("fstat config '{}'", path_str)));
    }
    if (!S_ISREG(st.st_mode)) {
        return std::unexpected(Error::make(
            ErrorCode::ConfigError, std::format("config '{}' must be a regular file", path_str)));
    }

    constexpr size_t kMaxConfigBytes = 4 * 1024 * 1024;
    if (st.st_size > 0 && static_cast<uint64_t>(st.st_size) > kMaxConfigBytes) {
        return std::unexpected(
            Error::make(ErrorCode::LimitExceeded, "config file exceeds 4 MiB limit"));
    }

    std::string contents;
    if (st.st_size > 0) {
        contents.reserve(static_cast<size_t>(st.st_size));
    }
    char buf[4096];
    while (true) {
        const ssize_t n = ::read(fd.get(), buf, sizeof(buf));
        if (n > 0) {
            contents.append(buf, static_cast<size_t>(n));
            if (contents.size() > kMaxConfigBytes) {
                return std::unexpected(
                    Error::make(ErrorCode::LimitExceeded, "config file exceeds 4 MiB limit"));
            }
        } else if (n == 0) {
            break;
        } else if (errno == EINTR) {
            continue;
        } else {
            return std::unexpected(
                Error::from_errno(errno, std::format("read config '{}'", path_str)));
        }
    }
    return parse_toml(contents);
}

} // namespace httpccache::config
