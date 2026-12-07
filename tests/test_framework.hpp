#pragma once

#include <concepts>
#include <cstddef>
#include <cstdint>
#include <format>
#include <source_location>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace httpccache::test {

struct Failure {
    std::string file;
    uint32_t line{0};
    std::string expression;
    std::string detail;
};

struct TestContext {
    std::vector<Failure> failures;

    void record(std::string_view expr,
                std::string detail,
                std::source_location loc = std::source_location::current()) {
        failures.push_back(Failure{
            .file = std::string(loc.file_name()),
            .line = loc.line(),
            .expression = std::string(expr),
            .detail = std::move(detail),
        });
    }

    [[nodiscard]] bool failed() const noexcept { return !failures.empty(); }
};

using TestFn = void (*)(TestContext&);

struct TestCase {
    std::string_view suite;
    std::string_view name;
    std::string_view file;
    uint32_t line{0};
    TestFn fn{nullptr};
};

inline std::vector<TestCase>& registry() {
    static std::vector<TestCase> tests;
    return tests;
}

struct Registrar {
    Registrar(std::string_view suite,
              std::string_view name,
              std::string_view file,
              uint32_t line,
              TestFn fn) {
        registry().push_back(TestCase{
            .suite = suite,
            .name = name,
            .file = file,
            .line = line,
            .fn = fn,
        });
    }
};

template <typename T>
std::string format_value(const T& value) {
    using Decayed = std::remove_cvref_t<T>;
    if constexpr (std::is_same_v<Decayed, std::nullptr_t>) {
        return "nullptr";
    } else if constexpr (std::is_same_v<Decayed, bool>) {
        return value ? "true" : "false";
    } else if constexpr (std::is_same_v<Decayed, std::byte>) {
        return std::format("0x{:02x}", std::to_integer<unsigned int>(value));
    } else if constexpr (std::is_same_v<Decayed, std::string> ||
                         std::is_same_v<Decayed, std::string_view> ||
                         std::is_same_v<Decayed, const char*> ||
                         std::is_same_v<Decayed, char*>) {
        if constexpr (std::is_pointer_v<Decayed>) {
            if (value == nullptr) {
                return "nullptr";
            }
        }
        return std::format("\"{}\"", std::string_view(value));
    } else if constexpr (std::is_enum_v<Decayed>) {
        return std::format("{}", static_cast<std::underlying_type_t<Decayed>>(value));
    } else if constexpr (std::is_pointer_v<Decayed>) {
        return std::format("{}", static_cast<const void*>(value));
    } else if constexpr (std::formattable<Decayed, char>) {
        return std::format("{}", value);
    } else {
        return "<unformattable>";
    }
}

template <typename L, typename R>
bool check_binary(TestContext& ctx,
                  bool ok,
                  const L& lhs,
                  const R& rhs,
                  std::string_view op,
                  std::string_view lhs_expr,
                  std::string_view rhs_expr,
                  std::source_location loc = std::source_location::current()) {
    if (ok) {
        return true;
    }
    ctx.record(
        std::format("{} {} {}", lhs_expr, op, rhs_expr),
        std::format("  lhs ({}) = {}\n  rhs ({}) = {}",
                    lhs_expr, format_value(lhs), rhs_expr, format_value(rhs)),
        loc);
    return false;
}

inline bool check_bool(TestContext& ctx,
                       bool actual,
                       bool expected,
                       std::string_view expr,
                       std::source_location loc = std::source_location::current()) {
    if (actual == expected) {
        return true;
    }
    ctx.record(
        expr,
        std::format("  expected: {}\n  actual:   {}",
                    expected ? "true" : "false", actual ? "true" : "false"),
        loc);
    return false;
}

template <typename ExpectedT>
bool check_ok(TestContext& ctx,
              const ExpectedT& result,
              std::string_view expr,
              std::source_location loc = std::source_location::current()) {
    if (result.has_value()) {
        return true;
    }
    ctx.record(
        expr,
        std::format("  expected value, got error: {}", format_value(result.error())),
        loc);
    return false;
}

template <typename ExpectedT>
bool check_err(TestContext& ctx,
               const ExpectedT& result,
               std::string_view expr,
               std::source_location loc = std::source_location::current()) {
    if (!result.has_value()) {
        return true;
    }
    ctx.record(expr, "  expected error, got unexpected value", loc);
    return false;
}

template <typename Pred, typename L, typename R>
bool check_cmp(TestContext& ctx,
               Pred pred,
               const L& lhs,
               const R& rhs,
               std::string_view op,
               std::string_view lhs_expr,
               std::string_view rhs_expr,
               std::source_location loc = std::source_location::current()) {
    return check_binary(ctx, static_cast<bool>(pred(lhs, rhs)), lhs, rhs, op, lhs_expr, rhs_expr, loc);
}

} // namespace httpccache::test

#define HTTPCCACHE_CONCAT_IMPL(a, b) a##b
#define HTTPCCACHE_CONCAT(a, b) HTTPCCACHE_CONCAT_IMPL(a, b)

#define TEST(Suite, Name)                                                                      \
    static void HTTPCCACHE_CONCAT(httpccache_test_fn_, __LINE__)(                              \
        ::httpccache::test::TestContext& httpccache_test_ctx_);                                \
    static const ::httpccache::test::Registrar HTTPCCACHE_CONCAT(                              \
        httpccache_test_reg_, __LINE__)(                                                       \
        #Suite, #Name, __FILE__, static_cast<uint32_t>(__LINE__),                              \
        &HTTPCCACHE_CONCAT(httpccache_test_fn_, __LINE__));                                    \
    static void HTTPCCACHE_CONCAT(httpccache_test_fn_, __LINE__)(                              \
        [[maybe_unused]] ::httpccache::test::TestContext& httpccache_test_ctx_)

#define EXPECT_TRUE(expr)                                                                      \
    (::httpccache::test::check_bool(httpccache_test_ctx_, static_cast<bool>(expr), true, #expr))

#define EXPECT_FALSE(expr)                                                                     \
    (::httpccache::test::check_bool(httpccache_test_ctx_, static_cast<bool>(expr), false, #expr))

#define ASSERT_TRUE(expr)                                                                      \
    do {                                                                                       \
        if (!EXPECT_TRUE(expr)) {                                                              \
            return;                                                                            \
        }                                                                                      \
    } while (false)

#define ASSERT_FALSE(expr)                                                                     \
    do {                                                                                       \
        if (!EXPECT_FALSE(expr)) {                                                             \
            return;                                                                            \
        }                                                                                      \
    } while (false)

#define HTTPCCACHE_CHECK_BIN(lhs, rhs, op, fatal)                                              \
    do {                                                                                       \
        const bool httpccache_ok_ = ::httpccache::test::check_cmp(                             \
            httpccache_test_ctx_,                                                              \
            [](const auto& a, const auto& b) { return a op b; },                               \
            (lhs), (rhs), #op, #lhs, #rhs);                                                    \
        if constexpr (fatal) {                                                                 \
            if (!httpccache_ok_) {                                                             \
                return;                                                                        \
            }                                                                                  \
        }                                                                                      \
    } while (false)

#define EXPECT_EQ(lhs, rhs) HTTPCCACHE_CHECK_BIN(lhs, rhs, ==, false)
#define EXPECT_NE(lhs, rhs) HTTPCCACHE_CHECK_BIN(lhs, rhs, !=, false)
#define EXPECT_LT(lhs, rhs) HTTPCCACHE_CHECK_BIN(lhs, rhs, <, false)
#define EXPECT_LE(lhs, rhs) HTTPCCACHE_CHECK_BIN(lhs, rhs, <=, false)
#define EXPECT_GT(lhs, rhs) HTTPCCACHE_CHECK_BIN(lhs, rhs, >, false)
#define EXPECT_GE(lhs, rhs) HTTPCCACHE_CHECK_BIN(lhs, rhs, >=, false)

#define ASSERT_EQ(lhs, rhs) HTTPCCACHE_CHECK_BIN(lhs, rhs, ==, true)
#define ASSERT_NE(lhs, rhs) HTTPCCACHE_CHECK_BIN(lhs, rhs, !=, true)
#define ASSERT_LT(lhs, rhs) HTTPCCACHE_CHECK_BIN(lhs, rhs, <, true)
#define ASSERT_LE(lhs, rhs) HTTPCCACHE_CHECK_BIN(lhs, rhs, <=, true)
#define ASSERT_GT(lhs, rhs) HTTPCCACHE_CHECK_BIN(lhs, rhs, >, true)
#define ASSERT_GE(lhs, rhs) HTTPCCACHE_CHECK_BIN(lhs, rhs, >=, true)

#define EXPECT_OK(expr) (::httpccache::test::check_ok(httpccache_test_ctx_, (expr), #expr))
#define EXPECT_ERR(expr) (::httpccache::test::check_err(httpccache_test_ctx_, (expr), #expr))

#define ASSERT_OK(expr)                                                                        \
    do {                                                                                       \
        if (!EXPECT_OK(expr)) {                                                                \
            return;                                                                            \
        }                                                                                      \
    } while (false)

#define ASSERT_ERR(expr)                                                                       \
    do {                                                                                       \
        if (!EXPECT_ERR(expr)) {                                                               \
            return;                                                                            \
        }                                                                                      \
    } while (false)
