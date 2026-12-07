#pragma once

#include "util/error.hpp"

#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace httpccache::config {

struct TomlValue;
struct TomlTable;

struct TomlValue {
    using Storage = std::variant<std::string, int64_t, bool, std::vector<TomlValue>>;

    Storage data;
    uint32_t line{0};
    uint32_t col{0};

    [[nodiscard]] bool is_string() const noexcept { return std::holds_alternative<std::string>(data); }
    [[nodiscard]] bool is_int() const noexcept    { return std::holds_alternative<int64_t>(data); }
    [[nodiscard]] bool is_bool() const noexcept   { return std::holds_alternative<bool>(data); }
    [[nodiscard]] bool is_array() const noexcept  { return std::holds_alternative<std::vector<TomlValue>>(data); }

    [[nodiscard]] const std::string& as_string() const { return std::get<std::string>(data); }
    [[nodiscard]] int64_t as_int() const { return std::get<int64_t>(data); }
    [[nodiscard]] bool as_bool() const { return std::get<bool>(data); }
    [[nodiscard]] const std::vector<TomlValue>& as_array() const {
        return std::get<std::vector<TomlValue>>(data);
    }
};

struct TomlTable {
    std::map<std::string, TomlValue, std::less<>> values;
    std::map<std::string, TomlTable, std::less<>> tables;
    std::map<std::string, std::vector<TomlTable>, std::less<>> arrays_of_tables;
    uint32_t line{1};
    uint32_t col{1};
    bool explicitly_defined{false};

    [[nodiscard]] const TomlValue* find_value(std::string_view key) const noexcept {
        const auto it = values.find(key);
        return it == values.end() ? nullptr : &it->second;
    }

    [[nodiscard]] const TomlTable* find_table(std::string_view key) const noexcept {
        const auto it = tables.find(key);
        return it == tables.end() ? nullptr : &it->second;
    }

    [[nodiscard]] const std::vector<TomlTable>* find_array_of_tables(
        std::string_view key) const noexcept {
        const auto it = arrays_of_tables.find(key);
        return it == arrays_of_tables.end() ? nullptr : &it->second;
    }
};

// Parse a TOML document from an in-memory UTF-8/ASCII string.
[[nodiscard]] Result<TomlTable> parse_toml(std::string_view input);

// Read and parse a TOML file from disk.
[[nodiscard]] Result<TomlTable> parse_toml_file(std::string_view path);

} // namespace httpccache::config
