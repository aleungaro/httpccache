#include "fuzz_targets.hpp"

#include "config/config.hpp"
#include "config/toml_parser.hpp"
#include "config/units.hpp"

#include <string_view>

namespace httpccache::fuzz {

bool fuzz_toml_config_one(std::span<const uint8_t> data) {
    const std::string_view sv(reinterpret_cast<const char*>(data.data()), data.size());

    // 1. Raw TOML parser + full Config builder/validator
    if (auto tbl = config::parse_toml(sv); tbl) {
        (void)config::build_config(*tbl);
    }
    (void)config::parse_config_string(sv);

    // 2. Unit / CIDR / Endpoint parsers
    config::TomlValue v;
    v.data = std::string(sv);
    (void)config::parse_byte_size(v);
    (void)config::parse_duration_ms(v);
    (void)config::parse_endpoint(sv, true);
    (void)config::parse_endpoint(sv, false);
    (void)config::parse_cidr(sv);
    return true;
}

} // namespace httpccache::fuzz

#ifdef HTTPCCACHE_LIBFUZZER
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (!httpccache::fuzz::fuzz_toml_config_one({data, size})) {
        __builtin_trap();
    }
    return 0;
}
#endif
