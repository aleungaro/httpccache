#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

namespace httpccache::fuzz {

// Returns false if any differential oracle / invariant violation is detected.
bool fuzz_http_parser_one(std::span<const uint8_t> data);
bool fuzz_toml_config_one(std::span<const uint8_t> data);
bool fuzz_cache_policy_key_one(std::span<const uint8_t> data);
bool fuzz_l2_recovery_one(std::span<const uint8_t> data);

} // namespace httpccache::fuzz
