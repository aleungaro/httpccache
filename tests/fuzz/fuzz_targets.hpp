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
bool fuzz_admin_request_one(std::span<const uint8_t> data);

#ifdef HTTPCCACHE_ENABLE_H2
bool fuzz_h2_frames_one(std::span<const uint8_t> data);
inline bool fuzz_h2_frames_one(const uint8_t* data, size_t size) {
    return fuzz_h2_frames_one(std::span<const uint8_t>{data, size});
}
#endif

} // namespace httpccache::fuzz
