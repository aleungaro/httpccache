#pragma once

#include "cache/manager.hpp"
#include "config/config.hpp"
#include "http/parser.hpp"
#include "http/serializer.hpp"
#include "util/buffer.hpp"
#include "util/string_util.hpp"

#include <chrono>
#include <cstdint>
#include <limits>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace httpccache::proxy::detail {

[[nodiscard]] inline int64_t sat_add_ns(int64_t base, int64_t delta_ns) noexcept {
    if (delta_ns <= 0) return base;
    if (base > std::numeric_limits<int64_t>::max() - delta_ns) {
        return std::numeric_limits<int64_t>::max();
    }
    return base + delta_ns;
}

[[nodiscard]] inline int64_t sat_add_ms_u64(int64_t base, uint64_t ms) noexcept {
    constexpr uint64_t kMaxMs =
        static_cast<uint64_t>(std::numeric_limits<int64_t>::max()) / 1'000'000ULL;
    if (ms >= kMaxMs) {
        return std::numeric_limits<int64_t>::max();
    }
    return sat_add_ns(base, static_cast<int64_t>(ms * 1'000'000ULL));
}

[[nodiscard]] inline int64_t sat_add_ms(int64_t base, std::chrono::milliseconds dur) noexcept {
    const int64_t ms = dur.count();
    if (ms <= 0) return base;
    return sat_add_ms_u64(base, static_cast<uint64_t>(ms));
}

inline void build_via_header_into(std::string& out,
                                  std::string_view upstream_via,
                                  std::string_view pseudonym) {
    out.clear();
    if (upstream_via.empty()) {
        if (out.capacity() < pseudonym.size() + 4) out.reserve(pseudonym.size() + 4);
        out.append("1.1 ");
        out.append(pseudonym);
    } else {
        const size_t need = upstream_via.size() + pseudonym.size() + 6;
        if (out.capacity() < need) out.reserve(need);
        out.append(upstream_via);
        out.append(", 1.1 ");
        out.append(pseudonym);
    }
}

inline http::ParserLimits make_parser_limits(const config::Config& cfg) noexcept {
    http::ParserLimits lim;
    lim.max_request_line_bytes = static_cast<size_t>(cfg.limits.max_request_line_bytes);
    lim.max_header_bytes = static_cast<size_t>(cfg.limits.max_header_bytes);
    lim.max_headers_count = cfg.limits.max_headers_count;
    lim.reject_dot_segments = cfg.cache.reject_dot_segments;
    return lim;
}

inline void invalidate_l1_and_l2_variant(cache::CacheManager& mgr,
                                         const cache::PrimaryKey& key,
                                         const cache::VaryRule& vary,
                                         std::optional<uint64_t> expected_epoch = std::nullopt) {
    if (!mgr.l1().invalidate_variant(key, vary, expected_epoch)) {
        return;
    }
    if (auto* l2 = mgr.l2()) {
        l2->invalidate_variant_before_seq(key, vary, UINT64_MAX, /*record_overwrite_fence=*/false);
    }
}

// PERF2-08: Zero-allocation chunk append into IoBuffer.
inline bool append_chunk_to_iobuf(IoBuffer& dst, std::span<const std::byte> data) {
    if (data.empty()) return true;
    char hdr[24];
    const size_t hlen = http::format_chunk_header_into(hdr, data.size());
    if (hlen == 0 || dst.remaining_capacity() < hlen + data.size() + 2) {
        return false;
    }
    return dst.append(std::string_view(hdr, hlen)) && dst.append(data) &&
           dst.append(std::string_view("\r\n", 2));
}

inline bool is_proxy_internal_response_header(std::string_view name) noexcept {
    switch (name.size()) {
        case 13: return ascii_iequals(name, "Surrogate-Key");
        case 17:
            return ascii_iequals(name, "CDN-Cache-Control") ||
                   ascii_iequals(name, "Surrogate-Control");
        default: return false;
    }
}

inline std::optional<int64_t> ms_to_seconds_opt(
    std::optional<std::chrono::milliseconds> ms) noexcept {
    if (!ms.has_value()) return std::nullopt;
    return ms->count() / 1000LL;
}

} // namespace httpccache::proxy::detail
