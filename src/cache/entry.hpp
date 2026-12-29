#pragma once

#include "http/cache_control.hpp"
#include "http/types.hpp"
#include "util/clock.hpp"
#include "util/hash.hpp"
#include "util/string_util.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <new>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace httpccache::cache {

// RFC 9111 §4.1 Vary variant signature.
// Uses std::optional<std::string> so absent header (nullopt) != present-empty ("").
struct VaryRule {
    std::vector<std::string> header_names;                // lowercased, sorted, deduplicated
    std::vector<std::optional<std::string>> header_values; // 1:1 with header_names
    uint64_t vary_sig_hash{0};
    uint64_t vary_names_hash{0}; // GAP-HIGH-07: hash of sorted header_names (0 iff empty, >=1 otherwise)

    [[nodiscard]] bool empty() const noexcept { return header_names.empty(); }

    void recompute_hash() {
        if (header_names.empty()) {
            vary_sig_hash = 0;
            vary_names_hash = 0;
            return;
        }
        std::string names_buf;
        std::string buf;
        for (size_t i = 0; i < header_names.size(); ++i) {
            names_buf.append(header_names[i]);
            names_buf.push_back('\x1f');
            buf.append(header_names[i]);
            buf.push_back('\x1e');
            if (i < header_values.size() && header_values[i].has_value()) {
                buf.push_back('1');
                buf.append(*header_values[i]);
            } else {
                buf.push_back('0');
            }
            buf.push_back('\x1f');
        }
        // GAP-LOW-12: Guarantee non-zero hashes for non-empty Vary so they never collide with 0.
        vary_sig_hash = hash64(buf);
        if (vary_sig_hash == 0) vary_sig_hash = 1;
        vary_names_hash = hash64(names_buf);
        if (vary_names_hash == 0) vary_names_hash = 1;
    }

    [[nodiscard]] static VaryRule extract(std::span<const std::string> sorted_lower_names,
                                          const http::ParsedHead& req,
                                          std::string_view req_base) {
        VaryRule rule;
        rule.header_names.reserve(sorted_lower_names.size());
        rule.header_values.reserve(sorted_lower_names.size());
        for (const auto& name : sorted_lower_names) {
            rule.header_names.push_back(name);
            const auto vals = req.all_headers(req_base, name);
            if (vals.empty()) {
                rule.header_values.emplace_back(std::nullopt);
            } else {
                rule.header_values.emplace_back(http::canonicalize_vary_value(name, vals));
            }
        }
        rule.recompute_hash();
        return rule;
    }

    [[nodiscard]] bool matches(const http::ParsedHead& req, std::string_view req_base) const {
        if (header_names.empty()) [[likely]] {
            return true;
        }
        // PERF-V1612: Zero-allocation fast path for Vary matching on L0/L1 hot hits.
        auto fast_match_single = [](std::string_view name_lower,
                                    std::string_view raw_val,
                                    std::string_view expected,
                                    bool& matched_out) noexcept -> bool {
            const std::string_view sv = trim_ows(raw_val);
            if (name_lower == "accept-encoding") {
                if (sv.find(';') != std::string_view::npos ||
                    sv.find('"') != std::string_view::npos) {
                    return false; // Fall back to full canonicalizer for q-values / quotes
                }
                bool has_br = false, has_zstd = false, has_gzip = false, has_deflate = false;
                bool seen_identity = false;
                size_t pos = 0;
                while (pos < sv.size()) {
                    const size_t comma = sv.find(',', pos);
                    const std::string_view tok = trim_ows(
                        comma == std::string_view::npos ? sv.substr(pos)
                                                        : sv.substr(pos, comma - pos));
                    if (!tok.empty()) {
                        // MED-11: Fall back to canonicalize_vary_value() on duplicate codings
                        // ("gzip, gzip", "gzip, x-gzip", etc.) for exact parity with extract().
                        if (ascii_iequals(tok, "br")) {
                            if (has_br) return false;
                            has_br = true;
                        } else if (ascii_iequals(tok, "zstd")) {
                            if (has_zstd) return false;
                            has_zstd = true;
                        } else if (ascii_iequals(tok, "gzip") || ascii_iequals(tok, "x-gzip")) {
                            if (has_gzip) return false;
                            has_gzip = true;
                        } else if (ascii_iequals(tok, "deflate")) {
                            if (has_deflate) return false;
                            has_deflate = true;
                        } else if (ascii_iequals(tok, "identity")) {
                            if (seen_identity) return false;
                            seen_identity = true;
                        } else {
                            return false; // Unknown coding -> fallback
                        }
                    }
                    if (comma == std::string_view::npos) break;
                    pos = comma + 1;
                }
                char buf[32];
                size_t n = 0;
                auto append_tok = [&](std::string_view t) noexcept {
                    if (n > 0) {
                        buf[n++] = ',';
                        buf[n++] = ' ';
                    }
                    std::memcpy(buf + n, t.data(), t.size());
                    n += t.size();
                };
                if (has_br) append_tok("br");
                if (has_zstd) append_tok("zstd");
                if (has_gzip) append_tok("gzip");
                if (has_deflate) append_tok("deflate");
                if (n == 0 && seen_identity) {
                    append_tok("identity");
                }
                matched_out = (std::string_view(buf, n) == expected);
                return true;
            }
            // Non-Accept-Encoding: if no tabs, no quotes, and no repeated spaces, trimmed sv is already canonical.
            bool prev_sp = false;
            for (char c : sv) {
                if (c == '\t' || c == '"') return false;
                if (c == ' ') {
                    if (prev_sp) return false;
                    prev_sp = true;
                } else {
                    prev_sp = false;
                }
            }
            matched_out = (sv == expected);
            return true;
        };

        for (size_t i = 0; i < header_names.size(); ++i) {
            const std::string_view target = header_names[i];
            std::array<std::string_view, 4> inline_vals{};
            size_t inline_n = 0;
            std::vector<std::string_view> overflow_vals;
            for (const auto& h : req.headers) {
                const std::string_view hn = h.name.view(req_base);
                if (hn.size() == target.size() && ascii_iequals(hn, target)) {
                    const std::string_view hv = h.value.view(req_base);
                    if (overflow_vals.empty()) {
                        if (inline_n < inline_vals.size()) {
                            inline_vals[inline_n++] = hv;
                            continue;
                        }
                        overflow_vals.reserve(8);
                        overflow_vals.insert(overflow_vals.end(), inline_vals.begin(),
                                             inline_vals.end());
                    }
                    overflow_vals.push_back(hv);
                }
            }
            const auto& expected = header_values[i];
            const size_t count = overflow_vals.empty() ? inline_n : overflow_vals.size();
            if (count == 0) {
                if (expected.has_value()) return false;
            } else {
                if (!expected.has_value()) return false;
                if (count == 1) {
                    bool fast_ok = false;
                    if (fast_match_single(target, inline_vals[0], *expected, fast_ok)) {
                        if (!fast_ok) return false;
                        continue;
                    }
                }
                const std::span<const std::string_view> vals =
                    overflow_vals.empty()
                        ? std::span<const std::string_view>{inline_vals.data(), inline_n}
                        : std::span<const std::string_view>{overflow_vals};
                if (http::canonicalize_vary_value(target, vals) != *expected) {
                    return false;
                }
            }
        }
        return true;
    }

    [[nodiscard]] bool operator==(const VaryRule& other) const noexcept {
        return vary_sig_hash == other.vary_sig_hash &&
               header_names == other.header_names &&
               header_values == other.header_values;
    }

    [[nodiscard]] size_t approx_bytes() const noexcept {
        size_t total = header_names.capacity() * sizeof(std::string) +
                       header_values.capacity() * sizeof(std::optional<std::string>);
        for (const auto& s : header_names) total += s.capacity();
        for (const auto& v : header_values) {
            if (v) total += v->capacity();
        }
        return total;
    }
};

// Deeply immutable cached HTTP response shared across workers (zero lock held during writev).
// alignas(64) isolates read-only response fields from std::shared_ptr's atomic refcount block.
struct alignas(64) StoredResponse {
    uint16_t status_code{200};
    std::string reason_phrase;
    std::string etag;
    std::string last_modified;
    std::optional<int64_t> last_modified_epoch_s;
    std::string upstream_via;
    VaryRule vary;

    // RFC 9111 freshness & age timing
    int64_t freshness_lifetime_s{0};
    int64_t corrected_initial_age_s{0};
    MonotonicNs response_mono_ns{0};
    MonotonicNs fresh_until_mono_ns{0}; // Precomputed to avoid 64-bit div in is_fresh()
    int64_t stored_at_wall_s{0};
    int64_t expires_at_wall_s{0};
    bool requires_revalidation{false}; // Response had Cache-Control: no-cache
    bool forbid_stale{false};          // must-revalidate | proxy-revalidate | s-maxage | no-cache
    int64_t stale_while_revalidate_s{0};
    int64_t stale_if_error_s{0};
    std::string cdn_cache_control{};
    std::string surrogate_control{};
    std::vector<std::string> surrogate_keys{};
    static constexpr uint64_t kNoWireContentLength = std::numeric_limits<uint64_t>::max();
    uint64_t wire_content_length{0};   // Original Content-Length (kNoWireContentLength = unsized HEAD)
    // PERF4-H1: Non-zero when this exact object was read from L2 at (l2_seg_id, l2_generation),
    // allowing L1 eviction to skip redundant re-writes while the on-disk slot is safely resident.
    uint64_t l2_generation{0};
    uint32_t l2_seg_id{0};
    // Explicit L2-origin flag (true for ALL L2DiskCache::process_read() hits, including
    // soft-purged hits whose l2_generation is cleared to 0).
    bool from_l2{false};

    // Single exact-sized shared allocation for 2-iovec writev delivery & zero-copy soft-purge:
    //   [0 .. static_hdr_len)                : pre-formatted static HTTP headers + "\r\n"
    //   [static_hdr_len .. static_hdr_len+body_len) : raw HTTP body bytes
    std::shared_ptr<const std::byte[]> storage;
    size_t static_hdr_len{0};
    size_t body_len{0};

    void update_fresh_until() noexcept {
        if (requires_revalidation || freshness_lifetime_s <= corrected_initial_age_s) {
            // V1610-LOW-01: Leave 0 so is_fresh() falls through to freshness_lifetime_s > current_age_s()
            // (unconditionally false even under cross-worker cached_mono_ns skew).
            fresh_until_mono_ns = 0;
            return;
        }
        const int64_t rem_s = freshness_lifetime_s - corrected_initial_age_s;
        // GAP-LOW-15: Clamp against actual remaining int64_t headroom above response_mono_ns.
        const int64_t max_safe_s = (response_mono_ns >= 0)
                                       ? ((INT64_MAX - response_mono_ns) / 1'000'000'000LL)
                                       : (INT64_MAX / 1'000'000'000LL);
        const int64_t clamped_s = rem_s > max_safe_s ? max_safe_s : rem_s;
        fresh_until_mono_ns = response_mono_ns + clamped_s * 1'000'000'000LL;
    }

    [[nodiscard]] std::span<const std::byte> static_headers_and_body() const noexcept {
        return {storage.get(), static_hdr_len + body_len};
    }

    [[nodiscard]] std::span<const std::byte> static_headers_only() const noexcept {
        return {storage.get(), static_hdr_len};
    }

    [[nodiscard]] std::span<const std::byte> body_bytes() const noexcept {
        return {storage.get() + static_hdr_len, body_len};
    }

    [[nodiscard]] int64_t current_age_s(MonotonicNs now_mono_ns) const noexcept {
        const int64_t delta_ns = now_mono_ns > response_mono_ns ? (now_mono_ns - response_mono_ns) : 0;
        const int64_t resident_s = delta_ns / 1'000'000'000LL;
        const int64_t age = corrected_initial_age_s + resident_s;
        if (age < 0) return 0;
        if (age > http::kMaxDeltaSeconds) return http::kMaxDeltaSeconds;
        return age;
    }

    [[nodiscard]] int64_t remaining_ttl_s(MonotonicNs now_mono_ns) const noexcept {
        const int64_t age = current_age_s(now_mono_ns);
        return freshness_lifetime_s > age ? (freshness_lifetime_s - age) : 0;
    }

    [[nodiscard]] bool is_fresh(MonotonicNs now_mono_ns) const noexcept {
        if (requires_revalidation) return false;
        if (fresh_until_mono_ns > 0) {
            return now_mono_ns < fresh_until_mono_ns;
        }
        return freshness_lifetime_s > current_age_s(now_mono_ns);
    }

    [[nodiscard]] size_t total_charge_bytes() const noexcept {
        size_t tags_bytes = surrogate_keys.capacity() * sizeof(std::string);
        for (const auto& t : surrogate_keys) {
            tags_bytes += t.capacity();
        }
        return sizeof(StoredResponse) + 64 + static_hdr_len + body_len +
               reason_phrase.capacity() + etag.capacity() +
               last_modified.capacity() + upstream_via.capacity() +
               cdn_cache_control.capacity() + surrogate_control.capacity() +
               vary.approx_bytes() + tags_bytes;
    }

    void pack_storage(std::string_view static_headers, std::span<const std::byte> body) {
        static_hdr_len = static_headers.size();
        body_len = body.size();
        auto buf = std::make_shared_for_overwrite<std::byte[]>(static_hdr_len + body_len);
        if (static_hdr_len > 0) {
            std::memcpy(buf.get(), static_headers.data(), static_hdr_len);
        }
        if (body_len > 0) {
            std::memcpy(buf.get() + static_hdr_len, body.data(), body_len);
        }
        storage = std::move(buf);
    }
};

// Strictly single-threaded response copy owned by one WorkerReactor's L0HotCache.
// Non-atomic refcount eliminates cross-core lock xadd cache-line bouncing on hot hits!
// PERF2-01 + SEC2-CRIT-01: Inline 256B prefix headroom precedes static_hdr+body inside `storage`
// so both 1 KiB and 64 KiB L0 hits transmit via a SINGLE contiguous ::send() with 0 memcpy,
// 0 sendmsg(), and 0 UAF risk (headroom is only mutated when refcount <= 2).
struct LocalResponse {
    static constexpr size_t kInlinePrefixHeadroom = 256;

    uint32_t refcount{1};
    uint16_t status_code{200};
    bool forbid_stale{false};
    mutable uint16_t cached_prefix_len{0};     // Bytes written right-aligned before kInlinePrefixHeadroom

    int64_t freshness_lifetime_s{0};
    int64_t corrected_initial_age_s{0};
    MonotonicNs response_mono_ns{0};
    MonotonicNs fresh_until_mono_ns{0};

    // PERF2-10: Per-second cached prefix validity window [sec_start, sec_end) + snapshot gen
    // -> 0 64-bit idiv instructions and 0 string compares on 99.999% of L0 hot hits!
    mutable MonotonicNs cached_prefix_sec_start_ns{0};
    mutable MonotonicNs cached_prefix_sec_end_ns{0};
    mutable uint64_t cached_prefix_cfg_gen{0};
    mutable int64_t cached_prefix_age_s{-1};
    mutable int64_t cached_prefix_ttl_s{0};

    // PERF5-H4: Single-slab contiguous layout:
    //   [0 .. sizeof(LocalResponse)) : LocalResponse object
    //   [sizeof(LocalResponse) .. +kInlinePrefixHeadroom) : inline prefix headroom
    //   [+kInlinePrefixHeadroom .. +static_hdr_len + body_len) : static_hdr | body
    std::byte* slab_{nullptr}; // Derived directly from ::operator new byte array (C++20 provenance)
    size_t static_hdr_len{0};
    size_t body_len{0};

    std::string reason_phrase;
    std::string upstream_via;
    std::string etag;
    std::optional<int64_t> last_modified_epoch_s;
    VaryRule vary;

    [[nodiscard]] std::byte* slab_bytes() noexcept { return slab_; }
    [[nodiscard]] const std::byte* slab_bytes() const noexcept { return slab_; }

    [[nodiscard]] std::span<const std::byte> static_headers_and_body() const noexcept {
        return {slab_bytes() + kInlinePrefixHeadroom, static_hdr_len + body_len};
    }

    [[nodiscard]] std::span<const std::byte> static_headers_only() const noexcept {
        return {slab_bytes() + kInlinePrefixHeadroom, static_hdr_len};
    }

    // Contiguous [cached_prefix | static_hdr | body] span for 1-syscall ::send() on L0 hits.
    [[nodiscard]] std::span<const std::byte> inline_wire_span(bool head_only) const noexcept {
        const size_t start = kInlinePrefixHeadroom - cached_prefix_len;
        const size_t len = cached_prefix_len + static_hdr_len + (head_only ? 0u : body_len);
        return {slab_bytes() + start, len};
    }

    [[nodiscard]] std::string_view inline_prefix_view() const noexcept {
        const size_t start = kInlinePrefixHeadroom - cached_prefix_len;
        return {reinterpret_cast<const char*>(slab_bytes() + start), cached_prefix_len};
    }

    [[nodiscard]] bool write_inline_prefix(std::string_view prefix) const noexcept {
        if (prefix.empty() || prefix.size() > kInlinePrefixHeadroom) {
            cached_prefix_len = 0;
            return false;
        }
        const size_t start = kInlinePrefixHeadroom - prefix.size();
        auto* raw = const_cast<std::byte*>(slab_bytes());
        std::memcpy(raw + start, prefix.data(), prefix.size());
        cached_prefix_len = static_cast<uint16_t>(prefix.size());
        return true;
    }

    [[nodiscard]] int64_t current_age_s(MonotonicNs now_mono_ns) const noexcept {
        const int64_t delta_ns = now_mono_ns > response_mono_ns ? (now_mono_ns - response_mono_ns) : 0;
        const int64_t resident_s = delta_ns / 1'000'000'000LL;
        const int64_t age = corrected_initial_age_s + resident_s;
        if (age < 0) return 0;
        if (age > http::kMaxDeltaSeconds) return http::kMaxDeltaSeconds;
        return age;
    }

    [[nodiscard]] int64_t remaining_ttl_s(MonotonicNs now_mono_ns) const noexcept {
        const int64_t age = current_age_s(now_mono_ns);
        return freshness_lifetime_s > age ? (freshness_lifetime_s - age) : 0;
    }

    [[nodiscard]] bool is_fresh(MonotonicNs now_mono_ns) const noexcept {
        if (fresh_until_mono_ns > 0) {
            return now_mono_ns < fresh_until_mono_ns;
        }
        return freshness_lifetime_s > current_age_s(now_mono_ns);
    }

    [[nodiscard]] size_t total_charge_bytes() const noexcept {
        return sizeof(LocalResponse) + kInlinePrefixHeadroom + static_hdr_len + body_len +
               reason_phrase.capacity() + upstream_via.capacity() +
               etag.capacity() + vary.approx_bytes();
    }

    [[nodiscard]] static bool is_304_relevant_header(std::string_view name) noexcept {
        return ascii_iequals(name, "Date") || ascii_iequals(name, "ETag") ||
               ascii_iequals(name, "Last-Modified") || ascii_iequals(name, "Cache-Control") ||
               ascii_iequals(name, "Expires") || ascii_iequals(name, "Content-Location") ||
               ascii_iequals(name, "Vary");
    }

    [[nodiscard]] static LocalResponse* clone_from(const StoredResponse& src) {
        static_assert(alignof(LocalResponse) <= __STDCPP_DEFAULT_NEW_ALIGNMENT__,
                      "LocalResponse requires standard ::operator new alignment");
        const size_t payload_total = src.static_hdr_len + src.body_len;
        void* mem = ::operator new(sizeof(LocalResponse) + kInlinePrefixHeadroom + payload_total);
        auto* raw_slab = static_cast<std::byte*>(mem) + sizeof(LocalResponse);
        auto* lr = new (mem) LocalResponse();
        lr->slab_ = raw_slab;
        try {
            lr->status_code = src.status_code;
            lr->forbid_stale = src.forbid_stale;
            lr->freshness_lifetime_s = src.freshness_lifetime_s;
            lr->corrected_initial_age_s = src.corrected_initial_age_s;
            lr->response_mono_ns = src.response_mono_ns;
            lr->fresh_until_mono_ns = src.fresh_until_mono_ns;
            lr->static_hdr_len = src.static_hdr_len;
            lr->body_len = src.body_len;
            lr->reason_phrase = src.reason_phrase;
            lr->upstream_via = src.upstream_via;
            lr->etag = src.etag;
            lr->last_modified_epoch_s = src.last_modified_epoch_s;
            lr->vary = src.vary;
        } catch (...) {
            std::destroy_at(lr);
            ::operator delete(mem);
            throw;
        }
        if (payload_total > 0) {
            std::memcpy(lr->slab_bytes() + kInlinePrefixHeadroom, src.storage.get(), payload_total);
        }
        return lr;
    }

    static void destroy(LocalResponse* lr) noexcept {
        if (!lr) return;
        std::destroy_at(lr);
        ::operator delete(static_cast<void*>(lr));
    }
};

class LocalResponsePtr {
public:
    LocalResponsePtr() noexcept = default;
    explicit LocalResponsePtr(LocalResponse* p, bool add_ref = false) noexcept : ptr_(p) {
        if (ptr_ && add_ref) ++ptr_->refcount;
    }
    LocalResponsePtr(const LocalResponsePtr& o) noexcept : ptr_(o.ptr_) {
        if (ptr_) ++ptr_->refcount;
    }
    LocalResponsePtr(LocalResponsePtr&& o) noexcept : ptr_(std::exchange(o.ptr_, nullptr)) {}
    ~LocalResponsePtr() noexcept { reset(); }

    LocalResponsePtr& operator=(LocalResponsePtr o) noexcept {
        std::swap(ptr_, o.ptr_);
        return *this;
    }

    void reset() noexcept {
        if (ptr_ && --ptr_->refcount == 0) {
            LocalResponse::destroy(ptr_);
        }
        ptr_ = nullptr;
    }

    [[nodiscard]] const LocalResponse* get() const noexcept { return ptr_; }
    [[nodiscard]] const LocalResponse* operator->() const noexcept { return ptr_; }
    [[nodiscard]] const LocalResponse& operator*() const noexcept { return *ptr_; }
    [[nodiscard]] explicit operator bool() const noexcept { return ptr_ != nullptr; }

private:
    LocalResponse* ptr_{nullptr};
};

} // namespace httpccache::cache
