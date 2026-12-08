#pragma once

#include "http/cache_control.hpp"
#include "http/types.hpp"
#include "util/clock.hpp"
#include "util/hash.hpp"
#include "util/string_util.hpp"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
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

    [[nodiscard]] bool empty() const noexcept { return header_names.empty(); }

    void recompute_hash() noexcept {
        if (header_names.empty()) {
            vary_sig_hash = 0;
            return;
        }
        std::string buf;
        for (size_t i = 0; i < header_names.size(); ++i) {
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
        vary_sig_hash = hash64(buf);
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
        for (size_t i = 0; i < header_names.size(); ++i) {
            const auto vals = req.all_headers(req_base, header_names[i]);
            const auto& expected = header_values[i];
            if (vals.empty()) {
                if (expected.has_value()) return false;
            } else {
                if (!expected.has_value()) return false;
                if (http::canonicalize_vary_value(header_names[i], vals) != *expected) {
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
    std::vector<http::OwnedHeader> headers; // Cleaned non-hop-by-hop headers (for 304 merge & conditionals)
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
    uint64_t wire_content_length{0};   // Original Content-Length (preserved for HEAD 304)

    // Single exact-sized allocation for 2-iovec writev delivery:
    //   [0 .. static_hdr_len)                : pre-formatted static HTTP headers + "\r\n"
    //   [static_hdr_len .. static_hdr_len+body_len) : raw HTTP body bytes
    std::unique_ptr<std::byte[]> storage;
    size_t static_hdr_len{0};
    size_t body_len{0};

    void update_fresh_until() noexcept {
        if (requires_revalidation || freshness_lifetime_s <= corrected_initial_age_s) {
            fresh_until_mono_ns = response_mono_ns;
            return;
        }
        const int64_t rem_s = freshness_lifetime_s - corrected_initial_age_s;
        constexpr int64_t kMaxSafeSec = (INT64_MAX / 2) / 1'000'000'000LL;
        const int64_t clamped_s = rem_s > kMaxSafeSec ? kMaxSafeSec : rem_s;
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
        size_t total = sizeof(StoredResponse) + 64 + static_hdr_len + body_len +
                       reason_phrase.capacity() + etag.capacity() +
                       last_modified.capacity() + upstream_via.capacity() +
                       vary.approx_bytes();
        total += headers.capacity() * sizeof(http::OwnedHeader);
        for (const auto& h : headers) {
            total += h.name.capacity() + h.value.capacity();
        }
        return total;
    }

    void pack_storage(std::string_view static_headers, std::span<const std::byte> body) {
        static_hdr_len = static_headers.size();
        body_len = body.size();
        storage = std::make_unique_for_overwrite<std::byte[]>(static_hdr_len + body_len);
        if (static_hdr_len > 0) {
            std::memcpy(storage.get(), static_headers.data(), static_hdr_len);
        }
        if (body_len > 0) {
            std::memcpy(storage.get() + static_hdr_len, body.data(), body_len);
        }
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
    // PERF3-H1: Count of in-flight connections still reading [0..kInlinePrefixHeadroom).
    // Suspended connections detach mid-prefix state into dynamic_prefix_, so this is 0 on entry to
    // serve_cached_hit(), letting 64 KiB hits refresh the inline prefix even while refcount > 2!
    mutable uint16_t inline_prefix_readers{0};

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

    // Single contiguous allocation: [0..kInlinePrefixHeadroom) prefix headroom | static_hdr | body
    std::unique_ptr<std::byte[]> storage;
    size_t static_hdr_len{0};
    size_t body_len{0};

    std::string reason_phrase;
    std::string upstream_via;
    std::string etag;
    std::optional<int64_t> last_modified_epoch_s;
    std::vector<http::OwnedHeader> headers; // Only 304-relevant headers (<=7)
    VaryRule vary;

    [[nodiscard]] std::span<const std::byte> static_headers_and_body() const noexcept {
        return {storage.get() + kInlinePrefixHeadroom, static_hdr_len + body_len};
    }

    [[nodiscard]] std::span<const std::byte> static_headers_only() const noexcept {
        return {storage.get() + kInlinePrefixHeadroom, static_hdr_len};
    }

    // Contiguous [cached_prefix | static_hdr | body] span for 1-syscall ::send() on L0 hits.
    [[nodiscard]] std::span<const std::byte> inline_wire_span(bool head_only) const noexcept {
        const size_t start = kInlinePrefixHeadroom - cached_prefix_len;
        const size_t len = cached_prefix_len + static_hdr_len + (head_only ? 0u : body_len);
        return {storage.get() + start, len};
    }

    [[nodiscard]] std::string_view inline_prefix_view() const noexcept {
        const size_t start = kInlinePrefixHeadroom - cached_prefix_len;
        return {reinterpret_cast<const char*>(storage.get() + start), cached_prefix_len};
    }

    [[nodiscard]] bool write_inline_prefix(std::string_view prefix) const noexcept {
        if (prefix.empty() || prefix.size() > kInlinePrefixHeadroom) {
            cached_prefix_len = 0;
            return false;
        }
        const size_t start = kInlinePrefixHeadroom - prefix.size();
        std::memcpy(storage.get() + start, prefix.data(), prefix.size());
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
        size_t total = sizeof(LocalResponse) + kInlinePrefixHeadroom + static_hdr_len + body_len +
                       reason_phrase.capacity() + upstream_via.capacity() +
                       etag.capacity() + vary.approx_bytes();
        total += headers.capacity() * sizeof(http::OwnedHeader);
        for (const auto& h : headers) {
            total += h.name.capacity() + h.value.capacity();
        }
        return total;
    }

    [[nodiscard]] static bool is_304_relevant_header(std::string_view name) noexcept {
        return ascii_iequals(name, "Date") || ascii_iequals(name, "ETag") ||
               ascii_iequals(name, "Last-Modified") || ascii_iequals(name, "Cache-Control") ||
               ascii_iequals(name, "Expires") || ascii_iequals(name, "Content-Location") ||
               ascii_iequals(name, "Vary");
    }

    [[nodiscard]] static LocalResponse* clone_from(const StoredResponse& src) {
        auto* lr = new LocalResponse();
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

        // PERF2-04: Copy only the <=7 headers needed for cache-served 304 responses.
        lr->headers.reserve(std::min<size_t>(src.headers.size(), 7));
        for (const auto& h : src.headers) {
            if (is_304_relevant_header(h.name)) {
                lr->headers.push_back(h);
            }
        }

        const size_t payload_total = src.static_hdr_len + src.body_len;
        lr->storage = std::make_unique_for_overwrite<std::byte[]>(kInlinePrefixHeadroom + payload_total);
        if (payload_total > 0) {
            std::memcpy(lr->storage.get() + kInlinePrefixHeadroom, src.storage.get(), payload_total);
        }
        return lr;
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
            delete ptr_;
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
