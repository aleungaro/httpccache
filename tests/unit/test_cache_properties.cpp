#include "test_framework.hpp"

#include "cache/entry.hpp"
#include "cache/key.hpp"
#include "cache/l0_hot_cache.hpp"
#include "cache/l1_s3fifo.hpp"
#include "cache/l2_disk.hpp"
#include "cache/manager.hpp"
#include "cache/policy.hpp"
#include "config/config.hpp"
#include "http/date.hpp"
#include "http/parser.hpp"
#include "http/serializer.hpp"
#include "util/clock.hpp"
#include "util/string_util.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <format>
#include <future>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <unistd.h>
#include <vector>

using namespace httpccache;
using namespace httpccache::cache;
using namespace httpccache::http;

namespace {

struct SplitMix64 {
    uint64_t state;
    explicit SplitMix64(uint64_t seed) noexcept : state(seed) {}

    uint64_t next() noexcept {
        uint64_t z = (state += 0x9E3779B97F4A7C15ULL);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31);
    }

    uint64_t range(uint64_t n) noexcept { return n == 0 ? 0 : (next() % n); }
    bool chance(uint64_t num, uint64_t den) noexcept { return range(den) < num; }
};

std::span<const std::byte> as_bytes_sv(std::string_view sv) noexcept {
    return std::as_bytes(std::span<const char>{sv.data(), sv.size()});
}

bool serialized_headers_contain(const StoredResponse& resp, std::string_view name) noexcept {
    const std::string_view wire(reinterpret_cast<const char*>(resp.storage.get()),
                                resp.static_hdr_len);
    size_t pos = 0;
    while (pos < wire.size()) {
        const size_t eol = wire.find("\r\n", pos);
        const std::string_view line =
            (eol == std::string_view::npos) ? wire.substr(pos) : wire.substr(pos, eol - pos);
        if (line.empty()) break;
        const size_t colon = line.find(':');
        if (colon != std::string_view::npos && ascii_iequals(line.substr(0, colon), name)) {
            return true;
        }
        if (eol == std::string_view::npos) break;
        pos = eol + 2;
    }
    return false;
}

bool reparse_static_headers(const StoredResponse& resp, bool is_head) {
    std::string raw;
    raw.reserve(32 + resp.static_hdr_len);
    raw += "HTTP/1.1 ";
    raw += std::to_string(resp.status_code);
    raw += " OK\r\n";
    raw.append(reinterpret_cast<const char*>(resp.storage.get()), resp.static_hdr_len);
    HttpParser p(HttpParser::Mode::Response, {}, is_head);
    const auto r = p.consume_head(as_bytes_sv(raw));
    return r.status == HttpParser::StepStatus::HeadComplete &&
           p.head().status_code == resp.status_code;
}

struct TempDirGuard {
    std::string path;
    explicit TempDirGuard(std::string_view tag) {
        static std::atomic<uint64_t> counter{0};
        path = "/tmp/httpccache_prop_" + std::string(tag) + "_" + std::to_string(::getpid()) + "_" +
               std::to_string(counter.fetch_add(1, std::memory_order_relaxed));
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
        std::filesystem::create_directories(path, ec);
    }
    ~TempDirGuard() {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
    TempDirGuard(const TempDirGuard&) = delete;
    TempDirGuard& operator=(const TempDirGuard&) = delete;
};

struct ParsedVersionBody {
    uint64_t ver{0};
    uint32_t key_id{0};
    uint32_t var_id{0};
    int64_t store_wall_s{0};
    int64_t ttl_s{0};
    bool valid{false};
};

std::string encode_version_body(uint64_t ver,
                                uint32_t key_id,
                                uint32_t var_id,
                                int64_t store_wall_s,
                                int64_t ttl_s,
                                size_t target_len) {
    std::string out = std::format("V={};K={};R={};W={};T={};", ver, key_id, var_id, store_wall_s,
                                  ttl_s);
    if (out.size() < target_len) {
        const char pad = static_cast<char>('a' + ((ver + key_id + var_id) % 26));
        out.append(target_len - out.size(), pad);
    }
    return out;
}

ParsedVersionBody decode_version_body(std::span<const std::byte> body) noexcept {
    ParsedVersionBody out{};
    const std::string_view sv(reinterpret_cast<const char*>(body.data()), body.size());
    auto parse_field = [&](std::string_view prefix, int64_t& dst) -> bool {
        const size_t p = sv.find(prefix);
        if (p == std::string_view::npos) return false;
        size_t i = p + prefix.size();
        const size_t semi = sv.find(';', i);
        if (semi == std::string_view::npos || semi == i) return false;
        int64_t val = 0;
        for (; i < semi; ++i) {
            if (sv[i] < '0' || sv[i] > '9') return false;
            val = val * 10 + (sv[i] - '0');
        }
        dst = val;
        return true;
    };
    int64_t v = 0, k = 0, r = 0, w = 0, t = 0;
    if (!parse_field("V=", v) || !parse_field("K=", k) || !parse_field("R=", r) ||
        !parse_field("W=", w) || !parse_field("T=", t)) {
        return out;
    }
    out.ver = static_cast<uint64_t>(v);
    out.key_id = static_cast<uint32_t>(k);
    out.var_id = static_cast<uint32_t>(r);
    out.store_wall_s = w;
    out.ttl_s = t;
    out.valid = true;
    return out;
}

std::shared_ptr<const StoredResponse> make_versioned_response(uint64_t ver,
                                                              uint32_t key_id,
                                                              uint32_t var_id,
                                                              int64_t ttl_s,
                                                              const VaryRule& vary,
                                                              MonotonicNs mono_ns,
                                                              int64_t wall_s,
                                                              size_t body_len) {
    const std::string body_str = encode_version_body(ver, key_id, var_id, wall_s, ttl_s, body_len);
    auto e = std::make_shared<StoredResponse>();
    e->status_code = 200;
    e->reason_phrase = "OK";
    e->etag = std::format("\"v{}\"", ver);
    e->vary = vary;
    e->freshness_lifetime_s = ttl_s;
    e->corrected_initial_age_s = 0;
    e->response_mono_ns = mono_ns;
    e->stored_at_wall_s = wall_s;
    e->expires_at_wall_s = wall_s + ttl_s;
    e->requires_revalidation = (ttl_s == 0);
    e->update_fresh_until();
    e->wire_content_length = body_str.size();
    std::string hdrs = std::format("Content-Type: text/plain\r\nETag: {}\r\nContent-Length: {}\r\n",
                                   e->etag, body_str.size());
    if (!vary.header_names.empty()) {
        hdrs += "Vary: Accept-Encoding\r\n";
    }
    hdrs += "\r\n";
    e->pack_storage(hdrs, as_bytes_sv(body_str));
    return e;
}

} // namespace

// ============================================================================
// Property Test 1: Structured State-Space Fuzzer for RFC 9111 Policy & 304 Merge
// Covers all SetCookiePolicy modes, heuristic freshness, HEAD/GET, Authorization,
// shuffled SSO + heap header layouts, and strict post-condition invariants.
// ============================================================================
TEST(CacheProperties, StorabilityAnd304MergeStateSpace) {
    SplitMix64 rng(0x5A17C0FFEE1611ULL);
    const MonotonicNs t0 = 50'000'000'000LL;
    const int64_t wall0 = 1'700'000'000LL; // Tue, 14 Nov 2023 22:13:20 GMT

    static constexpr uint16_t kStatuses[] = {200, 203, 204, 206, 300, 301, 302, 308, 404, 410, 500};
    static constexpr std::string_view kDateNow = "Tue, 14 Nov 2023 22:13:20 GMT";
    static constexpr std::string_view kDateFuture = "Wed, 21 Oct 2035 07:28:00 GMT";
    static constexpr std::string_view kDatePast = "Mon, 01 Jan 2020 00:00:00 GMT";
    static constexpr std::string_view kDateLm = "Tue, 14 Nov 2023 20:00:00 GMT";
    static constexpr std::string_view kHeapVal =
        "0123456789abcdef0123456789abcdef0123456789abcdef";

    uint64_t stored_count = 0;
    uint64_t merged_count = 0;
    uint64_t evicted_count = 0;

    for (uint64_t trial = 0; trial < 1500; ++trial) {
        config::CacheConfig cfg;
        switch (rng.range(3)) {
            case 0: cfg.set_cookie_policy = config::SetCookiePolicy::NoStore; break;
            case 1: cfg.set_cookie_policy = config::SetCookiePolicy::StripAndStore; break;
            default: cfg.set_cookie_policy = config::SetCookiePolicy::RfcStrict; break;
        }
        cfg.heuristic_freshness_enabled = rng.chance(1, 2);
        cfg.respect_client_cache_control = rng.chance(3, 4);
        const bool peer_trusted = rng.chance(1, 2);
        const bool is_head = rng.chance(1, 5);

        // --- Build Request ---
        bool req_no_store = false;
        bool req_has_auth = false;
        std::string req_raw = std::string(is_head ? "HEAD " : "GET ") + "/item/" +
                              std::to_string(trial % 17) + " HTTP/1.1\r\nHost: example.com\r\n";
        if (rng.chance(1, 6)) {
            req_has_auth = true;
            req_raw += "Authorization: Bearer tok123\r\n";
        }
        if (rng.chance(1, 5)) {
            req_raw += "Cookie: session=abc\r\n";
        }
        if (rng.chance(1, 2)) {
            static constexpr std::string_view kAEs[] = {"", "gzip", "br", "gzip, br;q=0"};
            req_raw += "Accept-Encoding: ";
            req_raw += kAEs[rng.range(4)];
            req_raw += "\r\n";
        }
        if (rng.chance(1, 3)) {
            req_raw += "Accept-Language: en-US\r\n";
        }
        if (rng.chance(1, 4)) {
            static constexpr std::string_view kReqCCs[] = {
                "no-store", "no-cache", "max-age=0", "max-age=30",
                "max-stale=60", "min-fresh=15", "only-if-cached",
            };
            const auto cc = kReqCCs[rng.range(7)];
            if (cc == "no-store") req_no_store = true;
            req_raw += "Cache-Control: ";
            req_raw += cc;
            req_raw += "\r\n";
        }
        if (rng.chance(1, 3)) {
            static constexpr std::string_view kINMs[] = {"\"e1\"", "W/\"e1\"", "\"other\"", "*"};
            req_raw += "If-None-Match: ";
            req_raw += kINMs[rng.range(4)];
            req_raw += "\r\n";
        }
        if (rng.chance(1, 6)) {
            static constexpr std::string_view kIMs[] = {"\"e1\"", "W/\"e1\"", "\"other\""};
            req_raw += "If-Match: ";
            req_raw += kIMs[rng.range(3)];
            req_raw += "\r\n";
        }
        req_raw += "\r\n";

        HttpParser req_p(HttpParser::Mode::Request);
        ASSERT_EQ(req_p.consume_head(as_bytes_sv(req_raw)).status,
                  HttpParser::StepStatus::HeadComplete);

        // --- Build Origin Response with Shuffled SSO + Heap Headers ---
        const uint16_t status = kStatuses[rng.range(std::size(kStatuses))];
        const bool has_body = (!is_head && status != 204);
        const std::string body_str = has_body ? ("body-" + std::to_string(trial)) : std::string{};
        const bool omit_head_cl = (is_head && rng.chance(1, 2));

        bool resp_no_store = false;
        bool resp_bare_private = false;
        bool resp_allows_auth = false;
        bool resp_has_set_cookie = false;
        bool resp_vary_star = false;
        std::string orig_etag;

        std::vector<std::pair<std::string, std::string>> hdrs;
        if (!omit_head_cl && status != 204) {
            hdrs.emplace_back("Content-Length", std::to_string(body_str.size()));
        } else if (omit_head_cl && status != 204) {
            hdrs.emplace_back("Transfer-Encoding", "chunked");
        }
        if (rng.chance(2, 3)) {
            hdrs.emplace_back("Date", std::string(kDateNow));
        }
        if (rng.chance(1, 2)) {
            resp_has_set_cookie = true;
            hdrs.emplace_back("Set-Cookie", rng.chance(1, 2) ? "s=1" : ("sid=" + std::string(kHeapVal)));
            if (rng.chance(1, 3)) {
                hdrs.emplace_back("Set-Cookie", "b=2");
            }
        }
        if (rng.chance(3, 4)) {
            std::vector<std::string_view> toks;
            if (rng.chance(1, 8)) { toks.push_back("no-store"); resp_no_store = true; }
            if (rng.chance(1, 8)) { toks.push_back("private"); resp_bare_private = true; }
            if (rng.chance(1, 7)) { toks.push_back("private=\"X-Priv\""); }
            if (rng.chance(1, 5)) { toks.push_back("no-cache"); }
            if (rng.chance(1, 7)) { toks.push_back("no-cache=\"X-Nc\""); }
            if (rng.chance(1, 3)) { toks.push_back("public"); resp_allows_auth = true; }
            if (rng.chance(1, 4)) { toks.push_back("must-revalidate"); resp_allows_auth = true; }
            if (rng.chance(1, 3)) {
                static constexpr std::string_view kMAs[] = {"max-age=0", "max-age=10", "max-age=120"};
                toks.push_back(kMAs[rng.range(3)]);
            }
            if (rng.chance(1, 4)) {
                toks.push_back(rng.chance(1, 2) ? "s-maxage=0" : "s-maxage=45");
                resp_allows_auth = true;
            }
            if (!toks.empty()) {
                std::string cc;
                for (size_t i = 0; i < toks.size(); ++i) {
                    if (i > 0) cc += ", ";
                    cc += toks[i];
                }
                hdrs.emplace_back("Cache-Control", std::move(cc));
            }
        }
        if (rng.chance(1, 2)) {
            static constexpr std::string_view kExps[] = {kDateFuture, kDatePast, "0", "-1"};
            hdrs.emplace_back("Expires", std::string(kExps[rng.range(4)]));
        }
        if (rng.chance(1, 2)) {
            hdrs.emplace_back("Last-Modified", rng.chance(2, 3) ? std::string(kDateLm) : "short");
        }
        if (rng.chance(2, 3)) {
            orig_etag = rng.chance(1, 2) ? "\"e1\"" : "W/\"e1\"";
            hdrs.emplace_back("ETag", orig_etag);
        }
        if (rng.chance(1, 2)) {
            static constexpr std::string_view kVarys[] = {
                "Accept-Encoding", "Accept-Encoding, Accept-Language", "*",
                "X-Forwarded-For", "Connection",
            };
            const auto v = kVarys[rng.range(5)];
            if (v == "*") resp_vary_star = true;
            hdrs.emplace_back("Vary", std::string(v));
        }
        if (rng.chance(1, 3)) {
            hdrs.emplace_back("Age", rng.chance(1, 2) ? "0" : "15");
        }
        if (rng.chance(1, 3)) {
            hdrs.emplace_back("Connection", rng.chance(1, 2) ? "X-Hop" : "X-Hop, Vary");
            hdrs.emplace_back("X-Hop", "drop-me");
        }
        // Always include a heap-allocated header to stress SSO/heap shift boundaries.
        hdrs.emplace_back("X-Heap-Pad", std::string(kHeapVal));

        // Shuffle header order via Fisher-Yates
        for (size_t i = hdrs.size(); i > 1; --i) {
            const size_t j = static_cast<size_t>(rng.range(i));
            std::swap(hdrs[i - 1], hdrs[j]);
        }

        std::string resp_raw = std::format("HTTP/1.1 {} OK\r\n", status);
        for (const auto& [hn, hv] : hdrs) {
            resp_raw += hn;
            resp_raw += ": ";
            resp_raw += hv;
            resp_raw += "\r\n";
        }
        resp_raw += "\r\n";

        HttpParser resp_p(HttpParser::Mode::Response, {}, is_head);
        ASSERT_EQ(resp_p.consume_head(as_bytes_sv(resp_raw)).status,
                  HttpParser::StepStatus::HeadComplete);

        const auto dec = evaluate_storability(
            req_p.head(), req_p.head_buf(), resp_p.head(), resp_p.head_buf(),
            body_str.size(), /*response_complete=*/true, t0 - 5'000'000LL, t0, wall0, cfg,
            peer_trusted);

        // --- Invariants on evaluate_storability ---
        if (req_no_store || resp_no_store || resp_bare_private || resp_vary_star ||
            status == 206 || status == 500) {
            EXPECT_FALSE(dec.should_store);
        }
        if (cfg.set_cookie_policy == config::SetCookiePolicy::NoStore && resp_has_set_cookie) {
            EXPECT_FALSE(dec.should_store);
        }
        if (req_has_auth && !resp_allows_auth) {
            EXPECT_FALSE(dec.should_store);
        }

        if (!dec.should_store) {
            continue;
        }
        ++stored_count;

        auto stored = build_stored_response(
            resp_p.head(), resp_p.head_buf(), as_bytes_sv(body_str), dec, t0, wall0, is_head);
        ASSERT_TRUE(stored != nullptr);

        EXPECT_GE(stored->freshness_lifetime_s, 0);
        EXPECT_LE(stored->freshness_lifetime_s, http::kMaxDeltaSeconds);
        EXPECT_GE(stored->corrected_initial_age_s, 0);
        EXPECT_LE(stored->corrected_initial_age_s, http::kMaxDeltaSeconds);
        if (stored->requires_revalidation ||
            stored->freshness_lifetime_s <= stored->corrected_initial_age_s) {
            EXPECT_EQ(stored->fresh_until_mono_ns, 0);
            EXPECT_FALSE(stored->is_fresh(t0 - 1'000'000LL));
            EXPECT_FALSE(stored->is_fresh(t0));
        }
        if (cfg.set_cookie_policy == config::SetCookiePolicy::StripAndStore) {
            EXPECT_FALSE(serialized_headers_contain(*stored, "Set-Cookie"));
        }
        EXPECT_FALSE(serialized_headers_contain(*stored, "X-Hop"));
        EXPECT_TRUE(reparse_static_headers(*stored, is_head));

        // Exercise reuse & client conditionals across negative skew and future offsets.
        for (const int64_t dt_ns : {-1'000'000LL, 0LL, 10'000'000'000LL, 1'000'000'000'000LL}) {
            (void)evaluate_reuse(
                req_p.head(), req_p.head_buf(), stored->freshness_lifetime_s,
                stored->current_age_s(t0 + dt_ns), stored->requires_revalidation,
                stored->forbid_stale, cfg);
        }
        (void)evaluate_client_conditionals(
            req_p.head(), req_p.head_buf(), stored->status_code, stored->etag,
            stored->last_modified_epoch_s);

        // --- Build Independent Shuffled 304 Not Modified ---
        bool r304_no_store = false;
        bool r304_bare_private = false;
        bool r304_has_set_cookie = false;
        bool r304_vary_star = false;
        bool r304_weak_to_strong = false;
        bool r304_etag_mismatch = false;
        std::optional<std::string> r304_lm;

        std::vector<std::pair<std::string, std::string>> h304;
        if (rng.chance(1, 2)) {
            r304_has_set_cookie = true;
            h304.emplace_back("Set-Cookie", rng.chance(1, 2) ? "sid=9" : ("k=" + std::string(kHeapVal)));
        }
        if (rng.chance(1, 2)) {
            // Mix SSO ("short") and full HTTP date to aggressively test SSO string_view survival!
            std::string lm = rng.chance(1, 2) ? "short" : std::string(kDateLm);
            r304_lm = lm;
            h304.emplace_back("Last-Modified", std::move(lm));
        }
        if (rng.chance(1, 2)) {
            static constexpr std::string_view kExps[] = {"0", "-1", kDateFuture, kDatePast};
            h304.emplace_back("Expires", std::string(kExps[rng.range(4)]));
            if (rng.chance(1, 4)) {
                h304.emplace_back("Expires", "0");
            }
        }
        if (rng.chance(2, 3)) {
            std::vector<std::string_view> toks;
            if (rng.chance(1, 8)) { toks.push_back("no-store"); r304_no_store = true; }
            if (rng.chance(1, 8)) { toks.push_back("private"); r304_bare_private = true; }
            if (rng.chance(1, 6)) { toks.push_back("no-cache"); }
            if (rng.chance(1, 3)) {
                static constexpr std::string_view kMAs[] = {"max-age=0", "max-age=90"};
                toks.push_back(kMAs[rng.range(2)]);
            }
            if (rng.chance(1, 4)) { toks.push_back("s-maxage=30"); }
            if (rng.chance(1, 4)) { toks.push_back("public"); }
            if (!toks.empty()) {
                std::string cc;
                for (size_t i = 0; i < toks.size(); ++i) {
                    if (i > 0) cc += ", ";
                    cc += toks[i];
                }
                h304.emplace_back("Cache-Control", std::move(cc));
            }
        }
        if (rng.chance(2, 3)) {
            const uint64_t mode = rng.range(4);
            std::string et;
            if (mode == 0 && !orig_etag.empty()) {
                et = orig_etag;
            } else if (mode == 1) {
                et = "\"e1\"";
                if (orig_etag == "W/\"e1\"") r304_weak_to_strong = true;
                if (orig_etag.empty()) r304_etag_mismatch = true; // absent -> strong rejected
            } else if (mode == 2) {
                et = "W/\"e1\"";
                if (orig_etag.empty()) r304_etag_mismatch = true; // absent -> weak rejected
            } else {
                et = "\"different\"";
                r304_etag_mismatch = true;
            }
            h304.emplace_back("ETag", std::move(et));
        }
        if (rng.chance(1, 3)) {
            static constexpr std::string_view kV304[] = {
                "Accept-Encoding", "Accept-Language", "*", "X-Forwarded-For",
            };
            const auto v = kV304[rng.range(4)];
            if (v == "*") r304_vary_star = true;
            h304.emplace_back("Vary", std::string(v));
        }
        if (rng.chance(1, 3)) {
            // Buggy origin 304 sending Content-Length: 0 must NEVER clobber stored wire_content_length.
            h304.emplace_back("Content-Length", "0");
        }
        if (rng.chance(1, 3)) {
            h304.emplace_back("Connection", "X-Hop304, Vary");
            h304.emplace_back("X-Hop304", "strip-me");
        }
        h304.emplace_back("X-Next-Heap", std::string(kHeapVal));

        for (size_t i = h304.size(); i > 1; --i) {
            const size_t j = static_cast<size_t>(rng.range(i));
            std::swap(h304[i - 1], h304[j]);
        }

        std::string r304_raw = "HTTP/1.1 304 Not Modified\r\n";
        for (const auto& [hn, hv] : h304) {
            r304_raw += hn;
            r304_raw += ": ";
            r304_raw += hv;
            r304_raw += "\r\n";
        }
        r304_raw += "\r\n";

        HttpParser r304_p(HttpParser::Mode::Response, {}, is_head);
        ASSERT_EQ(r304_p.consume_head(as_bytes_sv(r304_raw)).status,
                  HttpParser::StepStatus::HeadComplete);

        const MonotonicNs t1 = t0 + 20'000'000'000LL;
        const int64_t wall1 = wall0 + 20;
        const auto m = merge_304_response(
            *stored, req_p.head(), req_p.head_buf(), r304_p.head(), r304_p.head_buf(),
            t1 - 2'000'000LL, t1, wall1, cfg, peer_trusted);

        if (r304_weak_to_strong || r304_etag_mismatch) {
            EXPECT_TRUE(m.etag_mismatch);
            EXPECT_TRUE(m.updated == nullptr);
            continue;
        }

        ASSERT_TRUE(m.updated != nullptr);
        ++merged_count;
        if (m.should_evict) ++evicted_count;

        EXPECT_EQ(m.updated->status_code, stored->status_code);
        EXPECT_EQ(m.updated->wire_content_length, stored->wire_content_length);
        EXPECT_EQ(m.updated->body_bytes().size(), stored->body_bytes().size());
        if (!stored->body_bytes().empty()) {
            EXPECT_EQ(std::memcmp(m.updated->body_bytes().data(), stored->body_bytes().data(),
                                  stored->body_bytes().size()),
                      0);
        }
        EXPECT_GE(m.updated->freshness_lifetime_s, 0);
        EXPECT_LE(m.updated->freshness_lifetime_s, http::kMaxDeltaSeconds);
        EXPECT_GE(m.updated->corrected_initial_age_s, 0);
        EXPECT_LE(m.updated->corrected_initial_age_s, http::kMaxDeltaSeconds);

        if (m.updated->requires_revalidation ||
            m.updated->freshness_lifetime_s <= m.updated->corrected_initial_age_s) {
            EXPECT_EQ(m.updated->fresh_until_mono_ns, 0);
            EXPECT_FALSE(m.updated->is_fresh(t1 - 1'000'000LL));
            EXPECT_FALSE(m.updated->is_fresh(t1));
        }

        if (r304_no_store || r304_bare_private || r304_vary_star) {
            EXPECT_TRUE(m.should_evict);
        }
        if (cfg.set_cookie_policy == config::SetCookiePolicy::NoStore && r304_has_set_cookie) {
            EXPECT_TRUE(m.should_evict);
        }
        if (cfg.set_cookie_policy == config::SetCookiePolicy::StripAndStore) {
            EXPECT_FALSE(serialized_headers_contain(*m.updated, "Set-Cookie"));
        }
        EXPECT_FALSE(serialized_headers_contain(*m.updated, "X-Hop304"));
        if (r304_lm.has_value()) {
            EXPECT_EQ(m.updated->last_modified, *r304_lm);
        }
        EXPECT_TRUE(reparse_static_headers(*m.updated, is_head));
    }

    // Confirm the generator actually hit all deep state-space branches!
    EXPECT_GT(stored_count, 200u);
    EXPECT_GT(merged_count, 100u);
    EXPECT_GT(evicted_count, 30u);
}

// ============================================================================
// Property Test 2A: Deterministic Randomized Interleaving & Restart Linearizability
// Exercises L0 (2 workers), tight L1 S3-FIFO, tight 2-segment L2 ring buffer with
// frequent wraps/rescues, Vary variants, delayed origin writes, delayed L2 reads,
// invalidations, clock advances, and mid-run restarts against an exact oracle.
// ============================================================================
TEST(CacheProperties, L0L1L2RandomizedLinearizabilityAndRestart) {
    TempDirGuard tmp("l012_lin");
    FakeClock clk(1'700'000'000LL, 10'000'000'000LL);

    config::CacheConfig ccfg;
    ccfg.l0.enabled = true;
    ccfg.l0.max_bytes_per_worker = 16 * 1024;
    ccfg.l0.max_object_bytes = 8 * 1024;
    ccfg.l0.max_entries_per_worker = 3;
    ccfg.l1.shards = 1;
    ccfg.l1.max_bytes = 24 * 1024; // Working set (~60 KiB) > L1 -> constant Main->L2 demotions!
    ccfg.max_object_bytes = 8 * 1024;
    ccfg.l2.enabled = true;
    ccfg.l2.dir = tmp.path;
    ccfg.l2.segment_size = 64 * 1024;
    ccfg.l2.max_bytes = 128 * 1024; // 2 segments -> frequent ring wraps & wrap-rescue!
    ccfg.l2.reader_threads = 2;
    ccfg.l2.min_ttl = std::chrono::milliseconds(1000);

    // 8 keys: k0..k5 use Vary: Accept-Encoding (2 variants: gzip, br); k6..k7 are un-varied.
    constexpr uint32_t kNumKeys = 8;
    struct KeyDef {
        PrimaryKey pk;
        uint32_t num_variants;
    };
    const std::array<KeyDef, kNumKeys> keys = {{
        {build_primary_key(Method::Get, "http", "a.com", "/k0"), 2},
        {build_primary_key(Method::Get, "http", "a.com", "/k1"), 2},
        {build_primary_key(Method::Get, "http", "a.com", "/k2"), 2},
        {build_primary_key(Method::Get, "http", "a.com", "/k3"), 2},
        {build_primary_key(Method::Get, "http", "a.com", "/k4"), 2},
        {build_primary_key(Method::Get, "http", "a.com", "/k5"), 2},
        {build_primary_key(Method::Get, "http", "a.com", "/plain6"), 1},
        {build_primary_key(Method::Get, "http", "a.com", "/plain7"), 1},
    }};

    VaryRule vr_none;
    VaryRule vr_gzip;
    vr_gzip.header_names = {"accept-encoding"};
    vr_gzip.header_values = {std::string("gzip")};
    vr_gzip.recompute_hash();
    VaryRule vr_br;
    vr_br.header_names = {"accept-encoding"};
    vr_br.header_values = {std::string("br")};
    vr_br.recompute_hash();

    auto vary_for = [&](uint32_t k, uint32_t v) -> const VaryRule& {
        if (keys[k].num_variants == 1) return vr_none;
        return (v == 0) ? vr_gzip : vr_br;
    };
    auto req_raw_for = [&](uint32_t k, uint32_t v) -> std::string {
        const std::string path = (k < 6) ? ("/k" + std::to_string(k))
                                         : ("/plain" + std::to_string(k));
        std::string r = "GET " + path + " HTTP/1.1\r\nHost: a.com\r\n";
        if (keys[k].num_variants > 1) {
            r += (v == 0) ? "Accept-Encoding: gzip\r\n" : "Accept-Encoding: br\r\n";
        }
        r += "\r\n";
        return r;
    };
    auto l2_hdrs_for = [&](uint32_t k, uint32_t v) -> std::vector<OwnedHeader> {
        if (keys[k].num_variants == 1) return {};
        return {OwnedHeader{.name = "Accept-Encoding", .value = (v == 0) ? "gzip" : "br"}};
    };

    struct SlotOracle {
        uint64_t min_allowed_ver{0}; // Latest committed/linearized version (or > invalidated)
        uint64_t last_inval_ver{0};  // Highest version existing at time of last invalidate_keys
        uint64_t write_seq{0};       // Number of committed fresh writes to this slot
    };
    std::array<std::array<SlotOracle, 2>, kNumKeys> oracle{};
    uint64_t global_ver = 0;

    struct DelayedOriginWrite {
        uint32_t k;
        uint32_t v;
        uint64_t expected_epoch;
        uint64_t start_write_seq;
        uint64_t start_inval_ver;
        bool started_cold;
        std::shared_ptr<const StoredResponse> resp;
    };
    struct DelayedL2Promo {
        uint32_t k;
        uint32_t v;
        uint64_t expected_epoch;
        std::shared_ptr<const StoredResponse> resp;
    };

    std::vector<DelayedOriginWrite> delayed_origins;
    std::vector<DelayedL2Promo> delayed_l2_promos;

    auto verify_hit = [&](uint32_t k, uint32_t v, const StoredResponse& resp,
                          std::string_view tier) {
        (void)tier;
        const auto parsed = decode_version_body(resp.body_bytes());
        ASSERT_TRUE(parsed.valid);
        EXPECT_EQ(parsed.key_id, k);
        EXPECT_EQ(parsed.var_id, v);
        // Strict linearizability: NEVER resurrect an invalidated or superseded version!
        EXPECT_GT(parsed.ver, oracle[k][v].last_inval_ver);
        EXPECT_GE(parsed.ver, oracle[k][v].min_allowed_ver);

        // RFC 9111 Age exactness (catches V169-HIGH-01 wrap-rescue double-counting!):
        const int64_t expected_age = std::max<int64_t>(0, clk.now_wall_epoch_s() - parsed.store_wall_s);
        const int64_t actual_age = resp.current_age_s(clk.now_mono_ns());
        EXPECT_LE(std::abs(actual_age - expected_age), 1);
    };

    auto mgr = std::make_unique<CacheManager>(ccfg, clk);
    ASSERT_OK(mgr->start());
    auto l0_a = mgr->create_l0_cache();
    auto l0_b = mgr->create_l0_cache();

    SplitMix64 rng(0xC0FFEE991611ULL);
    uint64_t l0_hits = 0;
    uint64_t l1_hits = 0;
    uint64_t l2_hits = 0;
    uint64_t delayed_l2_rejected = 0;
    uint64_t restarts = 0;

    // Warm-up pass: populate every slot, touch it once in L1 Small (so S3-FIFO promotes to Main
    // and demotes to L2 on eviction!), and flush L2 so randomized steps immediately hit all 3 tiers.
    for (uint32_t wk = 0; wk < kNumKeys; ++wk) {
        for (uint32_t wv = 0; wv < keys[wk].num_variants; ++wv) {
            const uint64_t ver = ++global_ver;
            auto resp = make_versioned_response(ver, wk, wv, 300, vary_for(wk, wv),
                                                clk.now_mono_ns(), clk.now_wall_epoch_s(), 3584);
            ASSERT_EQ(mgr->store_detailed(keys[wk].pk, resp, std::nullopt, nullptr,
                                          clk.now_mono_ns(), clk.now_wall_epoch_s()),
                      StoreStatus::Stored);
            oracle[wk][wv].min_allowed_ver = ver;
            oracle[wk][wv].write_seq += 1;

            const std::string rraw = req_raw_for(wk, wv);
            HttpParser rp(HttpParser::Mode::Request);
            ASSERT_EQ(rp.consume_head(as_bytes_sv(rraw)).status,
                      HttpParser::StepStatus::HeadComplete);
            (void)mgr->l1().lookup(keys[wk].pk, rp.head(), rp.head_buf(), clk.now_mono_ns());
        }
    }
    mgr->l2()->flush_writes_for_test();

    for (uint32_t step = 0; step < 600; ++step) {
        const uint32_t k = static_cast<uint32_t>(rng.range(kNumKeys));
        const uint32_t v = static_cast<uint32_t>(rng.range(keys[k].num_variants));
        const uint64_t op = rng.range(100);

        if (op < 36) {
            // Fresh origin write (3..4.5 KiB so L1 fills & demotes to L2, and L2 wraps!)
            const uint64_t ver = ++global_ver;
            const int64_t ttl_s = rng.chance(1, 8) ? 2 : 300; // Mix short TTL (expires) and long TTL
            const size_t body_len = 3072 + static_cast<size_t>(rng.range(1536));
            auto resp = make_versioned_response(ver, k, v, ttl_s, vary_for(k, v),
                                                clk.now_mono_ns(), clk.now_wall_epoch_s(), body_len);
            const uint64_t ep = mgr->l1().current_epoch(keys[k].pk.hash);
            const auto st = mgr->store_detailed(keys[k].pk, resp, ep, nullptr,
                                                clk.now_mono_ns(), clk.now_wall_epoch_s());
            ASSERT_EQ(st, StoreStatus::Stored);
            oracle[k][v].min_allowed_ver = ver;
            oracle[k][v].write_seq += 1;
            if ((step % 6) == 0) {
                mgr->l2()->flush_writes_for_test();
            }
        } else if (op < 70) {
            // Full L0 -> L1 -> L2 lookup + promotion path (alternating between 2 workers' L0s)
            auto& l0 = rng.chance(1, 2) ? *l0_a : *l0_b;
            const std::string rraw = req_raw_for(k, v);
            HttpParser rp(HttpParser::Mode::Request);
            ASSERT_EQ(rp.consume_head(as_bytes_sv(rraw)).status,
                      HttpParser::StepStatus::HeadComplete);

            if (auto hit0 = l0.lookup(keys[k].pk, rp.head(), rp.head_buf(), clk.now_mono_ns())) {
                ++l0_hits;
                const auto parsed = decode_version_body(
                    hit0->static_headers_and_body().subspan(hit0->static_hdr_len));
                ASSERT_TRUE(parsed.valid);
                EXPECT_EQ(parsed.key_id, k);
                EXPECT_EQ(parsed.var_id, v);
                EXPECT_GT(parsed.ver, oracle[k][v].last_inval_ver);
                EXPECT_GE(parsed.ver, oracle[k][v].min_allowed_ver);
                const int64_t expected_age =
                    std::max<int64_t>(0, clk.now_wall_epoch_s() - parsed.store_wall_s);
                const int64_t actual_age = hit0->current_age_s(clk.now_mono_ns());
                EXPECT_LE(std::abs(actual_age - expected_age), 1);
            } else {
                const auto l1_res = mgr->l1().lookup(keys[k].pk, rp.head(), rp.head_buf(),
                                                     clk.now_mono_ns());
                if (l1_res.status == L1LookupResult::Status::Hit && l1_res.response) {
                    ++l1_hits;
                    verify_hit(k, v, *l1_res.response, "L1");
                    if (l1_res.response->is_fresh(clk.now_mono_ns())) {
                        l0.promote(keys[k].pk, l1_res.observed_epoch, *l1_res.response);
                    }
                } else {
                    const uint64_t ep_before = mgr->l1().current_epoch(keys[k].pk.hash);
                    std::promise<L2ReadResult> prom;
                    auto fut = prom.get_future();
                    if (mgr->l2()->try_enqueue_read(
                            keys[k].pk, l2_hdrs_for(k, v),
                            [&](L2ReadResult r) { prom.set_value(std::move(r)); })) {
                        auto l2r = fut.get();
                        if (l2r.hit && l2r.response) {
                            ++l2_hits;
                            verify_hit(k, v, *l2r.response, "L2");
                            // Either promote now OR stash for delayed promotion (V1610-HIGH-02!)
                            if (delayed_l2_promos.size() < 6 && rng.chance(1, 2)) {
                                delayed_l2_promos.push_back(
                                    DelayedL2Promo{k, v, ep_before, std::move(l2r.response)});
                            } else {
                                (void)mgr->store_detailed(keys[k].pk, l2r.response, ep_before,
                                                          nullptr, clk.now_mono_ns(),
                                                          clk.now_wall_epoch_s());
                            }
                        }
                    }
                }
            }
        } else if (op < 77) {
            // Capture a delayed origin write to replay later (tests epoch guard against races)
            if (delayed_origins.size() < 6) {
                const uint64_t ver = ++global_ver;
                auto resp = make_versioned_response(ver, k, v, 300, vary_for(k, v),
                                                    clk.now_mono_ns(), clk.now_wall_epoch_s(), 2048);
                const uint64_t ep = mgr->l1().current_epoch(keys[k].pk.hash);
                // Check if key is currently absent from both L1 and L2 (cold miss).
                const std::string rraw = req_raw_for(k, v);
                HttpParser rp(HttpParser::Mode::Request);
                ASSERT_EQ(rp.consume_head(as_bytes_sv(rraw)).status,
                          HttpParser::StepStatus::HeadComplete);
                const bool in_l1 = (mgr->l1().lookup(keys[k].pk, rp.head(), rp.head_buf(),
                                                     clk.now_mono_ns()).status ==
                                    L1LookupResult::Status::Hit);
                const bool in_l2 = mgr->l2()->may_contain(keys[k].pk.hash, clk.now_wall_epoch_s());
                delayed_origins.push_back(DelayedOriginWrite{
                    k, v, ep, oracle[k][v].write_seq, oracle[k][v].last_inval_ver,
                    (!in_l1 && !in_l2), std::move(resp)});
            }
        } else if (op < 85) {
            // Replay a delayed L2 promotion (must NEVER overwrite newer L1 or resurrect invalidated!)
            if (!delayed_l2_promos.empty()) {
                auto job = std::move(delayed_l2_promos.back());
                delayed_l2_promos.pop_back();
                const auto parsed = decode_version_body(job.resp->body_bytes());
                ASSERT_TRUE(parsed.valid);
                const auto st = mgr->store_detailed(keys[job.k].pk, job.resp, job.expected_epoch,
                                                    nullptr, clk.now_mono_ns(),
                                                    clk.now_wall_epoch_s());
                if (parsed.ver < oracle[job.k][job.v].min_allowed_ver ||
                    parsed.ver <= oracle[job.k][job.v].last_inval_ver) {
                    EXPECT_EQ(st, StoreStatus::EpochMismatch);
                    ++delayed_l2_rejected;
                }
            } else if (!delayed_origins.empty()) {
                auto job = std::move(delayed_origins.back());
                delayed_origins.pop_back();
                const auto parsed = decode_version_body(job.resp->body_bytes());
                ASSERT_TRUE(parsed.valid);
                const auto st = mgr->store_detailed(keys[job.k].pk, job.resp, job.expected_epoch,
                                                    nullptr, clk.now_mono_ns(),
                                                    clk.now_wall_epoch_s());
                const bool invalidated_since =
                    (oracle[job.k][job.v].last_inval_ver > job.start_inval_ver);
                const uint64_t writes_since = oracle[job.k][job.v].write_seq - job.start_write_seq;
                const bool valid_cold_concurrent =
                    (job.started_cold && !invalidated_since && writes_since == 1);
                if (invalidated_since ||
                    (parsed.ver < oracle[job.k][job.v].min_allowed_ver && !valid_cold_concurrent)) {
                    EXPECT_EQ(st, StoreStatus::EpochMismatch);
                } else if (st == StoreStatus::Stored) {
                    oracle[job.k][job.v].min_allowed_ver = parsed.ver;
                    oracle[job.k][job.v].write_seq += 1;
                }
            }
        } else if (op < 90) {
            // RFC 9111 §4.4 Invalidate key (wipes all variants of keys[k])
            const PrimaryKey arr[1] = {keys[k].pk};
            mgr->invalidate_keys(arr);
            for (uint32_t vi = 0; vi < keys[k].num_variants; ++vi) {
                oracle[k][vi].last_inval_ver = global_ver;
                oracle[k][vi].min_allowed_ver = global_ver + 1;
            }
            if (rng.chance(1, 2)) {
                l0_a->reap_stale_epochs();
                l0_b->reap_stale_epochs();
            }
        } else if (op < 96) {
            // Advance clock by 1..4s (triggers short-TTL expirations & tests Age continuity)
            clk.advance(std::chrono::seconds(1 + rng.range(4)));
            mgr->l2()->flush_writes_for_test();
        } else {
            // Full L2 restart mid-run! Verify every surviving variant obeys linearizability + Age!
            ++restarts;
            delayed_origins.clear();
            delayed_l2_promos.clear();
            mgr->l2()->flush_writes_for_test();
            l0_a.reset();
            l0_b.reset();
            mgr->shutdown();
            mgr.reset();

            mgr = std::make_unique<CacheManager>(ccfg, clk);
            ASSERT_OK(mgr->start());
            l0_a = mgr->create_l0_cache();
            l0_b = mgr->create_l0_cache();

            for (uint32_t rk = 0; rk < kNumKeys; ++rk) {
                for (uint32_t rv = 0; rv < keys[rk].num_variants; ++rv) {
                    std::promise<L2ReadResult> prom;
                    auto fut = prom.get_future();
                    if (mgr->l2()->try_enqueue_read(
                            keys[rk].pk, l2_hdrs_for(rk, rv),
                            [&](L2ReadResult r) { prom.set_value(std::move(r)); })) {
                        auto l2r = fut.get();
                        if (l2r.hit && l2r.response) {
                            verify_hit(rk, rv, *l2r.response, "L2-restart");
                        }
                    }
                }
            }
        }
    }

    mgr->l2()->flush_writes_for_test();
    l0_a.reset();
    l0_b.reset();
    mgr->shutdown();

    // Confirm we actually exercised L0, L1, L2, and restarts!
    EXPECT_GT(l0_hits + l1_hits, 20u);
    EXPECT_GT(l2_hits, 5u);
    EXPECT_GE(restarts, 1u);
    (void)delayed_l2_rejected;
}

// ============================================================================
// Property Test 2B: Multi-Threaded Concurrent L0/L1/L2 Coherence & TSan Stress
// 4 worker threads concurrently performing L0/L1/L2 lookups, promotions, fresh
// stores, invalidations, and live L1 budget resizes with barrier invalidation checks.
// ============================================================================
TEST(CacheProperties, L0L1L2ConcurrentMultiWorkerCoherence) {
    TempDirGuard tmp("l012_mt");
    SystemClock clk;

    config::CacheConfig ccfg;
    ccfg.l0.enabled = true;
    ccfg.l0.max_bytes_per_worker = 32 * 1024;
    ccfg.l0.max_object_bytes = 8 * 1024;
    ccfg.l0.max_entries_per_worker = 8;
    ccfg.l1.shards = 4;
    ccfg.l1.max_bytes = 32 * 1024;
    ccfg.max_object_bytes = 8 * 1024;
    ccfg.l2.enabled = true;
    ccfg.l2.dir = tmp.path;
    ccfg.l2.segment_size = 64 * 1024;
    ccfg.l2.max_bytes = 256 * 1024;
    ccfg.l2.reader_threads = 2;
    ccfg.l2.min_ttl = std::chrono::milliseconds(1000);

    CacheManager mgr(ccfg, clk);
    ASSERT_OK(mgr.start());

    const std::array<PrimaryKey, 4> keys = {{
        build_primary_key(Method::Get, "http", "mt.com", "/r0"),
        build_primary_key(Method::Get, "http", "mt.com", "/r1"),
        build_primary_key(Method::Get, "http", "mt.com", "/r2"),
        build_primary_key(Method::Get, "http", "mt.com", "/r3"),
    }};

    VaryRule vr_gzip;
    vr_gzip.header_names = {"accept-encoding"};
    vr_gzip.header_values = {std::string("gzip")};
    vr_gzip.recompute_hash();
    VaryRule vr_br;
    vr_br.header_names = {"accept-encoding"};
    vr_br.header_values = {std::string("br")};
    vr_br.recompute_hash();

    std::atomic<uint64_t> next_ver{1};
    std::atomic<uint64_t> failures{0};
    std::atomic<uint64_t> phase_floor_ver{0};

    constexpr uint32_t kNumThreads = 4;
    constexpr uint32_t kPhases = 3;
    constexpr uint32_t kOpsPerPhase = 75;

    for (uint32_t phase = 0; phase < kPhases; ++phase) {
        std::vector<std::thread> workers;
        workers.reserve(kNumThreads);
        for (uint32_t tid = 0; tid < kNumThreads; ++tid) {
            workers.emplace_back([&, tid, phase]() {
                auto l0 = mgr.create_l0_cache();
                SplitMix64 rng(UINT64_C(0xBEEF0000) +
                               static_cast<uint64_t>(phase) * UINT64_C(100) +
                               static_cast<uint64_t>(tid));
                const uint64_t floor_v = phase_floor_ver.load(std::memory_order_acquire);

                for (uint32_t op_i = 0; op_i < kOpsPerPhase; ++op_i) {
                    const uint32_t k = static_cast<uint32_t>(rng.range(4));
                    const uint32_t v = static_cast<uint32_t>(rng.range(2));
                    const VaryRule& vr = (v == 0) ? vr_gzip : vr_br;
                    const std::string req_raw =
                        std::format("GET /r{} HTTP/1.1\r\nHost: mt.com\r\nAccept-Encoding: {}\r\n\r\n",
                                    k, (v == 0) ? "gzip" : "br");
                    HttpParser rp(HttpParser::Mode::Request);
                    if (rp.consume_head(as_bytes_sv(req_raw)).status !=
                        HttpParser::StepStatus::HeadComplete) {
                        failures.fetch_add(1, std::memory_order_relaxed);
                        return;
                    }

                    const uint64_t act = rng.range(100);
                    if (act < 40) {
                        // Fresh store with epoch captured before simulated fetch yield
                        const uint64_t ep = mgr.l1().current_epoch(keys[k].hash);
                        const uint64_t ver = next_ver.fetch_add(1, std::memory_order_acq_rel);
                        if (rng.chance(1, 3)) std::this_thread::yield();
                        auto resp = make_versioned_response(
                            ver, k, v, 300, vr, clk.now_mono_ns(), clk.now_wall_epoch_s(), 1536);
                        (void)mgr.store_detailed(keys[k], std::move(resp), ep);
                    } else if (act < 85) {
                        // Lookup L0 -> L1 -> L2 and validate key/variant integrity + phase floor!
                        const MonotonicNs now = clk.now_mono_ns();
                        if (auto h0 = l0->lookup(keys[k], rp.head(), rp.head_buf(), now)) {
                            const auto p = decode_version_body(
                                h0->static_headers_and_body().subspan(h0->static_hdr_len));
                            if (!p.valid || p.key_id != k || p.var_id != v || p.ver <= floor_v) {
                                failures.fetch_add(1, std::memory_order_relaxed);
                            }
                        } else {
                            const auto r1 = mgr.l1().lookup(keys[k], rp.head(), rp.head_buf(), now);
                            if (r1.status == L1LookupResult::Status::Hit && r1.response) {
                                const auto p = decode_version_body(r1.response->body_bytes());
                                if (!p.valid || p.key_id != k || p.var_id != v || p.ver <= floor_v) {
                                    failures.fetch_add(1, std::memory_order_relaxed);
                                }
                                if (r1.response->is_fresh(now)) {
                                    l0->promote(keys[k], r1.observed_epoch, *r1.response);
                                }
                            } else {
                                const uint64_t ep_before = mgr.l1().current_epoch(keys[k].hash);
                                std::promise<L2ReadResult> prom;
                                auto fut = prom.get_future();
                                const std::vector<OwnedHeader> hdrs = {
                                    OwnedHeader{.name = "Accept-Encoding",
                                                .value = (v == 0) ? "gzip" : "br"},
                                };
                                if (mgr.l2()->try_enqueue_read(
                                        keys[k], hdrs,
                                        [&](L2ReadResult r) { prom.set_value(std::move(r)); })) {
                                    auto r2 = fut.get();
                                    if (r2.hit && r2.response) {
                                        const auto p = decode_version_body(r2.response->body_bytes());
                                        if (!p.valid || p.key_id != k || p.var_id != v ||
                                            p.ver <= floor_v) {
                                            failures.fetch_add(1, std::memory_order_relaxed);
                                        }
                                        if (rng.chance(1, 3)) std::this_thread::yield();
                                        (void)mgr.store_detailed(keys[k], std::move(r2.response),
                                                                 ep_before);
                                    }
                                }
                            }
                        }
                    } else if (act < 95) {
                        const PrimaryKey arr[1] = {keys[k]};
                        mgr.invalidate_keys(arr);
                        l0->reap_stale_epochs();
                    } else if (tid == 0) {
                        // Exercise concurrent live SIGHUP budget resizing
                        config::CacheConfig live = ccfg;
                        live.l1.max_bytes = rng.chance(1, 2) ? (16 * 1024) : (48 * 1024);
                        mgr.apply_live_config(live);
                    }
                }
            });
        }
        for (auto& t : workers) t.join();
        EXPECT_EQ(failures.load(), 0u);

        // Phase barrier: invalidate ALL keys, flush L2, and verify ZERO pre-invalidation hits!
        mgr.invalidate_keys(keys);
        mgr.l2()->flush_writes_for_test();
        phase_floor_ver.store(next_ver.load(std::memory_order_acquire) - 1,
                              std::memory_order_release);

        for (uint32_t k = 0; k < 4; ++k) {
            for (uint32_t v = 0; v < 2; ++v) {
                const std::string req_raw =
                    std::format("GET /r{} HTTP/1.1\r\nHost: mt.com\r\nAccept-Encoding: {}\r\n\r\n",
                                k, (v == 0) ? "gzip" : "br");
                HttpParser rp(HttpParser::Mode::Request);
                ASSERT_EQ(rp.consume_head(as_bytes_sv(req_raw)).status,
                          HttpParser::StepStatus::HeadComplete);
                EXPECT_NE(mgr.l1().lookup(keys[k], rp.head(), rp.head_buf(), clk.now_mono_ns()).status,
                          L1LookupResult::Status::Hit);

                std::promise<L2ReadResult> prom;
                auto fut = prom.get_future();
                if (mgr.l2()->try_enqueue_read(
                        keys[k],
                        {OwnedHeader{.name = "Accept-Encoding", .value = (v == 0) ? "gzip" : "br"}},
                        [&](L2ReadResult r) { prom.set_value(std::move(r)); })) {
                    EXPECT_FALSE(fut.get().hit);
                }
            }
        }
    }

    mgr.shutdown();
}
