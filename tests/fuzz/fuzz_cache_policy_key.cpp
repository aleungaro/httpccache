#include "fuzz_targets.hpp"

#include "cache/entry.hpp"
#include "cache/key.hpp"
#include "cache/policy.hpp"
#include "config/config.hpp"
#include "http/parser.hpp"
#include "util/string_util.hpp"

#include <cstring>
#include <string_view>

namespace httpccache::fuzz {

namespace {

// Scan serialized static response headers (no status line; ends with CRLF) for any header line
// whose name matches target (ASCII-CI).
bool serialized_headers_contain(const cache::StoredResponse& resp, std::string_view name) noexcept {
    const std::string_view wire(reinterpret_cast<const char*>(resp.storage.get()), resp.static_hdr_len);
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

bool check_zero_ttl_invariant(const cache::StoredResponse& resp) noexcept {
    if (resp.requires_revalidation || resp.freshness_lifetime_s <= resp.corrected_initial_age_s) {
        if (resp.fresh_until_mono_ns != 0) return false;
        if (resp.is_fresh(resp.response_mono_ns - 1'000'000LL)) return false;
        if (resp.is_fresh(resp.response_mono_ns)) return false;
    }
    return true;
}

} // namespace

bool fuzz_cache_policy_key_one(std::span<const uint8_t> data) {
    if (data.size() < 6) return true;

    const uint8_t flags = data[0];
    const size_t body_n = data.size() - 3;
    const size_t split1 = static_cast<size_t>(data[1]) % body_n;
    const size_t rem = body_n - split1;
    const size_t split2 = rem > 0 ? (static_cast<size_t>(data[2]) % rem) : 0;

    const auto payload = data.subspan(3);
    const auto req_bytes = std::as_bytes(payload.subspan(0, split1));
    const auto resp_bytes = std::as_bytes(payload.subspan(split1, split2));
    const auto r304_bytes = std::as_bytes(payload.subspan(split1 + split2));

    http::HttpParser req_p(http::HttpParser::Mode::Request);
    const auto r1 = req_p.consume_head(req_bytes);
    if (r1.status != http::HttpParser::StepStatus::HeadComplete) {
        return true;
    }

    config::ServerConfig scfg;
    scfg.default_scheme = "http";
    scfg.via_pseudonym = "httpccache";

    cache::NormalizedTarget nt;
    if (!cache::normalize_request_target_into(
            nt, req_p.head(), req_p.head_buf(), "127.0.0.1", scfg)) {
        return true;
    }

    cache::PrimaryKey pk;
    cache::build_primary_key_into(
        pk, req_p.head().method, nt.scheme, nt.normalized_authority, nt.target_uri);
    (void)cache::classify_request_cache_mode(req_p.head(), req_p.head_buf());

    const bool is_head = (req_p.head().method == http::Method::Head);
    http::HttpParser resp_p(http::HttpParser::Mode::Response, {}, is_head);
    const auto r2 = resp_p.consume_head(resp_bytes);
    if (r2.status != http::HttpParser::StepStatus::HeadComplete) {
        return true;
    }

    config::CacheConfig ccfg;
    ccfg.heuristic_freshness_enabled = (flags & 1u) != 0u;
    switch ((flags >> 1) & 3u) {
        case 0: ccfg.set_cookie_policy = config::SetCookiePolicy::NoStore; break;
        case 1: ccfg.set_cookie_policy = config::SetCookiePolicy::StripAndStore; break;
        default: ccfg.set_cookie_policy = config::SetCookiePolicy::RfcStrict; break;
    }
    const bool peer_trusted = (flags & 8u) != 0u;

    const MonotonicNs now_mono = 10'000'000'000LL;
    const int64_t now_wall = 1'700'000'000LL;

    const std::byte body[16]{
        std::byte{0x41}, std::byte{0x42}, std::byte{0x43}, std::byte{0x44},
        std::byte{0x45}, std::byte{0x46}, std::byte{0x47}, std::byte{0x48},
        std::byte{0x49}, std::byte{0x4A}, std::byte{0x4B}, std::byte{0x4C},
        std::byte{0x4D}, std::byte{0x4E}, std::byte{0x4F}, std::byte{0x50},
    };
    const std::span<const std::byte> body_span =
        is_head ? std::span<const std::byte>{} : std::span<const std::byte>{body, sizeof(body)};

    const auto dec = cache::evaluate_storability(
        req_p.head(), req_p.head_buf(), resp_p.head(), resp_p.head_buf(),
        body_span.size(), /*complete=*/true, now_mono - 10'000'000LL, now_mono, now_wall, ccfg,
        peer_trusted);

    if (dec.should_store && ccfg.set_cookie_policy == config::SetCookiePolicy::NoStore &&
        resp_p.head().has_header(resp_p.head_buf(), "Set-Cookie")) {
        return false;
    }

    auto stored = cache::build_stored_response(
        resp_p.head(), resp_p.head_buf(), body_span, dec, now_mono, now_wall, is_head);

    if (!check_zero_ttl_invariant(*stored)) {
        return false;
    }
    if (dec.should_store && ccfg.set_cookie_policy == config::SetCookiePolicy::StripAndStore &&
        serialized_headers_contain(*stored, "Set-Cookie")) {
        return false;
    }

    (void)cache::evaluate_reuse(
        req_p.head(), req_p.head_buf(), stored->freshness_lifetime_s,
        stored->current_age_s(now_mono + 5'000'000'000LL), stored->requires_revalidation,
        stored->forbid_stale, ccfg);
    (void)cache::evaluate_client_conditionals(
        req_p.head(), req_p.head_buf(), stored->status_code, stored->etag,
        stored->last_modified_epoch_s);

    // Parse independent 304 bytes if provided, otherwise fall back to resp_p.
    http::HttpParser r304_p(http::HttpParser::Mode::Response, {}, is_head);
    const auto r3 = !r304_bytes.empty() ? r304_p.consume_head(r304_bytes)
                                        : http::HttpParser::StepResult{};
    const auto& merge_head =
        (r3.status == http::HttpParser::StepStatus::HeadComplete) ? r304_p.head() : resp_p.head();
    const auto merge_base = (r3.status == http::HttpParser::StepStatus::HeadComplete)
                                ? r304_p.head_buf()
                                : resp_p.head_buf();

    const auto merged = cache::merge_304_response(
        *stored, req_p.head(), req_p.head_buf(), merge_head, merge_base,
        now_mono, now_mono + 1'000'000'000LL, now_wall + 1, ccfg, peer_trusted);
    if (merged.updated != nullptr) {
        if (merged.updated->status_code != stored->status_code) return false;
        if (merged.updated->wire_content_length != stored->wire_content_length) return false;
        if (merged.updated->body_bytes().size() != stored->body_bytes().size()) return false;
        if (!check_zero_ttl_invariant(*merged.updated)) return false;
        if (ccfg.set_cookie_policy == config::SetCookiePolicy::StripAndStore &&
            serialized_headers_contain(*merged.updated, "Set-Cookie")) {
            return false;
        }
    }

    (void)cache::collect_invalidation_keys(
        http::Method::Post, resp_p.head().status_code, nt, resp_p.head(), resp_p.head_buf(),
        true, "/api");

    return true;
}

} // namespace httpccache::fuzz

#ifdef HTTPCCACHE_LIBFUZZER
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (!httpccache::fuzz::fuzz_cache_policy_key_one({data, size})) {
        __builtin_trap();
    }
    return 0;
}
#endif
