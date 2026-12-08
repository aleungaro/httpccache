#include "fuzz_targets.hpp"

#include "cache/entry.hpp"
#include "cache/key.hpp"
#include "cache/policy.hpp"
#include "config/config.hpp"
#include "http/parser.hpp"

#include <cstring>
#include <string_view>

namespace httpccache::fuzz {

bool fuzz_cache_policy_key_one(std::span<const uint8_t> data) {
    if (data.size() < 4) return true;

    // Split input into request bytes + response bytes
    const size_t split = static_cast<size_t>(data[0]) % data.size();
    const auto req_bytes = std::as_bytes(data.subspan(1, split > 0 ? split - 1 : 0));
    const auto resp_bytes = std::as_bytes(data.subspan(split));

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

    http::HttpParser resp_p(http::HttpParser::Mode::Response);
    const auto r2 = resp_p.consume_head(resp_bytes);
    if (r2.status != http::HttpParser::StepStatus::HeadComplete) {
        return true;
    }

    config::CacheConfig ccfg;
    ccfg.heuristic_freshness_enabled = (data[0] & 2u) != 0u;
    const MonotonicNs now_mono = 10'000'000'000LL;
    const int64_t now_wall = 1'700'000'000LL;

    const auto dec = cache::evaluate_storability(
        req_p.head(), req_p.head_buf(), resp_p.head(), resp_p.head_buf(),
        /*body_len=*/16, /*complete=*/true, now_mono - 10'000'000LL, now_mono, now_wall, ccfg,
        /*peer_is_trusted=*/false);

    const std::byte body[16]{};
    auto stored = cache::build_stored_response(
        resp_p.head(), resp_p.head_buf(), std::span<const std::byte>{body, 16},
        dec, now_mono, now_wall);

    (void)cache::evaluate_reuse(
        req_p.head(), req_p.head_buf(), stored->freshness_lifetime_s,
        stored->current_age_s(now_mono + 5'000'000'000LL), stored->requires_revalidation,
        stored->forbid_stale, ccfg);
    (void)cache::evaluate_client_conditionals(
        req_p.head(), req_p.head_buf(), stored->status_code, stored->etag,
        stored->last_modified_epoch_s);
    (void)cache::merge_304_response(
        *stored, req_p.head(), req_p.head_buf(), resp_p.head(), resp_p.head_buf(),
        now_mono, now_mono + 1'000'000'000LL, now_wall + 1, ccfg, false);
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
