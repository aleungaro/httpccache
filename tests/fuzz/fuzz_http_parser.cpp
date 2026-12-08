#include "fuzz_targets.hpp"

#include "http/cache_control.hpp"
#include "http/date.hpp"
#include "http/parser.hpp"
#include "http/serializer.hpp"

#include <algorithm>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

namespace httpccache::fuzz {

bool fuzz_http_parser_one(std::span<const uint8_t> data) {
    if (data.empty()) return true;

    const auto bytes = std::as_bytes(data);
    const std::string_view sv(reinterpret_cast<const char*>(data.data()), data.size());

    // 1. Differential oracle: consume_head() vs consume_head_zero_copy() vs 1-byte incremental
    http::ParserLimits lim{};
    lim.max_request_line_bytes = 512;
    lim.max_header_bytes = 2048;
    lim.max_headers_count = 32;
    lim.reject_dot_segments = (data[0] & 1u) != 0u;

    http::HttpParser p_copy(http::HttpParser::Mode::Request, lim);
    http::HttpParser p_zc(http::HttpParser::Mode::Request, lim);
    http::HttpParser p_byte(http::HttpParser::Mode::Request, lim);

    const auto r_copy = p_copy.consume_head(bytes);
    const auto r_zc = p_zc.consume_head_zero_copy(bytes);

    http::HttpParser::StepResult r_byte{};
    size_t byte_consumed_total = 0;
    for (size_t i = 0; i < bytes.size(); ++i) {
        r_byte = p_byte.consume_head(bytes.subspan(i, 1));
        byte_consumed_total += r_byte.consumed;
        if (r_byte.status != http::HttpParser::StepStatus::NeedMore) {
            break;
        }
    }

    // Copy vs Zero-Copy MUST agree on status, error, and consumed bytes!
    if (r_copy.status != r_zc.status || r_copy.error != r_zc.error) {
        return false;
    }
    if (r_copy.status == http::HttpParser::StepStatus::HeadComplete) {
        if (r_copy.consumed != r_zc.consumed) return false;
        if (r_byte.status != http::HttpParser::StepStatus::HeadComplete ||
            byte_consumed_total != r_copy.consumed) {
            return false;
        }
        const auto& h1 = p_copy.head();
        const auto& h2 = p_zc.head();
        const auto& h3 = p_byte.head();
        if (h1.method != h2.method || h1.method != h3.method) return false;
        if (h1.framing != h2.framing || h1.framing != h3.framing) return false;
        if (h1.content_length != h2.content_length || h1.content_length != h3.content_length) return false;
        if (h1.headers.size() != h2.headers.size() || h1.headers.size() != h3.headers.size()) return false;

        // Exercise body consumption (full vs 1-byte) if body remains
        const auto body_bytes = bytes.subspan(r_copy.consumed);
        if (!body_bytes.empty() && p_copy.state() != http::HttpParser::State::Complete) {
            std::vector<std::byte> out_full;
            std::vector<std::byte> out_1b;
            const auto b_full = p_copy.consume_body(body_bytes, [&](std::span<const std::byte> c) {
                out_full.insert(out_full.end(), c.begin(), c.end());
                return out_full.size() <= 16384;
            });
            http::HttpParser::StepResult b_1b{};
            for (size_t i = 0; i < body_bytes.size(); ++i) {
                b_1b = p_zc.consume_body(body_bytes.subspan(i, 1), [&](std::span<const std::byte> c) {
                    out_1b.insert(out_1b.end(), c.begin(), c.end());
                    return out_1b.size() <= 16384;
                });
                if (b_1b.status != http::HttpParser::StepStatus::NeedMore) break;
            }
            if (b_full.status == http::HttpParser::StepStatus::BodyComplete &&
                b_1b.status == http::HttpParser::StepStatus::BodyComplete &&
                out_full != out_1b) {
                return false;
            }
        }

        // Exercise serializer & Via loop check on valid parsed requests
        std::string req_out;
        http::UpstreamRequestOptions uopts;
        uopts.method = h1.method_raw.view(p_copy.head_buf());
        uopts.target_uri = h1.raw_target.view(p_copy.head_buf());
        uopts.normalized_host = "example.com";
        uopts.peer_ip = "127.0.0.1";
        uopts.via_pseudonym = "httpccache";
        http::serialize_upstream_request_head_into(req_out, h1, p_copy.head_buf(), uopts);
        (void)http::check_via_loop(h1, p_copy.head_buf(), "httpccache", 8);
    } else if (r_copy.status == http::HttpParser::StepStatus::Error) {
        if (r_byte.status != http::HttpParser::StepStatus::Error || r_byte.error != r_copy.error) {
            return false;
        }
    }

    // 2. Response mode parsing (full vs 1-byte)
    {
        http::HttpParser rp1(http::HttpParser::Mode::Response, lim);
        http::HttpParser rp2(http::HttpParser::Mode::Response, lim);
        const auto rr1 = rp1.consume_head(bytes);
        http::HttpParser::StepResult rr2{};
        for (size_t i = 0; i < bytes.size(); ++i) {
            rr2 = rp2.consume_head(bytes.subspan(i, 1));
            if (rr2.status != http::HttpParser::StepStatus::NeedMore) break;
        }
        if (rr1.status != rr2.status || rr1.error != rr2.error) {
            return false;
        }
    }

    // 3. Header sub-parsers (Cache-Control, ETag, Vary, Host, HTTP-date)
    const std::array<std::string_view, 1> vals{sv};
    (void)http::parse_cache_control(vals);
    (void)http::if_none_match_matches(vals, "\"v1\"");
    (void)http::if_match_matches(vals, "\"v1\"");
    (void)http::parse_vary_header(vals);
    (void)http::canonicalize_vary_value("accept-encoding", vals);
    (void)http::parse_http_date(sv);
    std::string norm_host;
    (void)http::HttpParser::validate_and_normalize_host(sv, "http", norm_host);
    return true;
}

} // namespace httpccache::fuzz

#ifdef HTTPCCACHE_LIBFUZZER
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (!httpccache::fuzz::fuzz_http_parser_one({data, size})) {
        __builtin_trap();
    }
    return 0;
}
#endif
