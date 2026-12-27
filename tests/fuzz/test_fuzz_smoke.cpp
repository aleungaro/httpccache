#include "test_framework.hpp"
#include "fuzz_targets.hpp"

#include <array>
#include <cstdint>
#include <initializer_list>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

uint64_t next_rng(uint64_t& s) noexcept {
    s ^= s << 13;
    s ^= s >> 7;
    s ^= s << 17;
    return s;
}

std::vector<uint8_t> to_u8(std::string_view sv) {
    return std::vector<uint8_t>(sv.begin(), sv.end());
}

void mutate(std::vector<uint8_t>& buf, uint64_t& rng) {
    if (buf.empty()) {
        buf.push_back(static_cast<uint8_t>(next_rng(rng)));
        return;
    }
    const uint64_t op = next_rng(rng) % 5;
    const size_t pos = static_cast<size_t>(next_rng(rng)) % buf.size();
    if (op == 0) {
        buf[pos] ^= static_cast<uint8_t>(1u << (next_rng(rng) % 8));
    } else if (op == 1) {
        static constexpr uint8_t kInteresting[] = {
            0x00, '\r', '\n', ' ', '\t', ':', ';', '"', '\\', '/', '.', '%', '#', '?', '*', 0x7F
        };
        buf[pos] = kInteresting[next_rng(rng) % sizeof(kInteresting)];
    } else if (op == 2 && buf.size() < 2048) {
        buf.insert(buf.begin() + static_cast<ptrdiff_t>(pos), static_cast<uint8_t>(next_rng(rng)));
    } else if (op == 3 && buf.size() > 1) {
        buf.erase(buf.begin() + static_cast<ptrdiff_t>(pos));
    } else {
        const size_t len = std::min<size_t>(buf.size() - pos, 8);
        for (size_t i = 0; i < len; ++i) {
            buf[pos + i] = static_cast<uint8_t>(next_rng(rng));
        }
    }
}

} // namespace

TEST(FuzzSmoke, HttpParserDifferentialOracle) {
    const std::vector<std::string_view> seeds = {
        "GET / HTTP/1.1\r\nHost: a.com\r\n\r\n",
        "POST /x?a=1 HTTP/1.1\r\nHost: [::1]:8080\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=\"q\"\r\nhello\r\n0\r\n\r\n",
        "GET /a/b/../c HTTP/1.1\r\nHost: a.com.\r\nCache-Control: max-age=10, min-fresh=999999999999999999999\r\n\r\n",
        "HEAD /doc HTTP/1.0\r\nHost: a.com\r\nIf-None-Match: W/\"abc\", *\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nVary: Accept-Encoding, Origin\r\nETag: \"v1\"\r\n\r\nhello",
        "HTTP/1.1 304 Not Modified\r\nDate: Wed, 21 Oct 2015 07:28:00 GMT\r\nETag: \"v1\"\r\n\r\n",
    };

    uint64_t rng = 0x123456789ABCDEF0ULL;
    for (auto s : seeds) {
        auto buf = to_u8(s);
        ASSERT_TRUE(httpccache::fuzz::fuzz_http_parser_one(buf));
        for (int i = 0; i < 120; ++i) {
            auto m = buf;
            const int flips = 1 + static_cast<int>(next_rng(rng) % 4);
            for (int f = 0; f < flips; ++f) mutate(m, rng);
            ASSERT_TRUE(httpccache::fuzz::fuzz_http_parser_one(m));
        }
    }
}

TEST(FuzzSmoke, TomlConfigParserAndValidators) {
    const std::vector<std::string_view> seeds = {
        "[server]\nlisten = \"127.0.0.1:8080\"\nworkers = 2\n"
        "[[upstreams]]\nname = \"u\"\nservers = [\"127.0.0.1:9001\"]\n"
        "[[routes]]\nhost = \"*.example.com\"\nprefix = \"/api\"\nupstream = \"u\"\n",
        "[cache.l0]\nmax_bytes_per_worker = \"4MiB\"\nmax_entries_per_worker = 256\n",
        "10.0.0.0/8",
        "[::1]:8080",
        "99999999999999999999GiB",
    };

    uint64_t rng = 0xCAFEBABE13370001ULL;
    for (auto s : seeds) {
        auto buf = to_u8(s);
        ASSERT_TRUE(httpccache::fuzz::fuzz_toml_config_one(buf));
        for (int i = 0; i < 100; ++i) {
            auto m = buf;
            const int flips = 1 + static_cast<int>(next_rng(rng) % 4);
            for (int f = 0; f < flips; ++f) mutate(m, rng);
            ASSERT_TRUE(httpccache::fuzz::fuzz_toml_config_one(m));
        }
    }
}

TEST(FuzzSmoke, CachePolicyKeyAnd304Merge) {
    const std::string req_s =
        "GET /items?b=2&a=1 HTTP/1.1\r\nHost: Example.COM.\r\nAccept-Encoding: gzip, br;q=0\r\n"
        "If-None-Match: \"v1\"\r\n\r\n";
    const std::string resp_s =
        "HTTP/1.1 200 OK\r\nCache-Control: public, max-age=60, must-understand\r\n"
        "ETag: \"v1\"\r\nVary: Accept-Encoding\r\nContent-Length: 16\r\n\r\n";
    const std::string r304_s =
        "HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\nSet-Cookie: sid=1\r\n"
        "Last-Modified: short\r\nX-Next: 0123456789abcdef0123456789abcdef\r\n"
        "Expires: 0\r\n\r\n";
    const std::string payload = req_s + resp_s + r304_s;

    uint64_t rng = 0xDEADBEEF42424242ULL;
    auto base = to_u8(payload);
    for (int i = 0; i < 240; ++i) {
        auto m = base;
        if (i >= 16) {
            const int flips = 1 + static_cast<int>(next_rng(rng) % 3);
            for (int f = 0; f < flips; ++f) mutate(m, rng);
        }
        std::vector<uint8_t> framed;
        framed.reserve(3 + m.size());
        framed.push_back(static_cast<uint8_t>(static_cast<unsigned>(i) & 0xFFu));
        framed.push_back(static_cast<uint8_t>(req_s.size()));
        framed.push_back(static_cast<uint8_t>(resp_s.size()));
        framed.insert(framed.end(), m.begin(), m.end());
        ASSERT_TRUE(httpccache::fuzz::fuzz_cache_policy_key_one(framed));
    }
}

TEST(FuzzSmoke, CdnSurrogateAndWcdCookiePolicy) {
    // 1. Direct RFC 8941 CDN-Cache-Control / Surrogate-Control / Surrogate-Key header mutations
    const std::vector<std::string_view> hdr_seeds = {
        "max-age=60;foo=bar, stale-while-revalidate=30, stale-if-error=120",
        "max-age=99999999999999999999, no-store;p=\"v\\\"q\", private=?0",
        "public, max-age=10, no-store-remote, must-revalidate",
        "tag-1 tag-2   tag-1\tproduct/42 category:shoes",
        "max-age=(1 2), bad=\"unterminated",
    };
    uint64_t rng = 0x51A7E2026C0001ULL;
    for (auto s : hdr_seeds) {
        auto buf = to_u8(s);
        ASSERT_TRUE(httpccache::fuzz::fuzz_cache_policy_key_one(buf));
        for (int i = 0; i < 40; ++i) {
            auto m = buf;
            const int flips = 1 + static_cast<int>(next_rng(rng) % 3);
            for (int f = 0; f < flips; ++f) mutate(m, rng);
            ASSERT_TRUE(httpccache::fuzz::fuzz_cache_policy_key_one(m));
        }
    }

    // 2. Cookie-vs-route-TTL WCD guard + CDN-Cache-Control/Surrogate-Key end-to-end policy fuzzing
    const std::string req_cookie =
        "GET /profile HTTP/1.1\r\nHost: app.example.com\r\nCookie: sid=secret123\r\n\r\n";
    const std::string resp_no_cc =
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 16\r\n\r\n";
    const std::string resp_cdn =
        "HTTP/1.1 200 OK\r\nCache-Control: no-store\r\nCDN-Cache-Control: max-age=45;a=1\r\n"
        "Surrogate-Control: max-age=15, stale-while-revalidate=10\r\n"
        "Surrogate-Key: k1 k2 k1 k3\r\nContent-Length: 16\r\n\r\n";
    const std::string r304 =
        "HTTP/1.1 304 Not Modified\r\nCDN-Cache-Control: max-age=30\r\nSurrogate-Key: k4\r\n\r\n";

    for (const auto& resp : {resp_no_cc, resp_cdn}) {
        const std::string payload = req_cookie + resp + r304;
        auto base = to_u8(payload);
        for (int i = 0; i < 64; ++i) {
            auto m = base;
            if (i >= 16) {
                const int flips = 1 + static_cast<int>(next_rng(rng) % 3);
                for (int f = 0; f < flips; ++f) mutate(m, rng);
            }
            // Cycle all RouteTtlOverrides bits (default/min/max + allow_ttl_synthesis_with_cookie)
            const uint8_t flags = static_cast<uint8_t>((i & 0x0F) << 4);
            std::vector<uint8_t> framed;
            framed.reserve(3 + m.size());
            framed.push_back(flags);
            framed.push_back(static_cast<uint8_t>(req_cookie.size()));
            framed.push_back(static_cast<uint8_t>(resp.size()));
            framed.insert(framed.end(), m.begin(), m.end());
            ASSERT_TRUE(httpccache::fuzz::fuzz_cache_policy_key_one(framed));
        }
    }
}

TEST(FuzzSmoke, L2SegmentRecoveryCorruptedRecords) {
    uint64_t rng = 0xF00DCAFE99887766ULL;
    // Exercise all 4 L2 recovery modes: raw record, v4 RecordHeader+meta, v4 Tombstone+vary,
    // and truncated/malformed segment files.
    for (int i = 0; i < 32; ++i) {
        const size_t len = (i < 4) ? static_cast<size_t>(i * 12) : static_cast<size_t>(16 + (next_rng(rng) % 384));
        std::vector<uint8_t> buf(len);
        for (size_t j = 0; j < len; ++j) {
            buf[j] = static_cast<uint8_t>(next_rng(rng));
        }
        if (!buf.empty()) {
            const uint8_t mode = static_cast<uint8_t>(i & 3);
            buf[0] = static_cast<uint8_t>((buf[0] & 0x0Fu) | (mode << 4u));
            if (mode == 0 && (i % 4) == 0) {
                buf[0] |= 1u; // Valid record header CRC path
            }
        }
        ASSERT_TRUE(httpccache::fuzz::fuzz_l2_recovery_one(buf));
    }

    // Exercise oversized (>60 KiB) Mode 1 & Mode 2 inputs with all 3 flag bits set.
    for (uint8_t mode : {uint8_t{1}, uint8_t{2}}) {
        std::vector<uint8_t> big(64 * 1024, 0x41);
        big[0] = static_cast<uint8_t>((static_cast<unsigned>(mode) << 4u) | 0x07u);
        ASSERT_TRUE(httpccache::fuzz::fuzz_l2_recovery_one(big));
    }
}

TEST(FuzzSmoke, AdminRequestAndPurgeTargetParsing) {
    const std::vector<std::string_view> seeds = {
        "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:9090\r\n\r\n",
        "GET /metrics HTTP/1.1\r\nHost: admin\r\nAuthorization: Bearer secret-tok\r\n\r\n",
        "POST /purge?host=Example.COM%3A80&uri=%2Fv1%2Fitems%3Fp%3D1&scheme=https HTTP/1.1\r\n"
        "Host: admin\r\nAuthorization: Bearer tok\r\nContent-Length: 0\r\n\r\n",
        "POST /purge HTTP/1.1\r\nHost: admin\r\nAuthorization: Bearer tok\r\n"
        "X-Purge-Host: [::1]:8080\r\nX-Purge-URI: /a/b\r\nSurrogate-Key: k1 k2  k3\tk1\r\n\r\n",
        "POST /purge?host=a.com&uri=%2Fbad%00%0d%0a&scheme=ftp HTTP/1.1\r\nHost: admin\r\n\r\n",
        "POST /purge HTTP/1.1\r\nHost: admin\r\nContent-Type: application/json\r\n"
        "Content-Length: 92\r\n\r\n"
        R"({"mode":"soft","scheme":"https","host":"example.com","urls":["/a"],"prefixes":["/p/"],"tags":["t"]})",
        R"({"mode":"hard","host":"example.com","prefixes":["\/a\/","\/b\/"],"tags":["\u0041","\uD83D\uDE00"]})",
    };

    uint64_t rng = 0xAD1117F00D210001ULL;
    for (auto s : seeds) {
        auto buf = to_u8(s);
        ASSERT_TRUE(httpccache::fuzz::fuzz_admin_request_one(buf));
        for (int i = 0; i < 80; ++i) {
            auto m = buf;
            const int flips = 1 + static_cast<int>(next_rng(rng) % 4);
            for (int f = 0; f < flips; ++f) mutate(m, rng);
            ASSERT_TRUE(httpccache::fuzz::fuzz_admin_request_one(m));
        }
    }
}

#ifdef HTTPCCACHE_ENABLE_H2
namespace {

void append_h2_frame(std::vector<uint8_t>& out,
                     uint8_t type,
                     uint8_t flags,
                     uint32_t stream_id,
                     std::span<const uint8_t> payload) {
    const uint32_t len = static_cast<uint32_t>(payload.size());
    out.push_back(static_cast<uint8_t>((len >> 16) & 0xFFu));
    out.push_back(static_cast<uint8_t>((len >> 8) & 0xFFu));
    out.push_back(static_cast<uint8_t>(len & 0xFFu));
    out.push_back(type);
    out.push_back(flags);
    const uint32_t sid = stream_id & 0x7FFFFFFFu;
    out.push_back(static_cast<uint8_t>((sid >> 24) & 0xFFu));
    out.push_back(static_cast<uint8_t>((sid >> 16) & 0xFFu));
    out.push_back(static_cast<uint8_t>((sid >> 8) & 0xFFu));
    out.push_back(static_cast<uint8_t>(sid & 0xFFu));
    out.insert(out.end(), payload.begin(), payload.end());
}

void append_hpack_str(std::vector<uint8_t>& out, std::string_view sv) {
    // Uncompressed HPACK string literal (H=0, 7-bit prefix integer for lengths < 127).
    if (sv.size() < 127u) {
        out.push_back(static_cast<uint8_t>(sv.size()));
    } else {
        out.push_back(127u);
        size_t rem = sv.size() - 127u;
        while (rem >= 128u) {
            out.push_back(static_cast<uint8_t>((rem & 0x7Fu) | 0x80u));
            rem >>= 7;
        }
        out.push_back(static_cast<uint8_t>(rem));
    }
    out.insert(out.end(), sv.begin(), sv.end());
}

// Literal Header Field without Indexing - New Name (0x00, no Huffman).
void append_hpack_lit(std::vector<uint8_t>& out, std::string_view name, std::string_view value) {
    out.push_back(0x00u);
    append_hpack_str(out, name);
    append_hpack_str(out, value);
}

std::vector<uint8_t> make_h2_seed(uint8_t lead_flags) {
    std::vector<uint8_t> out;
    out.push_back(lead_flags);
    // Client initial empty SETTINGS + SETTINGS ACK for server preface.
    append_h2_frame(out, 0x04u, 0x00u, 0u, {});
    append_h2_frame(out, 0x04u, 0x01u, 0u, {});
    return out;
}

std::vector<uint8_t> encode_req_block(std::string_view method,
                                      std::string_view path,
                                      std::string_view scheme,
                                      std::string_view authority,
                                      std::initializer_list<std::pair<std::string_view, std::string_view>> extra = {}) {
    std::vector<uint8_t> blk;
    append_hpack_lit(blk, ":method", method);
    append_hpack_lit(blk, ":path", path);
    append_hpack_lit(blk, ":scheme", scheme);
    if (!authority.empty()) {
        append_hpack_lit(blk, ":authority", authority);
    }
    for (const auto& [k, v] : extra) {
        append_hpack_lit(blk, k, v);
    }
    return blk;
}

} // namespace

TEST(FuzzSmoke, H2Nghttp2SessionFrameFuzz) {
    // 1. Valid cached GET hit + HEAD + 204 + 160 KiB large cached response (exercises
    //    H2StreamTransport::writev high/low-water backpressure, data_source_read_cb resume,
    //    and TLS cross-interest partial writes via lead flag 0x05).
    std::vector<uint8_t> cached_and_large = make_h2_seed(0x05u);
    {
        const std::array<uint8_t, 4> wu_big = {0x00u, 0x04u, 0x00u, 0x00u}; // +262144
        append_h2_frame(cached_and_large, 0x08u, 0x00u, 0u, wu_big);
        auto b1 = encode_req_block("GET", "/", "https", "localhost");
        append_h2_frame(cached_and_large, 0x01u, 0x05u, 1u, b1);
        auto b3 = encode_req_block("GET", "/large", "https", "localhost");
        append_h2_frame(cached_and_large, 0x01u, 0x05u, 3u, b3);
        append_h2_frame(cached_and_large, 0x08u, 0x00u, 3u, wu_big);
        auto b5 = encode_req_block("HEAD", "/", "https", "localhost");
        append_h2_frame(cached_and_large, 0x01u, 0x05u, 5u, b5);
        auto b7 = encode_req_block("GET", "/empty", "https", "localhost");
        append_h2_frame(cached_and_large, 0x01u, 0x05u, 7u, b7);
    }

    // 2. CVE-2023-44487 Rapid Reset burst (>100 HEADERS + RST_STREAM pairs in 1 tick ->
    //    triggers record_abnormal_reset -> GOAWAY ENHANCE_YOUR_CALM).
    std::vector<uint8_t> rapid_reset = make_h2_seed(0x01u);
    {
        // Compact HPACK indexed :method GET (0x82), :path / (0x84), :scheme https (0x87),
        // :authority localhost (0x41 0x09 "localhost").
        const std::vector<uint8_t> hdr_get = {
            0x82u, 0x84u, 0x87u, 0x41u, 0x09u, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't'
        };
        const std::array<uint8_t, 4> rst_cancel = {0x00u, 0x00u, 0x00u, 0x08u};
        for (uint32_t i = 0; i < 105u; ++i) {
            const uint32_t sid = 1u + i * 2u;
            append_h2_frame(rapid_reset, 0x01u, 0x05u, sid, hdr_get);
            append_h2_frame(rapid_reset, 0x03u, 0x00u, sid, rst_cancel);
        }
    }

    // 3. CVE-2024-27316 CONTINUATION flood (>8 consecutive CONTINUATION frames ->
    //    triggers on_begin_frame_cb -> GOAWAY ENHANCE_YOUR_CALM).
    std::vector<uint8_t> cont_flood = make_h2_seed(0x01u);
    {
        const std::vector<uint8_t> partial_hdr = {0x82u, 0x84u, 0x87u};
        append_h2_frame(cont_flood, 0x01u, 0x01u, 1u, partial_hdr); // END_STREAM only, no END_HEADERS
        for (int i = 0; i < 10; ++i) {
            append_h2_frame(cont_flood, 0x09u, 0x00u, 1u, {});
        }
    }

    // 4. Invalid pseudo-headers, forbidden headers, CONNECT/TRACE 405, :scheme http on untrusted
    //    peer, mismatched :authority vs host, conflicting content-length, MadeYouReset triggers.
    std::vector<uint8_t> invalid_pseudo = make_h2_seed(0x01u);
    {
        // Stream 1: :scheme http on untrusted peer -> reject_proto
        auto b1 = encode_req_block("GET", "/", "http", "localhost");
        append_h2_frame(invalid_pseudo, 0x01u, 0x05u, 1u, b1);
        // Stream 3: CONNECT -> 405 Method Not Allowed
        auto b3 = encode_req_block("CONNECT", "/", "https", "localhost");
        append_h2_frame(invalid_pseudo, 0x01u, 0x05u, 3u, b3);
        // Stream 5: TRACE -> 405 Method Not Allowed
        auto b5 = encode_req_block("TRACE", "/", "https", "localhost");
        append_h2_frame(invalid_pseudo, 0x01u, 0x05u, 5u, b5);
        // Stream 7: forbidden connection header -> reject_proto
        auto b7 = encode_req_block("GET", "/", "https", "localhost", {{"connection", "keep-alive"}});
        append_h2_frame(invalid_pseudo, 0x01u, 0x05u, 7u, b7);
        // Stream 9: invalid te != trailers -> reject_proto
        auto b9 = encode_req_block("GET", "/", "https", "localhost", {{"te", "gzip"}});
        append_h2_frame(invalid_pseudo, 0x01u, 0x05u, 9u, b9);
        // Stream 11: mismatched :authority vs host -> reject_proto
        auto b11 = encode_req_block("GET", "/", "https", "localhost", {{"host", "evil.example"}});
        append_h2_frame(invalid_pseudo, 0x01u, 0x05u, 11u, b11);
        // Stream 13: conflicting content-length -> reject_proto
        auto b13 = encode_req_block("POST", "/upload", "https", "localhost",
                                    {{"content-length", "5"}, {"content-length", "10"}});
        append_h2_frame(invalid_pseudo, 0x01u, 0x05u, 13u, b13);
        // Stream 15: uppercase header name -> nghttp2 on_invalid_header_cb
        auto b15 = encode_req_block("GET", "/", "https", "localhost", {{"X-Bad", "1"}});
        append_h2_frame(invalid_pseudo, 0x01u, 0x05u, 15u, b15);
        // Stream 17: unknown pseudo-header :bogus -> on_invalid_header_cb / reject_proto
        std::vector<uint8_t> b17;
        append_hpack_lit(b17, ":method", "GET");
        append_hpack_lit(b17, ":path", "/");
        append_hpack_lit(b17, ":scheme", "https");
        append_hpack_lit(b17, ":authority", "localhost");
        append_hpack_lit(b17, ":bogus", "x");
        append_h2_frame(invalid_pseudo, 0x01u, 0x05u, 17u, b17);
    }

    // 5. Unsolicited PING(ACK) control-frame flood (>200 -> GOAWAY ENHANCE_YOUR_CALM).
    std::vector<uint8_t> ping_ack_flood = make_h2_seed(0x01u);
    {
        const std::array<uint8_t, 8> opaque = {'u', 'n', 's', 'o', 'l', 'a', 'c', 'k'};
        for (int i = 0; i < 205; ++i) {
            append_h2_frame(ping_ack_flood, 0x06u, 0x01u, 0u, opaque);
        }
    }

    // 6. Bodyless deferred GET/HEAD streams (v2.2.1 #128 High #1):
    //    - Stream 1: GET without END_STREAM completed by empty DATA(END_STREAM)
    //    - Stream 3: GET without END_STREAM switched to chunked by non-empty DATA
    //    - Stream 5: HEAD without END_STREAM left open until timeout / teardown
    //    Lead flag 0x09 enables preface + on_timeout() check.
    std::vector<uint8_t> deferred_streams = make_h2_seed(0x09u);
    {
        auto b1 = encode_req_block("GET", "/", "https", "localhost");
        append_h2_frame(deferred_streams, 0x01u, 0x04u, 1u, b1); // END_HEADERS only
        append_h2_frame(deferred_streams, 0x00u, 0x01u, 1u, {}); // empty DATA + END_STREAM

        auto b3 = encode_req_block("GET", "/upload", "https", "localhost");
        append_h2_frame(deferred_streams, 0x01u, 0x04u, 3u, b3);
        const std::array<uint8_t, 4> body3 = {'b', 'o', 'd', 'y'};
        append_h2_frame(deferred_streams, 0x00u, 0x01u, 3u, body3);

        auto b5 = encode_req_block("HEAD", "/", "https", "localhost");
        append_h2_frame(deferred_streams, 0x01u, 0x04u, 5u, b5); // intentionally left open
    }

    // 7. POST upload with Expect: 100-continue, split cookies, chunked DATA, and valid + forbidden
    //    trailing HEADERS frames (exercises MockUpstreamTransport, submit_interim_100,
    //    on_data_chunk_recv_cb, H2StreamTransport::read + nghttp2_session_consume, trailers).
    std::vector<uint8_t> trailers_and_upload = make_h2_seed(0x11u); // trusted peer + preface
    {
        auto b1 = encode_req_block("POST", "/upload", "http", "localhost",
                                   {{"expect", "100-continue"},
                                    {"cookie", "a=1"},
                                    {"cookie", "b=2"},
                                    {"te", "trailers"}});
        append_h2_frame(trailers_and_upload, 0x01u, 0x04u, 1u, b1);
        // Separate HEADERS from DATA by a PING + WINDOW_UPDATE so split-chunk pass dispatches
        // the POST head with empty body buffer -> Expect: 100-continue -> submit_interim_100().
        const std::array<uint8_t, 8> ping_sep = {'e', 'x', 'p', '1', '0', '0', '0', '1'};
        append_h2_frame(trailers_and_upload, 0x06u, 0x00u, 0u, ping_sep);
        const std::array<uint8_t, 4> wu_sep = {0x00u, 0x00u, 0x10u, 0x00u};
        append_h2_frame(trailers_and_upload, 0x08u, 0x00u, 0u, wu_sep);
        const std::vector<uint8_t> chunk1(1024u, static_cast<uint8_t>('P'));
        append_h2_frame(trailers_and_upload, 0x00u, 0x00u, 1u, chunk1);
        std::vector<uint8_t> valid_tr;
        append_hpack_lit(valid_tr, "x-checksum", "sha256-ok");
        append_h2_frame(trailers_and_upload, 0x01u, 0x05u, 1u, valid_tr); // trailing HEADERS

        // Stream 3: POST with forbidden trailer header ("host") -> reject_proto
        auto b3 = encode_req_block("POST", "/upload", "https", "localhost");
        append_h2_frame(trailers_and_upload, 0x01u, 0x04u, 3u, b3);
        const std::array<uint8_t, 4> chunk3 = {'t', 'e', 's', 't'};
        append_h2_frame(trailers_and_upload, 0x00u, 0x00u, 3u, chunk3);
        std::vector<uint8_t> bad_tr;
        append_hpack_lit(bad_tr, "host", "smuggled.example");
        append_h2_frame(trailers_and_upload, 0x01u, 0x05u, 3u, bad_tr);
    }

    // 8. Flow-control exhaustion + 413 request body limit + RFC 9113 §6.8 Phase 1/2 GOAWAY drain:
    //    SETTINGS(INITIAL_WINDOW_SIZE=16) stalls /large response delivery, POST exceeds 32 KiB
    //    max_request_body_bytes (413), and drain PING(ACK, "httpcdrn") transitions Phase 1 -> 2!
    std::vector<uint8_t> flow_ctrl_and_drain = make_h2_seed(0x07u); // preface + drain + cross-io
    {
        // SETTINGS(INITIAL_WINDOW_SIZE=16)
        const std::array<uint8_t, 6> tiny_win = {0x00u, 0x04u, 0x00u, 0x00u, 0x00u, 0x10u};
        append_h2_frame(flow_ctrl_and_drain, 0x04u, 0x00u, 0u, tiny_win);
        auto b1 = encode_req_block("GET", "/large", "https", "localhost");
        append_h2_frame(flow_ctrl_and_drain, 0x01u, 0x05u, 1u, b1);

        // Stream 3: POST exceeding 32 KiB max_request_body_bytes -> 413 Content Too Large
        auto b3 = encode_req_block("POST", "/upload", "https", "localhost");
        append_h2_frame(flow_ctrl_and_drain, 0x01u, 0x04u, 3u, b3);
        const std::vector<uint8_t> big_chunk(12u * 1024u, static_cast<uint8_t>('Z'));
        append_h2_frame(flow_ctrl_and_drain, 0x00u, 0x00u, 3u, big_chunk);
        append_h2_frame(flow_ctrl_and_drain, 0x00u, 0x00u, 3u, big_chunk);
        append_h2_frame(flow_ctrl_and_drain, 0x00u, 0x01u, 3u, big_chunk);

        // Drain PING(ACK) matching Http2ClientSession::kDrainPingOpaque ("httpcdrn")
        const std::array<uint8_t, 8> drain_ping = {'h', 't', 't', 'p', 'c', 'd', 'r', 'n'};
        append_h2_frame(flow_ctrl_and_drain, 0x06u, 0x01u, 0u, drain_ping);
        // Invalid WINDOW_UPDATE(0) -> exercises on_invalid_frame_recv_cb
        const std::array<uint8_t, 4> zero_wu = {0x00u, 0x00u, 0x00u, 0x00u};
        append_h2_frame(flow_ctrl_and_drain, 0x08u, 0x00u, 1u, zero_wu);
    }

    const std::vector<std::vector<uint8_t>> seeds = {
        cached_and_large,
        rapid_reset,
        cont_flood,
        invalid_pseudo,
        ping_ack_flood,
        deferred_streams,
        trailers_and_upload,
        flow_ctrl_and_drain,
    };

    for (const auto& seed : seeds) {
        ASSERT_TRUE(httpccache::fuzz::fuzz_h2_frames_one(seed));
    }

    // Verify (const uint8_t*, size_t) overload works identically.
    ASSERT_TRUE(httpccache::fuzz::fuzz_h2_frames_one(cached_and_large.data(),
                                                     cached_and_large.size()));

    uint64_t rng = 0x483246555A5A2100ULL;
    for (const auto& seed : seeds) {
        for (int i = 0; i < 16; ++i) {
            auto m = seed;
            const int flips = 1 + static_cast<int>(next_rng(rng) % 4);
            for (int f = 0; f < flips; ++f) mutate(m, rng);
            if (!m.empty() && (i % 4) != 0) {
                m[0] |= 1u; // Keep valid preface on most mutations to reach HPACK & frame FSM
            }
            ASSERT_TRUE(httpccache::fuzz::fuzz_h2_frames_one(m));
        }
    }
}
#endif
