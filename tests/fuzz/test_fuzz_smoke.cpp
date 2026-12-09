#include "test_framework.hpp"
#include "fuzz_targets.hpp"

#include <array>
#include <cstdint>
#include <string>
#include <string_view>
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
TEST(FuzzSmoke, H2Nghttp2SessionFrameFuzz) {
    // Pre-encoded HTTP/2 frames (lead byte 0x01 prepends the 24-byte H2 client preface):
    // 1. Empty SETTINGS frame (len=0, type=4, flags=0, stream=0) +
    //    HEADERS frame on stream 1 (END_STREAM|END_HEADERS, HPACK indexed :method GET, :path /, :scheme https, :authority localhost)
    const std::vector<uint8_t> valid_get = {
        0x01,
        0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x0E, 0x01, 0x05, 0x00, 0x00, 0x00, 0x01,
        0x82, 0x84, 0x87, 0x41, 0x09, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't',
    };
    // 2. SETTINGS + HEADERS (without END_HEADERS) + multiple CONTINUATION frames + RST_STREAM
    const std::vector<uint8_t> cont_rst = {
        0x01,
        0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x03, 0x01, 0x01, 0x00, 0x00, 0x00, 0x01, 0x82, 0x84, 0x87,
        0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x09, 0x04, 0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x04, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x08,
    };

    ASSERT_TRUE(httpccache::fuzz::fuzz_h2_frames_one(valid_get));
    ASSERT_TRUE(httpccache::fuzz::fuzz_h2_frames_one(cont_rst));

    uint64_t rng = 0x483246555A5A2100ULL;
    for (const auto& seed : {valid_get, cont_rst}) {
        for (int i = 0; i < 80; ++i) {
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
