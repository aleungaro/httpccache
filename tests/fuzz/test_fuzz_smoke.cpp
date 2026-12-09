#include "test_framework.hpp"
#include "fuzz_targets.hpp"

#include <cstdint>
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
    for (int i = 0; i < 360; ++i) {
        auto m = base;
        if (i >= 12) {
            const int flips = 1 + static_cast<int>(next_rng(rng) % 3);
            for (int f = 0; f < flips; ++f) mutate(m, rng);
        }
        std::vector<uint8_t> framed;
        framed.reserve(3 + m.size());
        framed.push_back(static_cast<uint8_t>(static_cast<unsigned>(i) & 0x0Fu)); // Cycle flags & SetCookiePolicy
        framed.push_back(static_cast<uint8_t>(req_s.size()));
        framed.push_back(static_cast<uint8_t>(resp_s.size()));
        framed.insert(framed.end(), m.begin(), m.end());
        ASSERT_TRUE(httpccache::fuzz::fuzz_cache_policy_key_one(framed));
    }
}

TEST(FuzzSmoke, L2SegmentRecoveryCorruptedRecords) {
    uint64_t rng = 0xF00DCAFE99887766ULL;
    for (int i = 0; i < 24; ++i) {
        const size_t len = static_cast<size_t>(next_rng(rng) % 512);
        std::vector<uint8_t> buf(len);
        for (size_t j = 0; j < len; ++j) {
            buf[j] = static_cast<uint8_t>(next_rng(rng));
        }
        if (!buf.empty() && (i % 2) == 0) {
            buf[0] |= 1u; // Trigger valid record header CRC path
        }
        ASSERT_TRUE(httpccache::fuzz::fuzz_l2_recovery_one(buf));
    }
}
