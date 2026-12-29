#include "fuzz_targets.hpp"

#include "cache/key.hpp"
#include "cache/l2_disk.hpp"
#include "util/clock.hpp"
#include "util/hash.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <unistd.h>
#include <vector>

namespace httpccache::fuzz {

namespace {

struct alignas(8) RawSegHdr {
    uint32_t magic;
    uint32_t version;
    uint32_t segment_id;
    uint32_t reserved;
    uint64_t generation;
    uint64_t segment_bytes;
    uint32_t header_crc32c;
    uint32_t pad;
};
static_assert(sizeof(RawSegHdr) == 40);

struct alignas(8) RawRecHdr {
    uint32_t magic;
    uint16_t status_code;
    uint16_t flags;
    uint64_t generation;
    int64_t stored_at_wall_s;
    int64_t expires_at_wall_s;
    int64_t freshness_lifetime_s;
    int64_t corrected_initial_age_s;
    uint32_t key_len;
    uint32_t meta_len;
    uint32_t static_hdr_len;
    uint32_t body_len;
    uint32_t payload_crc32c;
    uint32_t header_crc32c;
};
static_assert(sizeof(RawRecHdr) == 72);

constexpr uint64_t align8(uint64_t n) noexcept {
    return (n + 7ULL) & ~7ULL;
}

void append_u32(std::vector<uint8_t>& dst, uint32_t v) {
    const auto* p = reinterpret_cast<const uint8_t*>(&v);
    dst.insert(dst.end(), p, p + sizeof(v));
}

void append_u64(std::vector<uint8_t>& dst, uint64_t v) {
    const auto* p = reinterpret_cast<const uint8_t*>(&v);
    dst.insert(dst.end(), p, p + sizeof(v));
}

void append_i64(std::vector<uint8_t>& dst, int64_t v) {
    const auto* p = reinterpret_cast<const uint8_t*>(&v);
    dst.insert(dst.end(), p, p + sizeof(v));
}

void append_str(std::vector<uint8_t>& dst, std::string_view s) {
    append_u32(dst, static_cast<uint32_t>(s.size()));
    dst.insert(dst.end(), reinterpret_cast<const uint8_t*>(s.data()),
               reinterpret_cast<const uint8_t*>(s.data()) + s.size());
}

// Writes a valid live v4 record at `dst` (up to `avail` bytes) so Mode 2 tombstones hit a
// populated L2Index (including Vary & Surrogate-Key tags) and recovered entries can be read.
size_t write_seed_live_record(uint8_t* dst,
                              size_t avail,
                              const cache::PrimaryKey& key,
                              bool with_vary,
                              int64_t now_wall_s) {
    std::vector<uint8_t> meta;
    append_str(meta, "OK");            // reason_phrase
    append_str(meta, "\"v1\"");        // etag
    append_str(meta, "");              // last_modified
    append_u32(meta, 0u);              // has_lm
    append_i64(meta, 0);               // lm_val
    append_str(meta, "");              // upstream_via
    append_u64(meta, 5u);              // wire_content_length
    if (with_vary) {
        append_u32(meta, 1u);          // vary count
        append_str(meta, "accept-encoding");
        append_u32(meta, 1u);          // present
        append_str(meta, "gzip");
    } else {
        append_u32(meta, 0u);          // vary count
    }
    append_i64(meta, 600);             // stale_while_revalidate_s
    append_i64(meta, 600);             // stale_if_error_s
    append_str(meta, "");              // cdn_cache_control
    append_str(meta, "");              // surrogate_control
    append_u32(meta, 1u);              // surrogate_keys count
    append_str(meta, "tag1");          // surrogate_keys[0]

    constexpr std::string_view kStaticHdr = "Content-Type: text/plain\r\n";
    constexpr std::string_view kBody = "hello";

    const size_t payload_len = key.raw.size() + meta.size() + kStaticHdr.size() + kBody.size();
    const size_t aligned_len = static_cast<size_t>(align8(sizeof(RawRecHdr) + payload_len));
    if (aligned_len > avail) {
        return 0;
    }

    RawRecHdr rh{};
    rh.magic = cache::L2DiskCache::kRecordMagic;
    rh.status_code = 200;
    rh.flags = cache::L2DiskCache::kRecordHasStaleWindowFlag;
    rh.generation = 1;
    rh.stored_at_wall_s = now_wall_s - 100;
    rh.expires_at_wall_s = now_wall_s + 3600;
    rh.freshness_lifetime_s = 3700;
    rh.corrected_initial_age_s = 0;
    rh.key_len = static_cast<uint32_t>(key.raw.size());
    rh.meta_len = static_cast<uint32_t>(meta.size());
    rh.static_hdr_len = static_cast<uint32_t>(kStaticHdr.size());
    rh.body_len = static_cast<uint32_t>(kBody.size());

    uint8_t* p = dst + sizeof(RawRecHdr);
    std::memcpy(p, key.raw.data(), key.raw.size());
    p += key.raw.size();
    std::memcpy(p, meta.data(), meta.size());
    p += meta.size();
    std::memcpy(p, kStaticHdr.data(), kStaticHdr.size());
    p += kStaticHdr.size();
    std::memcpy(p, kBody.data(), kBody.size());

    rh.payload_crc32c = crc32c(std::span<const std::byte>{
        reinterpret_cast<const std::byte*>(dst + sizeof(RawRecHdr)), payload_len});
    rh.header_crc32c = crc32c(std::span<const std::byte>{
        reinterpret_cast<const std::byte*>(&rh), sizeof(RawRecHdr) - sizeof(uint32_t)});
    std::memcpy(dst, &rh, sizeof(rh));
    return aligned_len;
}

void exercise_l2_read(cache::L2DiskCache& l2,
                      const cache::PrimaryKey& key,
                      std::vector<http::OwnedHeader> req_headers) {
    struct ReadWait {
        std::mutex mu;
        std::condition_variable cv;
        bool done{false};
    };
    auto w = std::make_shared<ReadWait>();
    if (!l2.try_enqueue_read(key, std::move(req_headers), [w](cache::L2ReadResult res) {
            (void)res;
            {
                std::lock_guard lk(w->mu);
                w->done = true;
            }
            w->cv.notify_one();
        })) {
        return;
    }
    std::unique_lock lk(w->mu);
    (void)w->cv.wait_for(lk, std::chrono::seconds(2), [&]() { return w->done; });
}

} // namespace

bool fuzz_l2_recovery_one(std::span<const uint8_t> data) {
    static std::atomic<uint64_t> seq{0};
    const std::string dir = "/tmp/httpccache_fuzz_l2_" + std::to_string(::getpid()) + "_" +
                            std::to_string(seq.fetch_add(1, std::memory_order_relaxed));
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
    std::filesystem::create_directories(dir, ec);
    if (ec) return true;

    constexpr size_t kSegSize = 64 * 1024;
    constexpr int64_t kFakeNowWallS = 1'700'000'000;
    const uint8_t mode = data.empty() ? 0u : static_cast<uint8_t>((data[0] >> 4u) & 3u);
    std::vector<cache::PrimaryKey> candidate_keys;

    std::vector<uint8_t> seg0;
    if (mode == 3u) {
        // Truncated / malformed segment file (including < SegmentHeader, < kDataStartOffset,
        // or partial v4 RecordHeader at kDataStartOffset).
        const size_t file_len =
            data.size() <= 1 ? 0 : std::min<size_t>(kSegSize, data.size() + ((data[0] & 8u) ? 4096u : 0u));
        seg0.assign(file_len, 0);
        if (file_len >= sizeof(RawSegHdr) && (data[0] & 1u) != 0u) {
            RawSegHdr sh{};
            sh.magic = (data[0] & 2u) ? cache::L2DiskCache::kSegmentMagic : 0xDEADBEEFu;
            sh.version = (data[0] & 4u) ? cache::L2DiskCache::kFormatVersion : 3u;
            sh.segment_id = 0;
            sh.generation = 1;
            sh.segment_bytes = kSegSize;
            sh.header_crc32c =
                crc32c(std::span<const std::byte>{reinterpret_cast<const std::byte*>(&sh), 32});
            std::memcpy(seg0.data(), &sh, sizeof(sh));
        }
        const size_t dst_off = (file_len > cache::L2DiskCache::kDataStartOffset)
                                   ? cache::L2DiskCache::kDataStartOffset
                                   : 0u;
        const size_t n = std::min<size_t>(data.size(), seg0.size() - dst_off);
        if (n > 0) {
            std::memcpy(seg0.data() + dst_off, data.data(), n);
        }
    } else {
        // Construct a valid v4 SegmentHeader with fuzzed record/tombstone payload at kDataStartOffset
        // so scan_segment() reaches deep v4 RecordHeader, payload CRC, deserialize_meta(), and
        // deserialize_vary() paths.
        seg0.assign(kSegSize, 0);
        RawSegHdr sh{};
        sh.magic = cache::L2DiskCache::kSegmentMagic;
        sh.version = cache::L2DiskCache::kFormatVersion;
        sh.segment_id = 0;
        sh.generation = 1;
        sh.segment_bytes = kSegSize;
        sh.header_crc32c =
            crc32c(std::span<const std::byte>{reinterpret_cast<const std::byte*>(&sh), 32});
        std::memcpy(seg0.data(), &sh, sizeof(sh));

        const size_t avail = kSegSize - cache::L2DiskCache::kDataStartOffset;
        const size_t copy_n = std::min<size_t>(data.size(), avail);
        uint8_t* rec_base = seg0.data() + cache::L2DiskCache::kDataStartOffset;

        if (mode == 1u && data.size() >= 8) {
            // Synthesize a valid v4 RecordHeader with unexpired timestamp so scan_segment()
            // calls deserialize_meta() on fuzzed v4 metadata bytes and try_enqueue_read()
            // exercises reader-thread CRC/deserialization on any recovered entry.
            const auto raw_payload = data.subspan(1);
            const size_t total_payload =
                std::min<size_t>(raw_payload.size(), avail - sizeof(RawRecHdr));
            const auto payload = raw_payload.first(total_payload);
            const uint32_t key_len = 1u + (static_cast<uint32_t>(data[0] & 0x07u) % 8u);
            const size_t bounded_key = std::min<size_t>(key_len, payload.size());
            const size_t rem = payload.size() - bounded_key;
            const size_t meta_len = (data[0] & 8u) ? rem : (rem / 2u);
            const size_t tail_len = rem - meta_len;

            RawRecHdr rh{};
            rh.magic = cache::L2DiskCache::kRecordMagic;
            rh.status_code = 200;
            rh.flags = static_cast<uint16_t>(data[0] & 7u);
            rh.generation = 1;
            rh.stored_at_wall_s = kFakeNowWallS - 100;
            rh.expires_at_wall_s = kFakeNowWallS + 3600; // Future relative to FakeClock epoch
            rh.freshness_lifetime_s = 3700;
            rh.corrected_initial_age_s = 0;
            rh.key_len = static_cast<uint32_t>(bounded_key);
            rh.meta_len = static_cast<uint32_t>(meta_len);
            rh.static_hdr_len = static_cast<uint32_t>(tail_len / 2u);
            rh.body_len = static_cast<uint32_t>(tail_len - rh.static_hdr_len);

            if (total_payload > 0) {
                std::memcpy(rec_base + sizeof(RawRecHdr), payload.data(), total_payload);
            }
            rh.payload_crc32c = crc32c(std::span<const std::byte>{
                reinterpret_cast<const std::byte*>(rec_base + sizeof(RawRecHdr)), total_payload});
            if ((data[0] & 0x40u) != 0u) {
                rh.payload_crc32c ^= 0x1u; // Also exercise reader-thread payload CRC mismatch
            }
            rh.header_crc32c = crc32c(std::span<const std::byte>{
                reinterpret_cast<const std::byte*>(&rh), sizeof(RawRecHdr) - sizeof(uint32_t)});
            std::memcpy(rec_base, &rh, sizeof(rh));

            if (bounded_key > 0) {
                std::string raw_key(reinterpret_cast<const char*>(payload.data()), bounded_key);
                const uint64_t h = hash64(raw_key);
                candidate_keys.push_back(cache::PrimaryKey{.raw = std::move(raw_key), .hash = h});
            }
        } else if (mode == 2u && data.size() >= 4) {
            // Seed a valid live v4 record before the Mode 2 tombstone so whole-key, variant,
            // soft, and prefix tombstones mutate/erase a populated L2Index (and surviving /
            // soft-purged entries are exercised via try_enqueue_read()).
            const cache::PrimaryKey seed_key =
                cache::build_primary_key(http::Method::Get, "http", "example.com", "/fuzz/item");
            const bool seed_with_vary = (data[0] & 1u) != 0u;
            const size_t seed_len =
                write_seed_live_record(rec_base, avail, seed_key, seed_with_vary, kFakeNowWallS);
            candidate_keys.push_back(seed_key);

            if (seed_len > 0 && avail > seed_len + sizeof(RawRecHdr)) {
                uint8_t* tomb_base = rec_base + seed_len;
                const size_t tomb_avail = avail - seed_len - sizeof(RawRecHdr);
                const uint16_t tomb_flags = static_cast<uint16_t>(data[0] & 7u);
                const auto fuzzed = data.subspan(1);
                const bool target_seed = (data[0] & 0x40u) != 0u;

                std::string tomb_key;
                std::span<const uint8_t> tomb_meta;
                if (target_seed) {
                    if ((tomb_flags & cache::L2DiskCache::kTombstonePrefixFlag) != 0u) {
                        tomb_key.assign("http\0example.com\0/fuzz/", 23);
                    } else {
                        tomb_key = seed_key.raw;
                    }
                    const size_t meta_cap =
                        tomb_avail > tomb_key.size() ? (tomb_avail - tomb_key.size()) : 0u;
                    tomb_meta = fuzzed.first(std::min<size_t>(fuzzed.size(), meta_cap));
                } else {
                    const size_t total_payload = std::min<size_t>(fuzzed.size(), tomb_avail);
                    const size_t key_len = std::max<size_t>(1u, std::min<size_t>(total_payload, 8u));
                    tomb_key.assign(reinterpret_cast<const char*>(fuzzed.data()), key_len);
                    tomb_meta = fuzzed.subspan(key_len, total_payload - key_len);
                }

                const size_t total_payload = tomb_key.size() + tomb_meta.size();
                if (tomb_key.size() > 0 && total_payload <= tomb_avail) {
                    RawRecHdr rh{};
                    rh.magic = cache::L2DiskCache::kTombstoneMagic;
                    rh.status_code = 0;
                    rh.flags = tomb_flags;
                    rh.generation = 1;
                    rh.stored_at_wall_s = kFakeNowWallS;
                    rh.key_len = static_cast<uint32_t>(tomb_key.size());
                    rh.meta_len = static_cast<uint32_t>(tomb_meta.size());

                    std::memcpy(tomb_base + sizeof(RawRecHdr), tomb_key.data(), tomb_key.size());
                    if (!tomb_meta.empty()) {
                        std::memcpy(tomb_base + sizeof(RawRecHdr) + tomb_key.size(),
                                    tomb_meta.data(), tomb_meta.size());
                    }
                    rh.payload_crc32c = crc32c(std::span<const std::byte>{
                        reinterpret_cast<const std::byte*>(tomb_base + sizeof(RawRecHdr)),
                        total_payload});
                    if ((data[0] & 8u) != 0u) {
                        rh.payload_crc32c ^= 0x1u; // Also exercise CRC mismatch error path
                    }
                    rh.header_crc32c = crc32c(std::span<const std::byte>{
                        reinterpret_cast<const std::byte*>(&rh),
                        sizeof(RawRecHdr) - sizeof(uint32_t)});
                    std::memcpy(tomb_base, &rh, sizeof(rh));
                }
            }
        } else {
            if (copy_n > 0) {
                std::memcpy(rec_base, data.data(), copy_n);
            }
            // Fix up record header CRC when bit 0 set so scan_segment parses raw fuzzed lengths.
            if (copy_n >= sizeof(RawRecHdr) && (data[0] & 1u) != 0u) {
                const uint32_t magic = ((data[0] & 2u) != 0u) ? cache::L2DiskCache::kTombstoneMagic
                                                              : cache::L2DiskCache::kRecordMagic;
                const uint64_t gen = 1;
                std::memcpy(rec_base, &magic, sizeof(magic));
                std::memcpy(rec_base + 8, &gen, sizeof(gen));
                const uint32_t hcrc = crc32c(std::span<const std::byte>{
                    reinterpret_cast<const std::byte*>(rec_base), sizeof(RawRecHdr) - sizeof(uint32_t)});
                std::memcpy(rec_base + sizeof(RawRecHdr) - sizeof(uint32_t), &hcrc, sizeof(hcrc));

                RawRecHdr parsed{};
                std::memcpy(&parsed, rec_base, sizeof(parsed));
                if (parsed.magic == cache::L2DiskCache::kRecordMagic && parsed.key_len > 0 &&
                    parsed.key_len <= copy_n - sizeof(RawRecHdr)) {
                    std::string raw_key(
                        reinterpret_cast<const char*>(rec_base + sizeof(RawRecHdr)),
                        parsed.key_len);
                    const uint64_t h = hash64(raw_key);
                    candidate_keys.push_back(
                        cache::PrimaryKey{.raw = std::move(raw_key), .hash = h});
                }
            }
        }
    }

    {
        std::ofstream f(dir + "/seg_0000.dat", std::ios::binary | std::ios::trunc);
        if (!seg0.empty()) {
            f.write(reinterpret_cast<const char*>(seg0.data()), static_cast<std::streamsize>(seg0.size()));
        }
    }
    std::filesystem::permissions(dir, std::filesystem::perms::owner_all, ec);
    std::filesystem::permissions(dir + "/seg_0000.dat",
                                 std::filesystem::perms::owner_read |
                                     std::filesystem::perms::owner_write,
                                 ec);

    FakeClock clk;
    config::CacheL2Config cfg;
    cfg.enabled = true;
    cfg.dir = dir;
    cfg.segment_size = kSegSize;
    cfg.max_bytes = kSegSize * 2;
    cfg.reader_threads = 1;

    cache::L2DiskCache l2(cfg, clk);
    if (auto ok = l2.open(); ok) {
        if (l2.indexed_entries() > 0) {
            for (const auto& ck : candidate_keys) {
                exercise_l2_read(l2, ck,
                                 std::vector<http::OwnedHeader>{
                                     http::OwnedHeader{.name = "Accept-Encoding", .value = "gzip"},
                                 });
                exercise_l2_read(l2, ck, {});
            }
        }
        (void)l2.stats();
        l2.shutdown();
    }
    std::filesystem::remove_all(dir, ec);
    return true;
}

} // namespace httpccache::fuzz

#ifdef HTTPCCACHE_LIBFUZZER
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (!httpccache::fuzz::fuzz_l2_recovery_one({data, size})) {
        __builtin_trap();
    }
    return 0;
}
#endif
