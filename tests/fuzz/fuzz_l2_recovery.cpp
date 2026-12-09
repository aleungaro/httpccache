#include "fuzz_targets.hpp"

#include "cache/l2_disk.hpp"
#include "util/clock.hpp"
#include "util/hash.hpp"

#include <algorithm>
#include <atomic>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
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
    const uint8_t mode = data.empty() ? 0u : static_cast<uint8_t>((data[0] >> 4u) & 3u);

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
            // calls deserialize_meta() on fuzzed v4 metadata bytes!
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
            rh.stored_at_wall_s = 1'000;
            rh.expires_at_wall_s = 1'000'000'000; // Future relative to FakeClock epoch
            rh.freshness_lifetime_s = 600;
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
            rh.header_crc32c = crc32c(std::span<const std::byte>{
                reinterpret_cast<const std::byte*>(&rh), sizeof(RawRecHdr) - sizeof(uint32_t)});
            std::memcpy(rec_base, &rh, sizeof(rh));
        } else if (mode == 2u && data.size() >= 4) {
            // Synthesize a valid v4 Tombstone (whole-key, variant, soft, or prefix) with valid CRCs
            // so scan_segment() exercises deserialize_vary() & tombstone index erasure.
            const auto payload = data.subspan(1);
            const size_t total_payload = std::min<size_t>(payload.size(), avail - sizeof(RawRecHdr));
            const size_t key_len = std::max<size_t>(1u, std::min<size_t>(total_payload, 8u));
            const size_t meta_len = total_payload - key_len;

            RawRecHdr rh{};
            rh.magic = cache::L2DiskCache::kTombstoneMagic;
            rh.status_code = 0;
            rh.flags = static_cast<uint16_t>(data[0] & 7u);
            rh.generation = 1;
            rh.stored_at_wall_s = 1'000;
            rh.key_len = static_cast<uint32_t>(key_len);
            rh.meta_len = static_cast<uint32_t>(meta_len);

            if (total_payload > 0) {
                std::memcpy(rec_base + sizeof(RawRecHdr), payload.data(), total_payload);
            }
            rh.payload_crc32c = crc32c(std::span<const std::byte>{
                reinterpret_cast<const std::byte*>(rec_base + sizeof(RawRecHdr)), total_payload});
            if ((data[0] & 8u) != 0u) {
                rh.payload_crc32c ^= 0x1u; // Also exercise CRC mismatch error path
            }
            rh.header_crc32c = crc32c(std::span<const std::byte>{
                reinterpret_cast<const std::byte*>(&rh), sizeof(RawRecHdr) - sizeof(uint32_t)});
            std::memcpy(rec_base, &rh, sizeof(rh));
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
