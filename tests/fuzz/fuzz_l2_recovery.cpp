#include "fuzz_targets.hpp"

#include "cache/l2_disk.hpp"
#include "util/clock.hpp"
#include "util/hash.hpp"

#include <atomic>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <future>
#include <string>
#include <unistd.h>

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
    // Construct a valid SegmentHeader with fuzzed record body at kDataStartOffset so scan_segment
    // reaches deep record/meta deserialization paths!
    std::vector<uint8_t> seg0(kSegSize, 0);
    RawSegHdr sh{};
    sh.magic = cache::L2DiskCache::kSegmentMagic;
    sh.version = cache::L2DiskCache::kFormatVersion;
    sh.segment_id = 0;
    sh.generation = 1;
    sh.segment_bytes = kSegSize;
    sh.header_crc32c =
        crc32c(std::span<const std::byte>{reinterpret_cast<const std::byte*>(&sh), 32});
    std::memcpy(seg0.data(), &sh, sizeof(sh));

    const size_t copy_n = std::min<size_t>(data.size(), kSegSize - cache::L2DiskCache::kDataStartOffset);
    if (copy_n > 0) {
        std::memcpy(seg0.data() + cache::L2DiskCache::kDataStartOffset, data.data(), copy_n);
    }
    // If data[0] has bit 0 set and >= 72 bytes, fix up record header CRC so scan_segment parses it!
    if (copy_n >= 72 && (data[0] & 1u) != 0u) {
        uint8_t* rec = seg0.data() + cache::L2DiskCache::kDataStartOffset;
        const uint32_t magic = ((data[0] & 2u) != 0u) ? cache::L2DiskCache::kTombstoneMagic
                                                      : cache::L2DiskCache::kRecordMagic;
        const uint64_t gen = 1;
        std::memcpy(rec, &magic, sizeof(magic));
        std::memcpy(rec + 8, &gen, sizeof(gen));
        const uint32_t hcrc =
            crc32c(std::span<const std::byte>{reinterpret_cast<const std::byte*>(rec), 68});
        std::memcpy(rec + 68, &hcrc, sizeof(hcrc));
    }

    {
        std::ofstream f(dir + "/seg_0000.dat", std::ios::binary | std::ios::trunc);
        f.write(reinterpret_cast<const char*>(seg0.data()), static_cast<std::streamsize>(seg0.size()));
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
