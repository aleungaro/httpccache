#include "cache/l2_disk.hpp"

#include "http/cache_control.hpp"
#include "util/hash.hpp"
#include "util/logger.hpp"
#include "util/string_util.hpp"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <format>
#include <sys/stat.h>
#include <unistd.h>

namespace httpccache::cache {

namespace {

uint32_t align8(uint32_t n) noexcept {
    return (n + 7u) & ~7u;
}

bool pwrite_all(int fd, const void* buf, size_t len, off_t off) noexcept {
    const auto* p = static_cast<const std::byte*>(buf);
    size_t done = 0;
    while (done < len) {
        const ssize_t n = ::pwrite(fd, p + done, len - done, off + static_cast<off_t>(done));
        if (n > 0) {
            done += static_cast<size_t>(n);
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            return false;
        }
    }
    return true;
}

bool pread_all(int fd, void* buf, size_t len, off_t off) noexcept {
    auto* p = static_cast<std::byte*>(buf);
    size_t done = 0;
    while (done < len) {
        const ssize_t n = ::pread(fd, p + done, len - done, off + static_cast<off_t>(done));
        if (n > 0) {
            done += static_cast<size_t>(n);
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            return false;
        }
    }
    return true;
}

void append_u32(std::vector<std::byte>& dst, uint32_t v) {
    const auto* p = reinterpret_cast<const std::byte*>(&v);
    dst.insert(dst.end(), p, p + sizeof(v));
}

void append_i64(std::vector<std::byte>& dst, int64_t v) {
    const auto* p = reinterpret_cast<const std::byte*>(&v);
    dst.insert(dst.end(), p, p + sizeof(v));
}

void append_str(std::vector<std::byte>& dst, std::string_view s) {
    append_u32(dst, static_cast<uint32_t>(s.size()));
    const auto bytes = std::as_bytes(std::span<const char>{s.data(), s.size()});
    dst.insert(dst.end(), bytes.begin(), bytes.end());
}

bool read_u32(std::span<const std::byte>& src, uint32_t& out) noexcept {
    if (src.size() < sizeof(uint32_t)) return false;
    std::memcpy(&out, src.data(), sizeof(uint32_t));
    src = src.subspan(sizeof(uint32_t));
    return true;
}

bool read_i64(std::span<const std::byte>& src, int64_t& out) noexcept {
    if (src.size() < sizeof(int64_t)) return false;
    std::memcpy(&out, src.data(), sizeof(int64_t));
    src = src.subspan(sizeof(int64_t));
    return true;
}

bool read_str(std::span<const std::byte>& src, std::string& out) {
    uint32_t len = 0;
    if (!read_u32(src, len) || len > src.size()) return false;
    out.assign(reinterpret_cast<const char*>(src.data()), len);
    src = src.subspan(len);
    return true;
}

std::vector<std::byte> serialize_meta(const StoredResponse& resp) {
    std::vector<std::byte> out;
    out.reserve(256);
    append_str(out, resp.reason_phrase);
    append_str(out, resp.etag);
    append_str(out, resp.last_modified);
    append_u32(out, resp.last_modified_epoch_s.has_value() ? 1u : 0u);
    append_i64(out, resp.last_modified_epoch_s.value_or(0));
    append_str(out, resp.upstream_via);

    // VaryRule
    append_u32(out, static_cast<uint32_t>(resp.vary.header_names.size()));
    for (size_t i = 0; i < resp.vary.header_names.size(); ++i) {
        append_str(out, resp.vary.header_names[i]);
        const bool present = i < resp.vary.header_values.size() &&
                             resp.vary.header_values[i].has_value();
        append_u32(out, present ? 1u : 0u);
        if (present) {
            append_str(out, *resp.vary.header_values[i]);
        }
    }

    // Owned headers
    append_u32(out, static_cast<uint32_t>(resp.headers.size()));
    for (const auto& h : resp.headers) {
        append_str(out, h.name);
        append_str(out, h.value);
    }
    return out;
}

bool deserialize_meta(std::span<const std::byte> blob, StoredResponse& resp) {
    if (!read_str(blob, resp.reason_phrase)) return false;
    if (!read_str(blob, resp.etag)) return false;
    if (!read_str(blob, resp.last_modified)) return false;
    uint32_t has_lm = 0;
    int64_t lm_val = 0;
    if (!read_u32(blob, has_lm) || !read_i64(blob, lm_val)) return false;
    if (has_lm != 0u) resp.last_modified_epoch_s = lm_val;
    if (!read_str(blob, resp.upstream_via)) return false;

    uint32_t vary_cnt = 0;
    if (!read_u32(blob, vary_cnt) || vary_cnt > 64) return false;
    resp.vary.header_names.reserve(vary_cnt);
    resp.vary.header_values.reserve(vary_cnt);
    for (uint32_t i = 0; i < vary_cnt; ++i) {
        std::string name;
        uint32_t present = 0;
        if (!read_str(blob, name) || !read_u32(blob, present)) return false;
        resp.vary.header_names.push_back(std::move(name));
        if (present != 0u) {
            std::string val;
            if (!read_str(blob, val)) return false;
            resp.vary.header_values.emplace_back(std::move(val));
        } else {
            resp.vary.header_values.emplace_back(std::nullopt);
        }
    }
    resp.vary.recompute_hash();

    uint32_t hdr_cnt = 0;
    if (!read_u32(blob, hdr_cnt) || hdr_cnt > 256) return false;
    resp.headers.reserve(hdr_cnt);
    for (uint32_t i = 0; i < hdr_cnt; ++i) {
        http::OwnedHeader h;
        if (!read_str(blob, h.name) || !read_str(blob, h.value)) return false;
        resp.headers.push_back(std::move(h));
    }
    return blob.empty();
}

bool vary_matches_owned(const VaryRule& vary,
                        const std::vector<http::OwnedHeader>& req_headers) {
    for (size_t i = 0; i < vary.header_names.size(); ++i) {
        std::vector<std::string_view> vals;
        for (const auto& h : req_headers) {
            if (ascii_iequals(h.name, vary.header_names[i])) {
                vals.push_back(h.value);
            }
        }
        const auto& expected = vary.header_values[i];
        if (vals.empty()) {
            if (expected.has_value()) return false;
        } else {
            if (!expected.has_value()) return false;
            if (http::canonicalize_vary_value(vary.header_names[i], vals) != *expected) {
                return false;
            }
        }
    }
    return true;
}

} // namespace

L2DiskCache::L2DiskCache(config::CacheL2Config cfg,
                         IClock& clock,
                         const InvalEpochTable* inval_epochs)
    : cfg_(std::move(cfg)), clock_(clock), inval_epochs_(inval_epochs) {}

L2DiskCache::~L2DiskCache() {
    shutdown();
}

VoidResult L2DiskCache::open() {
    if (opened_) return {};

    std::error_code ec;
    std::filesystem::create_directories(cfg_.dir, ec);
    if (ec) {
        return std::unexpected(Error::make(
            ErrorCode::IoError, std::format("create L2 dir '{}': {}", cfg_.dir, ec.message())));
    }
    // SEC-25: restrict L2 cache directory permissions to owner (0700).
    (void)::chmod(cfg_.dir.c_str(), 0700);

    num_segments_ = static_cast<uint32_t>(cfg_.max_bytes / cfg_.segment_size);
    if (num_segments_ < 2) {
        return std::unexpected(
            Error::make(ErrorCode::ConfigError, "L2 requires at least 2 segments"));
    }

    segments_.reserve(num_segments_);
    struct FoundSeg {
        uint32_t id;
        uint64_t gen;
    };
    std::vector<FoundSeg> valid_segs;

    for (uint32_t i = 0; i < num_segments_; ++i) {
        const std::string path = std::format("{}/seg_{:04d}.dat", cfg_.dir, i);
        // SEC-25: O_NOFOLLOW + 0600 prevents symlink clobbering & local cache leakage.
        const int fd = ::open(path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
        if (fd < 0) {
            return std::unexpected(Error::from_errno(errno, std::format("open L2 '{}'", path)));
        }

        auto seg = std::make_unique<SegmentState>();
        seg->fd.reset(fd);
        seg->segment_id = i;

        struct stat st{};
        if (::fstat(fd, &st) != 0) {
            return std::unexpected(Error::from_errno(errno, "fstat L2 segment"));
        }
        if (!S_ISREG(st.st_mode)) {
            return std::unexpected(Error::make(
                ErrorCode::IoError, std::format("L2 segment '{}' is not a regular file", path)));
        }

        const auto seg_bytes = static_cast<off_t>(cfg_.segment_size);
        if (st.st_size != seg_bytes) {
            if (::ftruncate(fd, seg_bytes) != 0) {
                return std::unexpected(Error::from_errno(errno, "ftruncate L2 segment"));
            }
        } else {
            SegmentHeader hdr{};
            if (pread_all(fd, &hdr, sizeof(hdr), 0)) {
                const uint32_t expected_crc =
                    crc32c(std::span<const std::byte>{reinterpret_cast<const std::byte*>(&hdr), 32});
                if (hdr.magic == kSegmentMagic && hdr.version == kFormatVersion &&
                    hdr.segment_id == i && hdr.segment_bytes == cfg_.segment_size &&
                    hdr.generation > 0 && hdr.header_crc32c == expected_crc) {
                    seg->generation.store(hdr.generation, std::memory_order_relaxed);
                    valid_segs.push_back(FoundSeg{.id = i, .gen = hdr.generation});
                }
            }
        }
        segments_.push_back(std::move(seg));
    }

    // Recover valid segments in ascending generation order so newer entries win.
    std::sort(valid_segs.begin(), valid_segs.end(),
              [](const FoundSeg& a, const FoundSeg& b) { return a.gen < b.gen; });

    const int64_t now_wall_s = clock_.now_wall_epoch_s();
    for (const auto& fs : valid_segs) {
        scan_segment(*segments_[fs.id], now_wall_s);
    }

    // Start writing onto the next segment after the highest generation (never append on pre-crash tail).
    if (valid_segs.empty()) {
        active_seg_idx_ = 0;
        active_generation_ = 1;
    } else {
        active_seg_idx_ = (valid_segs.back().id + 1u) % num_segments_;
        active_generation_ = valid_segs.back().gen + 1u;
    }

    // Initialize initial active segment header cleanly.
    auto& active_seg = *segments_[active_seg_idx_];
    active_seg.generation.store(active_generation_, std::memory_order_release);
    SegmentHeader init_hdr{};
    init_hdr.segment_id = active_seg_idx_;
    init_hdr.generation = active_generation_;
    init_hdr.segment_bytes = cfg_.segment_size;
    init_hdr.header_crc32c =
        crc32c(std::span<const std::byte>{reinterpret_cast<const std::byte*>(&init_hdr), 32});
    if (!pwrite_all(active_seg.fd.get(), &init_hdr, sizeof(init_hdr), 0)) {
        return std::unexpected(Error::from_errno(errno, "write initial L2 SegmentHeader"));
    }
    write_offset_ = kDataStartOffset;

    write_stopping_ = false;
    read_stopping_ = false;
    opened_ = true;

    writer_thread_ = std::jthread([this](std::stop_token st) { writer_loop(st); });
    reader_threads_.reserve(cfg_.reader_threads);
    for (uint32_t i = 0; i < cfg_.reader_threads; ++i) {
        reader_threads_.emplace_back([this](std::stop_token st) { reader_loop(st); });
    }

    return {};
}

void L2DiskCache::shutdown() {
    if (!opened_) return;

    {
        std::scoped_lock lk(write_mu_);
        write_stopping_ = true;
    }
    write_cv_.notify_all();
    {
        std::scoped_lock lk(read_mu_);
        read_stopping_ = true;
    }
    read_cv_.notify_all();

    if (writer_thread_.joinable()) {
        writer_thread_.request_stop();
        write_cv_.notify_all();
        writer_thread_.join();
    }
    for (auto& rt : reader_threads_) {
        if (rt.joinable()) {
            rt.request_stop();
        }
    }
    read_cv_.notify_all();
    for (auto& rt : reader_threads_) {
        if (rt.joinable()) {
            rt.join();
        }
    }
    reader_threads_.clear();
    segments_.clear();
    opened_ = false;
}

void L2DiskCache::scan_segment(SegmentState& seg, int64_t now_wall_s) {
    const uint64_t seg_gen = seg.generation.load(std::memory_order_relaxed);
    uint32_t off = kDataStartOffset;
    const uint32_t limit = static_cast<uint32_t>(cfg_.segment_size);

    while (off + sizeof(RecordHeader) <= limit) {
        RecordHeader rec{};
        if (!pread_all(seg.fd.get(), &rec, sizeof(rec), static_cast<off_t>(off))) {
            break;
        }
        const uint32_t expected_hcrc =
            crc32c(std::span<const std::byte>{reinterpret_cast<const std::byte*>(&rec),
                                              sizeof(RecordHeader) - sizeof(uint32_t)});
        if (rec.magic != kRecordMagic || rec.generation != seg_gen ||
            rec.header_crc32c != expected_hcrc) {
            break; // Reached end of valid records or crash-torn tail
        }

        const uint64_t payload_len = static_cast<uint64_t>(rec.key_len) + rec.meta_len +
                                     rec.static_hdr_len + rec.body_len;
        if (rec.key_len == 0 || payload_len > cfg_.segment_size) {
            break;
        }
        const uint32_t total_rec = align8(static_cast<uint32_t>(sizeof(RecordHeader) + payload_len));
        if (off + total_rec > limit) {
            break;
        }

        if (rec.expires_at_wall_s > now_wall_s) {
            // Read primary_key + meta_len to compute current-process SipHash-2-4 & vary_sig_hash.
            std::string key_str(rec.key_len, '\0');
            std::vector<std::byte> meta_buf(rec.meta_len);
            const off_t key_off = static_cast<off_t>(off + sizeof(RecordHeader));
            const off_t meta_off = key_off + static_cast<off_t>(rec.key_len);

            if (pread_all(seg.fd.get(), key_str.data(), rec.key_len, key_off) &&
                pread_all(seg.fd.get(), meta_buf.data(), rec.meta_len, meta_off)) {
                StoredResponse tmp;
                if (deserialize_meta(meta_buf, tmp)) {
                    const uint64_t p_hash = hash64(key_str);
                    upsert_index(p_hash, L2Slot{
                                             .vary_sig_hash = tmp.vary.vary_sig_hash,
                                             .generation = seg_gen,
                                             .seg_id = seg.segment_id,
                                             .offset = off,
                                             .total_record_bytes = total_rec,
                                             .expires_at_wall_s = rec.expires_at_wall_s,
                                         });
                }
            }
        }

        off += total_rec;
    }
}

void L2DiskCache::upsert_index(uint64_t primary_hash, const L2Slot& slot) {
    auto& shard = index_shards_[primary_hash & (kNumIndexShards - 1)];
    std::scoped_lock lk(shard.mu);

    auto it = shard.map.find(primary_hash);
    if (it == shard.map.end()) {
        if (total_index_entries_.load(std::memory_order_relaxed) >= cfg_.max_index_entries) {
            return;
        }
        L2Bucket b;
        b.slots[0] = slot;
        b.count = 1;
        shard.map.emplace(primary_hash, b);
        total_index_entries_.fetch_add(1, std::memory_order_relaxed);
        return;
    }

    auto& bucket = it->second;
    for (uint8_t i = 0; i < bucket.count; ++i) {
        if (bucket.slots[i].vary_sig_hash == slot.vary_sig_hash) {
            if (slot.generation >= bucket.slots[i].generation) {
                bucket.slots[i] = slot;
            }
            return;
        }
    }

    if (bucket.count < kMaxSlotsPerKey) {
        if (total_index_entries_.load(std::memory_order_relaxed) >= cfg_.max_index_entries) {
            return;
        }
        bucket.slots[bucket.count++] = slot;
        total_index_entries_.fetch_add(1, std::memory_order_relaxed);
    } else {
        // Replace oldest-generation slot inside bucket
        uint8_t victim = 0;
        for (uint8_t i = 1; i < bucket.count; ++i) {
            if (bucket.slots[i].generation < bucket.slots[victim].generation) {
                victim = i;
            }
        }
        bucket.slots[victim] = slot;
    }
}

bool L2DiskCache::may_contain(uint64_t primary_hash, int64_t now_wall_s) const noexcept {
    if (!opened_) return false;
    const auto& shard = index_shards_[primary_hash & (kNumIndexShards - 1)];
    std::scoped_lock lk(shard.mu);
    const auto it = shard.map.find(primary_hash);
    if (it == shard.map.end()) return false;
    for (uint8_t i = 0; i < it->second.count; ++i) {
        if (it->second.slots[i].expires_at_wall_s > now_wall_s) {
            return true;
        }
    }
    return false;
}

void L2DiskCache::invalidate(uint64_t primary_hash) {
    if (!opened_) return;
    auto& shard = index_shards_[primary_hash & (kNumIndexShards - 1)];
    std::scoped_lock lk(shard.mu);
    const auto it = shard.map.find(primary_hash);
    if (it != shard.map.end()) {
        total_index_entries_.fetch_sub(it->second.count, std::memory_order_relaxed);
        shard.map.erase(it);
    }
}

bool L2DiskCache::try_enqueue_write(PrimaryKey key,
                                    std::shared_ptr<const StoredResponse> resp,
                                    std::optional<uint64_t> expected_epoch) {
    if (!opened_ || !resp) return false;
    const size_t est = key.raw.size() + resp->static_hdr_len + resp->body_len + 512;
    if (est + sizeof(RecordHeader) + kDataStartOffset > cfg_.segment_size) {
        return false;
    }

    {
        std::scoped_lock lk(write_mu_);
        if (write_stopping_ || write_queue_.size() >= kMaxWriteJobs ||
            pending_write_bytes_ + est > cfg_.max_pending_write_bytes) {
            write_drops_.fetch_add(1, std::memory_order_relaxed);
            return false;
        }
        pending_write_bytes_ += est;
        write_queue_.push_back(WriteJob{
            .key = std::move(key),
            .resp = std::move(resp),
            .est_bytes = est,
            .expected_epoch = expected_epoch,
        });
    }
    write_cv_.notify_one();
    return true;
}

bool L2DiskCache::try_enqueue_read(PrimaryKey key,
                                   std::vector<http::OwnedHeader> req_headers_for_vary,
                                   L2ReadCallback cb) {
    if (!opened_ || !cb) return false;

    const int64_t now_wall_s = clock_.now_wall_epoch_s();
    std::vector<L2Slot> candidates;
    {
        const auto& shard = index_shards_[key.hash & (kNumIndexShards - 1)];
        std::scoped_lock lk(shard.mu);
        const auto it = shard.map.find(key.hash);
        if (it == shard.map.end()) {
            return false;
        }
        candidates.reserve(it->second.count);
        for (uint8_t i = 0; i < it->second.count; ++i) {
            if (it->second.slots[i].expires_at_wall_s > now_wall_s) {
                candidates.push_back(it->second.slots[i]);
            }
        }
    }
    if (candidates.empty()) {
        return false;
    }

    // Check newest generation first
    std::sort(candidates.begin(), candidates.end(),
              [](const L2Slot& a, const L2Slot& b) { return a.generation > b.generation; });

    {
        std::scoped_lock lk(read_mu_);
        if (read_stopping_ || read_queue_.size() >= kMaxReadJobs) {
            read_sheds_.fetch_add(1, std::memory_order_relaxed);
            return false;
        }
        read_queue_.push_back(ReadJob{
            .key = std::move(key),
            .req_headers = std::move(req_headers_for_vary),
            .candidates = std::move(candidates),
            .cb = std::move(cb),
        });
    }
    read_cv_.notify_one();
    return true;
}

void L2DiskCache::flush_writes_for_test() {
    std::unique_lock lk(write_mu_);
    write_empty_cv_.wait(lk, [&]() { return write_queue_.empty() && pending_write_bytes_ == 0; });
}

size_t L2DiskCache::indexed_entries() const noexcept {
    return static_cast<size_t>(total_index_entries_.load(std::memory_order_relaxed));
}

void L2DiskCache::prune_index_on_wrap(uint32_t wrapped_seg_id,
                                      uint64_t new_gen,
                                      int64_t now_wall_s) {
    // SEC-22: reclaim wrapped & expired L2Index slots so max_index_entries never permanently fills.
    for (auto& shard : index_shards_) {
        std::scoped_lock lk(shard.mu);
        for (auto it = shard.map.begin(); it != shard.map.end();) {
            auto& bucket = it->second;
            uint8_t removed = 0;
            for (uint8_t i = 0; i < bucket.count;) {
                const auto& sl = bucket.slots[i];
                if ((sl.seg_id == wrapped_seg_id && sl.generation < new_gen) ||
                    sl.expires_at_wall_s <= now_wall_s) {
                    bucket.slots[i] = bucket.slots[bucket.count - 1];
                    --bucket.count;
                    ++removed;
                } else {
                    ++i;
                }
            }
            if (removed > 0) {
                total_index_entries_.fetch_sub(removed, std::memory_order_relaxed);
            }
            if (bucket.count == 0) {
                it = shard.map.erase(it);
            } else {
                ++it;
            }
        }
    }
}

bool L2DiskCache::advance_writer_segment() {
    // Advise kernel not to keep sealed segment in page cache (avoids double-caching L1/L2).
    auto& prev_seg = *segments_[active_seg_idx_];
    (void)::posix_fadvise(prev_seg.fd.get(), 0, 0, POSIX_FADV_DONTNEED);

    active_seg_idx_ = (active_seg_idx_ + 1u) % num_segments_;
    ++active_generation_;

    auto& seg = *segments_[active_seg_idx_];
    // SEC-10: seq_cst Dekker ordering guarantees readers & writer cannot miss each other's updates.
    seg.generation.store(active_generation_, std::memory_order_seq_cst);

    uint32_t r = seg.active_readers.load(std::memory_order_seq_cst);
    while (r != 0u) {
        seg.active_readers.wait(r, std::memory_order_seq_cst);
        r = seg.active_readers.load(std::memory_order_seq_cst);
    }

    // Prune dead index entries pointing at the wrapped segment (and expired slots).
    prune_index_on_wrap(active_seg_idx_, active_generation_, clock_.now_wall_epoch_s());

    // 3. Write new SegmentHeader at offset 0 and invalidate next record slot magic.
    SegmentHeader hdr{};
    hdr.segment_id = active_seg_idx_;
    hdr.generation = active_generation_;
    hdr.segment_bytes = cfg_.segment_size;
    hdr.header_crc32c =
        crc32c(std::span<const std::byte>{reinterpret_cast<const std::byte*>(&hdr), 32});
    if (!pwrite_all(seg.fd.get(), &hdr, sizeof(hdr), 0)) {
        return false;
    }

    write_offset_ = kDataStartOffset;
    return true;
}

void L2DiskCache::process_write(const WriteJob& job) {
    // SEC-09: refuse to write an evicted entry if the key was invalidated while queued.
    if (inval_epochs_ && job.expected_epoch.has_value()) {
        const uint64_t cur_ep =
            (*inval_epochs_)[job.key.hash & (kNumEpochSlots - 1)].epoch.load(
                std::memory_order_acquire);
        if (cur_ep != *job.expected_epoch) {
            return;
        }
    }

    const auto& resp = *job.resp;
    const std::vector<std::byte> meta = serialize_meta(resp);

    const uint32_t key_len = static_cast<uint32_t>(job.key.raw.size());
    const uint32_t meta_len = static_cast<uint32_t>(meta.size());
    const uint32_t sh_len = static_cast<uint32_t>(resp.static_hdr_len);
    const uint32_t body_len = static_cast<uint32_t>(resp.body_len);

    const uint32_t total_len = align8(static_cast<uint32_t>(
        sizeof(RecordHeader) + key_len + meta_len + sh_len + body_len));
    if (kDataStartOffset + total_len > cfg_.segment_size) {
        return;
    }

    if (write_offset_ + total_len > cfg_.segment_size) {
        if (!advance_writer_segment()) {
            return;
        }
    }

    RecordHeader rec{};
    rec.status_code = resp.status_code;
    rec.flags = static_cast<uint16_t>((resp.forbid_stale ? 1u : 0u) |
                                      (resp.requires_revalidation ? 2u : 0u));
    rec.generation = active_generation_;
    rec.stored_at_wall_s = resp.stored_at_wall_s;
    rec.expires_at_wall_s = resp.expires_at_wall_s;
    rec.freshness_lifetime_s = resp.freshness_lifetime_s;
    rec.corrected_initial_age_s = resp.corrected_initial_age_s;
    rec.key_len = key_len;
    rec.meta_len = meta_len;
    rec.static_hdr_len = sh_len;
    rec.body_len = body_len;

    // PERF-10: reuse writer_scratch_ instead of allocating & zero-filling a fresh vector every write.
    writer_scratch_.resize(total_len);
    size_t pos = sizeof(RecordHeader);
    std::memcpy(writer_scratch_.data() + pos, job.key.raw.data(), key_len);
    pos += key_len;
    if (meta_len > 0) {
        std::memcpy(writer_scratch_.data() + pos, meta.data(), meta_len);
        pos += meta_len;
    }
    if (sh_len + body_len > 0) {
        std::memcpy(writer_scratch_.data() + pos, resp.storage.get(), sh_len + body_len);
        pos += sh_len + body_len;
    }
    if (pos < total_len) {
        std::memset(writer_scratch_.data() + pos, 0, total_len - pos);
    }

    rec.payload_crc32c =
        crc32c(std::span<const std::byte>{writer_scratch_.data() + sizeof(RecordHeader),
                                          pos - sizeof(RecordHeader)});
    rec.header_crc32c =
        crc32c(std::span<const std::byte>{reinterpret_cast<const std::byte*>(&rec),
                                          sizeof(RecordHeader) - sizeof(uint32_t)});
    std::memcpy(writer_scratch_.data(), &rec, sizeof(RecordHeader));

    auto& seg = *segments_[active_seg_idx_];
    if (!pwrite_all(seg.fd.get(), writer_scratch_.data(), total_len,
                    static_cast<off_t>(write_offset_))) {
        return;
    }

    const uint32_t written_off = write_offset_;
    write_offset_ += total_len;

    // Re-check epoch right before indexing so concurrent invalidations never get resurrected.
    if (inval_epochs_ && job.expected_epoch.has_value()) {
        const uint64_t cur_ep =
            (*inval_epochs_)[job.key.hash & (kNumEpochSlots - 1)].epoch.load(
                std::memory_order_acquire);
        if (cur_ep != *job.expected_epoch) {
            return;
        }
    }

    upsert_index(job.key.hash, L2Slot{
                                   .vary_sig_hash = resp.vary.vary_sig_hash,
                                   .generation = active_generation_,
                                   .seg_id = active_seg_idx_,
                                   .offset = written_off,
                                   .total_record_bytes = total_len,
                                   .expires_at_wall_s = resp.expires_at_wall_s,
                               });
    writes_completed_.fetch_add(1, std::memory_order_relaxed);
}

L2ReadResult L2DiskCache::process_read(const ReadJob& job) {
    const int64_t now_wall_s = clock_.now_wall_epoch_s();
    const MonotonicNs now_mono_ns = clock_.now_mono_ns();

    for (const auto& slot : job.candidates) {
        if (slot.seg_id >= segments_.size() || slot.expires_at_wall_s <= now_wall_s) {
            continue;
        }
        auto& seg = *segments_[slot.seg_id];

        // SEC-10: seq_cst Dekker ordering prevents concurrent segment wrap tearing.
        seg.active_readers.fetch_add(1, std::memory_order_seq_cst);
        struct ReaderGuard {
            SegmentState& s;
            ~ReaderGuard() {
                if (s.active_readers.fetch_sub(1, std::memory_order_seq_cst) == 1u) {
                    s.active_readers.notify_one();
                }
            }
        } guard{seg};

        if (seg.generation.load(std::memory_order_seq_cst) != slot.generation) {
            continue; // Segment wrapped since index lookup
        }

        std::vector<std::byte> buf(slot.total_record_bytes);
        if (!pread_all(seg.fd.get(), buf.data(), buf.size(), static_cast<off_t>(slot.offset))) {
            continue;
        }
        if (buf.size() < sizeof(RecordHeader)) {
            continue;
        }

        RecordHeader rec{};
        std::memcpy(&rec, buf.data(), sizeof(RecordHeader));
        const uint32_t expected_hcrc =
            crc32c(std::span<const std::byte>{reinterpret_cast<const std::byte*>(&rec),
                                              sizeof(RecordHeader) - sizeof(uint32_t)});
        if (rec.magic != kRecordMagic || rec.generation != slot.generation ||
            rec.header_crc32c != expected_hcrc) {
            continue;
        }

        const size_t payload_len = static_cast<size_t>(rec.key_len) + rec.meta_len +
                                   rec.static_hdr_len + rec.body_len;
        if (sizeof(RecordHeader) + payload_len > buf.size()) {
            continue;
        }

        const uint32_t actual_pcrc =
            crc32c(std::span<const std::byte>{buf.data() + sizeof(RecordHeader), payload_len});
        if (actual_pcrc != rec.payload_crc32c) {
            continue; // Corrupt payload -> safely treat as miss
        }

        // Exact primary key equality check (guards against 64-bit hash collision)
        const std::string_view disk_key(
            reinterpret_cast<const char*>(buf.data() + sizeof(RecordHeader)), rec.key_len);
        if (disk_key != job.key.raw) {
            continue;
        }

        auto resp = std::make_shared<StoredResponse>();
        const size_t meta_off = sizeof(RecordHeader) + rec.key_len;
        if (!deserialize_meta(std::span<const std::byte>{buf.data() + meta_off, rec.meta_len},
                              *resp)) {
            continue;
        }

        if (!vary_matches_owned(resp->vary, job.req_headers)) {
            continue;
        }

        resp->status_code = rec.status_code;
        resp->forbid_stale = (rec.flags & 1u) != 0u;
        resp->requires_revalidation = (rec.flags & 2u) != 0u;
        resp->stored_at_wall_s = rec.stored_at_wall_s;
        resp->expires_at_wall_s = rec.expires_at_wall_s;
        resp->freshness_lifetime_s = rec.freshness_lifetime_s;
        const int64_t elapsed_s =
            now_wall_s > rec.stored_at_wall_s ? (now_wall_s - rec.stored_at_wall_s) : 0;
        resp->corrected_initial_age_s = std::clamp<int64_t>(
            rec.corrected_initial_age_s + elapsed_s, 0, http::kMaxDeltaSeconds);
        resp->response_mono_ns = now_mono_ns;
        resp->update_fresh_until();

        if (!resp->is_fresh(now_mono_ns)) {
            continue;
        }

        const size_t sh_off = meta_off + rec.meta_len;
        resp->static_hdr_len = rec.static_hdr_len;
        resp->body_len = rec.body_len;
        resp->storage = std::make_unique<std::byte[]>(rec.static_hdr_len + rec.body_len);
        if (rec.static_hdr_len + rec.body_len > 0) {
            std::memcpy(resp->storage.get(), buf.data() + sh_off, rec.static_hdr_len + rec.body_len);
        }

        return L2ReadResult{.hit = true, .response = std::move(resp)};
    }

    return L2ReadResult{.hit = false, .response = nullptr};
}

void L2DiskCache::writer_loop(std::stop_token st) {
    while (true) {
        WriteJob job;
        {
            std::unique_lock lk(write_mu_);
            write_cv_.wait(lk, [&]() {
                return !write_queue_.empty() || write_stopping_ || st.stop_requested();
            });
            if (write_queue_.empty()) {
                if (write_stopping_ || st.stop_requested()) {
                    write_empty_cv_.notify_all();
                    return;
                }
                continue;
            }
            job = std::move(write_queue_.front());
            write_queue_.pop_front();
        }

        process_write(job);

        {
            std::scoped_lock lk(write_mu_);
            pending_write_bytes_ -= job.est_bytes;
            if (write_queue_.empty() && pending_write_bytes_ == 0) {
                write_empty_cv_.notify_all();
            }
        }
    }
}

void L2DiskCache::reader_loop(std::stop_token st) {
    while (true) {
        ReadJob job;
        {
            std::unique_lock lk(read_mu_);
            read_cv_.wait(lk, [&]() {
                return !read_queue_.empty() || read_stopping_ || st.stop_requested();
            });
            if (read_stopping_ || st.stop_requested()) {
                return;
            }
            if (read_queue_.empty()) {
                continue;
            }
            job = std::move(read_queue_.front());
            read_queue_.pop_front();
        }

        L2ReadResult res = process_read(job);
        if (job.cb) {
            job.cb(std::move(res));
        }
    }
}

} // namespace httpccache::cache
