#include "cache/l2_disk.hpp"

#include "http/cache_control.hpp"
#include "http/parser.hpp"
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
#include <unordered_set>

namespace httpccache::cache {

namespace {

uint64_t align8_u64(uint64_t n) noexcept {
    return (n + 7ULL) & ~7ULL;
}

int64_t saturating_add_i64(int64_t a, int64_t b) noexcept {
    if (b > 0 && a > INT64_MAX - b) return INT64_MAX;
    if (b < 0 && a < INT64_MIN - b) return INT64_MIN;
    return a + b;
}

int64_t compute_stale_window_s(bool forbid_stale,
                               bool requires_revalidation,
                               int64_t swr_s,
                               int64_t sie_s) noexcept {
    if (forbid_stale || requires_revalidation) {
        return 0;
    }
    return std::max<int64_t>(0, std::max(swr_s, sie_s));
}

std::string normalize_host_for_l2_prefix(std::string_view host, std::string_view norm_scheme) {
    std::string norm_host;
    if (http::HttpParser::validate_and_normalize_host(host, norm_scheme, norm_host)) {
        return norm_host;
    }
    return ascii_to_lower(host);
}

std::string encode_prefix_tombstone_key(std::string_view norm_scheme,
                                        std::string_view norm_host,
                                        std::string_view uri_prefix) {
    std::string out;
    out.reserve(norm_scheme.size() + norm_host.size() + uri_prefix.size() + 2);
    out.append(norm_scheme);
    out.push_back('\0');
    out.append(norm_host);
    out.push_back('\0');
    out.append(uri_prefix);
    return out;
}

bool decode_prefix_tombstone_key(std::string_view raw,
                                 std::string_view& scheme_out,
                                 std::string_view& host_out,
                                 std::string_view& prefix_out) noexcept {
    const size_t p1 = raw.find('\0');
    if (p1 == std::string_view::npos || p1 == 0) return false;
    const size_t p2 = raw.find('\0', p1 + 1);
    if (p2 == std::string_view::npos || p2 == p1 + 1) return false;
    scheme_out = raw.substr(0, p1);
    host_out = raw.substr(p1 + 1, p2 - (p1 + 1));
    prefix_out = raw.substr(p2 + 1);
    return !prefix_out.empty();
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

bool fsync_fd(int fd) noexcept {
    while (true) {
        if (::fsync(fd) == 0) {
            return true;
        }
        if (errno == EINTR) {
            continue;
        }
        return false;
    }
}

void append_u32(std::vector<std::byte>& dst, uint32_t v) {
    const auto* p = reinterpret_cast<const std::byte*>(&v);
    dst.insert(dst.end(), p, p + sizeof(v));
}

void append_u64(std::vector<std::byte>& dst, uint64_t v) {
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

bool read_u64(std::span<const std::byte>& src, uint64_t& out) noexcept {
    if (src.size() < sizeof(uint64_t)) return false;
    std::memcpy(&out, src.data(), sizeof(uint64_t));
    src = src.subspan(sizeof(uint64_t));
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

void serialize_vary_into(std::vector<std::byte>& out, const VaryRule& vary) {
    append_u32(out, static_cast<uint32_t>(vary.header_names.size()));
    for (size_t i = 0; i < vary.header_names.size(); ++i) {
        append_str(out, vary.header_names[i]);
        const bool present =
            i < vary.header_values.size() && vary.header_values[i].has_value();
        append_u32(out, present ? 1u : 0u);
        if (present) {
            append_str(out, *vary.header_values[i]);
        }
    }
}

bool deserialize_vary(std::span<const std::byte>& blob, VaryRule& vary) {
    uint32_t vary_cnt = 0;
    if (!read_u32(blob, vary_cnt) || vary_cnt > 64) return false;
    vary.header_names.clear();
    vary.header_values.clear();
    vary.header_names.reserve(vary_cnt);
    vary.header_values.reserve(vary_cnt);
    for (uint32_t i = 0; i < vary_cnt; ++i) {
        std::string name;
        uint32_t present = 0;
        if (!read_str(blob, name) || !read_u32(blob, present)) return false;
        vary.header_names.push_back(std::move(name));
        if (present != 0u) {
            std::string val;
            if (!read_str(blob, val)) return false;
            vary.header_values.emplace_back(std::move(val));
        } else {
            vary.header_values.emplace_back(std::nullopt);
        }
    }
    vary.recompute_hash();
    return true;
}

// PERF2-05 + SEC2-MED-09 + HIGH-02: Serialize metadata directly into caller's scratch buffer
// including wire_content_length, SWR/SIE windows, CDN/Surrogate-Control, and Surrogate-Keys.
void serialize_meta_into(std::vector<std::byte>& out, const StoredResponse& resp) {
    append_str(out, resp.reason_phrase);
    append_str(out, resp.etag);
    append_str(out, resp.last_modified);
    append_u32(out, resp.last_modified_epoch_s.has_value() ? 1u : 0u);
    append_i64(out, resp.last_modified_epoch_s.value_or(0));
    append_str(out, resp.upstream_via);
    append_u64(out, resp.wire_content_length);

    serialize_vary_into(out, resp.vary);

    append_i64(out, resp.stale_while_revalidate_s);
    append_i64(out, resp.stale_if_error_s);
    append_str(out, resp.cdn_cache_control);
    append_str(out, resp.surrogate_control);
    append_u32(out, static_cast<uint32_t>(resp.surrogate_keys.size()));
    for (const auto& tag : resp.surrogate_keys) {
        append_str(out, tag);
    }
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
    if (!read_u64(blob, resp.wire_content_length)) return false;

    if (!deserialize_vary(blob, resp.vary)) return false;

    int64_t swr_s = 0;
    int64_t sie_s = 0;
    if (!read_i64(blob, swr_s) || !read_i64(blob, sie_s)) return false;
    resp.stale_while_revalidate_s = std::clamp<int64_t>(swr_s, 0, http::kMaxDeltaSeconds);
    resp.stale_if_error_s = std::clamp<int64_t>(sie_s, 0, http::kMaxDeltaSeconds);

    constexpr size_t kMaxControlHeaderLen = 32u * 1024u;
    if (!read_str(blob, resp.cdn_cache_control) ||
        resp.cdn_cache_control.size() > kMaxControlHeaderLen) {
        return false;
    }
    if (!read_str(blob, resp.surrogate_control) ||
        resp.surrogate_control.size() > kMaxControlHeaderLen) {
        return false;
    }

    uint32_t tag_cnt = 0;
    constexpr uint32_t kMaxPersistedTags = 1024u;
    constexpr size_t kMaxPersistedTagLen = 4096u;
    if (!read_u32(blob, tag_cnt) || tag_cnt > kMaxPersistedTags) return false;
    resp.surrogate_keys.clear();
    resp.surrogate_keys.reserve(tag_cnt);
    for (uint32_t i = 0; i < tag_cnt; ++i) {
        std::string tag;
        if (!read_str(blob, tag) || tag.empty() || tag.size() > kMaxPersistedTagLen) {
            return false;
        }
        resp.surrogate_keys.push_back(std::move(tag));
    }
    return blob.empty();
}

bool surrogate_keys_contain(std::span<const std::string> keys, std::string_view tag) noexcept {
    for (const auto& k : keys) {
        if (k == tag) return true;
    }
    return false;
}

bool vary_matches_owned(const VaryRule& vary,
                        const std::vector<http::OwnedHeader>& req_headers) {
    if (vary.header_names.empty()) [[likely]] {
        return true;
    }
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

bool is_current_process_gid(gid_t target_gid) {
    if (target_gid == ::getegid()) {
        return true;
    }
    const int n = ::getgroups(0, nullptr);
    if (n <= 0) {
        return false;
    }
    std::vector<gid_t> groups(static_cast<size_t>(n));
    const int got = ::getgroups(n, groups.data());
    if (got <= 0) {
        return false;
    }
    for (int i = 0; i < got; ++i) {
        if (groups[static_cast<size_t>(i)] == target_gid) {
            return true;
        }
    }
    return false;
}

} // namespace

L2DiskCache::L2DiskCache(config::CacheL2Config cfg,
                         IClock& clock,
                         const InvalEpochTable* inval_epochs,
                         L1S3FifoCache* l1_epoch_bumper)
    : cfg_(std::move(cfg)),
      clock_(clock),
      inval_epochs_(inval_epochs),
      l1_epoch_bumper_(l1_epoch_bumper) {}

L2DiskCache::~L2DiskCache() {
    shutdown();
}

VoidResult L2DiskCache::open(std::optional<config::L2SyncMode> sync_mode_override) {
    if (opened_.load(std::memory_order_acquire)) return {};
    if (sync_mode_override.has_value()) {
        cfg_.sync_mode = *sync_mode_override;
    }

    // GAP-LOW-10 + V167-HIGH-08: Roll back partial state (including already-started I/O threads)
    // cleanly if any step in open() fails.
    auto rollback = [&]() noexcept {
        opened_.store(false, std::memory_order_release);
        stop_and_join_threads();
        segments_.clear();
        seg_keys_.clear();
        reader_queues_.clear();
        reader_active_slots_.clear();
        {
            std::scoped_lock lk(write_mu_);
            tombstone_queue_.clear();
            write_queue_.clear();
            active_batch_hash_count_ = 0;
            active_batch_write_count_ = 0;
            pending_write_bytes_ = 0;
            next_write_seq_ = 1;
            writer_in_batch_ = false;
            pending_or_inflight_writes_.store(0, std::memory_order_relaxed);
            write_stopping_ = false;
            bulk_purge_fence_head_ = 0;
            bulk_purge_fence_count_ = 0;
            evicted_bulk_purge_gen_ = 0;
            has_bulk_purge_fences_.store(false, std::memory_order_relaxed);
        }
        for (auto& shard : index_shards_) {
            std::unique_lock lk(shard.mu);
            shard.map.clear();
            shard.tag_index.clear();
            shard.tagged_slots.clear();
            shard.has_tags.store(false, std::memory_order_relaxed);
            shard.overwrite_fence_count = 0;
            shard.overwrite_fence_head = 0;
            shard.has_overwrite_fences.store(false, std::memory_order_relaxed);
        }
        total_index_entries_.store(0, std::memory_order_relaxed);
        tag_index_bytes_.store(0, std::memory_order_relaxed);
        recovered_head_entries_ = false;
    };

    if (cfg_.dir_mode != 0700u && cfg_.dir_mode != 0750u && cfg_.dir_mode != 0770u) {
        return std::unexpected(Error::make(
            ErrorCode::ConfigError,
            std::format("L2 dir_mode {:04o} is invalid (must be 0700, 0750, or 0770)",
                        cfg_.dir_mode)));
    }
    const mode_t dir_mode = static_cast<mode_t>(cfg_.dir_mode);
    const mode_t seg_mode = static_cast<mode_t>(cfg_.dir_mode & 0660u);
    const bool group_mode_enabled = (cfg_.dir_mode & 0070u) != 0u;
    const mode_t forbidden_dir_bits =
        static_cast<mode_t>(0077u & ~static_cast<unsigned>(dir_mode));
    const mode_t forbidden_seg_bits =
        static_cast<mode_t>(0077u & ~static_cast<unsigned>(seg_mode));

    std::error_code ec;
    std::filesystem::create_directories(cfg_.dir, ec);
    if (ec) {
        return std::unexpected(Error::make(
            ErrorCode::IoError, std::format("create L2 dir '{}': {}", cfg_.dir, ec.message())));
    }

    // SEC2-HIGH-06: Open directory with O_DIRECTORY | O_NOFOLLOW, verify ownership, and enforce
    // cfg_.dir_mode (0700, 0750, or 0770; world bits strictly forbidden) + openat() to prevent
    // symlink chmod & pre-created 0666 file hijacks while supporting Kubernetes fsGroup PVCs.
    UniqueFd dir_fd(::open(cfg_.dir.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    if (!dir_fd.valid()) {
        return std::unexpected(
            Error::from_errno(errno, std::format("open L2 dir '{}'", cfg_.dir)));
    }
    const uid_t my_uid = ::geteuid();
    struct stat dir_st{};
    if (::fstat(dir_fd.get(), &dir_st) != 0) {
        return std::unexpected(Error::from_errno(errno, "fstat L2 dir"));
    }
    if (!S_ISDIR(dir_st.st_mode)) {
        return std::unexpected(Error::make(
            ErrorCode::IoError, std::format("L2 path '{}' is not a directory", cfg_.dir)));
    }
    const bool dir_owner_ok =
        (dir_st.st_uid == my_uid) ||
        (group_mode_enabled && is_current_process_gid(dir_st.st_gid));
    if (!dir_owner_ok) {
        return std::unexpected(Error::make(
            ErrorCode::IoError,
            std::format("L2 dir '{}' is not owned by current user (uid={}) or allowed group",
                        cfg_.dir, my_uid)));
    }
    if (dir_st.st_uid == my_uid) {
        // MED-03: Preserve S_ISGID when group mode is enabled and directory belongs to one of
        // the process's GIDs (e.g., Kubernetes fsGroup PVC group inheritance).
        mode_t effective_dir_mode = dir_mode;
        if (group_mode_enabled && (dir_st.st_mode & S_ISGID) != 0u &&
            is_current_process_gid(dir_st.st_gid)) {
            effective_dir_mode |= S_ISGID;
        }
        if (::fchmod(dir_fd.get(), effective_dir_mode) != 0) {
            return std::unexpected(Error::from_errno(
                errno, std::format("fchmod({:04o}) L2 dir '{}'",
                                   static_cast<unsigned>(effective_dir_mode), cfg_.dir)));
        }
    } else if ((dir_st.st_mode & 0007u) != 0u || (dir_st.st_mode & forbidden_dir_bits) != 0u) {
        return std::unexpected(Error::make(
            ErrorCode::IoError,
            std::format("L2 dir '{}' has insecure permissions ({:04o}) for dir_mode {:04o}",
                        cfg_.dir, static_cast<unsigned>(dir_st.st_mode & 0777u), cfg_.dir_mode)));
    }

    num_segments_ = static_cast<uint32_t>(cfg_.max_bytes / cfg_.segment_size);
    if (num_segments_ < 2) {
        return std::unexpected(
            Error::make(ErrorCode::ConfigError, "L2 requires at least 2 segments"));
    }

    segments_.reserve(num_segments_);
    seg_keys_.assign(num_segments_, {});
    struct FoundSeg {
        uint32_t id;
        uint64_t gen;
    };
    std::vector<FoundSeg> valid_segs;
    bool created_or_resized_any = false;

    for (uint32_t i = 0; i < num_segments_; ++i) {
        const std::string seg_name = std::format("seg_{:04d}.dat", i);
        const int fd = ::openat(
            dir_fd.get(), seg_name.c_str(), O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, seg_mode);
        if (fd < 0) {
            rollback();
            return std::unexpected(Error::from_errno(
                errno, std::format("openat L2 '{}/{}'", cfg_.dir, seg_name)));
        }

        auto seg = std::make_unique<SegmentState>();
        seg->fd.reset(fd);
        seg->segment_id = i;

        struct stat st{};
        if (::fstat(fd, &st) != 0) {
            rollback();
            return std::unexpected(Error::from_errno(errno, "fstat L2 segment"));
        }
        if (!S_ISREG(st.st_mode)) {
            rollback();
            return std::unexpected(Error::make(
                ErrorCode::IoError, std::format("L2 segment '{}' is not a regular file", seg_name)));
        }
        const bool seg_owner_ok =
            (st.st_uid == my_uid) ||
            (group_mode_enabled && is_current_process_gid(st.st_gid));
        if (!seg_owner_ok) {
            rollback();
            return std::unexpected(Error::make(
                ErrorCode::IoError,
                std::format("L2 segment '{}' is not owned by current user or allowed group",
                            seg_name)));
        }
        if ((st.st_mode & 0007u) != 0u || (st.st_mode & forbidden_seg_bits) != 0u) {
            rollback();
            return std::unexpected(Error::make(
                ErrorCode::IoError,
                std::format("L2 segment '{}' has insecure permissions ({:04o})",
                            seg_name, static_cast<unsigned>(st.st_mode & 0777u))));
        }
        if (st.st_uid == my_uid && (st.st_mode & 0777u) != seg_mode) {
            if (::fchmod(fd, seg_mode) != 0) {
                rollback();
                return std::unexpected(Error::from_errno(
                    errno, std::format("fchmod({:04o}) L2 segment '{}'",
                                       static_cast<unsigned>(seg_mode), seg_name)));
            }
        }

        const auto seg_bytes = static_cast<off_t>(cfg_.segment_size);
        if (st.st_size != seg_bytes) {
            created_or_resized_any = true;
            // SEC2-MED-09: Prefer posix_fallocate() to reserve real disk blocks and avoid ENOSPC.
            if (st.st_size > seg_bytes) {
                if (::ftruncate(fd, seg_bytes) != 0) {
                    rollback();
                    return std::unexpected(Error::from_errno(errno, "ftruncate L2 segment"));
                }
            } else {
                const int fa_rc = ::posix_fallocate(fd, 0, seg_bytes);
                if (fa_rc != 0) {
                    if (fa_rc == EOPNOTSUPP || fa_rc == EINVAL) {
                        if (::ftruncate(fd, seg_bytes) != 0) {
                            rollback();
                            return std::unexpected(Error::from_errno(errno, "ftruncate L2 segment"));
                        }
                    } else {
                        rollback();
                        return std::unexpected(
                            Error::from_errno(fa_rc, "posix_fallocate L2 segment"));
                    }
                }
            }
            if (cfg_.sync_mode != config::L2SyncMode::None && !fsync_fd(fd)) {
                const int saved_errno = errno;
                record_io_error("fsync_open_segment", i, 0, static_cast<uint64_t>(seg_bytes),
                                saved_errno);
                rollback();
                return std::unexpected(
                    Error::from_errno(saved_errno, std::format("fsync L2 segment '{}'", seg_name)));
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

    if (created_or_resized_any && cfg_.sync_mode != config::L2SyncMode::None &&
        !fsync_fd(dir_fd.get())) {
        const int saved_errno = errno;
        record_io_error("fsync_open_dir", 0, 0, 0, saved_errno);
        rollback();
        return std::unexpected(
            Error::from_errno(saved_errno, std::format("fsync L2 dir '{}'", cfg_.dir)));
    }

    // Recover valid segments in ascending generation order so newer entries & tombstones win.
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
    published_active_gen_.store(active_generation_, std::memory_order_release);

    // Initialize initial active segment header + zeroed first record header cleanly.
    auto& active_seg = *segments_[active_seg_idx_];
    SegmentHeader init_hdr{};
    init_hdr.segment_id = active_seg_idx_;
    init_hdr.generation = active_generation_;
    init_hdr.segment_bytes = cfg_.segment_size;
    init_hdr.header_crc32c =
        crc32c(std::span<const std::byte>{reinterpret_cast<const std::byte*>(&init_hdr), 32});
    RecordHeader zero_rec{};
    zero_rec.magic = 0;
    if (!pwrite_all(active_seg.fd.get(), &init_hdr, sizeof(init_hdr), 0) ||
        !pwrite_all(active_seg.fd.get(), &zero_rec, sizeof(zero_rec),
                    static_cast<off_t>(kDataStartOffset))) {
        const int saved_errno = errno;
        record_io_error("open_init_segment", active_seg_idx_, 0, sizeof(init_hdr), saved_errno);
        rollback();
        return std::unexpected(Error::from_errno(saved_errno, "write initial L2 SegmentHeader"));
    }
    if (cfg_.sync_mode != config::L2SyncMode::None) {
        if (!sync_segment_fd(active_seg.fd.get(), active_seg_idx_, "fdatasync_open_init")) {
            const int saved_errno = errno;
            rollback();
            return std::unexpected(
                Error::from_errno(saved_errno, "fdatasync initial L2 SegmentHeader"));
        }
    }
    active_seg.generation.store(active_generation_, std::memory_order_release);
    // SEC2-LOW-03: Prune any recovered slots that pointed into the newly overwritten active segment.
    prune_index_on_wrap(active_seg_idx_, active_generation_, now_wall_s);
    write_offset_ = kDataStartOffset;

    // V167-HIGH-08 + V167-HIGH-06: Pre-reserve active_batch_hashes_, spawn all threads inside
    // try/catch with full rollback, and publish opened_ = true ONLY after all threads are live.
    try {
        write_stopping_ = false;
        active_batch_hash_count_ = 0;
        active_batch_write_count_ = 0;
        reader_queues_.clear();
        reader_queues_.reserve(cfg_.reader_threads);
        reader_active_slots_.clear();
        reader_active_slots_.reserve(cfg_.reader_threads);
        for (uint32_t i = 0; i < cfg_.reader_threads; ++i) {
            reader_queues_.push_back(std::make_unique<ReaderQueue>());
            reader_active_slots_.push_back(std::make_unique<ReaderActiveSlot>());
        }

        writer_thread_ = std::jthread([this](std::stop_token st) { writer_loop(st); });
        reader_threads_.reserve(cfg_.reader_threads);
        for (uint32_t i = 0; i < cfg_.reader_threads; ++i) {
            reader_threads_.emplace_back(
                [this, i](std::stop_token st) { reader_loop(st, static_cast<size_t>(i)); });
        }
    } catch (const std::exception& ex) {
        rollback();
        return std::unexpected(
            Error::make(ErrorCode::IoError, std::format("start L2 I/O threads: {}", ex.what())));
    } catch (...) {
        rollback();
        return std::unexpected(Error::make(ErrorCode::IoError, "start L2 I/O threads failed"));
    }

    opened_.store(true, std::memory_order_release);
    return {};
}

void L2DiskCache::stop_and_join_threads() noexcept {
    {
        std::scoped_lock lk(write_mu_);
        write_stopping_ = true;
    }
    write_cv_.notify_all();
    for (auto& rq : reader_queues_) {
        if (!rq) continue;
        {
            std::scoped_lock lk(rq->mu);
            rq->stopping = true;
        }
        rq->cv.notify_all();
    }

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
    for (auto& rq : reader_queues_) {
        if (rq) rq->cv.notify_all();
    }
    for (auto& rt : reader_threads_) {
        if (rt.joinable()) {
            rt.join();
        }
    }
    reader_threads_.clear();
}

void L2DiskCache::shutdown() {
    // GAP-LOW-10: Clear opened_ atomically up front so new callers stop before threads/vectors tear down.
    if (!opened_.exchange(false, std::memory_order_acq_rel)) return;

    stop_and_join_threads();
    reader_queues_.clear();
    reader_active_slots_.clear();
    segments_.clear();
    seg_keys_.clear();
}

void L2DiskCache::scan_segment(SegmentState& seg, int64_t now_wall_s) {
    const uint64_t seg_gen = seg.generation.load(std::memory_order_relaxed);
    uint64_t off = kDataStartOffset;
    const uint64_t limit = cfg_.segment_size;

    while (off + sizeof(RecordHeader) <= limit) {
        RecordHeader rec{};
        if (!pread_all(seg.fd.get(), &rec, sizeof(rec), static_cast<off_t>(off))) {
            record_io_error("scan_header", seg.segment_id, off, sizeof(rec), errno);
            break;
        }
        const uint32_t expected_hcrc =
            crc32c(std::span<const std::byte>{reinterpret_cast<const std::byte*>(&rec),
                                              sizeof(RecordHeader) - sizeof(uint32_t)});
        if ((rec.magic != kRecordMagic && rec.magic != kTombstoneMagic) ||
            rec.generation != seg_gen) {
            break; // Reached end of valid records (zero sentinel) or prior-generation tail
        }
        if (rec.header_crc32c != expected_hcrc) {
            record_crc_error("scan_header_crc", seg.segment_id, off);
            break; // Crash-torn tail or header corruption
        }

        // GAP-LOW-11: Compute record length in 64-bit arithmetic before narrowing to uint32_t.
        const uint64_t payload_len = static_cast<uint64_t>(rec.key_len) + rec.meta_len +
                                     rec.static_hdr_len + rec.body_len;
        if (rec.key_len == 0 || payload_len > limit) {
            record_crc_error("scan_header_len", seg.segment_id, off);
            break;
        }
        const uint64_t total_rec_u64 = align8_u64(sizeof(RecordHeader) + payload_len);
        if (total_rec_u64 > UINT32_MAX || off > UINT32_MAX || total_rec_u64 > limit - off) {
            record_crc_error("scan_record_bounds", seg.segment_id, off);
            break;
        }
        const uint32_t total_rec = static_cast<uint32_t>(total_rec_u64);

        if (rec.magic == kTombstoneMagic) {
            // SEC2-HIGH-07 + CONF-MED-05 + v2.2.0: Apply persisted whole-key, variant, soft, or prefix tombstone.
            const uint64_t tomb_payload_len = static_cast<uint64_t>(rec.key_len) + rec.meta_len;
            std::vector<std::byte> tomb_buf(static_cast<size_t>(tomb_payload_len));
            const off_t key_off = static_cast<off_t>(off + sizeof(RecordHeader));
            if (pread_all(seg.fd.get(), tomb_buf.data(), tomb_buf.size(), key_off)) {
                const uint32_t actual_pcrc = crc32c(tomb_buf);
                if (actual_pcrc == rec.payload_crc32c) {
                    const std::string_view key_sv(
                        reinterpret_cast<const char*>(tomb_buf.data()), rec.key_len);
                    if ((rec.flags & kTombstonePrefixFlag) != 0u) {
                        std::string_view sc, h, pref;
                        if (decode_prefix_tombstone_key(key_sv, sc, h, pref)) {
                            const bool is_soft = (rec.flags & kTombstoneSoftFlag) != 0u;
                            (void)apply_prefix_to_index(sc, h, pref, is_soft, rec.stored_at_wall_s,
                                                        now_wall_s, seg_gen, std::nullopt, nullptr);
                        } else {
                            record_crc_error("scan_tombstone_prefix", seg.segment_id, off);
                        }
                    } else if ((rec.flags & kTombstoneSoftFlag) != 0u) {
                        const uint64_t p_hash = hash64(key_sv);
                        (void)soft_invalidate_index(p_hash, rec.stored_at_wall_s, now_wall_s,
                                                    seg_gen, std::nullopt);
                    } else if ((rec.flags & kTombstoneVariantFlag) != 0u && rec.meta_len > 0) {
                        const uint64_t p_hash = hash64(key_sv);
                        std::span<const std::byte> vary_blob(tomb_buf.data() + rec.key_len,
                                                             rec.meta_len);
                        VaryRule tv;
                        if (deserialize_vary(vary_blob, tv) && vary_blob.empty()) {
                            (void)erase_variant_from_index(p_hash, tv.vary_sig_hash,
                                                           tv.vary_names_hash, seg_gen,
                                                           std::nullopt);
                        } else {
                            record_crc_error("scan_tombstone_vary", seg.segment_id, off);
                        }
                    } else {
                        const uint64_t p_hash = hash64(key_sv);
                        erase_from_index(p_hash, seg_gen);
                    }
                } else {
                    record_crc_error("scan_tombstone_crc", seg.segment_id, off);
                }
            } else {
                record_io_error("scan_tombstone", seg.segment_id, static_cast<uint64_t>(key_off),
                                tomb_buf.size(), errno);
            }
        } else if (rec.expires_at_wall_s > now_wall_s ||
                   (rec.flags & kRecordHasStaleWindowFlag) != 0u) {
            // Read primary_key + meta_len to compute current-process SipHash-2-4 & vary_sig_hash.
            std::string key_str(rec.key_len, '\0');
            std::vector<std::byte> meta_buf(rec.meta_len);
            const off_t key_off = static_cast<off_t>(off + sizeof(RecordHeader));
            const off_t meta_off = key_off + static_cast<off_t>(rec.key_len);

            if (pread_all(seg.fd.get(), key_str.data(), rec.key_len, key_off) &&
                pread_all(seg.fd.get(), meta_buf.data(), rec.meta_len, meta_off)) {
                StoredResponse tmp;
                if (deserialize_meta(meta_buf, tmp)) {
                    const bool forbid_stale = (rec.flags & kRecordForbidStaleFlag) != 0u;
                    const bool req_reval = (rec.flags & kRecordRequiresRevalFlag) != 0u;
                    const int64_t stale_win = compute_stale_window_s(
                        forbid_stale, req_reval, tmp.stale_while_revalidate_s,
                        tmp.stale_if_error_s);
                    const int64_t stale_until =
                        (stale_win > 0) ? saturating_add_i64(rec.expires_at_wall_s, stale_win)
                                        : rec.expires_at_wall_s;
                    const uint64_t p_hash = hash64(key_str);
                    if (stale_until > now_wall_s) {
                        // SEC3-HIGH-05: Record recovered HEAD entries so POST invalidates them after restart!
                        if (key_str.starts_with(std::string_view("HEAD\0", 5))) {
                            recovered_head_entries_ = true;
                        }
                        (void)upsert_index(p_hash,
                                           L2Slot{
                                               .vary_sig_hash = tmp.vary.vary_sig_hash,
                                               .vary_names_hash = tmp.vary.vary_names_hash,
                                               .generation = seg_gen,
                                               .put_seq = 0,
                                               .write_seq = 0,
                                               .seg_id = seg.segment_id,
                                               .offset = static_cast<uint32_t>(off),
                                               .total_record_bytes = total_rec,
                                               .expires_at_wall_s = rec.expires_at_wall_s,
                                               .stale_window_s = stale_win,
                                               .stale_until_wall_s = stale_until,
                                               .soft_purged_at_wall_s = 0,
                                               .is_soft_purged = false,
                                           },
                                           std::nullopt, key_str, tmp.surrogate_keys);
                    } else if (total_index_entries_.load(std::memory_order_relaxed) > 0) {
                        erase_variant_from_index(p_hash, tmp.vary.vary_sig_hash,
                                                 tmp.vary.vary_names_hash, seg_gen, std::nullopt);
                    }
                } else {
                    record_crc_error("scan_record_meta", seg.segment_id, off);
                }
            } else {
                record_io_error("scan_record", seg.segment_id, static_cast<uint64_t>(key_off),
                                static_cast<uint64_t>(rec.key_len) + rec.meta_len, errno);
            }
        } else if (total_index_entries_.load(std::memory_order_relaxed) > 0) {
            // V165-MED-01: Expired newer record supersedes any older still-unexpired record for
            // the same variant (e.g., when a VariantTombstone was elided because the newer record
            // was already on disk). Check index first so cold expired records cost zero meta I/O.
            std::string key_str(rec.key_len, '\0');
            const off_t key_off = static_cast<off_t>(off + sizeof(RecordHeader));
            if (pread_all(seg.fd.get(), key_str.data(), rec.key_len, key_off)) {
                const uint64_t p_hash = hash64(key_str);
                bool has_older = false;
                {
                    const auto& shard = index_shards_[p_hash & (kNumIndexShards - 1)];
                    std::shared_lock lk(shard.mu);
                    has_older = shard.map.contains(p_hash);
                }
                if (has_older) {
                    std::vector<std::byte> meta_buf(rec.meta_len);
                    const off_t meta_off = key_off + static_cast<off_t>(rec.key_len);
                    if (pread_all(seg.fd.get(), meta_buf.data(), rec.meta_len, meta_off)) {
                        StoredResponse tmp;
                        if (deserialize_meta(meta_buf, tmp)) {
                            erase_variant_from_index(p_hash, tmp.vary.vary_sig_hash,
                                                     tmp.vary.vary_names_hash, seg_gen,
                                                     std::nullopt);
                        }
                    }
                }
            }
        }

        off += total_rec_u64;
    }
}

uint64_t L2DiskCache::estimate_tag_key_bytes(std::string_view tag) noexcept {
    return sizeof(std::string) + tag.size() + sizeof(std::vector<L2TagRef>) + 64ULL;
}

uint64_t L2DiskCache::estimate_tagged_slot_bytes(std::string_view primary_key_raw,
                                                 std::span<const std::string> tags) noexcept {
    uint64_t total = sizeof(L2SlotKey) + sizeof(L2TaggedSlot) + primary_key_raw.size() + 64ULL;
    for (const auto& t : tags) {
        total += sizeof(std::string) + t.size() + sizeof(size_t) + sizeof(L2TagRef);
    }
    return total;
}

void L2DiskCache::sub_tag_index_bytes(uint64_t delta) noexcept {
    if (delta == 0) return;
    uint64_t cur = tag_index_bytes_.load(std::memory_order_relaxed);
    while (cur > 0) {
        const uint64_t next = (cur > delta) ? (cur - delta) : 0;
        if (tag_index_bytes_.compare_exchange_weak(
                cur, next, std::memory_order_relaxed, std::memory_order_relaxed)) {
            break;
        }
    }
}

bool L2DiskCache::should_emit_rate_limited_log(std::atomic<int64_t>& last_log_ns,
                                               int64_t interval_ns) const noexcept {
    const int64_t now = clock_.now_mono_ns();
    int64_t prev = last_log_ns.load(std::memory_order_relaxed);
    if (prev != 0 && now >= prev && (now - prev) < interval_ns) {
        return false;
    }
    const int64_t store_ts = (now == 0) ? 1 : now;
    return last_log_ns.compare_exchange_strong(prev, store_ts, std::memory_order_relaxed);
}

void L2DiskCache::record_io_error(std::string_view op,
                                  uint32_t seg_id,
                                  uint64_t off,
                                  uint64_t len,
                                  int err_no) noexcept {
    const uint64_t total = io_errors_.fetch_add(1, std::memory_order_relaxed) + 1;
    if (should_emit_rate_limited_log(last_io_err_log_ns_)) {
        try {
            log_error("l2", "io_error op={} seg={} off={} len={} errno={} total={}",
                      op, seg_id, off, len, err_no, total);
        } catch (...) {
        }
    }
}

bool L2DiskCache::sync_segment_fd(int fd, uint32_t seg_id, std::string_view op) noexcept {
    while (true) {
        if (::fdatasync(fd) == 0) {
            fdatasyncs_completed_.fetch_add(1, std::memory_order_relaxed);
            return true;
        }
        if (errno == EINTR) {
            continue;
        }
        const int saved_errno = errno;
        record_io_error(op, seg_id, 0, 0, saved_errno);
        errno = saved_errno;
        return false;
    }
}

void L2DiskCache::record_crc_error(std::string_view reason,
                                   uint32_t seg_id,
                                   uint64_t off) noexcept {
    const uint64_t total = crc_errors_.fetch_add(1, std::memory_order_relaxed) + 1;
    if (should_emit_rate_limited_log(last_crc_err_log_ns_)) {
        try {
            log_error("l2", "crc_error reason={} seg={} off={} total={}",
                      reason, seg_id, off, total);
        } catch (...) {
        }
    }
}

void L2DiskCache::record_tombstone_drop(std::string_view reason, size_t queue_size) noexcept {
    const uint64_t total = tombstone_drops_.fetch_add(1, std::memory_order_relaxed) + 1;
    if (should_emit_rate_limited_log(last_tombstone_drop_log_ns_)) {
        try {
            log_warn("l2", "tombstone_dropped reason={} queue_size={} total={}",
                     reason, queue_size, total);
        } catch (...) {
        }
    }
}

void L2DiskCache::index_slot_tags(IndexShard& shard,
                                  uint64_t primary_hash,
                                  uint64_t vary_sig_hash,
                                  std::string_view primary_key_raw,
                                  std::span<const std::string> tags) {
    unlink_slot_tags(shard, primary_hash, vary_sig_hash);
    if (tags.empty() || primary_key_raw.empty()) {
        return;
    }

    std::vector<std::string> dedup_tags;
    dedup_tags.reserve(tags.size());
    for (const auto& t : tags) {
        if (t.empty()) continue;
        bool dup = false;
        for (const auto& existing : dedup_tags) {
            if (existing == t) {
                dup = true;
                break;
            }
        }
        if (!dup) {
            dedup_tags.push_back(t);
        }
    }
    if (dedup_tags.empty()) {
        return;
    }

    const uint64_t slot_bytes = estimate_tagged_slot_bytes(primary_key_raw, dedup_tags);
    uint64_t needed_bytes = slot_bytes;
    for (const auto& t : dedup_tags) {
        if (shard.tag_index.find(t) == shard.tag_index.end()) {
            needed_bytes += estimate_tag_key_bytes(t);
        }
    }

    const uint64_t cur_bytes = tag_index_bytes_.load(std::memory_order_relaxed);
    if (needed_bytes > cfg_.max_tag_index_bytes ||
        cur_bytes > cfg_.max_tag_index_bytes - needed_bytes) {
        const uint64_t sheds = tag_index_sheds_.fetch_add(1, std::memory_order_relaxed) + 1;
        if (should_emit_rate_limited_log(last_tag_shed_log_ns_)) {
            try {
                log_warn("l2",
                         "tag_index_cap_exceeded cur_bytes={} needed_bytes={} max_bytes={} sheds={}",
                         cur_bytes, needed_bytes, cfg_.max_tag_index_bytes, sheds);
            } catch (...) {
            }
        }
        return;
    }

    const L2SlotKey sk{.primary_hash = primary_hash, .vary_sig_hash = vary_sig_hash};
    auto [sit, inserted] = shard.tagged_slots.emplace(
        sk, L2TaggedSlot{
                .key = PrimaryKey{.raw = std::string(primary_key_raw), .hash = primary_hash},
                .tags = std::move(dedup_tags),
                .tag_positions = {},
                .est_bytes = slot_bytes,
            });
    (void)inserted;
    tag_index_bytes_.fetch_add(slot_bytes, std::memory_order_relaxed);
    L2TaggedSlot& ts = sit->second;
    try {
        ts.tag_positions.assign(ts.tags.size(), L2TaggedSlot::kNoTagPos);
        for (size_t ti = 0; ti < ts.tags.size(); ++ti) {
            auto it = shard.tag_index.find(ts.tags[ti]);
            bool created_key = false;
            if (it == shard.tag_index.end()) {
                it = shard.tag_index.emplace(ts.tags[ti], std::vector<L2TagRef>{}).first;
                created_key = true;
            }
            try {
                auto& vec = it->second;
                const size_t pos = vec.size();
                vec.push_back(L2TagRef{
                    .slot_key = sk,
                    .slot = &ts,
                    .tag_idx = static_cast<uint32_t>(ti),
                });
                ts.tag_positions[ti] = pos;
                if (created_key) {
                    tag_index_bytes_.fetch_add(estimate_tag_key_bytes(ts.tags[ti]),
                                               std::memory_order_relaxed);
                }
            } catch (...) {
                if (created_key && it->second.empty()) {
                    shard.tag_index.erase(it);
                }
                throw;
            }
        }
        shard.has_tags.store(!shard.tag_index.empty(), std::memory_order_release);
    } catch (...) {
        unlink_slot_tags(shard, primary_hash, vary_sig_hash);
        throw;
    }
}

void L2DiskCache::unlink_slot_tags(IndexShard& shard,
                                   uint64_t primary_hash,
                                   uint64_t vary_sig_hash) noexcept {
    if (shard.tagged_slots.empty()) {
        return;
    }
    const L2SlotKey sk{.primary_hash = primary_hash, .vary_sig_hash = vary_sig_hash};
    const auto sit = shard.tagged_slots.find(sk);
    if (sit == shard.tagged_slots.end()) {
        return;
    }
    L2TaggedSlot& ts = sit->second;
    const uint64_t slot_bytes = ts.est_bytes;
    const size_t n = std::min(ts.tags.size(), ts.tag_positions.size());
    for (size_t ti = 0; ti < n; ++ti) {
        const size_t pos = ts.tag_positions[ti];
        if (pos == L2TaggedSlot::kNoTagPos) {
            continue;
        }
        ts.tag_positions[ti] = L2TaggedSlot::kNoTagPos;
        const auto tit = shard.tag_index.find(ts.tags[ti]);
        if (tit == shard.tag_index.end()) {
            continue;
        }
        auto& vec = tit->second;
        if (pos < vec.size()) {
            const size_t last = vec.size() - 1;
            if (pos != last) {
                const L2TagRef moved = vec[last];
                vec[pos] = moved;
                moved.slot->tag_positions[moved.tag_idx] = pos;
            }
            vec.pop_back();
        }
        if (vec.empty()) {
            const uint64_t key_bytes = estimate_tag_key_bytes(tit->first);
            shard.tag_index.erase(tit);
            sub_tag_index_bytes(key_bytes);
        }
    }
    shard.tagged_slots.erase(sit);
    sub_tag_index_bytes(slot_bytes);
    shard.has_tags.store(!shard.tag_index.empty(), std::memory_order_release);
}

bool L2DiskCache::upsert_index(uint64_t primary_hash,
                               const L2Slot& slot,
                               std::optional<uint64_t> expected_epoch,
                               std::string_view primary_key_raw,
                               std::span<const std::string> tags) {
    // Pre-reserve per-segment reverse tracking geometrically before taking shard.mu so recording
    // primary_hash after a successful index insert/update is guaranteed noexcept and O(1) amortized.
    if (slot.seg_id < seg_keys_.size()) {
        auto& sk = seg_keys_[slot.seg_id];
        if (sk.size() == sk.capacity()) {
            sk.reserve(std::max<size_t>(256u, sk.capacity() * 2u));
        }
    }

    auto& shard = index_shards_[primary_hash & (kNumIndexShards - 1)];
    std::unique_lock lk(shard.mu);

    // SEC2-HIGH-07: Check inval_epochs_ STRICTLY UNDER shard.mu so invalidate_keys()
    // (which bumps inval_epochs_ before acquiring shard.mu) can never race with upsert!
    if (inval_epochs_ && expected_epoch.has_value()) {
        const uint64_t cur_ep =
            (*inval_epochs_)[primary_hash & (kNumEpochSlots - 1)].epoch.load(
                std::memory_order_acquire);
        if (cur_ep != *expected_epoch) {
            return false;
        }
    }

    // V161-MED-06: Reject demotions superseded by a concurrent fresh L1 overwrite fence.
    if (slot.put_seq > 0 && shard.overwrite_fence_count > 0) {
        for (uint8_t i = 0; i < shard.overwrite_fence_count; ++i) {
            const auto& f = shard.overwrite_fences[i];
            if (f.primary_hash == primary_hash && slot.put_seq < f.max_put_seq &&
                (slot.vary_sig_hash == f.vary_sig_hash ||
                 slot.vary_names_hash != f.vary_names_hash)) {
                return false;
            }
        }
    }

    auto slot_newer_or_eq = [](const L2Slot& a, const L2Slot& b) noexcept {
        if (a.put_seq != 0 || b.put_seq != 0) {
            if (a.put_seq != b.put_seq) {
                return a.put_seq > b.put_seq;
            }
        }
        return a.generation > b.generation ||
               (a.generation == b.generation && a.offset >= b.offset);
    };

    auto record_seg_key = [&]() noexcept {
        if (slot.seg_id < seg_keys_.size()) {
            seg_keys_[slot.seg_id].push_back(primary_hash);
        }
    };

    auto it = shard.map.find(primary_hash);
    if (it == shard.map.end()) {
        if (total_index_entries_.load(std::memory_order_relaxed) >= cfg_.max_index_entries) {
            return false;
        }
        L2Bucket b;
        if (!primary_key_raw.empty()) {
            b.primary_key.assign(primary_key_raw);
        }
        b.push(slot);
        shard.map.emplace(primary_hash, std::move(b));
        total_index_entries_.fetch_add(1, std::memory_order_relaxed);
        record_seg_key();
        index_slot_tags(shard, primary_hash, slot.vary_sig_hash, primary_key_raw, tags);
        return true;
    }

    auto& bucket = it->second;
    if (bucket.primary_key.empty() && !primary_key_raw.empty()) {
        bucket.primary_key.assign(primary_key_raw);
    }
    // GAP-HIGH-07: Enforce single active Vary header schema per primary_hash in L2 (mirrors L1).
    if (bucket.count > 0) {
        const L2Slot* newest = &bucket.at(0);
        for (uint8_t i = 1; i < bucket.count; ++i) {
            if (slot_newer_or_eq(bucket.at(i), *newest)) {
                newest = &bucket.at(i);
            }
        }
        if (slot.vary_names_hash != newest->vary_names_hash) {
            if (!slot_newer_or_eq(slot, *newest)) {
                return false; // Incoming slot is strictly older than active Vary schema
            }
            uint8_t removed = 0;
            for (uint8_t i = 0; i < bucket.count;) {
                if (bucket.at(i).vary_names_hash != slot.vary_names_hash) {
                    unlink_slot_tags(shard, primary_hash, bucket.at(i).vary_sig_hash);
                    bucket.erase_at(i);
                    ++removed;
                } else {
                    ++i;
                }
            }
            if (removed > 0) {
                total_index_entries_.fetch_sub(removed, std::memory_order_relaxed);
            }
        }
    }

    for (uint8_t i = 0; i < bucket.count; ++i) {
        if (bucket.at(i).vary_sig_hash == slot.vary_sig_hash) {
            if (slot_newer_or_eq(slot, bucket.at(i))) {
                bucket.at(i) = slot;
                record_seg_key();
                index_slot_tags(shard, primary_hash, slot.vary_sig_hash, primary_key_raw, tags);
            }
            return true;
        }
    }

    if (bucket.count < kMaxSlotsPerKey) {
        if (total_index_entries_.load(std::memory_order_relaxed) >= cfg_.max_index_entries) {
            if (bucket.count == 0) {
                shard.map.erase(it);
            }
            return false;
        }
        bucket.push(slot);
        total_index_entries_.fetch_add(1, std::memory_order_relaxed);
        record_seg_key();
        index_slot_tags(shard, primary_hash, slot.vary_sig_hash, primary_key_raw, tags);
    } else {
        uint8_t victim = 0;
        for (uint8_t i = 1; i < bucket.count; ++i) {
            if (!slot_newer_or_eq(bucket.at(i), bucket.at(victim))) {
                victim = i;
            }
        }
        unlink_slot_tags(shard, primary_hash, bucket.at(victim).vary_sig_hash);
        bucket.at(victim) = slot;
        record_seg_key();
        index_slot_tags(shard, primary_hash, slot.vary_sig_hash, primary_key_raw, tags);
    }
    return true;
}

void L2DiskCache::erase_from_index(uint64_t primary_hash,
                                   std::optional<uint64_t> max_gen,
                                   std::optional<uint64_t> max_write_seq_exclusive) {
    auto& shard = index_shards_[primary_hash & (kNumIndexShards - 1)];
    std::unique_lock lk(shard.mu);
    const auto it = shard.map.find(primary_hash);
    if (it == shard.map.end()) return;
    if (!max_gen.has_value() && !max_write_seq_exclusive.has_value()) {
        for (uint8_t i = 0; i < it->second.count; ++i) {
            unlink_slot_tags(shard, primary_hash, it->second.at(i).vary_sig_hash);
        }
        total_index_entries_.fetch_sub(it->second.count, std::memory_order_relaxed);
        shard.map.erase(it);
        return;
    }
    auto& bucket = it->second;
    uint8_t removed = 0;
    for (uint8_t i = 0; i < bucket.count;) {
        const auto& sl = bucket.at(i);
        const bool gen_ok = !max_gen.has_value() || sl.generation <= *max_gen;
        const bool seq_ok =
            !max_write_seq_exclusive.has_value() || sl.write_seq < *max_write_seq_exclusive;
        if (gen_ok && seq_ok) {
            unlink_slot_tags(shard, primary_hash, sl.vary_sig_hash);
            bucket.erase_at(i);
            ++removed;
        } else {
            ++i;
        }
    }
    if (removed > 0) {
        total_index_entries_.fetch_sub(removed, std::memory_order_relaxed);
    }
    if (bucket.count == 0) {
        shard.map.erase(it);
    }
}

size_t L2DiskCache::soft_invalidate_index(uint64_t primary_hash,
                                          int64_t soft_wall_s,
                                          int64_t prune_now_s,
                                          std::optional<uint64_t> max_gen,
                                          std::optional<uint64_t> max_write_seq_exclusive) {
    auto& shard = index_shards_[primary_hash & (kNumIndexShards - 1)];
    std::unique_lock lk(shard.mu);
    const auto it = shard.map.find(primary_hash);
    if (it == shard.map.end()) return 0;

    auto& bucket = it->second;
    size_t affected = 0;
    uint8_t removed = 0;
    for (uint8_t i = 0; i < bucket.count;) {
        auto& sl = bucket.at(i);
        const bool gen_ok = !max_gen.has_value() || sl.generation <= *max_gen;
        const bool seq_ok =
            !max_write_seq_exclusive.has_value() || sl.write_seq < *max_write_seq_exclusive;
        if (!gen_ok || !seq_ok) {
            ++i;
            continue;
        }
        const int64_t soft_t =
            sl.is_soft_purged ? std::min(sl.soft_purged_at_wall_s, soft_wall_s) : soft_wall_s;
        sl.soft_purged_at_wall_s = soft_t;
        sl.is_soft_purged = true;
        sl.expires_at_wall_s = std::min(sl.expires_at_wall_s, saturating_add_i64(soft_t, -1));
        const int64_t new_stale_until =
            (sl.stale_window_s > 0) ? saturating_add_i64(soft_t, sl.stale_window_s)
                                    : saturating_add_i64(soft_t, -1);
        sl.stale_until_wall_s = std::min(sl.stale_until_wall_s, new_stale_until);
        ++affected;

        if (sl.stale_until_wall_s <= prune_now_s) {
            unlink_slot_tags(shard, primary_hash, sl.vary_sig_hash);
            bucket.erase_at(i);
            ++removed;
        } else {
            ++i;
        }
    }
    if (removed > 0) {
        total_index_entries_.fetch_sub(removed, std::memory_order_relaxed);
    }
    if (bucket.count == 0) {
        shard.map.erase(it);
    }
    return affected;
}

size_t L2DiskCache::apply_prefix_to_index(std::string_view norm_scheme,
                                          std::string_view norm_host,
                                          std::string_view uri_prefix,
                                          bool soft,
                                          int64_t soft_wall_s,
                                          int64_t prune_now_s,
                                          std::optional<uint64_t> max_gen,
                                          std::optional<uint64_t> max_write_seq_exclusive,
                                          std::vector<PrimaryKey>* affected_keys_out,
                                          bool bump_l1_epoch) {
    size_t affected = 0;
    for (auto& shard : index_shards_) {
        // Pre-filter shard under shared_lock so non-matching shards never take unique_lock
        // and never stall concurrent L2 readers.
        bool shard_has_match = false;
        {
            std::shared_lock slk(shard.mu);
            for (const auto& [p_hash_chk, bkt_chk] : shard.map) {
                (void)p_hash_chk;
                if (primary_key_matches_prefix(bkt_chk.primary_key, norm_scheme, norm_host,
                                               uri_prefix)) {
                    shard_has_match = true;
                    break;
                }
            }
        }
        if (!shard_has_match) {
            continue;
        }
        std::unique_lock lk(shard.mu);
        for (auto it = shard.map.begin(); it != shard.map.end();) {
            auto& bucket = it->second;
            if (!primary_key_matches_prefix(bucket.primary_key, norm_scheme, norm_host, uri_prefix)) {
                ++it;
                continue;
            }
            const uint64_t p_hash = it->first;
            uint8_t removed = 0;
            bool bucket_affected = false;
            bool epoch_bumped = false;
            for (uint8_t i = 0; i < bucket.count;) {
                auto& sl = bucket.at(i);
                const bool gen_ok = !max_gen.has_value() || sl.generation <= *max_gen;
                const bool seq_ok =
                    !max_write_seq_exclusive.has_value() || sl.write_seq < *max_write_seq_exclusive;
                if (!gen_ok || !seq_ok) {
                    ++i;
                    continue;
                }
                // Bump L1 invalidation epoch INSIDE shard.mu BEFORE erasing/soft-purging slots so
                // concurrent L2-read -> L1-promotion observes the epoch mismatch and never serves
                // or promotes purged data.
                if (bump_l1_epoch && l1_epoch_bumper_ && !epoch_bumped) {
                    l1_epoch_bumper_->bump_epoch(p_hash);
                    epoch_bumped = true;
                }
                bucket_affected = true;
                ++affected;
                if (!soft) {
                    unlink_slot_tags(shard, p_hash, sl.vary_sig_hash);
                    bucket.erase_at(i);
                    ++removed;
                } else {
                    const int64_t soft_t =
                        sl.is_soft_purged ? std::min(sl.soft_purged_at_wall_s, soft_wall_s)
                                          : soft_wall_s;
                    sl.soft_purged_at_wall_s = soft_t;
                    sl.is_soft_purged = true;
                    sl.expires_at_wall_s =
                        std::min(sl.expires_at_wall_s, saturating_add_i64(soft_t, -1));
                    const int64_t new_stale_until =
                        (sl.stale_window_s > 0) ? saturating_add_i64(soft_t, sl.stale_window_s)
                                                : saturating_add_i64(soft_t, -1);
                    sl.stale_until_wall_s = std::min(sl.stale_until_wall_s, new_stale_until);
                    if (sl.stale_until_wall_s <= prune_now_s) {
                        unlink_slot_tags(shard, p_hash, sl.vary_sig_hash);
                        bucket.erase_at(i);
                        ++removed;
                    } else {
                        ++i;
                    }
                }
            }
            if (bucket_affected && affected_keys_out) {
                affected_keys_out->push_back(PrimaryKey{.raw = bucket.primary_key, .hash = p_hash});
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
    return affected;
}

bool L2DiskCache::erase_variant_from_index(uint64_t primary_hash,
                                           uint64_t vary_sig_hash,
                                           uint64_t vary_names_hash,
                                           std::optional<uint64_t> max_gen,
                                           std::optional<uint64_t> max_put_seq_exclusive) {
    auto& shard = index_shards_[primary_hash & (kNumIndexShards - 1)];
    std::unique_lock lk(shard.mu);
    const auto it = shard.map.find(primary_hash);
    if (it == shard.map.end()) return false;
    auto& bucket = it->second;
    uint8_t removed = 0;
    for (uint8_t i = 0; i < bucket.count;) {
        const auto& sl = bucket.at(i);
        const bool vary_match =
            (sl.vary_sig_hash == vary_sig_hash || sl.vary_names_hash != vary_names_hash);
        const bool gen_ok = !max_gen.has_value() || sl.generation <= *max_gen;
        const bool seq_ok = !max_put_seq_exclusive.has_value() || sl.put_seq < *max_put_seq_exclusive;
        if (vary_match && gen_ok && seq_ok) {
            unlink_slot_tags(shard, primary_hash, sl.vary_sig_hash);
            bucket.erase_at(i);
            ++removed;
        } else {
            ++i;
        }
    }
    if (removed > 0) {
        total_index_entries_.fetch_sub(removed, std::memory_order_relaxed);
    }
    if (bucket.count == 0) {
        shard.map.erase(it);
    }
    return removed > 0;
}

bool L2DiskCache::has_newer_variant_in_index(uint64_t primary_hash,
                                             uint64_t vary_sig_hash,
                                             uint64_t vary_names_hash,
                                             uint64_t min_put_seq) const noexcept {
    const auto& shard = index_shards_[primary_hash & (kNumIndexShards - 1)];
    std::shared_lock lk(shard.mu);
    const auto it = shard.map.find(primary_hash);
    if (it == shard.map.end()) return false;
    for (uint8_t i = 0; i < it->second.count; ++i) {
        const auto& sl = it->second.at(i);
        if (sl.put_seq >= min_put_seq &&
            (sl.vary_sig_hash == vary_sig_hash || sl.vary_names_hash != vary_names_hash)) {
            return true;
        }
    }
    return false;
}

bool L2DiskCache::has_newer_key_in_index(uint64_t primary_hash,
                                         uint64_t min_write_seq) const noexcept {
    const auto& shard = index_shards_[primary_hash & (kNumIndexShards - 1)];
    std::shared_lock lk(shard.mu);
    const auto it = shard.map.find(primary_hash);
    if (it == shard.map.end()) return false;
    // Only suppress whole-key/soft tombstones when the key is a single non-Vary slot
    // (vary_names_hash == 0) with write_seq >= min_write_seq. For multi-Vary keys, a
    // newer write for one variant does NOT supersede older purged sibling variants on restart.
    return it->second.count == 1 &&
           it->second.at(0).vary_names_hash == 0 &&
           it->second.at(0).write_seq >= min_write_seq;
}

bool L2DiskCache::is_superseded_by_overwrite_fence(uint64_t primary_hash,
                                                   uint64_t vary_sig_hash,
                                                   uint64_t vary_names_hash,
                                                   uint64_t put_seq) const noexcept {
    if (put_seq == 0) return false;
    const auto& shard = index_shards_[primary_hash & (kNumIndexShards - 1)];
    if (!shard.has_overwrite_fences.load(std::memory_order_acquire)) {
        return false;
    }
    std::shared_lock lk(shard.mu);
    for (uint8_t i = 0; i < shard.overwrite_fence_count; ++i) {
        const auto& f = shard.overwrite_fences[i];
        if (f.primary_hash == primary_hash && put_seq < f.max_put_seq &&
            (vary_sig_hash == f.vary_sig_hash || vary_names_hash != f.vary_names_hash)) {
            return true;
        }
    }
    return false;
}

bool L2DiskCache::may_contain(uint64_t primary_hash, int64_t now_wall_s) const noexcept {
    if (!opened_.load(std::memory_order_acquire)) return false;
    const auto& shard = index_shards_[primary_hash & (kNumIndexShards - 1)];
    std::shared_lock lk(shard.mu);
    const auto it = shard.map.find(primary_hash);
    if (it == shard.map.end()) return false;
    for (uint8_t i = 0; i < it->second.count; ++i) {
        if (it->second.at(i).stale_until_wall_s > now_wall_s) {
            return true;
        }
    }
    return false;
}

void L2DiskCache::invalidate(uint64_t primary_hash) {
    if (!opened_.load(std::memory_order_acquire)) return;
    erase_from_index(primary_hash, std::nullopt);
}

bool L2DiskCache::invalidate_variant_before_seq(const PrimaryKey& key,
                                                const VaryRule& vary,
                                                uint64_t max_put_seq,
                                                bool record_overwrite_fence) {
    if (!opened_.load(std::memory_order_acquire)) return false;

    // V161-HIGH-02: Scan strictly in REVERSE pipeline order (write_queue_ & active_batch_hashes_
    // FIRST, then L2Index) so a write finishing upsert_index() and clearing active_batch_hashes_
    // can NEVER slip past both checks!
    bool in_active_batch = false;
    bool erased_queued = false;
    bool queue_became_empty = false;
    if (pending_or_inflight_writes_.load(std::memory_order_acquire) > 0) {
        std::scoped_lock lk(write_mu_);
        if (write_stopping_) return false;

        auto erase_older_writes = [&](std::deque<WriteJob>& q) {
            for (auto it = q.begin(); it != q.end();) {
                if (!it->is_tombstone && it->key.hash == key.hash && it->put_seq < max_put_seq &&
                    it->resp &&
                    (it->resp->vary.vary_sig_hash == vary.vary_sig_hash ||
                     it->resp->vary.vary_names_hash != vary.vary_names_hash)) {
                    if (it->counted_in_pending_bytes) {
                        pending_write_bytes_ -= it->est_bytes;
                    }
                    pending_or_inflight_writes_.fetch_sub(1, std::memory_order_relaxed);
                    it = q.erase(it);
                    erased_queued = true;
                } else {
                    ++it;
                }
            }
        };
        erase_older_writes(write_queue_);
        erase_older_writes(tombstone_queue_);
        if (erased_queued && tombstone_queue_.empty() && write_queue_.empty() && !writer_in_batch_) {
            queue_became_empty = true;
        }

        for (size_t i = 0; i < active_batch_hash_count_; ++i) {
            if (active_batch_hashes_[i] == key.hash) {
                in_active_batch = true;
                break;
            }
        }
    }
    // V167-MED-03: Wake flush_writes_for_test() if erasing queued writes emptied the queue.
    if (queue_became_empty) {
        write_empty_cv_.notify_all();
    }

    // 2. Erase matching older slots (put_seq < max_put_seq) from L2Index, preserving sibling
    // Vary variants and newer (put_seq >= max_put_seq) demotions (CONF-MED-05/06).
    // When stack-local L1 demotes are in flight, also record a bounded overwrite fence under the
    // same shard.mu acquisition so un-enqueued older demotions are dropped in process_write_batch().
    bool erased_from_index = false;
    {
        auto& shard = index_shards_[key.hash & (kNumIndexShards - 1)];
        // V164-MED-01: Also record an OverwriteFence whenever key.hash is in_active_batch (a
        // stale demoted V1 mid-pwrite after its DemoteGuard exited) so process_write_batch()'s
        // upsert_index() cannot insert V1 into L2Index ahead of the trailing VariantTombstone.
        const bool record_fence = record_overwrite_fence || in_active_batch;
        bool need_unique = record_fence;
        if (!need_unique) {
            std::shared_lock lk(shard.mu);
            if (const auto it = shard.map.find(key.hash); it != shard.map.end()) {
                for (uint8_t i = 0; i < it->second.count; ++i) {
                    const auto& sl = it->second.at(i);
                    if (sl.put_seq < max_put_seq &&
                        (sl.vary_sig_hash == vary.vary_sig_hash ||
                         sl.vary_names_hash != vary.vary_names_hash)) {
                        need_unique = true;
                        break;
                    }
                }
            }
        }
        if (need_unique) {
            std::unique_lock lk(shard.mu);
            if (const auto it = shard.map.find(key.hash); it != shard.map.end()) {
                auto& bucket = it->second;
                uint8_t removed = 0;
                for (uint8_t i = 0; i < bucket.count;) {
                    const auto& sl = bucket.at(i);
                    if (sl.put_seq < max_put_seq &&
                        (sl.vary_sig_hash == vary.vary_sig_hash ||
                         sl.vary_names_hash != vary.vary_names_hash)) {
                        unlink_slot_tags(shard, key.hash, sl.vary_sig_hash);
                        bucket.erase_at(i);
                        ++removed;
                    } else {
                        ++i;
                    }
                }
                if (removed > 0) {
                    total_index_entries_.fetch_sub(removed, std::memory_order_relaxed);
                    erased_from_index = true;
                }
                if (bucket.count == 0) {
                    shard.map.erase(it);
                }
            }
            if (record_fence) {
                bool updated = false;
                for (uint8_t i = 0; i < shard.overwrite_fence_count; ++i) {
                    auto& f = shard.overwrite_fences[i];
                    if (f.primary_hash == key.hash && f.vary_sig_hash == vary.vary_sig_hash &&
                        f.vary_names_hash == vary.vary_names_hash) {
                        if (max_put_seq > f.max_put_seq) {
                            f.max_put_seq = max_put_seq;
                        }
                        updated = true;
                        break;
                    }
                }
                if (!updated) {
                    const uint8_t idx = shard.overwrite_fence_head;
                    shard.overwrite_fences[idx] = OverwriteFence{
                        .primary_hash = key.hash,
                        .vary_sig_hash = vary.vary_sig_hash,
                        .vary_names_hash = vary.vary_names_hash,
                        .max_put_seq = max_put_seq,
                    };
                    shard.overwrite_fence_head =
                        static_cast<uint8_t>((idx + 1u) % IndexShard::kOverwriteFenceCap);
                    if (shard.overwrite_fence_count < IndexShard::kOverwriteFenceCap) {
                        ++shard.overwrite_fence_count;
                    }
                }
                shard.has_overwrite_fences.store(true, std::memory_order_release);
            }
        }
    }

    const bool superseded = erased_queued || in_active_batch || erased_from_index;

    // V162-MED-03: Also persist a trailing variant tombstone whenever record_overwrite_fence is
    // true (another thread holds stack-local demotes that could pwrite between Step 1 and Step 2).
    if (!in_active_batch && !erased_from_index && !record_overwrite_fence) {
        return superseded;
    }

    // 3. Persist variant-scoped tombstone so restarts never resurrect the older on-disk slot.
    const size_t est = key.raw.size() + vary.approx_bytes() + sizeof(RecordHeader) + 16;
    if (est + kDataStartOffset > cfg_.segment_size) {
        record_tombstone_drop("variant_oversized", 0);
        return superseded;
    }
    bool notify = false;
    bool dropped = false;
    size_t dropped_qsz = 0;
    {
        std::scoped_lock lk(write_mu_);
        if (write_stopping_) return superseded;
        // Cancel any matching older demotion that slipped into write_queue_ between Step 1 & Step 3
        // so draining tombstone_queue_ first can never persist this tombstone ahead of an older write.
        for (auto it = write_queue_.begin(); it != write_queue_.end();) {
            if (!it->is_tombstone && it->key.hash == key.hash && it->put_seq < max_put_seq &&
                it->resp &&
                (it->resp->vary.vary_sig_hash == vary.vary_sig_hash ||
                 it->resp->vary.vary_names_hash != vary.vary_names_hash)) {
                if (it->counted_in_pending_bytes) {
                    pending_write_bytes_ -= it->est_bytes;
                }
                pending_or_inflight_writes_.fetch_sub(1, std::memory_order_relaxed);
                it = write_queue_.erase(it);
            } else {
                ++it;
            }
        }
        if (tombstone_queue_.size() < kMaxTombstoneJobs) {
            notify = tombstone_queue_.empty() && write_queue_.empty();
            tombstone_queue_.push_back(WriteJob{
                .is_tombstone = true,
                .is_variant_tombstone = true,
                .is_soft_tombstone = false,
                .is_prefix_tombstone = false,
                .prefix_needs_index_rescan = false,
                .counted_in_pending_bytes = false,
                .soft_purge_wall_s = 0,
                .key = key,
                .resp = nullptr,
                .tombstone_vary = vary,
                .est_bytes = est,
                .expected_epoch = std::nullopt,
                .put_seq = max_put_seq,
                .write_seq = next_write_seq_++,
            });
        } else {
            dropped = true;
            dropped_qsz = tombstone_queue_.size();
        }
    }
    if (dropped) {
        record_tombstone_drop("variant_queue_full", dropped_qsz);
    }
    if (notify) {
        write_cv_.notify_one();
    }
    return superseded;
}

void L2DiskCache::invalidate_if_present(const PrimaryKey& key) {
    if (!opened_.load(std::memory_order_acquire)) return;
    {
        const auto& shard = index_shards_[key.hash & (kNumIndexShards - 1)];
        std::shared_lock lk(shard.mu);
        if (shard.map.find(key.hash) == shard.map.end()) {
            return;
        }
    }
    invalidate(key);
}

void L2DiskCache::enqueue_whole_key_tombstone(const PrimaryKey& key,
                                              std::optional<uint64_t> fixed_write_seq) {
    // SEC2-HIGH-07: Enqueue lightweight on-disk Tombstone record in dedicated priority queue so
    // heavy L1 demotion storms never drop tombstones and restarts cannot resurrect purged keys.
    const size_t est = key.raw.size() + sizeof(RecordHeader);
    if (est + kDataStartOffset > cfg_.segment_size) {
        record_tombstone_drop("oversized", 0);
        return;
    }
    bool notify = false;
    bool dropped = false;
    size_t dropped_qsz = 0;
    {
        std::scoped_lock lk(write_mu_);
        if (write_stopping_) return;
        const uint64_t seq = fixed_write_seq.value_or(next_write_seq_++);
        // Cancel any older queued write for this key so draining tombstone_queue_ first
        // cannot write an older demotion AFTER this tombstone on disk!
        auto erase_older = [&](std::deque<WriteJob>& q) {
            for (auto it = q.begin(); it != q.end();) {
                if (!it->is_tombstone && it->key.hash == key.hash && it->write_seq < seq) {
                    if (it->counted_in_pending_bytes) {
                        pending_write_bytes_ -= it->est_bytes;
                    }
                    pending_or_inflight_writes_.fetch_sub(1, std::memory_order_relaxed);
                    it = q.erase(it);
                } else {
                    ++it;
                }
            }
        };
        erase_older(write_queue_);
        erase_older(tombstone_queue_);

        if (tombstone_queue_.size() < kMaxTombstoneJobs) {
            notify = tombstone_queue_.empty() && write_queue_.empty();
            tombstone_queue_.push_back(WriteJob{
                .is_tombstone = true,
                .is_variant_tombstone = false,
                .is_soft_tombstone = false,
                .is_prefix_tombstone = false,
                .prefix_needs_index_rescan = false,
                .counted_in_pending_bytes = false,
                .soft_purge_wall_s = 0,
                .key = key,
                .resp = nullptr,
                .tombstone_vary = {},
                .est_bytes = est,
                .expected_epoch = std::nullopt,
                .put_seq = 0,
                .write_seq = seq,
            });
        } else {
            dropped = true;
            dropped_qsz = tombstone_queue_.size();
        }
    }
    if (dropped) {
        record_tombstone_drop("queue_full", dropped_qsz);
    }
    if (notify) {
        write_cv_.notify_one();
    }
}

uint64_t L2DiskCache::enqueue_soft_tombstone(const PrimaryKey& key,
                                             int64_t soft_wall_s,
                                             std::optional<uint64_t> fixed_write_seq) {
    const size_t est = key.raw.size() + sizeof(RecordHeader);
    if (est + kDataStartOffset > cfg_.segment_size) {
        record_tombstone_drop("soft_oversized", 0);
        return UINT64_MAX;
    }
    bool notify = false;
    bool dropped = false;
    size_t dropped_qsz = 0;
    uint64_t seq = UINT64_MAX;
    {
        std::scoped_lock lk(write_mu_);
        if (write_stopping_) return UINT64_MAX;
        seq = fixed_write_seq.value_or(next_write_seq_++);
        const bool was_empty = tombstone_queue_.empty() && write_queue_.empty();
        // Preserve chronological ordering with any older matching queued writes in write_queue_:
        // drop non-SWR/SIE writes immediately; hoist SWR/SIE writes into tombstone_queue_ right
        // before the soft tombstone so disk order remains [write -> soft_tombstone].
        for (auto it = write_queue_.begin(); it != write_queue_.end();) {
            if (!it->is_tombstone && it->key.hash == key.hash && it->key.raw == key.raw &&
                it->write_seq < seq) {
                const bool has_stale =
                    it->resp && compute_stale_window_s(it->resp->forbid_stale,
                                                       it->resp->requires_revalidation,
                                                       it->resp->stale_while_revalidate_s,
                                                       it->resp->stale_if_error_s) > 0;
                if (it->counted_in_pending_bytes) {
                    pending_write_bytes_ -= it->est_bytes;
                }
                // Reserve capacity for the trailing soft tombstone FIRST (tombstone_queue_.size()
                // + hoisted + 1 <= kMaxTombstoneJobs) so excess SWR/SIE writes are dropped rather
                // than hoisted without a guaranteed trailing soft tombstone.
                const bool can_hoist =
                    has_stale && (tombstone_queue_.size() + 2 <= kMaxTombstoneJobs);
                if (can_hoist) {
                    WriteJob hoisted = std::move(*it);
                    hoisted.counted_in_pending_bytes = false;
                    it = write_queue_.erase(it);
                    tombstone_queue_.push_back(std::move(hoisted));
                } else {
                    pending_or_inflight_writes_.fetch_sub(1, std::memory_order_relaxed);
                    it = write_queue_.erase(it);
                }
            } else {
                ++it;
            }
        }
        if (tombstone_queue_.size() < kMaxTombstoneJobs) {
            notify = was_empty;
            tombstone_queue_.push_back(WriteJob{
                .is_tombstone = true,
                .is_variant_tombstone = false,
                .is_soft_tombstone = true,
                .is_prefix_tombstone = false,
                .prefix_needs_index_rescan = false,
                .counted_in_pending_bytes = false,
                .soft_purge_wall_s = soft_wall_s,
                .key = key,
                .resp = nullptr,
                .tombstone_vary = {},
                .est_bytes = est,
                .expected_epoch = std::nullopt,
                .put_seq = 0,
                .write_seq = seq,
            });
        } else {
            dropped = true;
            dropped_qsz = tombstone_queue_.size();
        }
    }
    if (dropped) {
        record_tombstone_drop("soft_queue_full", dropped_qsz);
    }
    if (notify) {
        write_cv_.notify_one();
    }
    return seq;
}

uint64_t L2DiskCache::enqueue_prefix_tombstone(const PrimaryKey& encoded_prefix_key,
                                               bool soft,
                                               int64_t soft_wall_s) {
    const size_t est = encoded_prefix_key.raw.size() + sizeof(RecordHeader);
    if (est + kDataStartOffset > cfg_.segment_size) {
        record_tombstone_drop("prefix_oversized", 0);
        return UINT64_MAX;
    }
    bool notify = false;
    bool dropped = false;
    size_t dropped_qsz = 0;
    uint64_t seq = UINT64_MAX;
    {
        std::scoped_lock lk(write_mu_);
        if (write_stopping_) return UINT64_MAX;
        seq = next_write_seq_++;
        if (tombstone_queue_.size() < kMaxTombstoneJobs) {
            notify = tombstone_queue_.empty() && write_queue_.empty();
            tombstone_queue_.push_back(WriteJob{
                .is_tombstone = true,
                .is_variant_tombstone = false,
                .is_soft_tombstone = soft,
                .is_prefix_tombstone = true,
                .prefix_needs_index_rescan = true,
                .counted_in_pending_bytes = false,
                .soft_purge_wall_s = soft ? soft_wall_s : 0,
                .key = encoded_prefix_key,
                .resp = nullptr,
                .tombstone_vary = {},
                .est_bytes = est,
                .expected_epoch = std::nullopt,
                .put_seq = 0,
                .write_seq = seq,
            });
        } else {
            dropped = true;
            dropped_qsz = tombstone_queue_.size();
        }
    }
    if (dropped) {
        record_tombstone_drop("prefix_queue_full", dropped_qsz);
    }
    if (notify) {
        write_cv_.notify_one();
    }
    return seq;
}

void L2DiskCache::invalidate(const PrimaryKey& key) {
    if (!opened_.load(std::memory_order_acquire)) return;
    erase_from_index(key.hash, std::nullopt);
    enqueue_whole_key_tombstone(key);
}

size_t L2DiskCache::soft_invalidate(const PrimaryKey& key, int64_t now_s) {
    if (!opened_.load(std::memory_order_acquire)) return 0;
    size_t queued_hits = 0;
    if (pending_or_inflight_writes_.load(std::memory_order_acquire) > 0) {
        std::scoped_lock lk(write_mu_);
        if (!write_stopping_) {
            for (const auto& j : write_queue_) {
                if (!j.is_tombstone && j.key.hash == key.hash && j.key.raw == key.raw) {
                    ++queued_hits;
                }
            }
            for (const auto& j : tombstone_queue_) {
                if (!j.is_tombstone && j.key.hash == key.hash && j.key.raw == key.raw) {
                    ++queued_hits;
                }
            }
            for (size_t i = 0; i < active_batch_write_count_; ++i) {
                const WriteJob* ab = active_batch_writes_[i];
                if (ab && ab->key.hash == key.hash && ab->key.raw == key.raw) {
                    ++queued_hits;
                }
            }
        }
    }
    // Soft-invalidate currently indexed slots BEFORE notifying the writer thread so the writer's
    // soft-tombstone handler cannot race ahead and prune stale_window_s==0 entries before we count
    // them, then sweep any pre-tombstone writes that landed between the two steps.
    const size_t pre_hits =
        soft_invalidate_index(key.hash, now_s, now_s, std::nullopt, std::nullopt);
    const uint64_t tomb_seq = enqueue_soft_tombstone(key, now_s);
    const size_t post_hits =
        soft_invalidate_index(key.hash, now_s, now_s, std::nullopt, tomb_seq);
    const size_t idx_hits = std::max(pre_hits, post_hits);
    return idx_hits > 0 ? idx_hits : queued_hits;
}

void L2DiskCache::record_bulk_purge_tag_fence(std::string_view tag,
                                              bool soft,
                                              int64_t soft_wall_s,
                                              uint64_t bulk_purge_gen) {
    if (!opened_.load(std::memory_order_acquire) || tag.empty() || bulk_purge_gen == 0) {
        return;
    }
    BulkPurgeFence f{
        .gen = bulk_purge_gen,
        .is_prefix = false,
        .is_soft = soft,
        .soft_wall_s = soft ? soft_wall_s : 0,
        .tag = std::string(tag),
    };
    std::scoped_lock lk(write_mu_);
    if (write_stopping_) return;
    if (bulk_purge_fence_count_ == kMaxBulkPurgeFences) {
        evicted_bulk_purge_gen_ =
            std::max(evicted_bulk_purge_gen_, bulk_purge_fences_[bulk_purge_fence_head_].gen);
    } else {
        ++bulk_purge_fence_count_;
    }
    bulk_purge_fences_[bulk_purge_fence_head_] = std::move(f);
    bulk_purge_fence_head_ = (bulk_purge_fence_head_ + 1u) % kMaxBulkPurgeFences;
    has_bulk_purge_fences_.store(true, std::memory_order_release);
}

void L2DiskCache::record_bulk_purge_prefix_fence(std::string_view scheme,
                                                 std::string_view host,
                                                 std::string_view uri_prefix,
                                                 bool soft,
                                                 int64_t soft_wall_s,
                                                 uint64_t bulk_purge_gen) {
    if (!opened_.load(std::memory_order_acquire) || scheme.empty() || host.empty() ||
        uri_prefix.empty() || bulk_purge_gen == 0) {
        return;
    }
    const std::string norm_scheme = ascii_to_lower(scheme);
    const std::string norm_host = normalize_host_for_l2_prefix(host, norm_scheme);
    BulkPurgeFence f{
        .gen = bulk_purge_gen,
        .is_prefix = true,
        .is_soft = soft,
        .soft_wall_s = soft ? soft_wall_s : 0,
        .scheme = norm_scheme,
        .host = norm_host,
        .uri_prefix = std::string(uri_prefix),
    };
    std::scoped_lock lk(write_mu_);
    if (write_stopping_) return;
    if (bulk_purge_fence_count_ == kMaxBulkPurgeFences) {
        evicted_bulk_purge_gen_ =
            std::max(evicted_bulk_purge_gen_, bulk_purge_fences_[bulk_purge_fence_head_].gen);
    } else {
        ++bulk_purge_fence_count_;
    }
    bulk_purge_fences_[bulk_purge_fence_head_] = std::move(f);
    bulk_purge_fence_head_ = (bulk_purge_fence_head_ + 1u) % kMaxBulkPurgeFences;
    has_bulk_purge_fences_.store(true, std::memory_order_release);
}

bool L2DiskCache::is_blocked_by_bulk_fence_locked(const PrimaryKey& key,
                                                  const StoredResponse& resp,
                                                  uint64_t demote_bulk_gen) const noexcept {
    if (demote_bulk_gen < evicted_bulk_purge_gen_) {
        return true;
    }
    for (size_t i = 0; i < bulk_purge_fence_count_; ++i) {
        const auto& f = bulk_purge_fences_[i];
        if (f.gen <= demote_bulk_gen) {
            continue;
        }
        if (f.is_prefix) {
            if (primary_key_matches_prefix(key.raw, f.scheme, f.host, f.uri_prefix)) {
                return true;
            }
        } else {
            if (surrogate_keys_contain(resp.surrogate_keys, f.tag)) {
                return true;
            }
        }
    }
    return false;
}

std::vector<PrimaryKey> L2DiskCache::purge_tag(std::string_view tag,
                                               std::span<const PrimaryKey> skip_tombstones) {
    std::vector<PrimaryKey> purged;
    if (!opened_.load(std::memory_order_acquire) || tag.empty()) {
        return purged;
    }

    std::unordered_set<PrehashedKeyView, PrehashedKeyHash, PrehashedKeyEqual> skip_set;
    if (!skip_tombstones.empty()) {
        skip_set.reserve(skip_tombstones.size());
        for (const auto& sk : skip_tombstones) {
            skip_set.emplace(PrehashedKeyView{sk.raw, sk.hash});
        }
    }

    std::unordered_set<PrehashedKey, PrehashedKeyHash, PrehashedKeyEqual> seen;
    auto record_purged = [&](PrimaryKey k) {
        if (seen.emplace(PrehashedKey{.raw = k.raw, .hash = k.hash}).second) {
            purged.push_back(std::move(k));
        }
    };

    // Step 1 (reverse pipeline order): under write_mu_, cancel queued tagged writes, note
    // in-flight tagged writes, and reserve tomb_seq BEFORE scanning L2Index so post-purge
    // fresh writes (write_seq > tomb_seq) are never clobbered by Steps 2 or 3.
    uint64_t tomb_seq = UINT64_MAX;
    bool queue_became_empty = false;
    {
        std::scoped_lock lk(write_mu_);
        if (write_stopping_) {
            return purged;
        }
        bool erased_any = false;
        auto cancel_tagged = [&](std::deque<WriteJob>& q) {
            for (auto it = q.begin(); it != q.end();) {
                if (!it->is_tombstone && it->resp &&
                    surrogate_keys_contain(it->resp->surrogate_keys, tag)) {
                    record_purged(std::move(it->key));
                    if (it->counted_in_pending_bytes) {
                        pending_write_bytes_ -= it->est_bytes;
                    }
                    pending_or_inflight_writes_.fetch_sub(1, std::memory_order_relaxed);
                    it = q.erase(it);
                    erased_any = true;
                } else {
                    ++it;
                }
            }
        };
        cancel_tagged(write_queue_);
        cancel_tagged(tombstone_queue_);
        if (erased_any && tombstone_queue_.empty() && write_queue_.empty() && !writer_in_batch_) {
            queue_became_empty = true;
        }
        for (size_t i = 0; i < active_batch_write_count_; ++i) {
            const WriteJob* ab = active_batch_writes_[i];
            if (ab && ab->resp && surrogate_keys_contain(ab->resp->surrogate_keys, tag)) {
                record_purged(ab->key);
            }
        }
        tomb_seq = next_write_seq_++;
    }
    if (queue_became_empty) {
        write_empty_cv_.notify_all();
    }

    // Step 2: erase all matching tagged slots with write_seq < tomb_seq from sharded L2Index,
    // bumping L1 invalidation epoch inside shard.mu BEFORE erasing slots.
    std::vector<PrimaryKey> shard_keys;
    for (auto& shard : index_shards_) {
        if (!shard.has_tags.load(std::memory_order_acquire)) {
            continue;
        }
        shard_keys.clear();
        {
            std::unique_lock lk(shard.mu);
            const auto tit = shard.tag_index.find(tag);
            if (tit == shard.tag_index.end()) {
                continue;
            }
            std::vector<PrimaryKey> tag_pks;
            tag_pks.reserve(tit->second.size());
            for (const auto& ref : tit->second) {
                const auto sit = shard.tagged_slots.find(ref.slot_key);
                if (sit != shard.tagged_slots.end()) {
                    tag_pks.push_back(sit->second.key);
                }
            }
            std::unordered_set<uint64_t> done_hashes;
            done_hashes.reserve(tag_pks.size());
            shard_keys.reserve(tag_pks.size());
            for (auto& pk : tag_pks) {
                if (!done_hashes.insert(pk.hash).second) {
                    continue;
                }
                const auto mit = shard.map.find(pk.hash);
                if (mit == shard.map.end()) {
                    continue;
                }
                auto& bucket = mit->second;
                uint8_t removed = 0;
                bool bumped = false;
                for (uint8_t i = 0; i < bucket.count;) {
                    const auto& sl = bucket.at(i);
                    if (sl.write_seq < tomb_seq) {
                        if (l1_epoch_bumper_ && !bumped) {
                            l1_epoch_bumper_->bump_epoch(pk.hash);
                            bumped = true;
                        }
                        unlink_slot_tags(shard, pk.hash, sl.vary_sig_hash);
                        bucket.erase_at(i);
                        ++removed;
                    } else {
                        ++i;
                    }
                }
                if (removed > 0) {
                    total_index_entries_.fetch_sub(removed, std::memory_order_relaxed);
                    shard_keys.push_back(std::move(pk));
                }
                if (bucket.count == 0) {
                    shard.map.erase(mit);
                }
            }
        }
        for (auto& pk : shard_keys) {
            record_purged(std::move(pk));
        }
    }

    // Step 3: write durable on-disk tombstones stamped with reserved tomb_seq.
    for (const auto& k : purged) {
        if (skip_set.contains(PrehashedKeyView{k.raw, k.hash})) {
            continue;
        }
        enqueue_whole_key_tombstone(k, tomb_seq);
    }

    return purged;
}

std::vector<PrimaryKey> L2DiskCache::soft_invalidate_tag(
    std::string_view tag,
    int64_t now_s,
    std::span<const PrimaryKey> skip_tombstones) {
    std::vector<PrimaryKey> affected;
    if (!opened_.load(std::memory_order_acquire) || tag.empty()) {
        return affected;
    }

    std::unordered_set<PrehashedKeyView, PrehashedKeyHash, PrehashedKeyEqual> skip_set;
    if (!skip_tombstones.empty()) {
        skip_set.reserve(skip_tombstones.size());
        for (const auto& sk : skip_tombstones) {
            skip_set.emplace(PrehashedKeyView{sk.raw, sk.hash});
        }
    }

    std::unordered_set<PrehashedKey, PrehashedKeyHash, PrehashedKeyEqual> seen;
    auto record_affected = [&](PrimaryKey k) {
        if (seen.emplace(PrehashedKey{.raw = k.raw, .hash = k.hash}).second) {
            affected.push_back(std::move(k));
        }
    };

    // Step 1: under write_mu_, note queued/in-flight tagged writes AND reserve tomb_seq BEFORE
    // scanning L2Index so fresh post-purge writes (write_seq > tomb_seq) are never soft-clamped.
    uint64_t tomb_seq = UINT64_MAX;
    {
        std::scoped_lock lk(write_mu_);
        if (write_stopping_) {
            return affected;
        }
        for (const auto& j : write_queue_) {
            if (!j.is_tombstone && j.resp &&
                surrogate_keys_contain(j.resp->surrogate_keys, tag)) {
                record_affected(j.key);
            }
        }
        for (const auto& j : tombstone_queue_) {
            if (!j.is_tombstone && j.resp &&
                surrogate_keys_contain(j.resp->surrogate_keys, tag)) {
                record_affected(j.key);
            }
        }
        for (size_t i = 0; i < active_batch_write_count_; ++i) {
            const WriteJob* ab = active_batch_writes_[i];
            if (ab && ab->resp && surrogate_keys_contain(ab->resp->surrogate_keys, tag)) {
                record_affected(ab->key);
            }
        }
        tomb_seq = next_write_seq_++;
    }

    // Step 2: soft-purge matching tagged slots (write_seq < tomb_seq) in L2Index, bumping L1
    // invalidation epoch inside shard.mu BEFORE mutating slots.
    std::vector<PrimaryKey> shard_keys;
    for (auto& shard : index_shards_) {
        if (!shard.has_tags.load(std::memory_order_acquire)) {
            continue;
        }
        shard_keys.clear();
        {
            std::unique_lock lk(shard.mu);
            const auto tit = shard.tag_index.find(tag);
            if (tit == shard.tag_index.end()) {
                continue;
            }
            // Snapshot PrimaryKeys referenced by this tag before mutating buckets/tags.
            std::vector<PrimaryKey> tag_pks;
            tag_pks.reserve(tit->second.size());
            for (const auto& ref : tit->second) {
                const auto sit = shard.tagged_slots.find(ref.slot_key);
                if (sit != shard.tagged_slots.end()) {
                    tag_pks.push_back(sit->second.key);
                }
            }
            std::unordered_set<uint64_t> done_hashes;
            done_hashes.reserve(tag_pks.size());
            for (auto& pk : tag_pks) {
                if (!done_hashes.insert(pk.hash).second) {
                    continue;
                }
                const auto mit = shard.map.find(pk.hash);
                if (mit == shard.map.end()) {
                    continue;
                }
                auto& bucket = mit->second;
                uint8_t removed = 0;
                bool any_mutated = false;
                bool bumped = false;
                for (uint8_t i = 0; i < bucket.count;) {
                    auto& sl = bucket.at(i);
                    if (sl.write_seq >= tomb_seq) {
                        ++i;
                        continue;
                    }
                    if (l1_epoch_bumper_ && !bumped) {
                        l1_epoch_bumper_->bump_epoch(pk.hash);
                        bumped = true;
                    }
                    any_mutated = true;
                    const int64_t soft_t =
                        sl.is_soft_purged ? std::min(sl.soft_purged_at_wall_s, now_s) : now_s;
                    sl.soft_purged_at_wall_s = soft_t;
                    sl.is_soft_purged = true;
                    sl.expires_at_wall_s =
                        std::min(sl.expires_at_wall_s, saturating_add_i64(soft_t, -1));
                    const int64_t new_stale_until =
                        (sl.stale_window_s > 0) ? saturating_add_i64(soft_t, sl.stale_window_s)
                                                : saturating_add_i64(soft_t, -1);
                    sl.stale_until_wall_s = std::min(sl.stale_until_wall_s, new_stale_until);
                    if (sl.stale_until_wall_s <= now_s) {
                        unlink_slot_tags(shard, pk.hash, sl.vary_sig_hash);
                        bucket.erase_at(i);
                        ++removed;
                    } else {
                        ++i;
                    }
                }
                if (removed > 0) {
                    total_index_entries_.fetch_sub(removed, std::memory_order_relaxed);
                }
                if (bucket.count == 0) {
                    shard.map.erase(mit);
                }
                if (any_mutated) {
                    shard_keys.push_back(std::move(pk));
                }
            }
        }
        for (auto& pk : shard_keys) {
            record_affected(std::move(pk));
        }
    }

    // Step 3: write durable soft tombstones stamped with reserved tomb_seq (deduped against L1).
    for (const auto& k : affected) {
        if (skip_set.contains(PrehashedKeyView{k.raw, k.hash})) {
            continue;
        }
        (void)enqueue_soft_tombstone(k, now_s, tomb_seq);
    }

    return affected;
}

size_t L2DiskCache::invalidate_prefix(std::string_view scheme,
                                      std::string_view host,
                                      std::string_view uri_prefix,
                                      bool soft,
                                      int64_t now_s,
                                      std::vector<PrimaryKey>* affected_keys_out,
                                      bool persist_prefix_tombstone) {
    if (!opened_.load(std::memory_order_acquire) || scheme.empty() || host.empty() ||
        uri_prefix.empty()) {
        return 0;
    }

    const std::string norm_scheme = ascii_to_lower(scheme);
    const std::string norm_host = normalize_host_for_l2_prefix(host, norm_scheme);
    PrimaryKey encoded_prefix;
    encoded_prefix.raw = encode_prefix_tombstone_key(norm_scheme, norm_host, uri_prefix);
    encoded_prefix.hash = hash64(encoded_prefix.raw);

    std::unordered_set<PrehashedKey, PrehashedKeyHash, PrehashedKeyEqual> seen_queued;
    size_t queued_affected = 0;
    bool matched_queued = false;
    bool matched_active_batch = false;
    bool queue_became_empty = false;
    bool notify = false;
    bool dropped = false;
    size_t dropped_qsz = 0;
    uint64_t tomb_seq = UINT64_MAX;
    const size_t est = encoded_prefix.raw.size() + sizeof(RecordHeader);
    const bool oversized = (est + kDataStartOffset > cfg_.segment_size);

    // Step 1 (atomic under write_mu_): inspect/cancel queued writes AND enqueue durable
    // prefix tombstone with monotonic write_seq so later writes are never clobbered.
    {
        std::scoped_lock lk(write_mu_);
        if (write_stopping_) return 0;

        const bool was_empty = tombstone_queue_.empty() && write_queue_.empty();
        bool erased_any = false;
        for (auto it = write_queue_.begin(); it != write_queue_.end();) {
            if (!it->is_tombstone &&
                primary_key_matches_prefix(it->key.raw, norm_scheme, norm_host, uri_prefix)) {
                matched_queued = true;
                if (seen_queued.emplace(PrehashedKey{.raw = it->key.raw, .hash = it->key.hash}).second) {
                    ++queued_affected;
                    if (affected_keys_out) {
                        affected_keys_out->push_back(it->key);
                    }
                }
                if (!soft) {
                    if (it->counted_in_pending_bytes) {
                        pending_write_bytes_ -= it->est_bytes;
                    }
                    pending_or_inflight_writes_.fetch_sub(1, std::memory_order_relaxed);
                    it = write_queue_.erase(it);
                    erased_any = true;
                    continue;
                }
                // Soft prefix purge: drop non-SWR/SIE writes immediately; hoist SWR/SIE writes
                // into tombstone_queue_ before the prefix tombstone to preserve disk order.
                const bool has_stale =
                    it->resp && compute_stale_window_s(it->resp->forbid_stale,
                                                       it->resp->requires_revalidation,
                                                       it->resp->stale_while_revalidate_s,
                                                       it->resp->stale_if_error_s) > 0;
                if (it->counted_in_pending_bytes) {
                    pending_write_bytes_ -= it->est_bytes;
                }
                // Reserve capacity for the trailing prefix soft tombstone FIRST so hoisting
                // SWR/SIE writes can never overflow kMaxTombstoneJobs and drop the tombstone.
                const bool can_hoist =
                    has_stale && persist_prefix_tombstone && !oversized &&
                    (tombstone_queue_.size() + 2 <= kMaxTombstoneJobs);
                if (can_hoist) {
                    WriteJob hoisted = std::move(*it);
                    hoisted.counted_in_pending_bytes = false;
                    it = write_queue_.erase(it);
                    tombstone_queue_.push_back(std::move(hoisted));
                } else {
                    pending_or_inflight_writes_.fetch_sub(1, std::memory_order_relaxed);
                    it = write_queue_.erase(it);
                    erased_any = true;
                }
                continue;
            }
            ++it;
        }
        for (auto it = tombstone_queue_.begin(); it != tombstone_queue_.end();) {
            if (!it->is_tombstone &&
                primary_key_matches_prefix(it->key.raw, norm_scheme, norm_host, uri_prefix)) {
                matched_queued = true;
                if (seen_queued.emplace(PrehashedKey{.raw = it->key.raw, .hash = it->key.hash}).second) {
                    ++queued_affected;
                    if (affected_keys_out) {
                        affected_keys_out->push_back(it->key);
                    }
                }
                if (!soft) {
                    pending_or_inflight_writes_.fetch_sub(1, std::memory_order_relaxed);
                    it = tombstone_queue_.erase(it);
                    erased_any = true;
                    continue;
                }
            }
            ++it;
        }
        if (erased_any && tombstone_queue_.empty() && write_queue_.empty() && !writer_in_batch_) {
            queue_became_empty = true;
        }
        for (size_t i = 0; i < active_batch_write_count_; ++i) {
            const WriteJob* ab = active_batch_writes_[i];
            if (ab && primary_key_matches_prefix(ab->key.raw, norm_scheme, norm_host, uri_prefix)) {
                matched_active_batch = true;
                if (seen_queued.emplace(PrehashedKey{.raw = ab->key.raw, .hash = ab->key.hash}).second) {
                    ++queued_affected;
                    if (affected_keys_out) {
                        affected_keys_out->push_back(ab->key);
                    }
                }
            }
        }

        tomb_seq = next_write_seq_++;
        const bool needs_rescan = matched_active_batch || (soft && matched_queued);
        if (persist_prefix_tombstone && !oversized) {
            if (tombstone_queue_.size() < kMaxTombstoneJobs) {
                notify = was_empty;
                tombstone_queue_.push_back(WriteJob{
                    .is_tombstone = true,
                    .is_variant_tombstone = false,
                    .is_soft_tombstone = soft,
                    .is_prefix_tombstone = true,
                    .prefix_needs_index_rescan = needs_rescan,
                    .counted_in_pending_bytes = false,
                    .soft_purge_wall_s = soft ? now_s : 0,
                    .key = encoded_prefix,
                    .resp = nullptr,
                    .tombstone_vary = {},
                    .est_bytes = est,
                    .expected_epoch = std::nullopt,
                    .put_seq = 0,
                    .write_seq = tomb_seq,
                });
                queue_became_empty = false;
            } else {
                dropped = true;
                dropped_qsz = tombstone_queue_.size();
            }
        }
    }

    if (persist_prefix_tombstone && oversized) {
        record_tombstone_drop("prefix_oversized", 0);
    } else if (dropped) {
        record_tombstone_drop("prefix_queue_full", dropped_qsz);
    }
    if (queue_became_empty) {
        write_empty_cv_.notify_all();
    }
    if (notify) {
        write_cv_.notify_one();
    }

    // Step 2: synchronously apply prefix purge to all L2Index shards (strictly write_seq < tomb_seq),
    // bumping L1 invalidation epoch inside each shard lock before mutating slots.
    std::vector<PrimaryKey> idx_keys;
    const size_t idx_affected =
        apply_prefix_to_index(norm_scheme, norm_host, uri_prefix, soft, now_s, now_s, std::nullopt,
                              tomb_seq, &idx_keys, /*bump_l1_epoch=*/true);

    size_t extra_queued = 0;
    if (affected_keys_out) {
        for (auto& k : idx_keys) {
            if (seen_queued.emplace(PrehashedKey{.raw = k.raw, .hash = k.hash}).second) {
                affected_keys_out->push_back(std::move(k));
            }
        }
    }
    if (idx_affected == 0) {
        extra_queued = queued_affected;
    }
    return idx_affected + extra_queued;
}

bool L2DiskCache::is_safely_resident_in_index(uint64_t primary_hash,
                                              uint64_t vary_sig_hash,
                                              uint32_t seg_id,
                                              uint64_t gen,
                                              int64_t now_wall_s) const noexcept {
    if (gen == 0 || seg_id >= segments_.size()) return false;
    // PERF4-H1: Only skip re-writing when the exact on-disk (seg_id, gen) slot is still live
    // AND safely ahead of the next ring-wrap boundary (hot entries near wrap get rescued!).
    const uint64_t cur_gen = published_active_gen_.load(std::memory_order_acquire);
    const uint64_t max_safe_age = (num_segments_ <= 2u) ? 0u : static_cast<uint64_t>(num_segments_ - 2u);
    if (cur_gen < gen || (cur_gen - gen) > max_safe_age) {
        return false;
    }
    const auto& shard = index_shards_[primary_hash & (kNumIndexShards - 1)];
    std::shared_lock lk(shard.mu);
    const auto it = shard.map.find(primary_hash);
    if (it == shard.map.end()) return false;
    for (uint8_t i = 0; i < it->second.count; ++i) {
        const auto& sl = it->second.at(i);
        if (sl.vary_sig_hash == vary_sig_hash && sl.seg_id == seg_id && sl.generation == gen &&
            sl.expires_at_wall_s > now_wall_s) {
            return true;
        }
    }
    return false;
}

L2DiskCache::WriteStatus L2DiskCache::try_enqueue_write_status(
    PrimaryKey key,
    std::shared_ptr<const StoredResponse> resp,
    std::optional<uint64_t> expected_epoch,
    int64_t now_wall_s,
    uint64_t put_seq,
    uint64_t demote_bulk_gen) {
    if (!opened_.load(std::memory_order_acquire) || !resp) return WriteStatus::Dropped;
    // PERF4-H1: Skip redundant re-write of an L2-promoted entry whose exact on-disk record is
    // still live and safely away from segment wrap (eliminates ~215x L1<->L2 write amplification).
    if (resp->l2_generation != 0) {
        const int64_t wall = now_wall_s > 0 ? now_wall_s : clock_.now_wall_epoch_s();
        if (is_safely_resident_in_index(key.hash, resp->vary.vary_sig_hash, resp->l2_seg_id,
                                        resp->l2_generation, wall)) {
            writes_deduped_.fetch_add(1, std::memory_order_relaxed);
            return WriteStatus::SkippedResident;
        }
    }

    size_t extra_meta = resp->cdn_cache_control.size() + resp->surrogate_control.size();
    for (const auto& t : resp->surrogate_keys) {
        extra_meta += t.size() + sizeof(uint32_t);
    }
    const size_t est = key.raw.size() + resp->static_hdr_len + resp->body_len + extra_meta + 512;
    if (est + sizeof(RecordHeader) + kDataStartOffset > cfg_.segment_size) {
        return WriteStatus::Dropped;
    }

    bool notify = false;
    {
        std::scoped_lock lk(write_mu_);
        if (write_stopping_) {
            write_drops_.fetch_add(1, std::memory_order_relaxed);
            return WriteStatus::Dropped;
        }
        // Reject stack-local L1->L2 demotes whose L1 entry predates a matching bulk tag/prefix
        // purge fence so purged entries can never be resurrected into L2 or across restarts.
        if (demote_bulk_gen != UINT64_MAX &&
            has_bulk_purge_fences_.load(std::memory_order_acquire) &&
            is_blocked_by_bulk_fence_locked(key, *resp, demote_bulk_gen)) {
            return WriteStatus::SkippedResident;
        }
        if (write_queue_.size() >= kMaxWriteJobs ||
            pending_write_bytes_ + est > cfg_.max_pending_write_bytes) {
            write_drops_.fetch_add(1, std::memory_order_relaxed);
            return WriteStatus::Dropped;
        }
        notify = tombstone_queue_.empty() && write_queue_.empty();
        // V164-LOW-02: Enqueue before bumping counters so OOM cannot leak pending budget/count.
        write_queue_.push_back(WriteJob{
            .is_tombstone = false,
            .is_variant_tombstone = false,
            .is_soft_tombstone = false,
            .is_prefix_tombstone = false,
            .prefix_needs_index_rescan = false,
            .counted_in_pending_bytes = true,
            .soft_purge_wall_s = 0,
            .key = std::move(key),
            .resp = std::move(resp),
            .tombstone_vary = {},
            .est_bytes = est,
            .expected_epoch = expected_epoch,
            .put_seq = put_seq,
            .write_seq = next_write_seq_++,
        });
        pending_write_bytes_ += est;
        pending_or_inflight_writes_.fetch_add(1, std::memory_order_release);
    }
    if (notify) {
        write_cv_.notify_one();
    }
    return WriteStatus::Enqueued;
}

bool L2DiskCache::try_enqueue_write(PrimaryKey key,
                                    std::shared_ptr<const StoredResponse> resp,
                                    std::optional<uint64_t> expected_epoch) {
    return try_enqueue_write_status(std::move(key), std::move(resp), expected_epoch) !=
           WriteStatus::Dropped;
}

bool L2DiskCache::enqueue_read_job(ReadJob job) {
    if (reader_queues_.empty()) return false;
    // PERF3-H6: Hash-partitioned reader queue (zero global read_rr_ atomic bouncing + key locality).
    const size_t q_idx = static_cast<size_t>(job.key_hash % reader_queues_.size());
    auto& rq = *reader_queues_[q_idx];
    const size_t per_q_cap =
        std::max<size_t>(64, (kMaxReadJobsTotal + reader_queues_.size() - 1) / reader_queues_.size());
    bool should_notify = false;
    {
        std::scoped_lock lk(rq.mu);
        if (rq.stopping || rq.queue.size() >= per_q_cap) {
            read_sheds_.fetch_add(1, std::memory_order_relaxed);
            return false;
        }
        should_notify = rq.sleeping;
        rq.queue.push_back(std::move(job));
    }
    if (should_notify) {
        rq.cv.notify_one();
    }
    return true;
}

bool L2DiskCache::try_enqueue_read(PrimaryKey key,
                                   std::vector<http::OwnedHeader> req_headers_for_vary,
                                   L2ReadCallback cb) {
    if (!opened_.load(std::memory_order_acquire) || !cb) return false;

    const int64_t now_wall_s = clock_.now_wall_epoch_s();
    ReadJob job;
    {
        const auto& shard = index_shards_[key.hash & (kNumIndexShards - 1)];
        std::shared_lock lk(shard.mu);
        const auto it = shard.map.find(key.hash);
        if (it == shard.map.end()) {
            return false;
        }
        for (uint8_t i = 0; i < it->second.count; ++i) {
            const auto& sl = it->second.at(i);
            if (sl.stale_until_wall_s > now_wall_s && job.candidate_count < kMaxSlotsPerKey) {
                job.candidates[job.candidate_count++] = sl;
            }
        }
    }
    if (job.candidate_count == 0) {
        return false;
    }

    if (job.candidate_count > 1) {
        for (uint8_t i = 1; i < job.candidate_count; ++i) {
            L2Slot cur = job.candidates[i];
            uint8_t j = i;
            while (j > 0 && (cur.generation > job.candidates[j - 1].generation ||
                             (cur.generation == job.candidates[j - 1].generation &&
                              cur.offset > job.candidates[j - 1].offset))) {
                job.candidates[j] = job.candidates[j - 1];
                --j;
            }
            job.candidates[j] = cur;
        }
        const uint64_t active_schema = job.candidates[0].vary_names_hash;
        uint8_t kept = 1;
        for (uint8_t i = 1; i < job.candidate_count; ++i) {
            if (job.candidates[i].vary_names_hash == active_schema) {
                job.candidates[kept++] = job.candidates[i];
            }
        }
        job.candidate_count = kept;
    }
    job.set_key(key);
    job.req_headers = std::move(req_headers_for_vary);
    job.cb = std::move(cb);
    return enqueue_read_job(std::move(job));
}

bool L2DiskCache::try_enqueue_read_fused(const PrimaryKey& key,
                                         const http::ParsedHead& req,
                                         std::string_view req_base,
                                         int64_t now_wall_s,
                                         L2ReadTarget target) {
    if (!opened_.load(std::memory_order_acquire) || (!target.fn && !target.batch_fn)) return false;

    ReadJob job;
    {
        const auto& shard = index_shards_[key.hash & (kNumIndexShards - 1)];
        std::shared_lock lk(shard.mu);
        const auto it = shard.map.find(key.hash);
        if (it == shard.map.end()) {
            return false;
        }
        for (uint8_t i = 0; i < it->second.count; ++i) {
            const auto& sl = it->second.at(i);
            if (sl.stale_until_wall_s > now_wall_s && job.candidate_count < kMaxSlotsPerKey) {
                job.candidates[job.candidate_count++] = sl;
            }
        }
    }
    if (job.candidate_count == 0) {
        return false;
    }

    if (job.candidate_count > 1) {
        for (uint8_t i = 1; i < job.candidate_count; ++i) {
            L2Slot cur = job.candidates[i];
            uint8_t j = i;
            while (j > 0 && (cur.generation > job.candidates[j - 1].generation ||
                             (cur.generation == job.candidates[j - 1].generation &&
                              cur.offset > job.candidates[j - 1].offset))) {
                job.candidates[j] = job.candidates[j - 1];
                --j;
            }
            job.candidates[j] = cur;
        }
        const uint64_t active_schema = job.candidates[0].vary_names_hash;
        uint8_t kept = 1;
        for (uint8_t i = 1; i < job.candidate_count; ++i) {
            if (job.candidates[i].vary_names_hash == active_schema) {
                job.candidates[kept++] = job.candidates[i];
            }
        }
        job.candidate_count = kept;
    }

    bool needs_vary_headers = false;
    for (uint8_t i = 0; i < job.candidate_count; ++i) {
        if (job.candidates[i].vary_sig_hash != 0) {
            needs_vary_headers = true;
            break;
        }
    }

    // PERF2-05: Only copy request headers when at least one active L2 candidate has Vary!
    if (needs_vary_headers) {
        job.req_headers.reserve(req.headers.size());
        for (const auto& h : req.headers) {
            job.req_headers.push_back(http::OwnedHeader{
                .name = std::string(h.name.view(req_base)),
                .value = std::string(h.value.view(req_base)),
            });
        }
    }
    job.set_key(key);
    job.target = target;
    return enqueue_read_job(std::move(job));
}

void L2DiskCache::flush_writes_for_test() {
    std::unique_lock lk(write_mu_);
    write_empty_cv_.wait(lk, [&]() {
        return tombstone_queue_.empty() && write_queue_.empty() && !writer_in_batch_;
    });
}

size_t L2DiskCache::indexed_entries() const noexcept {
    return static_cast<size_t>(total_index_entries_.load(std::memory_order_relaxed));
}

void L2DiskCache::prune_index_on_wrap(uint32_t wrapped_seg_id,
                                      uint64_t new_gen,
                                      int64_t now_wall_s) {
    if (wrapped_seg_id >= seg_keys_.size()) {
        return;
    }
    auto& keys = seg_keys_[wrapped_seg_id];
    if (keys.empty()) {
        return;
    }

    // O(wrapped_seg) pruning: group & deduplicate primary_hashes by shard so we acquire locks
    // ONLY for shards that actually held keys in wrapped_seg_id (zero full-index scan).
    std::sort(keys.begin(), keys.end(), [](uint64_t a, uint64_t b) noexcept {
        const uint64_t sa = a & (kNumIndexShards - 1);
        const uint64_t sb = b & (kNumIndexShards - 1);
        if (sa != sb) return sa < sb;
        return a < b;
    });
    keys.erase(std::unique(keys.begin(), keys.end()), keys.end());

    size_t pos = 0;
    while (pos < keys.size()) {
        const size_t shard_idx = static_cast<size_t>(keys[pos] & (kNumIndexShards - 1));
        size_t end = pos + 1;
        while (end < keys.size() &&
               static_cast<size_t>(keys[end] & (kNumIndexShards - 1)) == shard_idx) {
            ++end;
        }
        auto& shard = index_shards_[shard_idx];
        std::unique_lock lk(shard.mu);
        for (size_t k = pos; k < end; ++k) {
            const uint64_t primary_hash = keys[k];
            const auto it = shard.map.find(primary_hash);
            if (it == shard.map.end()) {
                continue;
            }
            auto& bucket = it->second;
            uint8_t removed = 0;
            for (uint8_t i = 0; i < bucket.count;) {
                const auto& sl = bucket.at(i);
                if ((sl.seg_id == wrapped_seg_id && sl.generation < new_gen) ||
                    sl.stale_until_wall_s <= now_wall_s) {
                    unlink_slot_tags(shard, primary_hash, sl.vary_sig_hash);
                    bucket.erase_at(i);
                    ++removed;
                } else {
                    ++i;
                }
            }
            if (removed > 0) {
                total_index_entries_.fetch_sub(removed, std::memory_order_relaxed);
            }
            if (bucket.count == 0) {
                shard.map.erase(it);
            }
        }
        pos = end;
    }

    if (keys.capacity() > 65536u) {
        std::vector<uint64_t>().swap(keys);
    } else {
        keys.clear();
    }
}

bool L2DiskCache::advance_writer_segment() {
    auto& prev_seg = *segments_[active_seg_idx_];
    if (cfg_.sync_mode != config::L2SyncMode::None) {
        (void)sync_segment_fd(prev_seg.fd.get(), active_seg_idx_, "fdatasync_seal_segment");
    }
    // Advise kernel not to keep sealed segment in page cache (avoids double-caching L1/L2).
    (void)::posix_fadvise(prev_seg.fd.get(), 0, 0, POSIX_FADV_DONTNEED);

    const uint32_t next_seg_idx = (active_seg_idx_ + 1u) % num_segments_;
    const uint64_t next_gen = active_generation_ + 1u;
    auto& seg = *segments_[next_seg_idx];

    // SEC-10 + PERF3-H6: Publish new generation & wait on per-reader private slots before wrap.
    const uint64_t prev_gen = seg.generation.load(std::memory_order_relaxed);
    seg.generation.store(next_gen, std::memory_order_seq_cst);
    seg.writer_waiting.store(true, std::memory_order_seq_cst);
    for (auto& rs : reader_active_slots_) {
        while (rs->active_seg.load(std::memory_order_seq_cst) == next_seg_idx) {
            rs->active_seg.wait(next_seg_idx, std::memory_order_seq_cst);
        }
    }
    seg.writer_waiting.store(false, std::memory_order_release);

    // SEC2-MED-09: Write new SegmentHeader AND zero first RecordHeader BEFORE committing
    // active_seg_idx_ / pruning index, so ENOSPC cannot cause cascading wipes of live segments.
    SegmentHeader hdr{};
    hdr.segment_id = next_seg_idx;
    hdr.generation = next_gen;
    hdr.segment_bytes = cfg_.segment_size;
    hdr.header_crc32c =
        crc32c(std::span<const std::byte>{reinterpret_cast<const std::byte*>(&hdr), 32});
    RecordHeader zero_rec{};
    zero_rec.magic = 0;
    if (!pwrite_all(seg.fd.get(), &hdr, sizeof(hdr), 0) ||
        !pwrite_all(seg.fd.get(), &zero_rec, sizeof(zero_rec),
                    static_cast<off_t>(kDataStartOffset))) {
        const int saved_errno = errno;
        seg.generation.store(prev_gen, std::memory_order_seq_cst);
        record_io_error("advance_segment", next_seg_idx, 0, sizeof(hdr), saved_errno);
        return false;
    }
    if (cfg_.sync_mode != config::L2SyncMode::None) {
        (void)sync_segment_fd(seg.fd.get(), next_seg_idx, "fdatasync_new_segment");
    }

    active_seg_idx_ = next_seg_idx;
    active_generation_ = next_gen;
    published_active_gen_.store(active_generation_, std::memory_order_release);
    write_offset_ = kDataStartOffset;
    prune_index_on_wrap(active_seg_idx_, active_generation_, clock_.now_wall_epoch_s());
    return true;
}

void L2DiskCache::process_write_batch(std::span<const WriteJob> batch) {
    struct PendingIndexEntry {
        uint64_t primary_hash{0};
        L2Slot slot{};
        std::optional<uint64_t> expected_epoch;
        const WriteJob* src_job{nullptr};
    };
    std::vector<PendingIndexEntry> pending_idx;
    pending_idx.reserve(batch.size());

    writer_scratch_.clear();
    uint32_t batch_start_off = write_offset_;
    bool staged_has_tombstone = false;

    auto flush_staged = [&]() -> bool {
        if (writer_scratch_.empty()) {
            staged_has_tombstone = false;
            return true;
        }
        const bool had_tombstone = staged_has_tombstone;
        staged_has_tombstone = false;
        auto& seg = *segments_[active_seg_idx_];
        const uint32_t written = static_cast<uint32_t>(writer_scratch_.size());
        const bool ok =
            pwrite_all(seg.fd.get(), writer_scratch_.data(), written,
                       static_cast<off_t>(batch_start_off));
        const int saved_errno = ok ? 0 : errno;
        writer_scratch_.clear();
        if (!ok) {
            record_io_error("write_batch", active_seg_idx_, batch_start_off, written, saved_errno);
            pending_idx.clear();
            return false;
        }
        if (cfg_.sync_mode == config::L2SyncMode::Batch ||
            (cfg_.sync_mode == config::L2SyncMode::Tombstones && had_tombstone)) {
            (void)sync_segment_fd(seg.fd.get(), active_seg_idx_,
                                  had_tombstone ? "fdatasync_tombstone_batch"
                                                : "fdatasync_write_batch");
        }
        // V167-HIGH-07: Advance write_offset_ IMMEDIATELY after pwrite_all() succeeds (before
        // upsert_index()) so an OOM mid-index-loop can NEVER cause the next batch to overwrite
        // already-indexed live records in-place on the same (seg_id, generation).
        write_offset_ = batch_start_off + written;
        batch_start_off = write_offset_;
        uint64_t completed = 0;
        std::array<const WriteJob*, kWriteBatchCap> rejected_unindexed{};
        size_t rejected_cnt = 0;
        for (const auto& pe : pending_idx) {
            try {
                const std::string_view key_sv =
                    pe.src_job ? std::string_view(pe.src_job->key.raw) : std::string_view{};
                const std::span<const std::string> tags_sp =
                    (pe.src_job && pe.src_job->resp)
                        ? std::span<const std::string>{pe.src_job->resp->surrogate_keys}
                        : std::span<const std::string>{};
                if (upsert_index(pe.primary_hash, pe.slot, pe.expected_epoch, key_sv, tags_sp)) {
                    ++completed;
                } else if (pe.src_job && pe.src_job->resp &&
                           rejected_cnt < rejected_unindexed.size() &&
                           !has_newer_variant_in_index(pe.primary_hash, pe.slot.vary_sig_hash,
                                                       pe.slot.vary_names_hash, pe.slot.put_seq)) {
                    // V201-FIX: Record was already persisted by pwrite_all() above, but rejected
                    // from L2Index (e.g. concurrent epoch bump on sibling variant / hash slot or
                    // overwrite fence). Emit a trailing VariantTombstone so restart scan_segment()
                    // can never resurrect this unindexed zombie record after a later overwrite!
                    rejected_unindexed[rejected_cnt++] = pe.src_job;
                }
            } catch (...) {
                // Disk offset already advanced; skip indexing this entry under OOM without
                // corrupting earlier indexed slots or losing completed counts.
            }
        }
        if (completed > 0) {
            writes_completed_.fetch_add(completed, std::memory_order_relaxed);
        }
        pending_idx.clear();

        if (rejected_cnt > 0) {
            try {
                uint32_t tomb_staged = 0;
                auto flush_tombs = [&]() -> bool {
                    if (writer_scratch_.empty()) return true;
                    auto& tseg = *segments_[active_seg_idx_];
                    const uint32_t tw = static_cast<uint32_t>(writer_scratch_.size());
                    const bool tok = pwrite_all(tseg.fd.get(), writer_scratch_.data(), tw,
                                                static_cast<off_t>(batch_start_off));
                    const int tomb_errno = tok ? 0 : errno;
                    writer_scratch_.clear();
                    tomb_staged = 0;
                    if (!tok) {
                        record_io_error("write_tombstone", active_seg_idx_, batch_start_off, tw,
                                        tomb_errno);
                        return false;
                    }
                    if (cfg_.sync_mode != config::L2SyncMode::None) {
                        (void)sync_segment_fd(tseg.fd.get(), active_seg_idx_,
                                              "fdatasync_rejected_tombstone");
                    }
                    write_offset_ = batch_start_off + tw;
                    batch_start_off = write_offset_;
                    return true;
                };
                for (size_t ri = 0; ri < rejected_cnt; ++ri) {
                    const WriteJob& rj = *rejected_unindexed[ri];
                    std::vector<std::byte> vary_bytes;
                    serialize_vary_into(vary_bytes, rj.resp->vary);
                    const uint64_t kl64 = rj.key.raw.size();
                    const uint64_t ml64 = vary_bytes.size();
                    const uint64_t pl64 = kl64 + ml64;
                    const uint64_t tl64 = align8_u64(sizeof(RecordHeader) + pl64);
                    if (kl64 > UINT32_MAX || ml64 > UINT32_MAX || pl64 > UINT32_MAX ||
                        tl64 > UINT32_MAX ||
                        static_cast<uint64_t>(kDataStartOffset) + tl64 > cfg_.segment_size) {
                        continue;
                    }
                    const uint32_t kl = static_cast<uint32_t>(kl64);
                    const uint32_t ml = static_cast<uint32_t>(ml64);
                    const uint32_t pl = static_cast<uint32_t>(pl64);
                    const uint32_t tl = static_cast<uint32_t>(tl64);
                    if (static_cast<uint64_t>(batch_start_off) + tomb_staged + tl64 >
                        cfg_.segment_size) {
                        if (!flush_tombs() || !advance_writer_segment()) {
                            return false;
                        }
                        batch_start_off = write_offset_;
                    }
                    const size_t rb = writer_scratch_.size();
                    writer_scratch_.resize(rb + tl);
                    std::memcpy(writer_scratch_.data() + rb + sizeof(RecordHeader),
                                rj.key.raw.data(), kl);
                    if (ml > 0) {
                        std::memcpy(writer_scratch_.data() + rb + sizeof(RecordHeader) + kl,
                                    vary_bytes.data(), ml);
                    }
                    const size_t pad_off = sizeof(RecordHeader) + pl;
                    if (pad_off < tl) {
                        std::memset(writer_scratch_.data() + rb + pad_off, 0, tl - pad_off);
                    }
                    RecordHeader rec{};
                    rec.magic = kTombstoneMagic;
                    rec.flags = kTombstoneVariantFlag;
                    rec.generation = active_generation_;
                    rec.key_len = kl;
                    rec.meta_len = ml;
                    rec.payload_crc32c = crc32c(std::span<const std::byte>{
                        writer_scratch_.data() + rb + sizeof(RecordHeader), pl});
                    rec.header_crc32c = crc32c(std::span<const std::byte>{
                        reinterpret_cast<const std::byte*>(&rec),
                        sizeof(RecordHeader) - sizeof(uint32_t)});
                    std::memcpy(writer_scratch_.data() + rb, &rec, sizeof(RecordHeader));
                    tomb_staged += tl;
                }
                if (!flush_tombs()) {
                    return false;
                }
            } catch (...) {
                writer_scratch_.clear();
            }
        }
        return true;
    };

    uint32_t staged_bytes = 0;
    auto commit_flush = [&]() -> bool {
        staged_bytes = 0;
        return flush_staged();
    };

    for (const auto& job : batch) {
        if (job.is_tombstone) {
            if (job.is_variant_tombstone) {
                const uint64_t vsig = job.tombstone_vary.vary_sig_hash;
                const uint64_t vnames = job.tombstone_vary.vary_names_hash;
                bool has_newer_staged = false;
                for (const auto& pe : pending_idx) {
                    if (pe.primary_hash == job.key.hash && pe.slot.put_seq >= job.put_seq &&
                        (pe.slot.vary_sig_hash == vsig || pe.slot.vary_names_hash != vnames)) {
                        has_newer_staged = true;
                        break;
                    }
                }
                std::erase_if(pending_idx, [&](const PendingIndexEntry& pe) {
                    return pe.primary_hash == job.key.hash && pe.slot.put_seq < job.put_seq &&
                           (pe.slot.vary_sig_hash == vsig || pe.slot.vary_names_hash != vnames);
                });
                (void)erase_variant_from_index(job.key.hash, vsig, vnames, std::nullopt,
                                               job.put_seq);
                // CONF-MED-06 Trigger B: If a newer slot (put_seq >= job.put_seq) is already on
                // disk or staged, do NOT write an older variant tombstone after it!
                if (has_newer_staged ||
                    has_newer_variant_in_index(job.key.hash, vsig, vnames, job.put_seq)) {
                    continue;
                }

                std::vector<std::byte> vary_bytes;
                serialize_vary_into(vary_bytes, job.tombstone_vary);
                const uint64_t key_len_u64 = job.key.raw.size();
                const uint64_t meta_len_u64 = vary_bytes.size();
                const uint64_t payload_len_u64 = key_len_u64 + meta_len_u64;
                const uint64_t total_len_u64 = align8_u64(sizeof(RecordHeader) + payload_len_u64);
                if (key_len_u64 > UINT32_MAX || meta_len_u64 > UINT32_MAX ||
                    payload_len_u64 > UINT32_MAX || total_len_u64 > UINT32_MAX ||
                    static_cast<uint64_t>(kDataStartOffset) + total_len_u64 > cfg_.segment_size) {
                    continue;
                }
                const uint32_t key_len = static_cast<uint32_t>(key_len_u64);
                const uint32_t meta_len = static_cast<uint32_t>(meta_len_u64);
                const uint32_t payload_len = static_cast<uint32_t>(payload_len_u64);
                const uint32_t total_len = static_cast<uint32_t>(total_len_u64);
                if (static_cast<uint64_t>(batch_start_off) + staged_bytes + total_len_u64 >
                    cfg_.segment_size) {
                    if (!commit_flush() || !advance_writer_segment()) {
                        return;
                    }
                    batch_start_off = write_offset_;
                }

                const size_t rec_base = writer_scratch_.size();
                writer_scratch_.resize(rec_base + total_len);
                std::memcpy(writer_scratch_.data() + rec_base + sizeof(RecordHeader),
                            job.key.raw.data(), key_len);
                if (meta_len > 0) {
                    std::memcpy(writer_scratch_.data() + rec_base + sizeof(RecordHeader) + key_len,
                                vary_bytes.data(), meta_len);
                }
                const size_t pad_off = sizeof(RecordHeader) + payload_len;
                if (pad_off < total_len) {
                    std::memset(writer_scratch_.data() + rec_base + pad_off, 0,
                                total_len - pad_off);
                }

                RecordHeader rec{};
                rec.magic = kTombstoneMagic;
                rec.flags = kTombstoneVariantFlag;
                rec.generation = active_generation_;
                rec.key_len = key_len;
                rec.meta_len = meta_len;
                rec.payload_crc32c = crc32c(std::span<const std::byte>{
                    writer_scratch_.data() + rec_base + sizeof(RecordHeader), payload_len});
                rec.header_crc32c = crc32c(std::span<const std::byte>{
                    reinterpret_cast<const std::byte*>(&rec),
                    sizeof(RecordHeader) - sizeof(uint32_t)});
                std::memcpy(writer_scratch_.data() + rec_base, &rec, sizeof(RecordHeader));
                staged_has_tombstone = true;
                staged_bytes += total_len;
                continue;
            }

            if (job.is_prefix_tombstone) {
                std::string_view sc, h, pref;
                if (decode_prefix_tombstone_key(job.key.raw, sc, h, pref)) {
                    if (!job.is_soft_tombstone) {
                        std::erase_if(pending_idx, [&](const PendingIndexEntry& pe) {
                            return pe.slot.write_seq < job.write_seq && pe.src_job &&
                                   primary_key_matches_prefix(pe.src_job->key.raw, sc, h, pref);
                        });
                    } else {
                        for (auto it = pending_idx.begin(); it != pending_idx.end();) {
                            if (it->slot.write_seq < job.write_seq && it->src_job &&
                                primary_key_matches_prefix(it->src_job->key.raw, sc, h, pref)) {
                                const int64_t soft_t =
                                    it->slot.is_soft_purged
                                        ? std::min(it->slot.soft_purged_at_wall_s,
                                                   job.soft_purge_wall_s)
                                        : job.soft_purge_wall_s;
                                it->slot.soft_purged_at_wall_s = soft_t;
                                it->slot.is_soft_purged = true;
                                it->slot.expires_at_wall_s = std::min(
                                    it->slot.expires_at_wall_s, saturating_add_i64(soft_t, -1));
                                const int64_t new_stale_until =
                                    (it->slot.stale_window_s > 0)
                                        ? saturating_add_i64(soft_t, it->slot.stale_window_s)
                                        : saturating_add_i64(soft_t, -1);
                                it->slot.stale_until_wall_s =
                                    std::min(it->slot.stale_until_wall_s, new_stale_until);
                                if (it->slot.stale_until_wall_s <= job.soft_purge_wall_s) {
                                    it = pending_idx.erase(it);
                                    continue;
                                }
                            }
                            ++it;
                        }
                    }
                    // Skip redundant second 64-shard index scan on writer thread unless in-flight
                    // writes matched this prefix when the tombstone was enqueued.
                    if (job.prefix_needs_index_rescan) {
                        (void)apply_prefix_to_index(sc, h, pref, job.is_soft_tombstone,
                                                    job.soft_purge_wall_s, job.soft_purge_wall_s,
                                                    std::nullopt, job.write_seq, nullptr,
                                                    /*bump_l1_epoch=*/true);
                    }
                }

                const uint64_t key_len_u64 = job.key.raw.size();
                const uint64_t total_len_u64 = align8_u64(sizeof(RecordHeader) + key_len_u64);
                if (key_len_u64 == 0 || key_len_u64 > UINT32_MAX || total_len_u64 > UINT32_MAX ||
                    static_cast<uint64_t>(kDataStartOffset) + total_len_u64 > cfg_.segment_size) {
                    continue;
                }
                const uint32_t key_len = static_cast<uint32_t>(key_len_u64);
                const uint32_t total_len = static_cast<uint32_t>(total_len_u64);
                if (static_cast<uint64_t>(batch_start_off) + staged_bytes + total_len_u64 >
                    cfg_.segment_size) {
                    if (!commit_flush() || !advance_writer_segment()) {
                        return;
                    }
                    batch_start_off = write_offset_;
                }

                const size_t rec_base = writer_scratch_.size();
                writer_scratch_.resize(rec_base + total_len);
                std::memcpy(writer_scratch_.data() + rec_base + sizeof(RecordHeader),
                            job.key.raw.data(), key_len);
                const size_t pad_off = sizeof(RecordHeader) + key_len;
                if (pad_off < total_len) {
                    std::memset(writer_scratch_.data() + rec_base + pad_off, 0,
                                total_len - pad_off);
                }

                RecordHeader rec{};
                rec.magic = kTombstoneMagic;
                rec.flags = static_cast<uint16_t>(
                    kTombstonePrefixFlag | (job.is_soft_tombstone ? kTombstoneSoftFlag : 0u));
                rec.generation = active_generation_;
                rec.stored_at_wall_s = job.is_soft_tombstone ? job.soft_purge_wall_s : 0;
                rec.key_len = key_len;
                rec.payload_crc32c = crc32c(std::span<const std::byte>{
                    writer_scratch_.data() + rec_base + sizeof(RecordHeader), key_len});
                rec.header_crc32c = crc32c(std::span<const std::byte>{
                    reinterpret_cast<const std::byte*>(&rec),
                    sizeof(RecordHeader) - sizeof(uint32_t)});
                std::memcpy(writer_scratch_.data() + rec_base, &rec, sizeof(RecordHeader));
                staged_has_tombstone = true;
                staged_bytes += total_len;
                continue;
            }

            if (job.is_soft_tombstone) {
                bool has_newer_staged = false;
                for (auto it = pending_idx.begin(); it != pending_idx.end();) {
                    if (it->primary_hash == job.key.hash) {
                        if (job.write_seq > 0 && it->slot.write_seq >= job.write_seq) {
                            if (it->slot.vary_names_hash == 0) {
                                has_newer_staged = true;
                            }
                            ++it;
                            continue;
                        }
                        if (it->slot.write_seq < job.write_seq) {
                            const int64_t soft_t =
                                it->slot.is_soft_purged
                                    ? std::min(it->slot.soft_purged_at_wall_s,
                                               job.soft_purge_wall_s)
                                    : job.soft_purge_wall_s;
                            it->slot.soft_purged_at_wall_s = soft_t;
                            it->slot.is_soft_purged = true;
                            it->slot.expires_at_wall_s = std::min(
                                it->slot.expires_at_wall_s, saturating_add_i64(soft_t, -1));
                            const int64_t new_stale_until =
                                (it->slot.stale_window_s > 0)
                                    ? saturating_add_i64(soft_t, it->slot.stale_window_s)
                                    : saturating_add_i64(soft_t, -1);
                            it->slot.stale_until_wall_s =
                                std::min(it->slot.stale_until_wall_s, new_stale_until);
                            if (it->slot.stale_until_wall_s <= job.soft_purge_wall_s) {
                                it = pending_idx.erase(it);
                                continue;
                            }
                        }
                    }
                    ++it;
                }
                (void)soft_invalidate_index(job.key.hash, job.soft_purge_wall_s,
                                            job.soft_purge_wall_s, std::nullopt, job.write_seq);
                // Do not append an older soft tombstone to disk after a fresher post-purge write
                // (write_seq >= job.write_seq), otherwise restart replay would soft-clamp it.
                if (job.write_seq > 0 &&
                    (has_newer_staged || has_newer_key_in_index(job.key.hash, job.write_seq))) {
                    continue;
                }

                const uint64_t key_len_u64 = job.key.raw.size();
                const uint64_t total_len_u64 = align8_u64(sizeof(RecordHeader) + key_len_u64);
                if (key_len_u64 == 0 || key_len_u64 > UINT32_MAX || total_len_u64 > UINT32_MAX ||
                    static_cast<uint64_t>(kDataStartOffset) + total_len_u64 > cfg_.segment_size) {
                    continue;
                }
                const uint32_t key_len = static_cast<uint32_t>(key_len_u64);
                const uint32_t total_len = static_cast<uint32_t>(total_len_u64);
                if (static_cast<uint64_t>(batch_start_off) + staged_bytes + total_len_u64 >
                    cfg_.segment_size) {
                    if (!commit_flush() || !advance_writer_segment()) {
                        return;
                    }
                    batch_start_off = write_offset_;
                }

                const size_t rec_base = writer_scratch_.size();
                writer_scratch_.resize(rec_base + total_len);
                std::memcpy(writer_scratch_.data() + rec_base + sizeof(RecordHeader),
                            job.key.raw.data(), key_len);
                const size_t pad_off = sizeof(RecordHeader) + key_len;
                if (pad_off < total_len) {
                    std::memset(writer_scratch_.data() + rec_base + pad_off, 0,
                                total_len - pad_off);
                }

                RecordHeader rec{};
                rec.magic = kTombstoneMagic;
                rec.flags = kTombstoneSoftFlag;
                rec.generation = active_generation_;
                rec.stored_at_wall_s = job.soft_purge_wall_s;
                rec.key_len = key_len;
                rec.payload_crc32c = crc32c(std::span<const std::byte>{
                    writer_scratch_.data() + rec_base + sizeof(RecordHeader), key_len});
                rec.header_crc32c = crc32c(std::span<const std::byte>{
                    reinterpret_cast<const std::byte*>(&rec),
                    sizeof(RecordHeader) - sizeof(uint32_t)});
                std::memcpy(writer_scratch_.data() + rec_base, &rec, sizeof(RecordHeader));
                staged_has_tombstone = true;
                staged_bytes += total_len;
                continue;
            }

            // SEC3-LOW-04 + SEC4-LOW-03: Cancel any earlier Write staged in this batch AND
            // evict any already-committed index slots for this primary hash.
            bool has_newer_staged = false;
            for (const auto& pe : pending_idx) {
                if (pe.primary_hash == job.key.hash && job.write_seq > 0 &&
                    pe.slot.write_seq >= job.write_seq && pe.slot.vary_names_hash == 0) {
                    has_newer_staged = true;
                    break;
                }
            }
            std::erase_if(pending_idx, [&](const PendingIndexEntry& pe) {
                return pe.primary_hash == job.key.hash && pe.slot.write_seq < job.write_seq;
            });
            erase_from_index(job.key.hash, std::nullopt, job.write_seq);
            // Do not append an older whole-key tombstone to disk after a fresher post-purge write
            // (write_seq >= job.write_seq), otherwise restart replay would permanently wipe it.
            if (job.write_seq > 0 &&
                (has_newer_staged || has_newer_key_in_index(job.key.hash, job.write_seq))) {
                continue;
            }
            const uint64_t key_len_u64 = job.key.raw.size();
            const uint64_t total_len_u64 = align8_u64(sizeof(RecordHeader) + key_len_u64);
            if (key_len_u64 > UINT32_MAX || total_len_u64 > UINT32_MAX ||
                static_cast<uint64_t>(kDataStartOffset) + total_len_u64 > cfg_.segment_size) {
                continue;
            }
            const uint32_t key_len = static_cast<uint32_t>(key_len_u64);
            const uint32_t total_len = static_cast<uint32_t>(total_len_u64);
            if (static_cast<uint64_t>(batch_start_off) + staged_bytes + total_len_u64 >
                cfg_.segment_size) {
                if (!commit_flush() || !advance_writer_segment()) {
                    return;
                }
                batch_start_off = write_offset_;
            }

            const size_t rec_base = writer_scratch_.size();
            writer_scratch_.resize(rec_base + total_len);
            std::memcpy(writer_scratch_.data() + rec_base + sizeof(RecordHeader),
                        job.key.raw.data(), key_len);
            const size_t pad_off = sizeof(RecordHeader) + key_len;
            if (pad_off < total_len) {
                std::memset(writer_scratch_.data() + rec_base + pad_off, 0, total_len - pad_off);
            }

            RecordHeader rec{};
            rec.magic = kTombstoneMagic;
            rec.generation = active_generation_;
            rec.key_len = key_len;
            rec.payload_crc32c = crc32c(std::span<const std::byte>{
                writer_scratch_.data() + rec_base + sizeof(RecordHeader), key_len});
            rec.header_crc32c = crc32c(std::span<const std::byte>{
                reinterpret_cast<const std::byte*>(&rec), sizeof(RecordHeader) - sizeof(uint32_t)});
            std::memcpy(writer_scratch_.data() + rec_base, &rec, sizeof(RecordHeader));
            staged_has_tombstone = true;
            staged_bytes += total_len;
            continue;
        }

        // Pre-check epoch before serializing (still re-checked atomically inside upsert_index!).
        if (inval_epochs_ && job.expected_epoch.has_value()) {
            const uint64_t cur_ep =
                (*inval_epochs_)[job.key.hash & (kNumEpochSlots - 1)].epoch.load(
                    std::memory_order_acquire);
            if (cur_ep != *job.expected_epoch) {
                continue;
            }
        }

        const auto& resp = *job.resp;
        // V161-MED-06: Never append a stale lower-put_seq demotion to disk after a newer variant
        // or fresh overwrite fence (otherwise restart scan_segment() would replay stale V1 last!).
        if (job.put_seq > 0) {
            const uint64_t vsig = resp.vary.vary_sig_hash;
            const uint64_t vnames = resp.vary.vary_names_hash;
            bool superseded = is_superseded_by_overwrite_fence(
                job.key.hash, vsig, vnames, job.put_seq);
            if (!superseded) {
                for (const auto& pe : pending_idx) {
                    if (pe.primary_hash == job.key.hash && pe.slot.put_seq > job.put_seq &&
                        (pe.slot.vary_sig_hash == vsig || pe.slot.vary_names_hash != vnames)) {
                        superseded = true;
                        break;
                    }
                }
            }
            if (superseded ||
                has_newer_variant_in_index(job.key.hash, vsig, vnames, job.put_seq + 1)) {
                continue;
            }
        }
        const uint32_t key_len = static_cast<uint32_t>(job.key.raw.size());
        const uint32_t sh_len = static_cast<uint32_t>(resp.static_hdr_len);
        const uint32_t body_len = static_cast<uint32_t>(resp.body_len);

        // Stage directly into writer_scratch_ (0 temp meta vector!).
        const size_t rec_base = writer_scratch_.size();
        writer_scratch_.resize(rec_base + sizeof(RecordHeader) + key_len);
        std::memcpy(writer_scratch_.data() + rec_base + sizeof(RecordHeader),
                    job.key.raw.data(), key_len);
        const size_t meta_start = writer_scratch_.size();
        serialize_meta_into(writer_scratch_, resp);
        const uint32_t meta_len = static_cast<uint32_t>(writer_scratch_.size() - meta_start);

        const uint64_t payload_len_u64 = static_cast<uint64_t>(key_len) + meta_len + sh_len + body_len;
        const uint64_t total_len_u64 = align8_u64(sizeof(RecordHeader) + payload_len_u64);
        if (payload_len_u64 > UINT32_MAX || total_len_u64 > UINT32_MAX ||
            static_cast<uint64_t>(kDataStartOffset) + total_len_u64 > cfg_.segment_size) {
            writer_scratch_.resize(rec_base);
            continue;
        }
        const uint32_t payload_len = static_cast<uint32_t>(payload_len_u64);
        const uint32_t total_len = static_cast<uint32_t>(total_len_u64);

        if (static_cast<uint64_t>(batch_start_off) + staged_bytes + total_len_u64 >
            cfg_.segment_size) {
            // Copy serialized meta tail aside only across rare segment wrap boundary.
            std::vector<std::byte> saved_meta(
                writer_scratch_.begin() + static_cast<ptrdiff_t>(meta_start),
                writer_scratch_.end());
            writer_scratch_.resize(rec_base);
            if (!commit_flush() || !advance_writer_segment()) {
                return;
            }
            batch_start_off = write_offset_;
            const size_t new_base = writer_scratch_.size();
            writer_scratch_.resize(new_base + total_len);
            size_t pos = new_base + sizeof(RecordHeader);
            std::memcpy(writer_scratch_.data() + pos, job.key.raw.data(), key_len);
            pos += key_len;
            if (!saved_meta.empty()) {
                std::memcpy(writer_scratch_.data() + pos, saved_meta.data(), saved_meta.size());
                pos += saved_meta.size();
            }
            if (sh_len + body_len > 0) {
                std::memcpy(writer_scratch_.data() + pos, resp.storage.get(), sh_len + body_len);
                pos += sh_len + body_len;
            }
            if (pos < new_base + total_len) {
                std::memset(writer_scratch_.data() + pos, 0, new_base + total_len - pos);
            }

            const int64_t stale_win = compute_stale_window_s(
                resp.forbid_stale, resp.requires_revalidation, resp.stale_while_revalidate_s,
                resp.stale_if_error_s);
            const int64_t stale_until =
                (stale_win > 0) ? saturating_add_i64(resp.expires_at_wall_s, stale_win)
                                : resp.expires_at_wall_s;

            RecordHeader rec{};
            rec.status_code = resp.status_code;
            rec.flags = static_cast<uint16_t>((resp.forbid_stale ? kRecordForbidStaleFlag : 0u) |
                                              (resp.requires_revalidation ? kRecordRequiresRevalFlag : 0u) |
                                              (stale_win > 0 ? kRecordHasStaleWindowFlag : 0u));
            rec.generation = active_generation_;
            rec.stored_at_wall_s = resp.stored_at_wall_s;
            rec.expires_at_wall_s = resp.expires_at_wall_s;
            rec.freshness_lifetime_s = resp.freshness_lifetime_s;
            rec.corrected_initial_age_s = resp.corrected_initial_age_s;
            rec.key_len = key_len;
            rec.meta_len = meta_len;
            rec.static_hdr_len = sh_len;
            rec.body_len = body_len;
            rec.payload_crc32c = crc32c(std::span<const std::byte>{
                writer_scratch_.data() + new_base + sizeof(RecordHeader), payload_len});
            rec.header_crc32c = crc32c(std::span<const std::byte>{
                reinterpret_cast<const std::byte*>(&rec), sizeof(RecordHeader) - sizeof(uint32_t)});
            std::memcpy(writer_scratch_.data() + new_base, &rec, sizeof(RecordHeader));

            pending_idx.push_back(PendingIndexEntry{
                .primary_hash = job.key.hash,
                .slot =
                    L2Slot{
                        .vary_sig_hash = resp.vary.vary_sig_hash,
                        .vary_names_hash = resp.vary.vary_names_hash,
                        .generation = active_generation_,
                        .put_seq = job.put_seq,
                        .write_seq = job.write_seq,
                        .seg_id = active_seg_idx_,
                        .offset = batch_start_off + staged_bytes,
                        .total_record_bytes = total_len,
                        .expires_at_wall_s = resp.expires_at_wall_s,
                        .stale_window_s = stale_win,
                        .stale_until_wall_s = stale_until,
                        .soft_purged_at_wall_s = 0,
                        .is_soft_purged = false,
                    },
                .expected_epoch = job.expected_epoch,
                .src_job = &job,
            });
            staged_bytes += total_len;
            continue;
        }

        // Fast path: fits in current segment; append static_hdr+body + padding in-place!
        const size_t data_pos = writer_scratch_.size();
        writer_scratch_.resize(rec_base + total_len);
        if (sh_len + body_len > 0) {
            std::memcpy(writer_scratch_.data() + data_pos, resp.storage.get(), sh_len + body_len);
        }
        const size_t end_pos = data_pos + sh_len + body_len;
        if (end_pos < rec_base + total_len) {
            std::memset(writer_scratch_.data() + end_pos, 0, rec_base + total_len - end_pos);
        }

        const int64_t stale_win = compute_stale_window_s(
            resp.forbid_stale, resp.requires_revalidation, resp.stale_while_revalidate_s,
            resp.stale_if_error_s);
        const int64_t stale_until =
            (stale_win > 0) ? saturating_add_i64(resp.expires_at_wall_s, stale_win)
                            : resp.expires_at_wall_s;

        RecordHeader rec{};
        rec.status_code = resp.status_code;
        rec.flags = static_cast<uint16_t>((resp.forbid_stale ? kRecordForbidStaleFlag : 0u) |
                                          (resp.requires_revalidation ? kRecordRequiresRevalFlag : 0u) |
                                          (stale_win > 0 ? kRecordHasStaleWindowFlag : 0u));
        rec.generation = active_generation_;
        rec.stored_at_wall_s = resp.stored_at_wall_s;
        rec.expires_at_wall_s = resp.expires_at_wall_s;
        rec.freshness_lifetime_s = resp.freshness_lifetime_s;
        rec.corrected_initial_age_s = resp.corrected_initial_age_s;
        rec.key_len = key_len;
        rec.meta_len = meta_len;
        rec.static_hdr_len = sh_len;
        rec.body_len = body_len;
        rec.payload_crc32c = crc32c(std::span<const std::byte>{
            writer_scratch_.data() + rec_base + sizeof(RecordHeader), payload_len});
        rec.header_crc32c = crc32c(std::span<const std::byte>{
            reinterpret_cast<const std::byte*>(&rec), sizeof(RecordHeader) - sizeof(uint32_t)});
        std::memcpy(writer_scratch_.data() + rec_base, &rec, sizeof(RecordHeader));

        pending_idx.push_back(PendingIndexEntry{
            .primary_hash = job.key.hash,
            .slot =
                L2Slot{
                    .vary_sig_hash = resp.vary.vary_sig_hash,
                    .vary_names_hash = resp.vary.vary_names_hash,
                    .generation = active_generation_,
                    .put_seq = job.put_seq,
                    .write_seq = job.write_seq,
                    .seg_id = active_seg_idx_,
                    .offset = batch_start_off + staged_bytes,
                    .total_record_bytes = total_len,
                    .expires_at_wall_s = resp.expires_at_wall_s,
                    .stale_window_s = stale_win,
                    .stale_until_wall_s = stale_until,
                    .soft_purged_at_wall_s = 0,
                    .is_soft_purged = false,
                },
            .expected_epoch = job.expected_epoch,
            .src_job = &job,
        });
        staged_bytes += total_len;
    }

    (void)commit_flush();
}

L2ReadResult L2DiskCache::process_read(const ReadJob& job,
                                       size_t reader_idx,
                                       int64_t now_wall_s,
                                       MonotonicNs now_mono_ns,
                                       std::unique_ptr<std::byte[]>& scratch,
                                       size_t& scratch_cap) {
    auto& my_slot = *reader_active_slots_[reader_idx];

    for (uint8_t ci = 0; ci < job.candidate_count; ++ci) {
        const auto& slot = job.candidates[ci];
        if (slot.seg_id >= segments_.size() || slot.stale_until_wall_s <= now_wall_s) {
            continue;
        }
        auto& seg = *segments_[slot.seg_id];

        // SEC-10 + PERF3-H6: Per-reader Dekker publication on private cache line (0 shared RMW!).
        my_slot.active_seg.store(slot.seg_id, std::memory_order_seq_cst);
        struct ReaderGuard {
            SegmentState& s;
            ReaderActiveSlot& rs;
            ~ReaderGuard() {
                rs.active_seg.store(kNoActiveSeg, std::memory_order_seq_cst);
                if (s.writer_waiting.load(std::memory_order_seq_cst)) [[unlikely]] {
                    rs.active_seg.notify_one();
                }
            }
        } guard{seg, my_slot};

        if (seg.generation.load(std::memory_order_seq_cst) != slot.generation) {
            continue;
        }

        // PERF2-05: Reuse unzeroed per-reader buffer (0 malloc & 0 memset per L2 read!).
        if (slot.total_record_bytes > scratch_cap) {
            const size_t next_cap = std::max<size_t>(slot.total_record_bytes, 64 * 1024);
            scratch = std::make_unique_for_overwrite<std::byte[]>(next_cap);
            scratch_cap = next_cap;
        }
        std::byte* buf = scratch.get();
        if (!pread_all(seg.fd.get(), buf, slot.total_record_bytes, static_cast<off_t>(slot.offset))) {
            record_io_error("read_record", slot.seg_id, slot.offset, slot.total_record_bytes,
                            errno);
            continue;
        }
        if (slot.total_record_bytes < sizeof(RecordHeader)) {
            record_crc_error("read_short_record", slot.seg_id, slot.offset);
            continue;
        }

        RecordHeader rec{};
        std::memcpy(&rec, buf, sizeof(RecordHeader));
        const uint32_t expected_hcrc =
            crc32c(std::span<const std::byte>{reinterpret_cast<const std::byte*>(&rec),
                                              sizeof(RecordHeader) - sizeof(uint32_t)});
        if (rec.magic != kRecordMagic || rec.generation != slot.generation ||
            rec.header_crc32c != expected_hcrc) {
            record_crc_error("read_header_crc", slot.seg_id, slot.offset);
            continue;
        }

        const size_t payload_len = static_cast<size_t>(rec.key_len) + rec.meta_len +
                                   rec.static_hdr_len + rec.body_len;
        if (sizeof(RecordHeader) + payload_len > slot.total_record_bytes) {
            record_crc_error("read_length_corrupt", slot.seg_id, slot.offset);
            continue;
        }

        const uint32_t actual_pcrc =
            crc32c(std::span<const std::byte>{buf + sizeof(RecordHeader), payload_len});
        if (actual_pcrc != rec.payload_crc32c) {
            record_crc_error("read_payload_crc", slot.seg_id, slot.offset);
            continue;
        }

        const std::string_view disk_key(
            reinterpret_cast<const char*>(buf + sizeof(RecordHeader)), rec.key_len);
        if (disk_key != job.key_view()) {
            continue;
        }

        auto resp = std::make_shared<StoredResponse>();
        const size_t meta_off = sizeof(RecordHeader) + rec.key_len;
        if (!deserialize_meta(std::span<const std::byte>{buf + meta_off, rec.meta_len}, *resp)) {
            record_crc_error("read_meta_corrupt", slot.seg_id, slot.offset);
            continue;
        }

        if (!vary_matches_owned(resp->vary, job.req_headers)) {
            continue;
        }

        resp->status_code = rec.status_code;
        resp->forbid_stale = (rec.flags & kRecordForbidStaleFlag) != 0u;
        resp->requires_revalidation = (rec.flags & kRecordRequiresRevalFlag) != 0u;
        // V169-HIGH-01: Advance stored_at_wall_s consistently with elapsed_s so rescuing this
        // promoted entry back to L2 near segment wrap never double-counts (T1 - T0) into Age.
        const int64_t elapsed_s =
            now_wall_s > rec.stored_at_wall_s ? (now_wall_s - rec.stored_at_wall_s) : 0;
        resp->stored_at_wall_s = std::max(rec.stored_at_wall_s, now_wall_s);
        resp->expires_at_wall_s = rec.expires_at_wall_s;
        resp->freshness_lifetime_s = rec.freshness_lifetime_s;
        resp->l2_generation = slot.generation;
        resp->l2_seg_id = slot.seg_id;
        resp->from_l2 = true;
        resp->corrected_initial_age_s = std::clamp<int64_t>(
            rec.corrected_initial_age_s + elapsed_s, 0, http::kMaxDeltaSeconds);
        resp->response_mono_ns = now_mono_ns;

        if (slot.is_soft_purged) {
            // Reconstruct soft-purged staleness while preserving SWR/SIE windows relative
            // to the soft-purge timestamp.
            const int64_t elapsed_to_soft =
                slot.soft_purged_at_wall_s > rec.stored_at_wall_s
                    ? (slot.soft_purged_at_wall_s - rec.stored_at_wall_s)
                    : 0;
            const int64_t age_at_soft = std::clamp<int64_t>(
                rec.corrected_initial_age_s + elapsed_to_soft, 0, http::kMaxDeltaSeconds);
            resp->freshness_lifetime_s = std::min(
                {resp->freshness_lifetime_s, age_at_soft, resp->corrected_initial_age_s});
            resp->expires_at_wall_s = std::min(
                resp->expires_at_wall_s, saturating_add_i64(slot.soft_purged_at_wall_s, -1));
            resp->fresh_until_mono_ns = 0;
            resp->l2_generation = 0;
            resp->l2_seg_id = 0;
        } else {
            resp->update_fresh_until();
        }

        const bool is_fresh = resp->is_fresh(now_mono_ns);
        bool stale_usable = false;
        if (!is_fresh) {
            const int64_t stale_win = compute_stale_window_s(
                resp->forbid_stale, resp->requires_revalidation, resp->stale_while_revalidate_s,
                resp->stale_if_error_s);
            if (stale_win > 0) {
                const int64_t cur_age = resp->current_age_s(now_mono_ns);
                const int64_t stale_by =
                    cur_age > resp->freshness_lifetime_s ? (cur_age - resp->freshness_lifetime_s) : 0;
                stale_usable = (stale_by < stale_win);
            }
        }
        if (!is_fresh && !stale_usable) {
            continue;
        }

        const size_t sh_off = meta_off + rec.meta_len;
        resp->static_hdr_len = rec.static_hdr_len;
        resp->body_len = rec.body_len;
        auto buf_storage =
            std::make_shared_for_overwrite<std::byte[]>(rec.static_hdr_len + rec.body_len);
        if (rec.static_hdr_len + rec.body_len > 0) {
            std::memcpy(buf_storage.get(), buf + sh_off, rec.static_hdr_len + rec.body_len);
        }
        resp->storage = std::move(buf_storage);

        return L2ReadResult{.hit = true, .response = std::move(resp)};
    }

    return L2ReadResult{.hit = false, .response = nullptr};
}

void L2DiskCache::writer_loop(std::stop_token st) {
    // V167-HIGH-06: Stack-allocated batch array avoids heap allocation at thread start/pop time.
    std::array<WriteJob, kWriteBatchCap> batch{};
    size_t batch_len = 0;

    while (true) {
        for (size_t i = 0; i < batch_len; ++i) {
            batch[i] = WriteJob{};
        }
        batch_len = 0;
        size_t batch_est_bytes = 0;
        size_t batch_counted_write_bytes = 0;
        uint64_t batch_normal_writes = 0;
        {
            std::unique_lock lk(write_mu_);
            write_cv_.wait(lk, [&]() {
                return !tombstone_queue_.empty() || !write_queue_.empty() || write_stopping_ ||
                       st.stop_requested();
            });
            if (tombstone_queue_.empty() && write_queue_.empty()) {
                if (!writer_in_batch_) {
                    write_empty_cv_.notify_all();
                }
                if (write_stopping_ || st.stop_requested()) {
                    write_empty_cv_.notify_all();
                    return;
                }
                continue;
            }
            writer_in_batch_ = true;
            active_batch_hash_count_ = 0;
            active_batch_write_count_ = 0;
            // Dedicated tombstone priority queue: ALWAYS drain tombstone_queue_ FIRST so heavy L1
            // demotion storms never starve or drop durability tombstones.
            auto pop_from = [&](std::deque<WriteJob>& q) {
                while (!q.empty() && batch_len < batch.size() &&
                       (batch_len == 0 || batch_est_bytes + q.front().est_bytes <= 256 * 1024)) {
                    batch[batch_len] = std::move(q.front());
                    q.pop_front();
                    const WriteJob& job = batch[batch_len];
                    ++batch_len;
                    if (!job.is_tombstone) {
                        active_batch_hashes_[active_batch_hash_count_++] = job.key.hash;
                        if (job.resp) {
                            active_batch_writes_[active_batch_write_count_++] = &job;
                        }
                        ++batch_normal_writes;
                    }
                    if (job.counted_in_pending_bytes) {
                        batch_counted_write_bytes += job.est_bytes;
                    }
                    batch_est_bytes += job.est_bytes;
                }
            };
            pop_from(tombstone_queue_);
            if (tombstone_queue_.empty()) {
                pop_from(write_queue_);
            }
        }

        if (batch_len > 0) {
            try {
                process_write_batch(std::span<const WriteJob>{batch.data(), batch_len});
            } catch (const std::exception& ex) {
                try {
                    log_error("l2", "writer_batch exception={}", ex.what());
                } catch (...) {
                }
            } catch (...) {
            }

            {
                std::scoped_lock lk(write_mu_);
                writer_in_batch_ = false;
                active_batch_hash_count_ = 0;
                active_batch_write_count_ = 0;
                if (batch_normal_writes > 0) {
                    pending_or_inflight_writes_.fetch_sub(batch_normal_writes,
                                                          std::memory_order_release);
                }
                pending_write_bytes_ -= batch_counted_write_bytes;
                if (tombstone_queue_.empty() && write_queue_.empty()) {
                    write_empty_cv_.notify_all();
                }
            }
        } else {
            std::scoped_lock lk(write_mu_);
            writer_in_batch_ = false;
            if (tombstone_queue_.empty() && write_queue_.empty()) {
                write_empty_cv_.notify_all();
            }
        }
    }
}

void L2DiskCache::reader_loop(std::stop_token st, size_t reader_idx) {
    auto& rq = *reader_queues_[reader_idx];
    std::unique_ptr<std::byte[]> scratch;
    size_t scratch_cap = 0;
    // V167-HIGH-06: Stack-allocated batch array + per-job/per-delivery try/catch isolation so
    // OOM in process_read() or Worker::post* never escapes std::jthread into std::terminate().
    std::array<ReadJob, 8> batch{};
    size_t batch_len = 0;

    while (true) {
        for (size_t i = 0; i < batch_len; ++i) {
            batch[i] = ReadJob{};
        }
        batch_len = 0;
        {
            std::unique_lock lk(rq.mu);
            while (rq.queue.empty() && !rq.stopping && !st.stop_requested()) {
                rq.sleeping = true;
                rq.cv.wait(lk);
                rq.sleeping = false;
            }
            if (rq.stopping || st.stop_requested()) {
                return;
            }
            while (!rq.queue.empty() && batch_len < batch.size()) {
                batch[batch_len++] = std::move(rq.queue.front());
                rq.queue.pop_front();
            }
        }

        // PERF3-H6: Hoist clock reads to once per batch & group completions per Worker* ctx.
        const int64_t batch_wall_s = clock_.now_wall_epoch_s();
        const MonotonicNs batch_mono_ns = clock_.now_mono_ns();

        struct BatchGroup {
            void* ctx{nullptr};
            void (*batch_fn)(void*, std::span<L2ReadCompletion>){nullptr};
            std::array<L2ReadCompletion, 8> items{};
            size_t count{0};
        };
        std::array<BatchGroup, 8> groups{};
        size_t group_count = 0;

        for (size_t i = 0; i < batch_len; ++i) {
            auto& job = batch[i];
            L2ReadResult res{.hit = false, .response = nullptr};
            try {
                res = process_read(job, reader_idx, batch_wall_s, batch_mono_ns, scratch,
                                   scratch_cap);
            } catch (const std::exception& ex) {
                try {
                    log_error("l2", "reader_job exception={}", ex.what());
                } catch (...) {
                }
                res = L2ReadResult{.hit = false, .response = nullptr};
            } catch (...) {
                res = L2ReadResult{.hit = false, .response = nullptr};
            }
            if (job.target.batch_fn && job.target.ctx) {
                BatchGroup* grp = nullptr;
                for (size_t gi = 0; gi < group_count; ++gi) {
                    if (groups[gi].ctx == job.target.ctx &&
                        groups[gi].batch_fn == job.target.batch_fn) {
                        grp = &groups[gi];
                        break;
                    }
                }
                if (!grp && group_count < groups.size()) {
                    grp = &groups[group_count++];
                    grp->ctx = job.target.ctx;
                    grp->batch_fn = job.target.batch_fn;
                    grp->count = 0;
                }
                if (grp && grp->count < grp->items.size()) {
                    grp->items[grp->count++] = L2ReadCompletion{
                        .conn_id = job.target.conn_id,
                        .flight_id = job.target.flight_id,
                        .result = std::move(res),
                    };
                }
            } else if (job.target.fn) {
                try {
                    job.target.fn(job.target.ctx, job.target.conn_id, job.target.flight_id,
                                  std::move(res));
                } catch (...) {
                }
            } else if (job.cb) {
                try {
                    job.cb(std::move(res));
                } catch (...) {
                }
            }
        }

        for (size_t gi = 0; gi < group_count; ++gi) {
            try {
                groups[gi].batch_fn(
                    groups[gi].ctx,
                    std::span<L2ReadCompletion>{groups[gi].items.data(), groups[gi].count});
            } catch (...) {
            }
        }
    }
}

} // namespace httpccache::cache
