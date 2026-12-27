#pragma once

#include "cache/entry.hpp"
#include "cache/key.hpp"
#include "cache/l1_s3fifo.hpp"
#include "config/config.hpp"
#include "util/clock.hpp"
#include "util/error.hpp"
#include "util/unique_fd.hpp"

#include <array>
#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <vector>

namespace httpccache::cache {

struct L2ReadResult {
    bool hit{false};
    std::shared_ptr<const StoredResponse> response;
};

using L2ReadCallback = std::function<void(L2ReadResult)>;

struct L2ReadCompletion {
    uint64_t conn_id{0};
    uint64_t flight_id{0};
    L2ReadResult result;
};

// PERF2-05 + PERF3-H6: Zero-allocation trivial callback target for Worker -> L2 read completion.
// When batch_fn is set, reader_loop() groups completions per ctx (Worker*) for 1 inbox lock/batch.
struct L2ReadTarget {
    void (*fn)(void* ctx, uint64_t conn_id, uint64_t flight_id, L2ReadResult res){nullptr};
    void (*batch_fn)(void* ctx, std::span<L2ReadCompletion> items){nullptr};
    void* ctx{nullptr};
    uint64_t conn_id{0};
    uint64_t flight_id{0};
};

// Optional NVMe/Disk L2 Tier: fixed-size segmented append-only ring log with CRC32C
// integrity, on-disk invalidation tombstones, compact 64-shard in-memory L2Index,
// non-blocking DiskIoPool (1 batched sequential writer + K sharded readers with thread-local
// scratch buffers and overload shedding), and race-free segment wrap via std::atomic::wait.
class L2DiskCache {
public:
    static constexpr size_t kNumIndexShards = 64;
    static constexpr size_t kMaxSlotsPerKey = 8;
    static constexpr uint32_t kSegmentMagic = 0x48434332u;   // "HCC2"
    static constexpr uint32_t kRecordMagic = 0x52454331u;    // "REC1"
    static constexpr uint32_t kTombstoneMagic = 0x544F4D42u; // "TOMB" (SEC2-HIGH-07)
    static constexpr uint32_t kFormatVersion = 4u;           // v4: persist SWR/SIE, Surrogate-Key, CDN/Surrogate-Control
    static constexpr uint16_t kRecordForbidStaleFlag = 1u;
    static constexpr uint16_t kRecordRequiresRevalFlag = 2u;
    static constexpr uint16_t kRecordHasStaleWindowFlag = 4u;
    static constexpr uint16_t kTombstoneVariantFlag = 1u;    // Variant-scoped tombstone (meta = VaryRule)
    static constexpr uint16_t kTombstoneSoftFlag = 2u;       // Soft-purge tombstone (stored_at_wall_s = soft_purge_wall_s)
    static constexpr uint16_t kTombstonePrefixFlag = 4u;     // Prefix tombstone (key = "scheme\0host\0uri_prefix")
    static constexpr uint32_t kDataStartOffset = 4096u;

    enum class WriteStatus : uint8_t {
        Enqueued = 0,
        SkippedResident,
        Dropped,
    };

    struct Stats {
        uint64_t writes_completed{0};
        uint64_t writes_deduped{0};
        uint64_t write_drops{0};
        uint64_t read_sheds{0};
        uint64_t io_errors{0};
        uint64_t crc_errors{0};
        uint64_t tombstone_drops{0};
        uint64_t tag_index_bytes{0};
        uint64_t tag_index_sheds{0};
        uint64_t indexed_entries{0};
        uint64_t fdatasyncs{0};
    };

    explicit L2DiskCache(config::CacheL2Config cfg,
                         IClock& clock,
                         const InvalEpochTable* inval_epochs = nullptr,
                         L1S3FifoCache* l1_epoch_bumper = nullptr);
    ~L2DiskCache();

    L2DiskCache(const L2DiskCache&) = delete;
    L2DiskCache& operator=(const L2DiskCache&) = delete;

    // Open/pre-allocate segment files (with O_NOFOLLOW/uid/mode verification), recover valid
    // entries & tombstones into L2Index, and launch I/O threads.
    [[nodiscard]] VoidResult open(
        std::optional<config::L2SyncMode> sync_mode_override = std::nullopt);

    [[nodiscard]] config::L2SyncMode sync_mode() const noexcept { return cfg_.sync_mode; }

    // Drain pending writes/tombstones cleanly and join all I/O threads.
    void shutdown();

    // Fast ~50ns in-memory check whether primary_key has at least one non-expired L2 slot.
    [[nodiscard]] bool may_contain(uint64_t primary_hash, int64_t now_wall_s) const noexcept;

    // Non-blocking write enqueue (returns false & sheds if write queue or byte cap is full).
    bool try_enqueue_write(PrimaryKey key,
                           std::shared_ptr<const StoredResponse> resp,
                           std::optional<uint64_t> expected_epoch = std::nullopt);
    // PERF4-H1 + PERF5-H3: Status-returning overload distinguishing dedup skips from backpressure
    // drops; accepts optional pre-sampled now_wall_s to avoid redundant clock syscalls and
    // demote_bulk_gen for bulk-purge fence enforcement against stack-local L1->L2 demotions.
    WriteStatus try_enqueue_write_status(PrimaryKey key,
                                         std::shared_ptr<const StoredResponse> resp,
                                         std::optional<uint64_t> expected_epoch = std::nullopt,
                                         int64_t now_wall_s = 0,
                                         uint64_t put_seq = 0,
                                         uint64_t demote_bulk_gen = UINT64_MAX);

    // Record a monotonic bulk-purge fence BEFORE L1/L2 tag or prefix scan so concurrent
    // stack-local L1->L2 demotes captured before the purge cannot resurrect purged entries in L2.
    void record_bulk_purge_tag_fence(std::string_view tag,
                                     bool soft,
                                     int64_t soft_wall_s,
                                     uint64_t bulk_purge_gen);
    void record_bulk_purge_prefix_fence(std::string_view scheme,
                                        std::string_view host,
                                        std::string_view uri_prefix,
                                        bool soft,
                                        int64_t soft_wall_s,
                                        uint64_t bulk_purge_gen);

    // Non-blocking read enqueue (legacy API used by unit tests).
    bool try_enqueue_read(PrimaryKey key,
                          std::vector<http::OwnedHeader> req_headers_for_vary,
                          L2ReadCallback cb);

    // PERF2-05: Fused lookup + read enqueue (1 shard lock, zero req_headers copy for non-Vary
    // keys, inline candidates array, zero-allocation L2ReadTarget callback).
    bool try_enqueue_read_fused(const PrimaryKey& key,
                                const http::ParsedHead& req,
                                std::string_view req_base,
                                int64_t now_wall_s,
                                L2ReadTarget target);

    // Evict all L2Index slots for primary_key and append an on-disk tombstone record so
    // restarts never resurrect invalidated responses (SEC2-HIGH-07).
    void invalidate(const PrimaryKey& key);
    void invalidate(uint64_t primary_hash);
    // Soft-purge all L2Index slots for primary_key at wall time now_s (preserving SWR/SIE
    // slots as immediately stale, evicting entries with no remaining SWR/SIE window) and
    // persist a soft tombstone so restarts never resurrect them as fresh.
    // Returns number of affected slots / queued entries.
    size_t soft_invalidate(const PrimaryKey& key, int64_t now_s);
    // HIGH-02: Purge all L2 entries carrying a Surrogate-Key tag (cancelling queued writes,
    // erasing indexed slots across shards, and writing on-disk tombstones). Returns all
    // affected PrimaryKeys so CacheManager can also bump inval_epochs_ / evict L0/L1.
    [[nodiscard]] std::vector<PrimaryKey> purge_tag(
        std::string_view tag,
        std::span<const PrimaryKey> skip_tombstones = {});
    // Soft-purge all L2 entries carrying a Surrogate-Key tag at now_s, persisting soft
    // tombstones (skipping keys already soft-tombstoned via skip_tombstones) and returning
    // affected PrimaryKeys.
    [[nodiscard]] std::vector<PrimaryKey> soft_invalidate_tag(
        std::string_view tag,
        int64_t now_s,
        std::span<const PrimaryKey> skip_tombstones = {});
    // Hard- or soft-invalidate all L2 entries matching exact normalized (scheme, host) and
    // target_uri starting with uri_prefix, optionally persisting a durable prefix tombstone.
    size_t invalidate_prefix(std::string_view scheme,
                             std::string_view host,
                             std::string_view uri_prefix,
                             bool soft,
                             int64_t now_s,
                             std::vector<PrimaryKey>* affected_keys_out = nullptr,
                             bool persist_prefix_tombstone = true);
    // GAP-HIGH-08 + CONF-MED-05/06 + V161-HIGH-02/MED-06: Variant-scoped, reverse-pipeline
    // sequence-ordered invalidation on fresh L1 overwrites — preserves sibling Vary variants,
    // cancels queued older demotions, records a bounded overwrite fence when stack-local demotes
    // are in flight, and never wipes newer (put_seq >= max_put_seq) demotions from other workers.
    // Returns true if an older queued, in-flight, or indexed L2 entry was superseded.
    bool invalidate_variant_before_seq(const PrimaryKey& key,
                                       const VaryRule& vary,
                                       uint64_t max_put_seq,
                                       bool record_overwrite_fence = false);
    // Legacy whole-key helper retained for compatibility.
    void invalidate_if_present(const PrimaryKey& key);

    // Wait for all currently queued writes & tombstones to hit disk.
    void flush_writes_for_test();

    [[nodiscard]] uint64_t writes_completed() const noexcept {
        return writes_completed_.load(std::memory_order_relaxed);
    }
    [[nodiscard]] uint64_t writes_deduped() const noexcept {
        return writes_deduped_.load(std::memory_order_relaxed);
    }
    [[nodiscard]] uint64_t write_drops() const noexcept {
        return write_drops_.load(std::memory_order_relaxed);
    }
    [[nodiscard]] uint64_t read_sheds() const noexcept {
        return read_sheds_.load(std::memory_order_relaxed);
    }
    [[nodiscard]] uint64_t io_errors() const noexcept {
        return io_errors_.load(std::memory_order_relaxed);
    }
    [[nodiscard]] uint64_t crc_errors() const noexcept {
        return crc_errors_.load(std::memory_order_relaxed);
    }
    [[nodiscard]] uint64_t tombstone_drops() const noexcept {
        return tombstone_drops_.load(std::memory_order_relaxed);
    }
    [[nodiscard]] uint64_t tag_index_bytes() const noexcept {
        return tag_index_bytes_.load(std::memory_order_relaxed);
    }
    [[nodiscard]] uint64_t tag_index_sheds() const noexcept {
        return tag_index_sheds_.load(std::memory_order_relaxed);
    }
    [[nodiscard]] uint64_t fdatasyncs_completed() const noexcept {
        return fdatasyncs_completed_.load(std::memory_order_relaxed);
    }
    [[nodiscard]] size_t indexed_entries() const noexcept;
    [[nodiscard]] Stats stats() const noexcept {
        return Stats{
            .writes_completed = writes_completed(),
            .writes_deduped = writes_deduped(),
            .write_drops = write_drops(),
            .read_sheds = read_sheds(),
            .io_errors = io_errors(),
            .crc_errors = crc_errors(),
            .tombstone_drops = tombstone_drops(),
            .tag_index_bytes = tag_index_bytes(),
            .tag_index_sheds = tag_index_sheds(),
            .indexed_entries = static_cast<uint64_t>(indexed_entries()),
            .fdatasyncs = fdatasyncs_completed(),
        };
    }
    // SEC3-HIGH-05: True if startup scan_segment() recovered any HEAD entry from disk.
    [[nodiscard]] bool has_recovered_head_entries() const noexcept {
        return recovered_head_entries_;
    }

private:
    struct alignas(8) SegmentHeader {
        uint32_t magic{kSegmentMagic};
        uint32_t version{kFormatVersion};
        uint32_t segment_id{0};
        uint32_t reserved{0};
        uint64_t generation{0};
        uint64_t segment_bytes{0};
        uint32_t header_crc32c{0};
        uint32_t pad{0};
    };
    static_assert(sizeof(SegmentHeader) == 40);

    struct alignas(8) RecordHeader {
        uint32_t magic{kRecordMagic};
        uint16_t status_code{200};
        uint16_t flags{0}; // bit 0: forbid_stale, bit 1: requires_revalidation
        uint64_t generation{0};
        int64_t stored_at_wall_s{0};
        int64_t expires_at_wall_s{0};
        int64_t freshness_lifetime_s{0};
        int64_t corrected_initial_age_s{0};
        uint32_t key_len{0};
        uint32_t meta_len{0};
        uint32_t static_hdr_len{0};
        uint32_t body_len{0};
        uint32_t payload_crc32c{0};
        uint32_t header_crc32c{0};
    };
    static_assert(sizeof(RecordHeader) == 72);

    static constexpr uint64_t kNoActiveSeg = ~uint64_t{0};

    struct alignas(64) SegmentState {
        UniqueFd fd;
        uint32_t segment_id{0};
        std::atomic<uint64_t> generation{0};
        std::atomic<bool> writer_waiting{false}; // PERF2-05: avoid notify_one() in steady state
    };

    // PERF3-H6: Per-reader private cache line for active segment tracking (0 cross-reader bouncing).
    struct alignas(64) ReaderActiveSlot {
        std::atomic<uint64_t> active_seg{kNoActiveSeg};
    };

    struct L2Slot {
        uint64_t vary_sig_hash{0};
        uint64_t vary_names_hash{0}; // GAP-HIGH-07: Enforce single active Vary header schema per key
        uint64_t generation{0};
        uint64_t put_seq{0};         // Per-L1-shard monotonic sequence (0 = recovered from prior run)
        uint64_t write_seq{0};       // Monotonic L2 write/tombstone sequence (0 = recovered)
        uint32_t seg_id{0};
        uint32_t offset{0};
        uint32_t total_record_bytes{0};
        int64_t expires_at_wall_s{0};
        int64_t stale_window_s{0};        // max(swr_s, sie_s) if stale serving allowed, else 0
        int64_t stale_until_wall_s{0};    // Wall epoch s until which slot is usable (fresh or SWR/SIE)
        int64_t soft_purged_at_wall_s{0}; // Wall epoch s when soft-purged (valid iff is_soft_purged)
        bool is_soft_purged{false};       // Explicit flag (never infer from soft_purged_at_wall_s > 0)
    };

    // PERF5-H4: Compact L2Bucket (~64 B for 1-slot keys instead of 384 B inline array).
    struct L2BucketOverflow {
        std::array<L2Slot, kMaxSlotsPerKey> slots{};
    };

    struct L2Bucket {
        std::string primary_key; // Full PrimaryKey::raw for exact prefix-purge matching
        L2Slot first{};
        std::unique_ptr<L2BucketOverflow> extra;
        uint8_t count{0};

        [[nodiscard]] const L2Slot& at(uint8_t i) const noexcept {
            return (i == 0) ? first : extra->slots[i];
        }
        [[nodiscard]] L2Slot& at(uint8_t i) noexcept {
            return (i == 0) ? first : extra->slots[i];
        }
        void push(const L2Slot& sl) {
            if (count == 0) {
                first = sl;
                count = 1;
                return;
            }
            if (!extra) {
                extra = std::make_unique<L2BucketOverflow>();
                extra->slots[0] = first;
            }
            extra->slots[count++] = sl;
        }
        void erase_at(uint8_t i) noexcept {
            if (count == 0) return;
            const uint8_t last = static_cast<uint8_t>(count - 1);
            if (i != last) {
                at(i) = at(last);
            }
            --count;
            if (count <= 1 && extra) {
                extra.reset();
            }
        }
    };

    struct OverwriteFence {
        uint64_t primary_hash{0};
        uint64_t vary_sig_hash{0};
        uint64_t vary_names_hash{0};
        uint64_t max_put_seq{0};
    };

    struct L2SlotKey {
        uint64_t primary_hash{0};
        uint64_t vary_sig_hash{0};
        [[nodiscard]] bool operator==(const L2SlotKey&) const noexcept = default;
    };

    struct L2SlotKeyHash {
        [[nodiscard]] size_t operator()(const L2SlotKey& k) const noexcept {
            return static_cast<size_t>(mix64(k.primary_hash, k.vary_sig_hash));
        }
    };

    struct L2TaggedSlot {
        static constexpr size_t kNoTagPos = std::numeric_limits<size_t>::max();
        PrimaryKey key;
        std::vector<std::string> tags;
        std::vector<size_t> tag_positions;
        uint64_t est_bytes{0};
    };

    struct L2TagRef {
        L2SlotKey slot_key{};
        L2TaggedSlot* slot{nullptr}; // Stable pointer into IndexShard::tagged_slots
        uint32_t tag_idx{0};
    };

    struct alignas(64) IndexShard {
        static constexpr size_t kOverwriteFenceCap = 16;
        mutable std::shared_mutex mu; // PERF5-H3: shared_mutex enables concurrent L2 index lookups
        std::unordered_map<uint64_t, L2Bucket> map;
        std::unordered_map<L2SlotKey, L2TaggedSlot, L2SlotKeyHash> tagged_slots;
        std::unordered_map<std::string, std::vector<L2TagRef>, TransparentStringHash,
                           TransparentStringEqual>
            tag_index;
        std::atomic<bool> has_tags{false};
        std::array<OverwriteFence, kOverwriteFenceCap> overwrite_fences{};
        uint8_t overwrite_fence_head{0};
        uint8_t overwrite_fence_count{0};
        std::atomic<bool> has_overwrite_fences{false};
    };

    struct WriteJob {
        bool is_tombstone{false};
        bool is_variant_tombstone{false};
        bool is_soft_tombstone{false};
        bool is_prefix_tombstone{false};
        bool prefix_needs_index_rescan{false};
        bool counted_in_pending_bytes{false};
        int64_t soft_purge_wall_s{0};
        PrimaryKey key;
        std::shared_ptr<const StoredResponse> resp;
        VaryRule tombstone_vary;
        size_t est_bytes{0};
        std::optional<uint64_t> expected_epoch;
        uint64_t put_seq{0};
        uint64_t write_seq{0};
    };

    struct BulkPurgeFence {
        uint64_t gen{0};
        bool is_prefix{false};
        bool is_soft{false};
        int64_t soft_wall_s{0};
        std::string tag{};
        std::string scheme{};
        std::string host{};
        std::string uri_prefix{};
    };

    // PERF5-M2: Inline 128-byte key buffer eliminates heap alloc per L2 read for typical URLs.
    struct ReadJob {
        static constexpr size_t kInlineKeyBytes = 128;
        std::array<char, kInlineKeyBytes> key_inline{};
        uint16_t key_inline_len{0};
        std::string key_overflow;
        uint64_t key_hash{0};
        std::vector<http::OwnedHeader> req_headers;
        std::array<L2Slot, kMaxSlotsPerKey> candidates{};
        uint8_t candidate_count{0};
        L2ReadTarget target{};
        L2ReadCallback cb;

        void set_key(const PrimaryKey& k) {
            key_hash = k.hash;
            if (k.raw.size() <= kInlineKeyBytes) {
                if (!k.raw.empty()) {
                    std::memcpy(key_inline.data(), k.raw.data(), k.raw.size());
                }
                key_inline_len = static_cast<uint16_t>(k.raw.size());
                key_overflow.clear();
            } else {
                key_inline_len = 0;
                key_overflow = k.raw;
            }
        }
        [[nodiscard]] std::string_view key_view() const noexcept {
            return key_overflow.empty()
                       ? std::string_view(key_inline.data(), key_inline_len)
                       : std::string_view(key_overflow);
        }
    };

    // PERF2-05: Per-reader sharded queue eliminates global read_mu_ contention.
    struct alignas(64) ReaderQueue {
        std::mutex mu;
        std::condition_variable cv;
        std::deque<ReadJob> queue;
        bool stopping{false};
        bool sleeping{false};
    };

    void writer_loop(std::stop_token st);
    void reader_loop(std::stop_token st, size_t reader_idx);
    void process_write_batch(std::span<const WriteJob> batch);
    void stop_and_join_threads() noexcept;
    L2ReadResult process_read(const ReadJob& job,
                              size_t reader_idx,
                              int64_t now_wall_s,
                              MonotonicNs now_mono_ns,
                              std::unique_ptr<std::byte[]>& scratch,
                              size_t& scratch_cap);
    bool is_safely_resident_in_index(uint64_t primary_hash,
                                     uint64_t vary_sig_hash,
                                     uint32_t seg_id,
                                     uint64_t gen,
                                     int64_t now_wall_s) const noexcept;
    void index_slot_tags(IndexShard& shard,
                         uint64_t primary_hash,
                         uint64_t vary_sig_hash,
                         std::string_view primary_key_raw,
                         std::span<const std::string> tags);
    void unlink_slot_tags(IndexShard& shard,
                          uint64_t primary_hash,
                          uint64_t vary_sig_hash) noexcept;
    [[nodiscard]] static uint64_t estimate_tag_key_bytes(std::string_view tag) noexcept;
    [[nodiscard]] static uint64_t estimate_tagged_slot_bytes(
        std::string_view primary_key_raw,
        std::span<const std::string> tags) noexcept;
    void sub_tag_index_bytes(uint64_t delta) noexcept;
    [[nodiscard]] bool should_emit_rate_limited_log(
        std::atomic<int64_t>& last_log_ns,
        int64_t interval_ns = 5'000'000'000LL) const noexcept;
    void record_io_error(std::string_view op,
                         uint32_t seg_id,
                         uint64_t off,
                         uint64_t len,
                         int err_no) noexcept;
    bool sync_segment_fd(int fd, uint32_t seg_id, std::string_view op) noexcept;
    void record_crc_error(std::string_view reason, uint32_t seg_id, uint64_t off) noexcept;
    void record_tombstone_drop(std::string_view reason, size_t queue_size) noexcept;
    void enqueue_whole_key_tombstone(const PrimaryKey& key,
                                     std::optional<uint64_t> fixed_write_seq = std::nullopt);
    uint64_t enqueue_soft_tombstone(const PrimaryKey& key,
                                    int64_t soft_wall_s,
                                    std::optional<uint64_t> fixed_write_seq = std::nullopt);
    uint64_t enqueue_prefix_tombstone(const PrimaryKey& encoded_prefix_key,
                                      bool soft,
                                      int64_t soft_wall_s);
    [[nodiscard]] bool is_blocked_by_bulk_fence_locked(const PrimaryKey& key,
                                                       const StoredResponse& resp,
                                                       uint64_t demote_bulk_gen) const noexcept;
    bool advance_writer_segment();
    bool upsert_index(uint64_t primary_hash,
                      const L2Slot& slot,
                      std::optional<uint64_t> expected_epoch = std::nullopt,
                      std::string_view primary_key_raw = {},
                      std::span<const std::string> tags = {});
    void erase_from_index(uint64_t primary_hash,
                          std::optional<uint64_t> max_gen = std::nullopt,
                          std::optional<uint64_t> max_write_seq_exclusive = std::nullopt);
    size_t soft_invalidate_index(uint64_t primary_hash,
                                 int64_t soft_wall_s,
                                 int64_t prune_now_s,
                                 std::optional<uint64_t> max_gen = std::nullopt,
                                 std::optional<uint64_t> max_write_seq_exclusive = std::nullopt);
    size_t apply_prefix_to_index(std::string_view norm_scheme,
                                 std::string_view norm_host,
                                 std::string_view uri_prefix,
                                 bool soft,
                                 int64_t soft_wall_s,
                                 int64_t prune_now_s,
                                 std::optional<uint64_t> max_gen = std::nullopt,
                                 std::optional<uint64_t> max_write_seq_exclusive = std::nullopt,
                                 std::vector<PrimaryKey>* affected_keys_out = nullptr,
                                 bool bump_l1_epoch = false);
    bool erase_variant_from_index(uint64_t primary_hash,
                                  uint64_t vary_sig_hash,
                                  uint64_t vary_names_hash,
                                  std::optional<uint64_t> max_gen,
                                  std::optional<uint64_t> max_put_seq_exclusive);
    [[nodiscard]] bool has_newer_variant_in_index(uint64_t primary_hash,
                                                  uint64_t vary_sig_hash,
                                                  uint64_t vary_names_hash,
                                                  uint64_t min_put_seq) const noexcept;
    [[nodiscard]] bool has_newer_key_in_index(uint64_t primary_hash,
                                              uint64_t min_write_seq) const noexcept;
    [[nodiscard]] bool is_superseded_by_overwrite_fence(uint64_t primary_hash,
                                                        uint64_t vary_sig_hash,
                                                        uint64_t vary_names_hash,
                                                        uint64_t put_seq) const noexcept;
    void prune_index_on_wrap(uint32_t wrapped_seg_id, uint64_t new_gen, int64_t now_wall_s);
    void scan_segment(SegmentState& seg, int64_t now_wall_s);
    bool enqueue_read_job(ReadJob job);

    config::CacheL2Config cfg_;
    IClock& clock_;
    const InvalEpochTable* inval_epochs_{nullptr};
    L1S3FifoCache* l1_epoch_bumper_{nullptr};

    // V165-LOW-04: Read-mostly fields shared across workers/readers after open(), isolated from
    // writer-mutated and write-queue cache lines.
    uint32_t num_segments_{0};
    std::vector<std::unique_ptr<SegmentState>> segments_;
    std::vector<std::unique_ptr<ReaderQueue>> reader_queues_;
    std::vector<std::unique_ptr<ReaderActiveSlot>> reader_active_slots_;
    std::atomic<bool> opened_{false};
    bool recovered_head_entries_{false};
    std::atomic<uint64_t> published_active_gen_{1}; // PERF4-H1: read by workers for wrap-distance check

    // Compact sharded index
    std::array<IndexShard, kNumIndexShards> index_shards_;

    // Writer state (owned exclusively by writer_thread_ after open())
    alignas(64) uint32_t active_seg_idx_{0};
    uint64_t active_generation_{1};
    uint32_t write_offset_{kDataStartOffset};
    std::vector<std::byte> writer_scratch_;
    // Per-segment reverse tracking of primary_hashes for O(wrapped_seg) wrap pruning.
    std::vector<std::vector<uint64_t>> seg_keys_;

    // Atomics mutated across writer/workers, isolated from read-mostly and mutex lines
    alignas(64) std::atomic<uint64_t> total_index_entries_{0};
    alignas(64) std::atomic<uint64_t> pending_or_inflight_writes_{0};

    // Bounded write queue
    alignas(64) std::mutex write_mu_;
    std::condition_variable write_cv_;
    std::condition_variable write_empty_cv_;
    static constexpr size_t kWriteBatchCap = 32;
    std::deque<WriteJob> tombstone_queue_;
    std::deque<WriteJob> write_queue_;
    // Fixed-size batch trackers avoid heap allocations/exceptions inside writer_loop()'s lock.
    std::array<uint64_t, kWriteBatchCap> active_batch_hashes_{};
    size_t active_batch_hash_count_{0};
    std::array<const WriteJob*, kWriteBatchCap> active_batch_writes_{};
    size_t active_batch_write_count_{0};
    size_t pending_write_bytes_{0};
    uint64_t next_write_seq_{1};
    bool writer_in_batch_{false};
    bool write_stopping_{false};

    // Bounded ring of recent bulk tag/prefix purge fences (protected by write_mu_).
    static constexpr size_t kMaxBulkPurgeFences = 64;
    std::array<BulkPurgeFence, kMaxBulkPurgeFences> bulk_purge_fences_{};
    size_t bulk_purge_fence_head_{0};
    size_t bulk_purge_fence_count_{0};
    uint64_t evicted_bulk_purge_gen_{0};
    std::atomic<bool> has_bulk_purge_fences_{false};

    static constexpr size_t kMaxWriteJobs = 512;
    static constexpr size_t kMaxTombstoneJobs = 4096;
    static constexpr size_t kMaxReadJobsTotal = 1024;

    std::jthread writer_thread_;
    std::vector<std::jthread> reader_threads_;

    // PERF-V1612: Isolate writer-thread writes_completed_ from worker-thread counters to avoid false sharing.
    alignas(64) std::atomic<uint64_t> writes_completed_{0};
    alignas(64) std::atomic<uint64_t> writes_deduped_{0};
    std::atomic<uint64_t> write_drops_{0};
    std::atomic<uint64_t> read_sheds_{0};
    std::atomic<uint64_t> io_errors_{0};
    std::atomic<uint64_t> crc_errors_{0};
    std::atomic<uint64_t> tombstone_drops_{0};
    std::atomic<uint64_t> tag_index_bytes_{0};
    std::atomic<uint64_t> tag_index_sheds_{0};
    std::atomic<uint64_t> fdatasyncs_completed_{0};

    // Rate-limit timestamps (monotonic ns) for error/warning logs so disk faults are never silent
    // yet cannot flood the log sink.
    mutable std::atomic<int64_t> last_io_err_log_ns_{0};
    mutable std::atomic<int64_t> last_crc_err_log_ns_{0};
    mutable std::atomic<int64_t> last_tombstone_drop_log_ns_{0};
    mutable std::atomic<int64_t> last_tag_shed_log_ns_{0};
};

} // namespace httpccache::cache
