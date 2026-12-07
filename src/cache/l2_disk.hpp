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
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace httpccache::cache {

struct L2ReadResult {
    bool hit{false};
    std::shared_ptr<const StoredResponse> response;
};

using L2ReadCallback = std::function<void(L2ReadResult)>;

// Optional NVMe/Disk L2 Tier: fixed-size segmented append-only ring log with CRC32C
// integrity, compact 64-shard in-memory L2Index, non-blocking DiskIoPool (1 sequential
// writer + K readers, overload shedding), and race-free segment wrap via std::atomic::wait.
class L2DiskCache {
public:
    static constexpr size_t kNumIndexShards = 64;
    static constexpr size_t kMaxSlotsPerKey = 8;
    static constexpr uint32_t kSegmentMagic = 0x48434332u; // "HCC2"
    static constexpr uint32_t kRecordMagic = 0x52454331u;  // "REC1"
    static constexpr uint32_t kFormatVersion = 1u;
    static constexpr uint32_t kDataStartOffset = 4096u;

    explicit L2DiskCache(config::CacheL2Config cfg,
                         IClock& clock,
                         const InvalEpochTable* inval_epochs = nullptr);
    ~L2DiskCache();

    L2DiskCache(const L2DiskCache&) = delete;
    L2DiskCache& operator=(const L2DiskCache&) = delete;

    // Open/pre-allocate segment files, scan/recover valid entries into L2Index, and launch I/O threads.
    [[nodiscard]] VoidResult open();

    // Drain pending writes cleanly (or stop immediately on force) and join all I/O threads.
    void shutdown();

    // Fast ~50ns in-memory check whether primary_key has at least one non-expired L2 slot.
    [[nodiscard]] bool may_contain(uint64_t primary_hash, int64_t now_wall_s) const noexcept;

    // Non-blocking write enqueue (returns false & sheds if write queue or byte cap is full).
    bool try_enqueue_write(PrimaryKey key,
                           std::shared_ptr<const StoredResponse> resp,
                           std::optional<uint64_t> expected_epoch = std::nullopt);

    // Non-blocking read enqueue (returns false & sheds if read queue is full or key absent).
    bool try_enqueue_read(PrimaryKey key,
                          std::vector<http::OwnedHeader> req_headers_for_vary,
                          L2ReadCallback cb);

    // Tombstone all L2Index slots for primary_key (called on RFC 9111 §4.4 invalidation).
    void invalidate(uint64_t primary_hash);

    // Wait for all currently queued writes to hit disk (useful for tests & clean shutdown).
    void flush_writes_for_test();

    [[nodiscard]] uint64_t writes_completed() const noexcept {
        return writes_completed_.load(std::memory_order_relaxed);
    }
    [[nodiscard]] uint64_t write_drops() const noexcept {
        return write_drops_.load(std::memory_order_relaxed);
    }
    [[nodiscard]] uint64_t read_sheds() const noexcept {
        return read_sheds_.load(std::memory_order_relaxed);
    }
    [[nodiscard]] size_t indexed_entries() const noexcept;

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

    struct alignas(64) SegmentState {
        UniqueFd fd;
        uint32_t segment_id{0};
        std::atomic<uint64_t> generation{0};
        std::atomic<uint32_t> active_readers{0};
    };

    struct L2Slot {
        uint64_t vary_sig_hash{0};
        uint64_t generation{0};
        uint32_t seg_id{0};
        uint32_t offset{0};
        uint32_t total_record_bytes{0};
        int64_t expires_at_wall_s{0};
    };

    struct L2Bucket {
        std::array<L2Slot, kMaxSlotsPerKey> slots{};
        uint8_t count{0};
    };

    struct alignas(64) IndexShard {
        mutable std::mutex mu;
        std::unordered_map<uint64_t, L2Bucket> map;
    };

    struct WriteJob {
        PrimaryKey key;
        std::shared_ptr<const StoredResponse> resp;
        size_t est_bytes{0};
        std::optional<uint64_t> expected_epoch;
    };

    struct ReadJob {
        PrimaryKey key;
        std::vector<http::OwnedHeader> req_headers;
        std::vector<L2Slot> candidates;
        L2ReadCallback cb;
    };

    void writer_loop(std::stop_token st);
    void reader_loop(std::stop_token st);
    void process_write(const WriteJob& job);
    L2ReadResult process_read(const ReadJob& job);
    bool advance_writer_segment();
    void upsert_index(uint64_t primary_hash, const L2Slot& slot);
    void prune_index_on_wrap(uint32_t wrapped_seg_id, uint64_t new_gen, int64_t now_wall_s);
    void scan_segment(SegmentState& seg, int64_t now_wall_s);

    config::CacheL2Config cfg_;
    IClock& clock_;
    const InvalEpochTable* inval_epochs_{nullptr};
    uint32_t num_segments_{0};
    std::vector<std::unique_ptr<SegmentState>> segments_;

    // Writer state (owned exclusively by writer_thread_ after open())
    uint32_t active_seg_idx_{0};
    uint64_t active_generation_{1};
    uint32_t write_offset_{kDataStartOffset};
    std::vector<std::byte> writer_scratch_;

    // Compact sharded index
    std::array<IndexShard, kNumIndexShards> index_shards_;
    std::atomic<uint64_t> total_index_entries_{0};

    // Bounded write queue
    std::mutex write_mu_;
    std::condition_variable write_cv_;
    std::condition_variable write_empty_cv_;
    std::deque<WriteJob> write_queue_;
    size_t pending_write_bytes_{0};
    bool write_stopping_{false};
    bool opened_{false};

    // Bounded read queue
    std::mutex read_mu_;
    std::condition_variable read_cv_;
    std::deque<ReadJob> read_queue_;
    bool read_stopping_{false};
    static constexpr size_t kMaxWriteJobs = 512;
    static constexpr size_t kMaxReadJobs = 1024;

    std::jthread writer_thread_;
    std::vector<std::jthread> reader_threads_;

    std::atomic<uint64_t> writes_completed_{0};
    std::atomic<uint64_t> write_drops_{0};
    std::atomic<uint64_t> read_sheds_{0};
};

} // namespace httpccache::cache
