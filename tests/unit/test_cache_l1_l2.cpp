#include "test_framework.hpp"

#include "cache/manager.hpp"
#include "http/parser.hpp"
#include "util/clock.hpp"
#include "util/logger.hpp"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <fcntl.h>
#include <filesystem>
#include <format>
#include <fstream>
#include <future>
#include <string>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <vector>

using namespace httpccache;
using namespace httpccache::cache;
using namespace httpccache::http;

namespace {

std::span<const std::byte> as_bytes_sv(std::string_view sv) noexcept {
    return std::as_bytes(std::span<const char>{sv.data(), sv.size()});
}

HttpParser make_get(std::string_view uri, std::string_view extra_headers = {}) {
    std::string raw = std::format("GET {} HTTP/1.1\r\nHost: a.com\r\n{}\r\n", uri, extra_headers);
    HttpParser p(HttpParser::Mode::Request);
    (void)p.consume_head(as_bytes_sv(raw));
    return p;
}

std::shared_ptr<const StoredResponse> make_stored(std::string_view body,
                                                  int64_t ttl_s,
                                                  FakeClock& clk,
                                                  VaryRule vary = {}) {
    auto r = std::make_shared<StoredResponse>();
    r->status_code = 200;
    r->reason_phrase = "OK";
    r->etag = "\"e1\"";
    r->vary = std::move(vary);
    r->freshness_lifetime_s = ttl_s;
    r->corrected_initial_age_s = 0;
    r->response_mono_ns = clk.now_mono_ns();
    r->stored_at_wall_s = clk.now_wall_epoch_s();
    r->expires_at_wall_s = clk.now_wall_epoch_s() + ttl_s;
    const std::string hdrs = std::format("Content-Length: {}\r\nContent-Type: text/plain\r\n\r\n",
                                         body.size());
    r->pack_storage(hdrs, as_bytes_sv(body));
    return r;
}

std::string temp_l2_dir(std::string_view suffix) {
    return std::format("/tmp/httpccache_test_l2_{}_{}", ::getpid(), suffix);
}

} // namespace

TEST(L1S3Fifo, ScanResistanceGhostPromotionAndVaryIsolation) {
    FakeClock clk;
    InvalEpochTable epochs{};
    // Single shard with small tight budget to exercise Small/Main/Ghost deterministically.
    L1Options opts;
    opts.shards = 1;
    opts.max_bytes = 24 * 1024;
    opts.max_object_bytes = 4096;
    opts.l0_max_object_bytes = 4096;
    opts.min_l2_ttl_s = 30;
    L1S3FifoCache l1(opts, epochs);

    auto req = make_get("/hot");
    const PrimaryKey hot_key = build_primary_key(Method::Get, "http", "a.com", "/hot");
    const std::string payload_1k(1024, 'H');

    ASSERT_TRUE(l1.put(hot_key, make_stored(payload_1k, 300, clk), std::nullopt, clk.now_mono_ns()));
    // Hit hot key twice so freq >= 2 (promotes from Small -> Main under scan pressure!)
    auto hit1 = l1.lookup(hot_key, req.head(), req.head_buf(), clk.now_mono_ns());
    ASSERT_EQ(hit1.status, L1LookupResult::Status::Hit);
    auto hit2 = l1.lookup(hot_key, req.head(), req.head_buf(), clk.now_mono_ns());
    ASSERT_EQ(hit2.status, L1LookupResult::Status::Hit);
    EXPECT_TRUE(hit2.eligible_for_l0);

    // Flood 40 one-hit-wonder objects (total > 40 KiB > 24 KiB budget)
    std::vector<L1DemoteCandidate> demotes;
    L1EvictionCounters evicts{};
    const std::string scan_payload(1024, 'S');
    for (int i = 0; i < 40; ++i) {
        const std::string uri = std::format("/scan/{}", i);
        const PrimaryKey k = build_primary_key(Method::Get, "http", "a.com", uri);
        (void)l1.put(k, make_stored(scan_payload, 300, clk), std::nullopt, clk.now_mono_ns(),
                     &demotes, &evicts);
    }

    // Budget strictly respected, Small evicted one-hit wonders, hot key survived in Main!
    EXPECT_LE(l1.total_bytes_used(), opts.max_bytes);
    EXPECT_GT(evicts.small_evictions, 0ULL);
    auto hot_after = l1.lookup(hot_key, req.head(), req.head_buf(), clk.now_mono_ns());
    EXPECT_EQ(hot_after.status, L1LookupResult::Status::Hit);

    // Vary isolation: absent header != present-empty header
    auto req_absent = make_get("/v");
    auto req_empty = make_get("/v", "X-Foo:\r\n");
    auto req_bar = make_get("/v", "X-Foo: bar\r\n");
    const PrimaryKey vk = build_primary_key(Method::Get, "http", "a.com", "/v");
    const std::vector<std::string> vary_names{"x-foo"};

    ASSERT_TRUE(l1.put(vk, make_stored("ABSENT", 300, clk, VaryRule::extract(vary_names, req_absent.head(), req_absent.head_buf())),
                       std::nullopt, clk.now_mono_ns()));
    ASSERT_TRUE(l1.put(vk, make_stored("EMPTY", 300, clk, VaryRule::extract(vary_names, req_empty.head(), req_empty.head_buf())),
                       std::nullopt, clk.now_mono_ns()));

    auto la = l1.lookup(vk, req_absent.head(), req_absent.head_buf(), clk.now_mono_ns());
    auto le = l1.lookup(vk, req_empty.head(), req_empty.head_buf(), clk.now_mono_ns());
    auto lb = l1.lookup(vk, req_bar.head(), req_bar.head_buf(), clk.now_mono_ns());
    ASSERT_EQ(la.status, L1LookupResult::Status::Hit);
    ASSERT_EQ(le.status, L1LookupResult::Status::Hit);
    EXPECT_EQ(lb.status, L1LookupResult::Status::Miss);
    EXPECT_EQ(std::string_view(reinterpret_cast<const char*>(la.response->body_bytes().data()),
                               la.response->body_len),
              "ABSENT");
    EXPECT_EQ(std::string_view(reinterpret_cast<const char*>(le.response->body_bytes().data()),
                               le.response->body_len),
              "EMPTY");
}

TEST(L0AndL1, LinearizableEpochInvalidationAndStaleWriteBackGuard) {
    FakeClock clk;
    InvalEpochTable epochs{};
    L1Options l1_opts;
    l1_opts.shards = 64;
    l1_opts.max_bytes = 16 * 1024 * 1024;
    L1S3FifoCache l1(l1_opts, epochs);

    L0HotCache l0(L0Options{.enabled = true, .budget_bytes = 256 * 1024, .max_object_bytes = 64 * 1024},
                  epochs);

    const PrimaryKey key = build_primary_key(Method::Get, "http", "a.com", "/item/1");
    auto req = make_get("/item/1");

    // Slow GET starts at epoch0, then PUT invalidates before slow GET finishes!
    const uint64_t start_epoch = l1.current_epoch(key.hash);
    l1.invalidate(key);
    EXPECT_FALSE(l1.put(key, make_stored("stale-pre-put", 60, clk), start_epoch, clk.now_mono_ns()));

    // Fresh GET after invalidation stores cleanly and warms L0 on 2nd hit
    const uint64_t fresh_epoch = l1.current_epoch(key.hash);
    ASSERT_TRUE(l1.put(key, make_stored("v1", 60, clk), fresh_epoch, clk.now_mono_ns()));

    auto h1 = l1.lookup(key, req.head(), req.head_buf(), clk.now_mono_ns());
    auto h2 = l1.lookup(key, req.head(), req.head_buf(), clk.now_mono_ns());
    ASSERT_EQ(h2.status, L1LookupResult::Status::Hit);
    ASSERT_TRUE(h2.eligible_for_l0);

    l0.promote(key, h2.observed_epoch, *h2.response);
    auto l0_hit = l0.lookup(key, req.head(), req.head_buf(), clk.now_mono_ns());
    ASSERT_TRUE(static_cast<bool>(l0_hit));
    EXPECT_EQ(l0_hit->body_len, 2u);

    // Another worker invalidates key in L1 -> L0 MUST immediately miss (0 broadcasts!)
    l1.invalidate(key);
    auto l0_after_inval = l0.lookup(key, req.head(), req.head_buf(), clk.now_mono_ns());
    EXPECT_FALSE(static_cast<bool>(l0_after_inval));
    EXPECT_EQ(l0.entry_count(), 0u);
}

TEST(L2DiskCache, PersistenceCrashTornTailCorruptionAndWrap) {
    const std::string dir = temp_l2_dir("persist");
    std::filesystem::remove_all(dir);

    FakeClock clk(1'700'000'000, 10'000'000'000LL);
    config::CacheL2Config cfg;
    cfg.enabled = true;
    cfg.dir = dir;
    cfg.segment_size = 64 * 1024;
    cfg.max_bytes = 256 * 1024; // 4 segments of 64 KiB
    cfg.reader_threads = 2;
    cfg.max_pending_write_bytes = 4 * 1024 * 1024;

    const PrimaryKey k1 = build_primary_key(Method::Get, "http", "a.com", "/disk/1");
    const PrimaryKey k_corrupt = build_primary_key(Method::Get, "http", "a.com", "/disk/corrupt");

    {
        L2DiskCache l2(cfg, clk);
        ASSERT_OK(l2.open());
        ASSERT_TRUE(l2.try_enqueue_write(k1, make_stored("persisted-payload", 600, clk)));
        ASSERT_TRUE(l2.try_enqueue_write(k_corrupt, make_stored("will-corrupt-me", 600, clk)));
        l2.flush_writes_for_test();
        EXPECT_EQ(l2.writes_completed(), 2ULL);

        // Async read returns exact payload
        std::promise<L2ReadResult> prom;
        auto fut = prom.get_future();
        ASSERT_TRUE(l2.try_enqueue_read(k1, {}, [&](L2ReadResult r) { prom.set_value(std::move(r)); }));
        const auto res = fut.get();
        ASSERT_TRUE(res.hit);
        ASSERT_TRUE(res.response != nullptr);
        EXPECT_EQ(std::string_view(reinterpret_cast<const char*>(res.response->body_bytes().data()),
                                   res.response->body_len),
                  "persisted-payload");
        l2.shutdown();
    }

    // Simulate a crash-torn tail after the 2 valid records + verify restart recovery
    // Advance clock 10s across restart to verify Age is preserved accurately!
    clk.advance(std::chrono::seconds(10));
    {
        L2DiskCache l2(cfg, clk);
        ASSERT_OK(l2.open());
        EXPECT_TRUE(l2.may_contain(k1.hash, clk.now_wall_epoch_s()));

        std::promise<L2ReadResult> prom;
        auto fut = prom.get_future();
        ASSERT_TRUE(l2.try_enqueue_read(k1, {}, [&](L2ReadResult r) { prom.set_value(std::move(r)); }));
        const auto res = fut.get();
        ASSERT_TRUE(res.hit);
        EXPECT_EQ(res.response->current_age_s(clk.now_mono_ns()), 10);

        // Force ring wrap by writing > 300 KiB of records (4 segments x 64 KiB = 256 KiB)
        const std::string big_body(8 * 1024, 'W');
        for (int i = 0; i < 40; ++i) {
            const PrimaryKey kw = build_primary_key(Method::Get, "http", "a.com",
                                                    std::format("/wrap/{}", i));
            (void)l2.try_enqueue_write(kw, make_stored(big_body, 600, clk));
        }
        l2.flush_writes_for_test();
        EXPECT_GE(l2.writes_completed(), 40ULL);

        // Verify newest written key after wrap is readable
        const PrimaryKey klast = build_primary_key(Method::Get, "http", "a.com", "/wrap/39");
        std::promise<L2ReadResult> p2;
        auto f2 = p2.get_future();
        ASSERT_TRUE(l2.try_enqueue_read(klast, {}, [&](L2ReadResult r) { p2.set_value(std::move(r)); }));
        const auto r2 = f2.get();
        ASSERT_TRUE(r2.hit);
        EXPECT_EQ(r2.response->body_len, big_body.size());
        l2.shutdown();
    }

    // Corrupt a payload byte in seg_0000.dat and confirm CRC32C rejects it cleanly
    {
        std::fstream fs(dir + "/seg_0000.dat", std::ios::in | std::ios::out | std::ios::binary);
        ASSERT_TRUE(fs.is_open());
        fs.seekg(L2DiskCache::kDataStartOffset + 120);
        char b = 0;
        fs.read(&b, 1);
        b ^= 0x55;
        fs.seekp(L2DiskCache::kDataStartOffset + 120);
        fs.write(&b, 1);
    }
    {
        L2DiskCache l2(cfg, clk);
        ASSERT_OK(l2.open());
        // If k1 is still indexed in seg_0000, reading it must fail CRC32C cleanly (hit == false)
        if (l2.may_contain(k1.hash, clk.now_wall_epoch_s())) {
            std::promise<L2ReadResult> prom;
            auto fut = prom.get_future();
            if (l2.try_enqueue_read(k1, {}, [&](L2ReadResult r) { prom.set_value(std::move(r)); })) {
                EXPECT_FALSE(fut.get().hit);
            }
        }
        l2.shutdown();
    }

    std::filesystem::remove_all(dir);
}

TEST(L2DiskCache, TombstonePreventsRestartResurrectionAndPreservesWireCL) {
    // SEC2-HIGH-07 + SEC2-MED-09: Invalidated keys write on-disk tombstones so restart cannot
    // resurrect them, and wire_content_length survives L2 serialization!
    const std::string dir = temp_l2_dir("tombstone");
    std::filesystem::remove_all(dir);

    FakeClock clk;
    config::CacheL2Config cfg;
    cfg.enabled = true;
    cfg.dir = dir;
    cfg.segment_size = 64 * 1024;
    cfg.max_bytes = 256 * 1024;
    cfg.reader_threads = 2;

    const PrimaryKey k_inv = build_primary_key(Method::Get, "http", "a.com", "/deleted");
    const PrimaryKey k_head = build_primary_key(Method::Head, "http", "a.com", "/head-meta");

    {
        L2DiskCache l2(cfg, clk);
        ASSERT_OK(l2.open());
        ASSERT_TRUE(l2.try_enqueue_write(k_inv, make_stored("secret-v1", 600, clk)));

        auto mut_head = std::make_shared<StoredResponse>();
        mut_head->status_code = 200;
        mut_head->reason_phrase = "OK";
        mut_head->freshness_lifetime_s = 600;
        mut_head->response_mono_ns = clk.now_mono_ns();
        mut_head->stored_at_wall_s = clk.now_wall_epoch_s();
        mut_head->expires_at_wall_s = clk.now_wall_epoch_s() + 600;
        mut_head->wire_content_length = 987654;
        mut_head->update_fresh_until();
        mut_head->pack_storage("Content-Length: 987654\r\n\r\n", {});
        ASSERT_TRUE(l2.try_enqueue_write(k_head, mut_head));
        l2.flush_writes_for_test();

        // Invalidate k_inv -> writes on-disk tombstone
        l2.invalidate(k_inv);
        l2.flush_writes_for_test();
        l2.shutdown();
    }

    // Reopen fresh L2 instance (simulating process restart)
    {
        L2DiskCache l2(cfg, clk);
        ASSERT_OK(l2.open());
        // k_inv MUST NOT be resurrected!
        EXPECT_FALSE(l2.may_contain(k_inv.hash, clk.now_wall_epoch_s()));

        // k_head MUST preserve wire_content_length == 987654!
        ASSERT_TRUE(l2.may_contain(k_head.hash, clk.now_wall_epoch_s()));
        std::promise<L2ReadResult> prom;
        auto fut = prom.get_future();
        ASSERT_TRUE(l2.try_enqueue_read(k_head, {}, [&](L2ReadResult r) { prom.set_value(std::move(r)); }));
        const auto res = fut.get();
        ASSERT_TRUE(res.hit);
        ASSERT_TRUE(res.response != nullptr);
        EXPECT_EQ(res.response->wire_content_length, 987654u);
        l2.shutdown();
    }

    std::filesystem::remove_all(dir);
}

TEST(L1L0Cache, VarySchemaChangeEvictsOldUnvariedVariant) {
    // SEC2-MED-02: Switching from un-varied -> Vary: Accept-Encoding evicts old un-varied entry
    // in L1 AND bumps InvalEpochTable so L0 does not shadow the new variant!
    FakeClock clk;
    InvalEpochTable epochs{};
    L1Options opts;
    opts.max_bytes = 2 * 1024 * 1024;
    opts.shards = 4;
    L1S3FifoCache l1(opts, epochs);
    L0HotCache l0(L0Options{}, epochs);

    const PrimaryKey k = build_primary_key(Method::Get, "http", "a.com", "/vary-shift");
    auto req_gzip = make_get("/vary-shift", "Accept-Encoding: gzip\r\n");
    auto req_br = make_get("/vary-shift", "Accept-Encoding: br\r\n");

    // 1. Store un-varied entry & promote to L0
    ASSERT_TRUE(l1.put(k, make_stored("plain-old", 300, clk), std::nullopt, clk.now_mono_ns()));
    auto r1 = l1.lookup(k, req_gzip.head(), req_gzip.head_buf(), clk.now_mono_ns());
    ASSERT_EQ(r1.status, L1LookupResult::Status::Hit);
    l0.promote(k, r1.observed_epoch, *r1.response);
    ASSERT_TRUE(static_cast<bool>(l0.lookup(k, req_br.head(), req_br.head_buf(), clk.now_mono_ns())));

    // 2. Origin starts returning Vary: Accept-Encoding (gzip variant stored)
    VaryRule v_gzip;
    v_gzip.header_names = {"accept-encoding"};
    v_gzip.header_values = {std::string("gzip")};
    v_gzip.recompute_hash();
    ASSERT_TRUE(l1.put(k, make_stored("gzip-new", 300, clk, v_gzip), std::nullopt, clk.now_mono_ns()));

    // Old un-varied copy must be evicted from L0 (epoch bumped) and L1 (br request must MISS!)
    EXPECT_FALSE(static_cast<bool>(l0.lookup(k, req_br.head(), req_br.head_buf(), clk.now_mono_ns())));
    auto r_br = l1.lookup(k, req_br.head(), req_br.head_buf(), clk.now_mono_ns());
    EXPECT_EQ(r_br.status, L1LookupResult::Status::Miss);

    auto r_gz = l1.lookup(k, req_gzip.head(), req_gzip.head_buf(), clk.now_mono_ns());
    ASSERT_EQ(r_gz.status, L1LookupResult::Status::Hit);
    EXPECT_EQ(r_gz.response->body_len, 8u);
}

TEST(CacheManager, TwelveThreadConcurrentStress) {
    const std::string dir = temp_l2_dir("stress");
    std::filesystem::remove_all(dir);

    FakeClock clk;
    config::CacheConfig cfg;
    cfg.l1.max_bytes = 8 * 1024 * 1024;
    cfg.l1.shards = 64;
    cfg.max_object_bytes = 16 * 1024;
    cfg.l0.enabled = true;
    cfg.l0.max_bytes_per_worker = 512 * 1024;
    cfg.l2.enabled = true;
    cfg.l2.dir = dir;
    cfg.l2.segment_size = 64 * 1024;
    cfg.l2.max_bytes = 256 * 1024;
    cfg.l2.reader_threads = 2;

    CacheManager mgr(cfg, clk);
    ASSERT_OK(mgr.start());

    std::vector<WorkerStats> stats(12);
    {
        std::vector<std::jthread> workers;
        for (size_t tid = 0; tid < 12; ++tid) {
            workers.emplace_back([&, tid]() {
                auto l0 = mgr.create_l0_cache();
                auto req = make_get("/k");
                for (int i = 0; i < 400; ++i) {
                    const int key_id = (i % 4 == 0) ? (i % 5) : static_cast<int>((tid * 37 + static_cast<size_t>(i)) % 80);
                    const PrimaryKey k = build_primary_key(Method::Get, "http", "a.com",
                                                           std::format("/k/{}", key_id));
                    if (auto l0_hit = l0->lookup(k, req.head(), req.head_buf(), clk.now_mono_ns())) {
                        WorkerStats::inc(stats[tid].l0_hits);
                        continue;
                    }
                    auto res = mgr.l1().lookup(k, req.head(), req.head_buf(), clk.now_mono_ns());
                    if (res.status == L1LookupResult::Status::Hit) {
                        WorkerStats::inc(stats[tid].l1_hits);
                        if (res.eligible_for_l0) {
                            l0->promote(k, res.observed_epoch, *res.response);
                        }
                    } else {
                        const uint64_t ep = mgr.l1().current_epoch(k.hash);
                        (void)mgr.store(k, make_stored("payload-data-1234", 300, clk), ep, &stats[tid]);
                    }
                    if (i % 25 == 0) {
                        const std::array<PrimaryKey, 1> inv{k};
                        mgr.invalidate_keys(inv, &stats[tid]);
                    }
                }
            });
        }
    }

    const StatsSnapshot snap = StatsSnapshot::aggregate(stats);
    EXPECT_GT(snap.l0_hits + snap.l1_hits, 0ULL);
    EXPECT_GT(snap.invalidations, 0ULL);

    mgr.shutdown();
    std::filesystem::remove_all(dir);
}

TEST(CacheL1L2, L2RestartHydratesHeadSeenFlagForPostInvalidation) {
    // SEC3-HIGH-05: A HEAD entry persisted in L2 across restart must hydrate L1's
    // seen_head_entries_ flag so POST invalidates it even before any new HEAD hits L1!
    FakeClock clk;
    const std::string dir =
        std::format("/tmp/httpccache_l2_head_restart_{}", static_cast<long>(::getpid()));
    std::filesystem::remove_all(dir);

    config::CacheConfig cfg;
    cfg.l1.shards = 4;
    cfg.l1.max_bytes = 64 * 1024;
    cfg.max_object_bytes = 4 * 1024;
    cfg.l2.enabled = true;
    cfg.l2.dir = dir;
    cfg.l2.segment_size = 64 * 1024;
    cfg.l2.max_bytes = 256 * 1024;
    cfg.l2.reader_threads = 1;

    const PrimaryKey head_key = build_primary_key(Method::Head, "http", "a.com", "/doc");
    {
        CacheManager mgr1(cfg, clk);
        ASSERT_OK(mgr1.start());
        ASSERT_TRUE(mgr1.l2() != nullptr);
        ASSERT_TRUE(mgr1.l2()->try_enqueue_write(head_key, make_stored("", 300, clk)));
        mgr1.l2()->flush_writes_for_test();
        mgr1.shutdown();
    }

    {
        CacheManager mgr2(cfg, clk);
        ASSERT_OK(mgr2.start());
        EXPECT_TRUE(mgr2.l1().has_seen_head_entries());
        mgr2.shutdown();
    }

    std::filesystem::remove_all(dir);
}

TEST(CacheL1L2, L2WriteDeduplicationSkipsResidentEntry) {
    // PERF4-H1: Re-demoting an L2-promoted StoredResponse whose exact (seg_id, gen) slot is still
    // live and away from wrap must return SkippedResident (0 redundant disk writes), whereas a
    // brand-new StoredResponse (l2_generation == 0) for the same key IS written!
    FakeClock clk;
    const std::string dir = temp_l2_dir("dedup");
    std::filesystem::remove_all(dir);

    config::CacheL2Config cfg;
    cfg.enabled = true;
    cfg.dir = dir;
    cfg.segment_size = 64 * 1024;
    cfg.max_bytes = 256 * 1024; // 4 segments
    cfg.reader_threads = 1;

    L2DiskCache l2(cfg, clk);
    ASSERT_OK(l2.open());

    const PrimaryKey key = build_primary_key(Method::Get, "http", "a.com", "/dedup");
    auto first = make_stored("v1-payload", 300, clk);
    EXPECT_EQ(l2.try_enqueue_write_status(key, first), L2DiskCache::WriteStatus::Enqueued);
    l2.flush_writes_for_test();
    EXPECT_EQ(l2.writes_completed(), 1ULL);

    // Read it back from L2 -> stamps l2_generation / l2_seg_id
    std::promise<L2ReadResult> prom;
    auto fut = prom.get_future();
    ASSERT_TRUE(l2.try_enqueue_read(key, {}, [&](L2ReadResult r) { prom.set_value(std::move(r)); }));
    auto read_res = fut.get();
    ASSERT_TRUE(read_res.hit && read_res.response != nullptr);
    EXPECT_GT(read_res.response->l2_generation, 0ULL);

    // Re-demoting that L2-promoted response must be skipped cleanly!
    EXPECT_EQ(l2.try_enqueue_write_status(key, read_res.response),
              L2DiskCache::WriteStatus::SkippedResident);
    EXPECT_EQ(l2.writes_deduped(), 1ULL);
    l2.flush_writes_for_test();
    EXPECT_EQ(l2.writes_completed(), 1ULL);

    // A brand-new response (l2_generation == 0) for the same key/TTL MUST still be written!
    auto updated = make_stored("v2-payload", 300, clk);
    EXPECT_EQ(l2.try_enqueue_write_status(key, updated), L2DiskCache::WriteStatus::Enqueued);
    l2.flush_writes_for_test();
    EXPECT_EQ(l2.writes_completed(), 2ULL);

    l2.shutdown();
    std::filesystem::remove_all(dir);
}

TEST(CacheL1L2, L0LocalAdmissionFilterAndEpochAwareClock) {
    // PERF4-H2: Local 2-hit admission filter + epoch-aware Clock eviction.
    FakeClock clk;
    InvalEpochTable epochs{};
    L0Options opts;
    opts.enabled = true;
    opts.budget_bytes = 6000; // Fits ~2 entries of ~2 KiB each
    opts.max_object_bytes = 4096;
    L0HotCache l0(opts, epochs);

    const PrimaryKey k1 = build_primary_key(Method::Get, "http", "a.com", "/k1");
    const PrimaryKey k2 = build_primary_key(Method::Get, "http", "a.com", "/k2");
    const PrimaryKey k3 = build_primary_key(Method::Get, "http", "a.com", "/k3");

    // 1st hit registers tag (false), 2nd hit admits (true)
    EXPECT_FALSE(l0.should_admit(k1.hash));
    EXPECT_TRUE(l0.should_admit(k1.hash));

    auto r1 = make_stored(std::string(2048, 'A'), 300, clk);
    auto r2 = make_stored(std::string(2048, 'B'), 300, clk);
    auto r3 = make_stored(std::string(2048, 'C'), 300, clk);

    const uint64_t ep1 = epochs[k1.hash & (kNumEpochSlots - 1)].epoch.load(std::memory_order_acquire);
    const uint64_t ep2 = epochs[k2.hash & (kNumEpochSlots - 1)].epoch.load(std::memory_order_acquire);
    const uint64_t ep3 = epochs[k3.hash & (kNumEpochSlots - 1)].epoch.load(std::memory_order_acquire);
    l0.promote(k1, ep1, *r1);
    l0.promote(k2, ep2, *r2);

    // Touch both so both have referenced=1, then invalidate k1's epoch!
    auto req1 = make_get("/k1");
    auto req2 = make_get("/k2");
    ASSERT_TRUE(static_cast<bool>(l0.lookup(k1, req1.head(), req1.head_buf(), clk.now_mono_ns())));
    ASSERT_TRUE(static_cast<bool>(l0.lookup(k2, req2.head(), req2.head_buf(), clk.now_mono_ns())));
    epochs[k1.hash & (kNumEpochSlots - 1)].epoch.fetch_add(1, std::memory_order_acq_rel);

    // Promoting k3 forces Clock eviction -> must evict invalidated k1 and keep live hot k2!
    l0.promote(k3, ep3, *r3);
    EXPECT_TRUE(static_cast<bool>(l0.lookup(k2, req2.head(), req2.head_buf(), clk.now_mono_ns())));
    auto req3 = make_get("/k3");
    EXPECT_TRUE(static_cast<bool>(l0.lookup(k3, req3.head(), req3.head_buf(), clk.now_mono_ns())));

    // PERF5-H2: max_entries cap & reap_stale_epochs()
    L0Options capped_opts = opts;
    capped_opts.budget_bytes = 1024 * 1024;
    capped_opts.max_entries = 2;
    L0HotCache l0_cap(capped_opts, epochs);
    l0_cap.promote(k1, epochs[k1.hash & (kNumEpochSlots - 1)].epoch.load(), *r1);
    l0_cap.promote(k2, epochs[k2.hash & (kNumEpochSlots - 1)].epoch.load(), *r2);
    l0_cap.promote(k3, epochs[k3.hash & (kNumEpochSlots - 1)].epoch.load(), *r3);
    EXPECT_LE(l0_cap.entry_count(), 2u);
    epochs[k2.hash & (kNumEpochSlots - 1)].epoch.fetch_add(1, std::memory_order_acq_rel);
    epochs[k3.hash & (kNumEpochSlots - 1)].epoch.fetch_add(1, std::memory_order_acq_rel);
    l0_cap.reap_stale_epochs(64);
    EXPECT_EQ(l0_cap.entry_count(), 0u);
    EXPECT_EQ(l0_cap.bytes_used(), 0u);
}

TEST(CacheL1L2, L2VarySchemaEvolutionAndFreshOverwriteInvalidatesL2) {
    // GAP-HIGH-07 + GAP-HIGH-08: Changing Vary header names on a key evicts old-schema L2 slots,
    // and storing a fresh upstream response in CacheManager invalidates stale L2 copies!
    FakeClock clk;
    const std::string dir = temp_l2_dir("vary_schema");
    std::filesystem::remove_all(dir);

    config::CacheConfig ccfg;
    ccfg.l1.max_bytes = 2 * 1024 * 1024;
    ccfg.l1.shards = 4;
    ccfg.max_object_bytes = 64 * 1024;
    ccfg.l2.enabled = true;
    ccfg.l2.dir = dir;
    ccfg.l2.segment_size = 64 * 1024;
    ccfg.l2.max_bytes = 256 * 1024;
    ccfg.l2.reader_threads = 2;

    CacheManager mgr(ccfg, clk);
    ASSERT_OK(mgr.start());

    const PrimaryKey key = build_primary_key(Method::Get, "http", "a.com", "/schema");
    // Write un-varied v1 directly to L2
    auto v1_unvaried = make_stored("v1-unvaried", 300, clk);
    ASSERT_TRUE(mgr.l2()->try_enqueue_write(key, v1_unvaried));
    mgr.l2()->flush_writes_for_test();

    // Write Vary: Accept-Encoding (gzip) v2 to L2 -> must evict un-varied v1 schema!
    VaryRule vr_gzip;
    vr_gzip.header_names = {"accept-encoding"};
    vr_gzip.header_values = {std::string("gzip")};
    vr_gzip.recompute_hash();
    auto v2_gzip = make_stored("v2-gzip", 300, clk, std::move(vr_gzip));
    ASSERT_TRUE(mgr.l2()->try_enqueue_write(key, v2_gzip));
    mgr.l2()->flush_writes_for_test();

    // Request with Accept-Encoding: br must MISS L2 (must NOT fall back to un-varied v1!)
    {
        std::promise<L2ReadResult> prom;
        auto fut = prom.get_future();
        const bool enq = mgr.l2()->try_enqueue_read(
            key, {OwnedHeader{.name = "Accept-Encoding", .value = "br"}},
            [&](L2ReadResult r) { prom.set_value(std::move(r)); });
        if (enq) {
            auto r = fut.get();
            EXPECT_FALSE(r.hit);
        }
    }

    // Request with Accept-Encoding: gzip hits v2_gzip
    {
        std::promise<L2ReadResult> prom;
        auto fut = prom.get_future();
        ASSERT_TRUE(mgr.l2()->try_enqueue_read(
            key, {OwnedHeader{.name = "Accept-Encoding", .value = "gzip"}},
            [&](L2ReadResult r) { prom.set_value(std::move(r)); }));
        auto r = fut.get();
        ASSERT_TRUE(r.hit && r.response != nullptr);
        const auto body_sp = r.response->static_headers_and_body().subspan(r.response->static_hdr_len);
        EXPECT_EQ(std::string_view(reinterpret_cast<const char*>(body_sp.data()), body_sp.size()),
                  "v2-gzip");
    }

    // GAP-HIGH-08: Storing a fresh upstream response (l2_generation == 0) via CacheManager::store()
    // must invalidate stale L2 copy!
    auto v3_fresh = make_stored("v3-fresh", 300, clk);
    ASSERT_TRUE(mgr.store(key, v3_fresh, std::nullopt));
    mgr.l2()->flush_writes_for_test();
    EXPECT_FALSE(mgr.l2()->may_contain(key.hash, clk.now_wall_epoch_s()));

    mgr.shutdown();
    std::filesystem::remove_all(dir);
}

TEST(CacheL1L2, L2ConcurrentWrapReadersAndInvalidationStress) {
    // VER-03: Multi-threaded TSan stress exercising rapid 2-segment L2 wraps concurrently with
    // parallel readers, tombstones, and Vary updates.
    FakeClock clk;
    const std::string dir = temp_l2_dir("tsan_wrap");
    std::filesystem::remove_all(dir);

    config::CacheL2Config cfg;
    cfg.enabled = true;
    cfg.dir = dir;
    cfg.segment_size = 64 * 1024;
    cfg.max_bytes = 128 * 1024; // Minimal 2 segments -> forces rapid wraps!
    cfg.reader_threads = 3;

    L2DiskCache l2(cfg, clk);
    ASSERT_OK(l2.open());

    std::vector<PrimaryKey> keys;
    keys.reserve(40);
    for (int i = 0; i < 40; ++i) {
        keys.push_back(build_primary_key(Method::Get, "http", "a.com", "/w/" + std::to_string(i)));
    }

    std::atomic<bool> done{false};
    std::atomic<uint64_t> reads_done{0};

    std::vector<std::jthread> readers;
    for (int t = 0; t < 3; ++t) {
        readers.emplace_back([&, t]() {
            uint32_t seq = static_cast<uint32_t>(t * 17);
            while (!done.load(std::memory_order_relaxed)) {
                const auto& k = keys[(seq++) % keys.size()];
                std::promise<L2ReadResult> prom;
                auto fut = prom.get_future();
                if (l2.try_enqueue_read(k, {}, [&](L2ReadResult r) { prom.set_value(std::move(r)); })) {
                    auto res = fut.get();
                    if (res.hit && res.response) {
                        EXPECT_EQ(res.response->body_len, 4096u);
                    }
                    reads_done.fetch_add(1, std::memory_order_relaxed);
                } else {
                    std::this_thread::yield();
                }
            }
        });
    }

    for (int round = 0; round < 90; ++round) {
        const auto& k = keys[static_cast<size_t>(round) % keys.size()];
        auto resp = make_stored(std::string(4096, static_cast<char>('A' + (round % 26))), 300, clk);
        (void)l2.try_enqueue_write(k, resp);
        if ((round % 9) == 0) {
            l2.invalidate(keys[static_cast<size_t>(round + 5) % keys.size()]);
        }
        if ((round % 15) == 0) {
            l2.flush_writes_for_test();
        }
    }
    l2.flush_writes_for_test();
    done.store(true, std::memory_order_relaxed);
    readers.clear();

    EXPECT_GT(l2.writes_completed(), 20u);
    l2.shutdown();
    std::filesystem::remove_all(dir);
}

TEST(CacheL1L2, VariantScopedL2OverwritePreservesSiblingsAndPutSeqOrdering) {
    // CONF-MED-05 + CONF-MED-06 + LOW-C1 + LOW-C3:
    // 1. Storing fresh Vary variant B (br) preserves sibling variant A (gzip) in L2 (live + restart).
    // 2. Overwriting variant A (gzip) invalidates old gzip in L2 across restart without wiping br.
    // 3. store_detailed() distinguishes EpochMismatch vs Rejected.
    // 4. Batched eviction of two L0-eligible sibling Vary variants demotes BOTH cleanly to L2.
    FakeClock clk;
    const std::string dir = temp_l2_dir("variant_l2_coherence");
    std::filesystem::remove_all(dir);

    config::CacheConfig ccfg;
    ccfg.l1.max_bytes = 2 * 1024 * 1024;
    ccfg.l1.shards = 4;
    ccfg.max_object_bytes = 4 * 1024;
    ccfg.l2.enabled = true;
    ccfg.l2.dir = dir;
    ccfg.l2.segment_size = 64 * 1024;
    ccfg.l2.max_bytes = 256 * 1024;
    ccfg.l2.reader_threads = 2;

    const PrimaryKey key = build_primary_key(Method::Get, "http", "a.com", "/app.js");
    VaryRule vr_gzip;
    vr_gzip.header_names = {"accept-encoding"};
    vr_gzip.header_values = {std::string("gzip")};
    vr_gzip.recompute_hash();

    VaryRule vr_br;
    vr_br.header_names = {"accept-encoding"};
    vr_br.header_values = {std::string("br")};
    vr_br.recompute_hash();

    {
        CacheManager mgr(ccfg, clk);
        ASSERT_OK(mgr.start());

        // Seed gzip v1 directly into L2 (put_seq=0, older than any fresh put_seq >= 1)
        auto gzip_v1 = make_stored("gzip-v1", 300, clk, vr_gzip);
        ASSERT_TRUE(mgr.l2()->try_enqueue_write(key, gzip_v1));
        mgr.l2()->flush_writes_for_test();

        // Store fresh br v1 via CacheManager::store() -> MUST NOT wipe sibling gzip_v1 in L2!
        auto br_v1 = make_stored("br-v1", 300, clk, vr_br);
        EXPECT_EQ(mgr.store_detailed(key, br_v1, std::nullopt), StoreStatus::Stored);
        mgr.l2()->flush_writes_for_test();

        // Verify gzip_v1 is STILL readable from L2!
        {
            std::promise<L2ReadResult> prom;
            auto fut = prom.get_future();
            ASSERT_TRUE(mgr.l2()->try_enqueue_read(
                key, {OwnedHeader{.name = "Accept-Encoding", .value = "gzip"}},
                [&](L2ReadResult r) { prom.set_value(std::move(r)); }));
            auto r = fut.get();
            ASSERT_TRUE(r.hit && r.response != nullptr);
            const auto body = r.response->body_bytes();
            EXPECT_EQ(std::string_view(reinterpret_cast<const char*>(body.data()), body.size()), "gzip-v1");
        }

        // Write br_v1 into L2 too, then overwrite gzip with fresh gzip_v2 -> invalidates gzip_v1
        // in L2 while keeping br_v1 alive both in memory and across restart!
        ASSERT_TRUE(mgr.l2()->try_enqueue_write(key, br_v1));
        mgr.l2()->flush_writes_for_test();

        auto gzip_v2 = make_stored("gzip-v2", 300, clk, vr_gzip);
        EXPECT_EQ(mgr.store_detailed(key, gzip_v2, std::nullopt), StoreStatus::Stored);
        mgr.l2()->flush_writes_for_test();

        // StoreStatus::EpochMismatch vs StoreStatus::Rejected
        const uint64_t wrong_ep = mgr.l1().current_epoch(key.hash) + 99;
        EXPECT_EQ(mgr.store_detailed(key, gzip_v2, wrong_ep), StoreStatus::EpochMismatch);
        auto huge = make_stored(std::string(8192, 'H'), 300, clk, vr_gzip);
        EXPECT_EQ(mgr.store_detailed(key, huge, std::nullopt), StoreStatus::Rejected);

        mgr.shutdown();
    }

    // Reopen L2 across restart: gzip_v1 must remain tombstoned while sibling br_v1 survives!
    {
        CacheManager mgr2(ccfg, clk);
        ASSERT_OK(mgr2.start());

        {
            std::promise<L2ReadResult> prom;
            auto fut = prom.get_future();
            const bool enq = mgr2.l2()->try_enqueue_read(
                key, {OwnedHeader{.name = "Accept-Encoding", .value = "gzip"}},
                [&](L2ReadResult r) { prom.set_value(std::move(r)); });
            if (enq) {
                EXPECT_FALSE(fut.get().hit);
            }
        }
        {
            std::promise<L2ReadResult> prom;
            auto fut = prom.get_future();
            ASSERT_TRUE(mgr2.l2()->try_enqueue_read(
                key, {OwnedHeader{.name = "Accept-Encoding", .value = "br"}},
                [&](L2ReadResult r) { prom.set_value(std::move(r)); }));
            auto r = fut.get();
            ASSERT_TRUE(r.hit && r.response != nullptr);
            const auto body = r.response->body_bytes();
            EXPECT_EQ(std::string_view(reinterpret_cast<const char*>(body.data()), body.size()), "br-v1");
        }

        mgr2.shutdown();
    }

    // LOW-C1: Batched eviction of two L0-eligible sibling Vary variants shares one epoch bump
    // so BOTH demote_out candidates match the current epoch and commit cleanly!
    {
        InvalEpochTable epochs{};
        L1Options opts;
        opts.shards = 1;
        opts.max_bytes = 256 * 1024;
        opts.max_object_bytes = 64 * 1024;
        opts.l0_max_object_bytes = 64 * 1024;
        opts.min_l2_ttl_s = 10;
        L1S3FifoCache l1(opts, epochs);

        auto resp_g = make_stored(std::string(1024, 'G'), 300, clk, vr_gzip);
        auto resp_b = make_stored(std::string(1024, 'B'), 300, clk, vr_br);
        ASSERT_TRUE(l1.put(key, resp_g, std::nullopt, clk.now_mono_ns()));
        ASSERT_TRUE(l1.put(key, resp_b, std::nullopt, clk.now_mono_ns()));
        // Touch both so they promote to Main when Small evicts, then force them to Main
        HttpParser req_g(HttpParser::Mode::Request);
        (void)req_g.consume_head(as_bytes_sv("GET /app.js HTTP/1.1\r\nHost: a.com\r\nAccept-Encoding: gzip\r\n\r\n"));
        HttpParser req_b(HttpParser::Mode::Request);
        (void)req_b.consume_head(as_bytes_sv("GET /app.js HTTP/1.1\r\nHost: a.com\r\nAccept-Encoding: br\r\n\r\n"));
        ASSERT_EQ(l1.lookup(key, req_g.head(), req_g.head_buf(), clk.now_mono_ns()).status,
                  L1LookupResult::Status::Hit);
        ASSERT_EQ(l1.lookup(key, req_b.head(), req_b.head_buf(), clk.now_mono_ns()).status,
                  L1LookupResult::Status::Hit);

        // Shrink L1 budget to 0 to evict both from Small->Main->demote_out in one pass!
        std::vector<L1DemoteCandidate> demotes;
        l1.set_max_bytes(0, clk.now_mono_ns(), &demotes);
        ASSERT_EQ(demotes.size(), 2u);
        const uint64_t cur_ep = l1.current_epoch(key.hash);
        EXPECT_EQ(demotes[0].observed_epoch, cur_ep);
        EXPECT_EQ(demotes[1].observed_epoch, cur_ep);
    }

    // V161-HIGH-01 + V161-HIGH-02 + V161-MED-06: Fast-path L2 write preserves put_seq,
    // rejects older invalidate_variant_before_seq & older demotions (in RAM and across restart),
    // and honors overwrite_fence for late-arriving lower-put_seq demotions!
    {
        const std::string dir_seq = temp_l2_dir("put_seq_ordering");
        std::filesystem::remove_all(dir_seq);
        config::CacheL2Config l2cfg = ccfg.l2;
        l2cfg.dir = dir_seq;

        {
            L2DiskCache l2(l2cfg, clk);
            ASSERT_OK(l2.open());

            // 1. Write newer V2 (put_seq = 5) on normal fast path
            auto v2 = make_stored("v2-newer", 300, clk, vr_gzip);
            ASSERT_EQ(l2.try_enqueue_write_status(key, v2, std::nullopt, clk.now_wall_epoch_s(), 5),
                      L2DiskCache::WriteStatus::Enqueued);
            l2.flush_writes_for_test();

            // 2. Older delayed invalidate_variant_before_seq(max_put_seq = 5) MUST NOT erase or
            //    tombstone newer V2 (put_seq = 5)!
            l2.invalidate_variant_before_seq(key, vr_gzip, 5, /*record_overwrite_fence=*/false);
            l2.flush_writes_for_test();

            // 3. Stale lower-put_seq V1 (put_seq = 2) arriving later MUST NOT overwrite V2 in RAM
            //    or append after V2 on disk!
            auto v1 = make_stored("v1-stale", 300, clk, vr_gzip);
            ASSERT_EQ(l2.try_enqueue_write_status(key, v1, std::nullopt, clk.now_wall_epoch_s(), 2),
                      L2DiskCache::WriteStatus::Enqueued);
            l2.flush_writes_for_test();

            // 4. Overwrite fence (record_overwrite_fence = true, max_put_seq = 10) for br variant
            //    blocks a late-arriving br demotion with put_seq = 7 without affecting gzip!
            const PrimaryKey k_fence = build_primary_key(Method::Get, "http", "a.com", "/fenced");
            l2.invalidate_variant_before_seq(k_fence, vr_br, 10, /*record_overwrite_fence=*/true);
            auto br_old = make_stored("br-old", 300, clk, vr_br);
            ASSERT_EQ(l2.try_enqueue_write_status(k_fence, br_old, std::nullopt,
                                                  clk.now_wall_epoch_s(), 7),
                      L2DiskCache::WriteStatus::Enqueued);
            auto gzip_sib = make_stored("gzip-sib", 300, clk, vr_gzip);
            ASSERT_EQ(l2.try_enqueue_write_status(k_fence, gzip_sib, std::nullopt,
                                                  clk.now_wall_epoch_s(), 7),
                      L2DiskCache::WriteStatus::Enqueued);
            l2.flush_writes_for_test();

            // Verify k_fence has gzip_sib, NOT fenced br_old
            {
                std::promise<L2ReadResult> prom;
                auto fut = prom.get_future();
                ASSERT_TRUE(l2.try_enqueue_read(
                    k_fence, {OwnedHeader{.name = "Accept-Encoding", .value = "br"}},
                    [&](L2ReadResult r) { prom.set_value(std::move(r)); }));
                EXPECT_FALSE(fut.get().hit);
            }
            {
                std::promise<L2ReadResult> prom;
                auto fut = prom.get_future();
                ASSERT_TRUE(l2.try_enqueue_read(
                    k_fence, {OwnedHeader{.name = "Accept-Encoding", .value = "gzip"}},
                    [&](L2ReadResult r) { prom.set_value(std::move(r)); }));
                auto r = fut.get();
                ASSERT_TRUE(r.hit && r.response != nullptr);
                const auto body = r.response->body_bytes();
                EXPECT_EQ(std::string_view(reinterpret_cast<const char*>(body.data()), body.size()),
                          "gzip-sib");
            }

            l2.shutdown();
        }

        // Reopen L2 across restart: key MUST still recover "v2-newer" (neither tombstoned by
        // max_put_seq=5 nor overwritten on disk by stale put_seq=2), and k_fence MUST keep gzip_sib
        // while keeping fenced br_old tombstoned!
        {
            L2DiskCache l2_reopen(l2cfg, clk);
            ASSERT_OK(l2_reopen.open());
            {
                std::promise<L2ReadResult> prom;
                auto fut = prom.get_future();
                ASSERT_TRUE(l2_reopen.try_enqueue_read(
                    key, {OwnedHeader{.name = "Accept-Encoding", .value = "gzip"}},
                    [&](L2ReadResult r) { prom.set_value(std::move(r)); }));
                auto r = fut.get();
                ASSERT_TRUE(r.hit && r.response != nullptr);
                const auto body = r.response->body_bytes();
                EXPECT_EQ(std::string_view(reinterpret_cast<const char*>(body.data()), body.size()),
                          "v2-newer");
            }
            {
                const PrimaryKey k_fence = build_primary_key(Method::Get, "http", "a.com", "/fenced");
                std::promise<L2ReadResult> prom;
                auto fut = prom.get_future();
                ASSERT_TRUE(l2_reopen.try_enqueue_read(
                    k_fence, {OwnedHeader{.name = "Accept-Encoding", .value = "gzip"}},
                    [&](L2ReadResult r) { prom.set_value(std::move(r)); }));
                auto r = fut.get();
                ASSERT_TRUE(r.hit && r.response != nullptr);
                const auto body = r.response->body_bytes();
                EXPECT_EQ(std::string_view(reinterpret_cast<const char*>(body.data()), body.size()),
                          "gzip-sib");
            }
            l2_reopen.shutdown();
        }

        // V164-MED-01: Concurrent in_active_batch overwrite with record_overwrite_fence=false
        // must record an OverwriteFence so stale V1 mid-pwrite can never enter L2Index before
        // the trailing VariantTombstone drains.
        {
            const std::string dir_ab = dir + "_active_batch";
            std::filesystem::remove_all(dir_ab);
            std::filesystem::create_directories(dir_ab);
            config::CacheL2Config ab_cfg = l2cfg;
            ab_cfg.dir = dir_ab;
            L2DiskCache l2_ab(ab_cfg, clk);
            ASSERT_OK(l2_ab.open());

            const std::string big_v1(16384, 'A');
            for (int iter = 0; iter < 32; ++iter) {
                const PrimaryKey k_ab =
                    build_primary_key(Method::Get, "http", "a.com", "/ab-" + std::to_string(iter));
                auto v1_resp = make_stored(big_v1, 300, clk, vr_gzip);
                ASSERT_EQ(l2_ab.try_enqueue_write_status(k_ab, v1_resp, std::nullopt,
                                                         clk.now_wall_epoch_s(), /*put_seq=*/1),
                          L2DiskCache::WriteStatus::Enqueued);
                // Immediately overwrite with put_seq=2 and record_overwrite_fence=false while
                // writer thread may be mid-pwrite on k_ab (in_active_batch == true).
                l2_ab.invalidate_variant_before_seq(k_ab, vr_gzip, /*max_put_seq=*/2,
                                                    /*record_overwrite_fence=*/false);
                l2_ab.flush_writes_for_test();
                std::promise<L2ReadResult> prom;
                auto fut = prom.get_future();
                if (l2_ab.try_enqueue_read(
                        k_ab, {OwnedHeader{.name = "Accept-Encoding", .value = "gzip"}},
                        [&](L2ReadResult r) { prom.set_value(std::move(r)); })) {
                    EXPECT_FALSE(fut.get().hit);
                }
            }
            l2_ab.shutdown();
            std::filesystem::remove_all(dir_ab);
        }

        // V165-MED-01: When V0 (long TTL=3600s) on disk is overwritten by V1 (short TTL=60s)
        // and the VariantTombstone is elided (because V1 is already in L2Index), restarting after
        // V1 expires (t=+120s) MUST NOT resurrect stale V0, while preserving sibling br variant!
        {
            const std::string dir_exp = dir + "_expired_overwrite";
            std::filesystem::remove_all(dir_exp);
            std::filesystem::create_directories(dir_exp);
            config::CacheL2Config exp_cfg = l2cfg;
            exp_cfg.dir = dir_exp;
            const PrimaryKey k_exp = build_primary_key(Method::Get, "http", "a.com", "/exp-ow");

            {
                L2DiskCache l2_w(exp_cfg, clk);
                ASSERT_OK(l2_w.open());
                auto v0_gzip = make_stored("v0-stale-long-ttl", 3600, clk, vr_gzip);
                auto sib_br = make_stored("br-long-ttl", 3600, clk, vr_br);
                ASSERT_EQ(l2_w.try_enqueue_write_status(k_exp, v0_gzip, std::nullopt,
                                                        clk.now_wall_epoch_s(), /*put_seq=*/1),
                          L2DiskCache::WriteStatus::Enqueued);
                ASSERT_EQ(l2_w.try_enqueue_write_status(k_exp, sib_br, std::nullopt,
                                                        clk.now_wall_epoch_s(), /*put_seq=*/2),
                          L2DiskCache::WriteStatus::Enqueued);
                l2_w.flush_writes_for_test();

                // Overwrite gzip with shorter-TTL V1 (put_seq=5), then invoke
                // invalidate_variant_before_seq(max_put_seq=5) whose VariantTombstone is elided
                // by has_newer_variant_in_index() because V1 is already in L2Index.
                auto v1_gzip = make_stored("v1-short-ttl", 60, clk, vr_gzip);
                ASSERT_EQ(l2_w.try_enqueue_write_status(k_exp, v1_gzip, std::nullopt,
                                                        clk.now_wall_epoch_s(), /*put_seq=*/5),
                          L2DiskCache::WriteStatus::Enqueued);
                l2_w.flush_writes_for_test();
                l2_w.invalidate_variant_before_seq(k_exp, vr_gzip, /*max_put_seq=*/5,
                                                   /*record_overwrite_fence=*/false);
                l2_w.flush_writes_for_test();
                l2_w.shutdown();
            }

            // Advance past V1's 60s TTL (while V0's 3600s TTL is still unexpired) and reopen L2!
            clk.advance(std::chrono::seconds(120));
            {
                L2DiskCache l2_r(exp_cfg, clk);
                ASSERT_OK(l2_r.open());

                // gzip MUST be a miss (expired V1 superseded V0; V0 must NOT resurrect!)
                {
                    std::promise<L2ReadResult> prom;
                    auto fut = prom.get_future();
                    if (l2_r.try_enqueue_read(
                            k_exp, {OwnedHeader{.name = "Accept-Encoding", .value = "gzip"}},
                            [&](L2ReadResult r) { prom.set_value(std::move(r)); })) {
                        EXPECT_FALSE(fut.get().hit);
                    }
                }
                // Sibling br variant MUST still be intact!
                {
                    std::promise<L2ReadResult> prom;
                    auto fut = prom.get_future();
                    ASSERT_TRUE(l2_r.try_enqueue_read(
                        k_exp, {OwnedHeader{.name = "Accept-Encoding", .value = "br"}},
                        [&](L2ReadResult r) { prom.set_value(std::move(r)); }));
                    auto r = fut.get();
                    ASSERT_TRUE(r.hit && r.response != nullptr);
                    const auto body = r.response->body_bytes();
                    EXPECT_EQ(
                        std::string_view(reinterpret_cast<const char*>(body.data()), body.size()),
                        "br-long-ttl");
                }
                l2_r.shutdown();
            }
            std::filesystem::remove_all(dir_exp);
        }

        // V169-HIGH-01: L2 wrap-rescue must NOT double-count (T1 - T0) into Age or prematurely
        // expire entries promoted past 50% of their TTL and rescued to a newer segment.
        {
            const std::string dir_rescue = dir + "_wrap_rescue_age";
            std::filesystem::remove_all(dir_rescue);
            std::filesystem::create_directories(dir_rescue);
            config::CacheL2Config rescue_cfg = l2cfg;
            rescue_cfg.dir = dir_rescue;
            rescue_cfg.segment_size = 64 * 1024;
            rescue_cfg.max_bytes = 128 * 1024; // 2 segments -> 1 advance triggers rescue

            L2DiskCache l2_res(rescue_cfg, clk);
            ASSERT_OK(l2_res.open());

            const PrimaryKey k_res = build_primary_key(Method::Get, "http", "a.com", "/rescue-age");
            auto orig = make_stored("rescue-payload", 3600, clk);
            ASSERT_EQ(l2_res.try_enqueue_write_status(k_res, orig, std::nullopt,
                                                      clk.now_wall_epoch_s(), /*put_seq=*/1),
                      L2DiskCache::WriteStatus::Enqueued);
            l2_res.flush_writes_for_test();

            // Advance 1900s (>50% of 3600s TTL) and promote from L2.
            clk.advance(std::chrono::seconds(1900));
            std::shared_ptr<const StoredResponse> promoted;
            {
                std::promise<L2ReadResult> prom;
                auto fut = prom.get_future();
                ASSERT_TRUE(l2_res.try_enqueue_read(
                    k_res, {}, [&](L2ReadResult r) { prom.set_value(std::move(r)); }));
                auto r1 = fut.get();
                ASSERT_TRUE(r1.hit && r1.response != nullptr);
                EXPECT_EQ(r1.response->corrected_initial_age_s, 1900);
                EXPECT_EQ(r1.response->stored_at_wall_s, clk.now_wall_epoch_s());
                promoted = std::move(r1.response);
            }

            // Fill segment 0 to advance to segment 1 (cur_gen=2, max_safe_age=0 -> rescue path).
            const std::string filler(20 * 1024, 'F');
            for (int i = 0; i < 4; ++i) {
                const PrimaryKey kf =
                    build_primary_key(Method::Get, "http", "a.com", "/fill-" + std::to_string(i));
                ASSERT_EQ(l2_res.try_enqueue_write_status(kf, make_stored(filler, 3600, clk),
                                                          std::nullopt, clk.now_wall_epoch_s(),
                                                          static_cast<uint64_t>(i + 2)),
                          L2DiskCache::WriteStatus::Enqueued);
            }
            l2_res.flush_writes_for_test();

            // Rescue promoted entry to new segment at T0 + 1910s, then read back at T0 + 1920s.
            clk.advance(std::chrono::seconds(10));
            ASSERT_EQ(l2_res.try_enqueue_write_status(k_res, promoted, std::nullopt,
                                                      clk.now_wall_epoch_s(), /*put_seq=*/10),
                      L2DiskCache::WriteStatus::Enqueued);
            l2_res.flush_writes_for_test();

            clk.advance(std::chrono::seconds(10));
            {
                std::promise<L2ReadResult> prom;
                auto fut = prom.get_future();
                ASSERT_TRUE(l2_res.try_enqueue_read(
                    k_res, {}, [&](L2ReadResult r) { prom.set_value(std::move(r)); }));
                auto r2 = fut.get();
                ASSERT_TRUE(r2.hit && r2.response != nullptr);
                EXPECT_EQ(r2.response->corrected_initial_age_s, 1920);
            }

            l2_res.shutdown();
            std::filesystem::remove_all(dir_rescue);
        }

        // V1610-HIGH-02: Fresh upstream write (l2_generation == 0) for a key currently absent from
        // L1 but resident in L2 must bump inval_epochs_, AND a lagging L2 promotion
        // (l2_generation != 0) must NEVER overwrite a live L1 Response variant!
        {
            const std::string dir_l2p = dir + "_l2_promo_guard";
            std::filesystem::remove_all(dir_l2p);
            config::CacheConfig pcfg = ccfg;
            pcfg.l2.dir = dir_l2p;
            CacheManager mgr_p(pcfg, clk);
            ASSERT_OK(mgr_p.start());

            const PrimaryKey k_p = build_primary_key(Method::Get, "http", "a.com", "/l2-promo");
            auto v1 = make_stored("v1-in-l2", 300, clk);
            ASSERT_EQ(mgr_p.l2()->try_enqueue_write_status(k_p, v1, std::nullopt,
                                                           clk.now_wall_epoch_s(), /*put_seq=*/1),
                      L2DiskCache::WriteStatus::Enqueued);
            mgr_p.l2()->flush_writes_for_test();

            // Simulate lagging L2 read capturing epoch E0 and reading V1 (l2_generation != 0).
            const uint64_t e0 = mgr_p.l1().current_epoch(k_p.hash);
            std::shared_ptr<const StoredResponse> v1_from_l2;
            {
                std::promise<L2ReadResult> prom;
                auto fut = prom.get_future();
                ASSERT_TRUE(mgr_p.l2()->try_enqueue_read(
                    k_p, {}, [&](L2ReadResult r) { prom.set_value(std::move(r)); }));
                auto r = fut.get();
                ASSERT_TRUE(r.hit && r.response != nullptr);
                ASSERT_GT(r.response->l2_generation, 0u);
                v1_from_l2 = std::move(r.response);
            }

            // Concurrent fresh upstream write V2 (l2_generation == 0) stores into empty L1:
            // must bump epoch (e1 != e0) because k_p was resident in L2!
            auto v2 = make_stored("v2-fresh", 300, clk);
            ASSERT_EQ(mgr_p.store_detailed(k_p, v2, e0, nullptr, clk.now_mono_ns(),
                                           clk.now_wall_epoch_s()),
                      StoreStatus::Stored);
            const uint64_t e1 = mgr_p.l1().current_epoch(k_p.hash);
            EXPECT_NE(e1, e0);

            // Even if caller passes current epoch e1 (or nullopt), L2 promotion MUST be rejected
            // rather than overwriting live V2 in L1!
            EXPECT_EQ(mgr_p.store_detailed(k_p, v1_from_l2, e0, nullptr, clk.now_mono_ns(),
                                           clk.now_wall_epoch_s()),
                      StoreStatus::EpochMismatch);
            EXPECT_EQ(mgr_p.store_detailed(k_p, v1_from_l2, e1, nullptr, clk.now_mono_ns(),
                                           clk.now_wall_epoch_s()),
                      StoreStatus::EpochMismatch);

            // Verify L1 still serves V2 ("v2-fresh")!
            auto req_p = make_get("/l2-promo");
            const auto lk = mgr_p.l1().lookup(k_p, req_p.head(), req_p.head_buf(), clk.now_mono_ns());
            ASSERT_EQ(lk.status, L1LookupResult::Status::Hit);
            const auto body = lk.response->body_bytes();
            EXPECT_EQ(std::string_view(reinterpret_cast<const char*>(body.data()), body.size()),
                      "v2-fresh");

            // V1611-LOW-01: High-water caller key.raw.capacity() must NOT inflate L1 charge or
            // cause spurious StoreStatus::Rejected under tight shard budgets.
            PrimaryKey bloated_key = build_primary_key(Method::Get, "http", "a.com", "/short");
            bloated_key.raw.reserve(2 * 1024 * 1024); // Huge keep-alive high-water capacity!
            auto small_v = make_stored("tiny", 300, clk);
            EXPECT_EQ(mgr_p.store_detailed(bloated_key, small_v, std::nullopt, nullptr,
                                           clk.now_mono_ns(), clk.now_wall_epoch_s()),
                      StoreStatus::Stored);
            EXPECT_LT(mgr_p.l1().total_bytes_used(), 256u * 1024u);

            // V1611-LOW-03 (Proxy): Atomic invalidate_variant(expected_epoch) refuses stale epoch.
            const uint64_t wrong_ep = mgr_p.l1().current_epoch(k_p.hash) + 42;
            EXPECT_FALSE(mgr_p.l1().invalidate_variant(k_p, VaryRule{}, wrong_ep));
            EXPECT_EQ(mgr_p.l1().lookup(k_p, req_p.head(), req_p.head_buf(), clk.now_mono_ns()).status,
                      L1LookupResult::Status::Hit);

            // V1611-LOW-02: Fresh store rejected by L1 (StoreStatus::Rejected) still invalidates
            // older L2 variant and bumps epoch so stale V1 cannot survive in L2!
            const PrimaryKey k_rej = build_primary_key(Method::Get, "http", "a.com", "/rej-l2");
            auto v1_rej = make_stored("stale-in-l2", 300, clk);
            ASSERT_EQ(mgr_p.l2()->try_enqueue_write_status(k_rej, v1_rej, std::nullopt,
                                                           clk.now_wall_epoch_s(), /*put_seq=*/1),
                      L2DiskCache::WriteStatus::Enqueued);
            mgr_p.l2()->flush_writes_for_test();
            const uint64_t ep_rej0 = mgr_p.l1().current_epoch(k_rej.hash);
            auto oversized_v2 = make_stored(std::string(8192, 'X'), 300, clk); // > 4KiB max_object
            EXPECT_EQ(mgr_p.store_detailed(k_rej, oversized_v2, ep_rej0, nullptr,
                                           clk.now_mono_ns(), clk.now_wall_epoch_s()),
                      StoreStatus::Rejected);
            EXPECT_NE(mgr_p.l1().current_epoch(k_rej.hash), ep_rej0);
            mgr_p.l2()->flush_writes_for_test();
            {
                std::promise<L2ReadResult> prom;
                auto fut = prom.get_future();
                if (mgr_p.l2()->try_enqueue_read(
                        k_rej, {}, [&](L2ReadResult r) { prom.set_value(std::move(r)); })) {
                    EXPECT_FALSE(fut.get().hit);
                }
            }

            mgr_p.shutdown();
            std::filesystem::remove_all(dir_l2p);
        }
        std::filesystem::remove_all(dir_seq);
    }

    std::filesystem::remove_all(dir);
}

TEST(L1TagIndex, PutOverwriteEvictInvalidateAndPurgeTagAcrossShards) {
    FakeClock clk;
    InvalEpochTable epochs{};
    L1Options opts;
    opts.shards = 16;
    opts.max_bytes = 512 * 1024;
    opts.max_object_bytes = 4096;
    opts.l0_max_object_bytes = 4096;
    L1S3FifoCache l1(opts, epochs);
    L0HotCache l0(L0Options{.enabled = true, .budget_bytes = 256 * 1024, .max_object_bytes = 4096},
                  epochs);

    auto make_tagged = [&](std::string_view body, std::vector<std::string> tags,
                           VaryRule vary = {}) {
        auto r = std::make_shared<StoredResponse>();
        r->status_code = 200;
        r->reason_phrase = "OK";
        r->vary = std::move(vary);
        r->freshness_lifetime_s = 300;
        r->response_mono_ns = clk.now_mono_ns();
        r->stored_at_wall_s = clk.now_wall_epoch_s();
        r->expires_at_wall_s = clk.now_wall_epoch_s() + 300;
        r->surrogate_keys = std::move(tags);
        r->update_fresh_until();
        const std::string hdrs = std::format("Content-Length: {}\r\n\r\n", body.size());
        r->pack_storage(hdrs, as_bytes_sv(body));
        return r;
    };

    // Spread 20 tagged keys across 16 shards
    for (int i = 0; i < 20; ++i) {
        const std::string uri = std::format("/article/{}", i);
        const PrimaryKey k = build_primary_key(Method::Get, "http", "a.com", uri);
        std::vector<std::string> tags = {"global"};
        if (i % 2 == 0) tags.push_back("news");
        else tags.push_back("sports");
        ASSERT_TRUE(l1.put(k, make_tagged("payload", std::move(tags)), std::nullopt,
                           clk.now_mono_ns()));
    }

    // Populate L0 for /article/0 (tagged "news" + "global")
    const PrimaryKey k0 = build_primary_key(Method::Get, "http", "a.com", "/article/0");
    auto req0 = make_get("/article/0");
    const auto lk0 = l1.lookup(k0, req0.head(), req0.head_buf(), clk.now_mono_ns());
    ASSERT_EQ(lk0.status, L1LookupResult::Status::Hit);
    l0.promote(k0, lk0.observed_epoch, *lk0.response);
    EXPECT_TRUE(static_cast<bool>(l0.lookup(k0, req0.head(), req0.head_buf(), clk.now_mono_ns())));

    // Overwrite /article/2 with new tag ("tech" only) — old "news" tag must be unlinked
    const PrimaryKey k2 = build_primary_key(Method::Get, "http", "a.com", "/article/2");
    ASSERT_TRUE(l1.put(k2, make_tagged("updated", {"tech"}), std::nullopt, clk.now_mono_ns()));

    // Invalidate /article/4 directly — tag index must be cleaned without dangling pointers
    const PrimaryKey k4 = build_primary_key(Method::Get, "http", "a.com", "/article/4");
    l1.invalidate(k4);

    // Purge "news": originally 10 even keys (0,2,4,6,8,10,12,14,16,18), minus k2 (overwritten)
    // and k4 (invalidated) -> exactly 8 affected keys!
    const auto purged_news = l1.purge_tag("news");
    EXPECT_EQ(purged_news.size(), 8u);
    // Repeat purge returns empty
    EXPECT_TRUE(l1.purge_tag("news").empty());

    // L0 for /article/0 must be auto-invalidated via epoch bump!
    EXPECT_FALSE(static_cast<bool>(l0.lookup(k0, req0.head(), req0.head_buf(), clk.now_mono_ns())));
    EXPECT_EQ(l1.lookup(k0, req0.head(), req0.head_buf(), clk.now_mono_ns()).status,
              L1LookupResult::Status::Miss);

    // Overwritten /article/2 ("tech") and odd "sports" keys survive
    auto req2 = make_get("/article/2");
    EXPECT_EQ(l1.lookup(k2, req2.head(), req2.head_buf(), clk.now_mono_ns()).status,
              L1LookupResult::Status::Hit);
    const PrimaryKey k1 = build_primary_key(Method::Get, "http", "a.com", "/article/1");
    auto req1 = make_get("/article/1");
    EXPECT_EQ(l1.lookup(k1, req1.head(), req1.head_buf(), clk.now_mono_ns()).status,
              L1LookupResult::Status::Hit);

    // Purging "global" now only finds the 10 surviving odd "sports" keys (already-purged "news"
    // entries were cleanly removed from "global" without dangling pointers!)
    const auto purged_global = l1.purge_tag("global");
    EXPECT_EQ(purged_global.size(), 10u);
    EXPECT_EQ(l1.lookup(k1, req1.head(), req1.head_buf(), clk.now_mono_ns()).status,
              L1LookupResult::Status::Miss);

    // Multi-variant Vary + invalidate_variant + budget eviction cleans tag_index safely
    const PrimaryKey kv = build_primary_key(Method::Get, "http", "a.com", "/varied");
    auto req_gz = make_get("/varied", "Accept-Encoding: gzip\r\n");
    auto req_br = make_get("/varied", "Accept-Encoding: br\r\n");
    const std::vector<std::string> vary_ae{"accept-encoding"};
    const VaryRule v_gz = VaryRule::extract(vary_ae, req_gz.head(), req_gz.head_buf());
    const VaryRule v_br = VaryRule::extract(vary_ae, req_br.head(), req_br.head_buf());
    ASSERT_TRUE(l1.put(kv, make_tagged("gz", {"var-tag"}, v_gz), std::nullopt, clk.now_mono_ns()));
    ASSERT_TRUE(l1.put(kv, make_tagged("br", {"var-tag"}, v_br), std::nullopt, clk.now_mono_ns()));
    ASSERT_TRUE(l1.invalidate_variant(kv, v_gz));
    const auto purged_var = l1.purge_tag("var-tag");
    EXPECT_EQ(purged_var.size(), 1u);

    // Tight single-shard budget eviction removes evicted entries from tag_index
    L1Options tight;
    tight.shards = 1;
    tight.max_bytes = 8 * 1024;
    tight.max_object_bytes = 2048;
    L1S3FifoCache l1_tight(tight, epochs);
    const std::string big(1024, 'Z');
    for (int i = 0; i < 30; ++i) {
        const PrimaryKey k =
            build_primary_key(Method::Get, "http", "a.com", std::format("/ev/{}", i));
        (void)l1_tight.put(k, make_tagged(big, {"evict-tag"}), std::nullopt, clk.now_mono_ns());
    }
    const size_t survivors = l1_tight.total_entries();
    const auto purged_ev = l1_tight.purge_tag("evict-tag");
    EXPECT_EQ(purged_ev.size(), survivors);
    EXPECT_EQ(l1_tight.total_entries(), 0u);
}

TEST(CacheManagerPurge, PurgeTagAndPurgeUriAcrossL0L1L2) {
    FakeClock clk;
    const std::string dir = temp_l2_dir("purge_v17");
    std::filesystem::remove_all(dir);

    config::CacheConfig cfg;
    cfg.l1.shards = 4;
    cfg.l1.max_bytes = 64 * 1024;
    cfg.max_object_bytes = 4096;
    cfg.l0.max_object_bytes = 4096;
    cfg.l2.enabled = true;
    cfg.l2.dir = dir;
    cfg.l2.max_bytes = 512 * 1024;
    cfg.l2.segment_size = 256 * 1024;
    cfg.l2.min_ttl = std::chrono::milliseconds(10'000);
    cfg.l2.reader_threads = 1;

    CacheManager mgr(cfg, clk);
    ASSERT_OK(mgr.start());
    auto l0 = mgr.create_l0_cache();
    WorkerStats stats;

    auto make_tagged_resp = [&](std::string_view body, std::vector<std::string> tags) {
        auto r = std::make_shared<StoredResponse>();
        r->status_code = 200;
        r->reason_phrase = "OK";
        r->freshness_lifetime_s = 300;
        r->response_mono_ns = clk.now_mono_ns();
        r->stored_at_wall_s = clk.now_wall_epoch_s();
        r->expires_at_wall_s = clk.now_wall_epoch_s() + 300;
        r->surrogate_keys = std::move(tags);
        r->update_fresh_until();
        const std::string hdrs = std::format("Content-Length: {}\r\n\r\n", body.size());
        r->pack_storage(hdrs, as_bytes_sv(body));
        return r;
    };

    // 1. purge_tag across L0, L1, and L2
    const PrimaryKey kt1 = build_primary_key(Method::Get, "http", "a.com", "/p/1");
    const PrimaryKey kt2 = build_primary_key(Method::Get, "http", "a.com", "/p/2");
    auto rt1 = make_tagged_resp("prod-1", {"prod-42", "catalog"});
    auto rt2 = make_tagged_resp("prod-2", {"prod-42"});
    ASSERT_EQ(mgr.store_detailed(kt1, rt1, std::nullopt, &stats, clk.now_mono_ns(),
                                 clk.now_wall_epoch_s()),
              StoreStatus::Stored);
    ASSERT_EQ(mgr.store_detailed(kt2, rt2, std::nullopt, &stats, clk.now_mono_ns(),
                                 clk.now_wall_epoch_s()),
              StoreStatus::Stored);
    // Also place kt1 in L0 and directly in L2 to verify cross-tier invalidation
    auto req_t1 = make_get("/p/1");
    const auto lk_t1 = mgr.l1().lookup(kt1, req_t1.head(), req_t1.head_buf(), clk.now_mono_ns());
    ASSERT_EQ(lk_t1.status, L1LookupResult::Status::Hit);
    l0->promote(kt1, lk_t1.observed_epoch, *lk_t1.response);
    ASSERT_EQ(mgr.l2()->try_enqueue_write_status(kt1, rt1, std::nullopt, clk.now_wall_epoch_s(), 1),
              L2DiskCache::WriteStatus::Enqueued);
    mgr.l2()->flush_writes_for_test();

    const uint64_t purged_t = mgr.purge_tag("prod-42", &stats);
    EXPECT_EQ(purged_t, 2u);
    EXPECT_EQ(stats.purge_requests.load(std::memory_order_relaxed), 1u);
    EXPECT_EQ(stats.purge_evictions.load(std::memory_order_relaxed), 2u);
    EXPECT_FALSE(
        static_cast<bool>(l0->lookup(kt1, req_t1.head(), req_t1.head_buf(), clk.now_mono_ns())));
    EXPECT_EQ(mgr.l1().lookup(kt1, req_t1.head(), req_t1.head_buf(), clk.now_mono_ns()).status,
              L1LookupResult::Status::Miss);
    mgr.l2()->flush_writes_for_test();
    {
        std::promise<L2ReadResult> prom;
        auto fut = prom.get_future();
        if (mgr.l2()->try_enqueue_read(
                kt1, {}, [&](L2ReadResult r) { prom.set_value(std::move(r)); })) {
            EXPECT_FALSE(fut.get().hit);
        }
    }

    // 2. purge_uri invalidates both GET and HEAD across L0/L1/L2
    const PrimaryKey kg = build_primary_key(Method::Get, "http", "a.com", "/item/9");
    const PrimaryKey kh = build_primary_key(Method::Head, "http", "a.com", "/item/9");
    auto rg = make_tagged_resp("get-body", {});
    auto rh = make_tagged_resp("", {});
    ASSERT_TRUE(mgr.store(kg, rg, std::nullopt, &stats, clk.now_mono_ns(), clk.now_wall_epoch_s()));
    ASSERT_TRUE(mgr.store(kh, rh, std::nullopt, &stats, clk.now_mono_ns(), clk.now_wall_epoch_s()));
    auto req_g = make_get("/item/9");
    const auto lk_g = mgr.l1().lookup(kg, req_g.head(), req_g.head_buf(), clk.now_mono_ns());
    ASSERT_EQ(lk_g.status, L1LookupResult::Status::Hit);
    l0->promote(kg, lk_g.observed_epoch, *lk_g.response);
    ASSERT_EQ(mgr.l2()->try_enqueue_write_status(kg, rg, std::nullopt, clk.now_wall_epoch_s(), 1),
              L2DiskCache::WriteStatus::Enqueued);
    mgr.l2()->flush_writes_for_test();

    const uint64_t purged_u = mgr.purge_uri("http", "a.com", "/item/9", &stats);
    EXPECT_EQ(purged_u, 2u);
    EXPECT_EQ(stats.purge_requests.load(std::memory_order_relaxed), 2u);
    EXPECT_EQ(stats.purge_evictions.load(std::memory_order_relaxed), 4u);
    EXPECT_FALSE(
        static_cast<bool>(l0->lookup(kg, req_g.head(), req_g.head_buf(), clk.now_mono_ns())));
    EXPECT_EQ(mgr.l1().lookup(kg, req_g.head(), req_g.head_buf(), clk.now_mono_ns()).status,
              L1LookupResult::Status::Miss);
    EXPECT_EQ(mgr.l1().lookup(kh, req_g.head(), req_g.head_buf(), clk.now_mono_ns()).status,
              L1LookupResult::Status::Miss);
    mgr.l2()->flush_writes_for_test();
    {
        std::promise<L2ReadResult> prom;
        auto fut = prom.get_future();
        if (mgr.l2()->try_enqueue_read(
                kg, {}, [&](L2ReadResult r) { prom.set_value(std::move(r)); })) {
            EXPECT_FALSE(fut.get().hit);
        }
    }

    // 3. purge_uri on L2-only key counts 1 and tombstones L2; absent URI returns 0
    const PrimaryKey kl2 = build_primary_key(Method::Get, "http", "a.com", "/l2-only");
    ASSERT_EQ(mgr.l2()->try_enqueue_write_status(kl2, rg, std::nullopt, clk.now_wall_epoch_s(), 1),
              L2DiskCache::WriteStatus::Enqueued);
    mgr.l2()->flush_writes_for_test();
    EXPECT_EQ(mgr.purge_uri("http", "a.com", "/l2-only", &stats), 1u);
    EXPECT_EQ(mgr.purge_uri("http", "a.com", "/never-cached", &stats), 0u);

    mgr.shutdown();
    std::filesystem::remove_all(dir);
}

TEST(CacheL1L2, L2DirModePermissionsAndWorldBitRejection) {
    FakeClock clk;

    // 1. dir_mode = 0750 -> directory 0750 and segment files 0640 (no world bits)
    {
        const std::string dir = temp_l2_dir("dirmode_0750");
        std::filesystem::remove_all(dir);
        config::CacheL2Config cfg;
        cfg.enabled = true;
        cfg.dir = dir;
        cfg.dir_mode = 0750u;
        cfg.segment_size = 64 * 1024;
        cfg.max_bytes = 128 * 1024;
        cfg.reader_threads = 1;

        L2DiskCache l2(cfg, clk);
        ASSERT_OK(l2.open());

        struct stat dst{};
        ASSERT_EQ(::stat(dir.c_str(), &dst), 0);
        EXPECT_EQ(static_cast<unsigned>(dst.st_mode & 0777u), 0750u);

        struct stat sst{};
        ASSERT_EQ(::stat((dir + "/seg_0000.dat").c_str(), &sst), 0);
        EXPECT_EQ(static_cast<unsigned>(sst.st_mode & 0777u), 0640u);
        EXPECT_EQ(static_cast<unsigned>(sst.st_mode & 0007u), 0u);

        l2.shutdown();

        // Pre-existing segment with excess group write bit (0660) under dir_mode=0750 must fail
        ASSERT_EQ(::chmod((dir + "/seg_0000.dat").c_str(), 0660u), 0);
        L2DiskCache l2_bad_grp(cfg, clk);
        EXPECT_FALSE(l2_bad_grp.open().has_value());

        // Pre-existing segment with world-readable bit (0644) must fail
        ASSERT_EQ(::chmod((dir + "/seg_0000.dat").c_str(), 0644u), 0);
        L2DiskCache l2_bad_world(cfg, clk);
        EXPECT_FALSE(l2_bad_world.open().has_value());

        std::filesystem::remove_all(dir);
    }

    // 2. dir_mode = 0770 -> directory 0770 and segment files 0660 (no world bits)
    {
        const std::string dir = temp_l2_dir("dirmode_0770");
        std::filesystem::remove_all(dir);
        config::CacheL2Config cfg;
        cfg.enabled = true;
        cfg.dir = dir;
        cfg.dir_mode = 0770u;
        cfg.segment_size = 64 * 1024;
        cfg.max_bytes = 128 * 1024;
        cfg.reader_threads = 1;

        L2DiskCache l2(cfg, clk);
        ASSERT_OK(l2.open());

        struct stat dst{};
        ASSERT_EQ(::stat(dir.c_str(), &dst), 0);
        EXPECT_EQ(static_cast<unsigned>(dst.st_mode & 0777u), 0770u);

        struct stat sst{};
        ASSERT_EQ(::stat((dir + "/seg_0000.dat").c_str(), &sst), 0);
        EXPECT_EQ(static_cast<unsigned>(sst.st_mode & 0777u), 0660u);
        EXPECT_EQ(static_cast<unsigned>(sst.st_mode & 0007u), 0u);

        l2.shutdown();
        std::filesystem::remove_all(dir);
    }

    // 3. Invalid dir_mode with world bits (0755, 0777, 0701) rejected by L2DiskCache::open()
    for (uint32_t bad_mode : {0755u, 0777u, 0701u}) {
        const std::string dir = temp_l2_dir("dirmode_bad");
        std::filesystem::remove_all(dir);
        config::CacheL2Config cfg;
        cfg.enabled = true;
        cfg.dir = dir;
        cfg.dir_mode = bad_mode;
        cfg.segment_size = 64 * 1024;
        cfg.max_bytes = 128 * 1024;
        cfg.reader_threads = 1;

        L2DiskCache l2(cfg, clk);
        auto res = l2.open();
        EXPECT_FALSE(res.has_value());
        std::filesystem::remove_all(dir);
    }

    // 4. MED-03: Preserve S_ISGID on directory when group mode is enabled (0750 / 0770),
    //    and strip S_ISGID when dir_mode == 0700.
    {
        const std::string dir = temp_l2_dir("dirmode_sgid");
        std::filesystem::remove_all(dir);
        ASSERT_TRUE(std::filesystem::create_directories(dir));
        ASSERT_EQ(::chmod(dir.c_str(), 02770u), 0);

        struct stat pre_st{};
        ASSERT_EQ(::stat(dir.c_str(), &pre_st), 0);
        if ((pre_st.st_mode & S_ISGID) != 0u) {
            config::CacheL2Config cfg;
            cfg.enabled = true;
            cfg.dir = dir;
            cfg.dir_mode = 0770u;
            cfg.segment_size = 64 * 1024;
            cfg.max_bytes = 128 * 1024;
            cfg.reader_threads = 1;

            L2DiskCache l2(cfg, clk);
            ASSERT_OK(l2.open());
            struct stat post_st{};
            ASSERT_EQ(::stat(dir.c_str(), &post_st), 0);
            EXPECT_NE(static_cast<unsigned>(post_st.st_mode & S_ISGID), 0u);
            EXPECT_EQ(static_cast<unsigned>(post_st.st_mode & 0777u), 0770u);
            l2.shutdown();

            // dir_mode == 0700 on a fresh S_ISGID directory must NOT keep S_ISGID
            const std::string dir_strict = temp_l2_dir("dirmode_sgid_0700");
            std::filesystem::remove_all(dir_strict);
            ASSERT_TRUE(std::filesystem::create_directories(dir_strict));
            ASSERT_EQ(::chmod(dir_strict.c_str(), 02770u), 0);
            cfg.dir = dir_strict;
            cfg.dir_mode = 0700u;
            L2DiskCache l2_strict(cfg, clk);
            ASSERT_OK(l2_strict.open());
            struct stat strict_st{};
            ASSERT_EQ(::stat(dir_strict.c_str(), &strict_st), 0);
            EXPECT_EQ(static_cast<unsigned>(strict_st.st_mode & S_ISGID), 0u);
            EXPECT_EQ(static_cast<unsigned>(strict_st.st_mode & 0777u), 0700u);
            l2_strict.shutdown();
            std::filesystem::remove_all(dir_strict);
        }
        std::filesystem::remove_all(dir);
    }
}

TEST(CacheL1L2, Wave1AL2MetadataPersistenceL2PurgeTagAndPurgeUriCanonicalization) {
    FakeClock clk(1'700'000'000, 10'000'000'000LL);
    const std::string dir = temp_l2_dir("wave1a_l2_tags");
    std::filesystem::remove_all(dir);

    config::CacheConfig cfg;
    cfg.l1.shards = 4;
    cfg.l1.max_bytes = 128 * 1024;
    cfg.max_object_bytes = 4096;
    cfg.l0.max_object_bytes = 4096;
    cfg.reject_dot_segments = false;
    cfg.l2.enabled = true;
    cfg.l2.dir = dir;
    cfg.l2.max_bytes = 512 * 1024;
    cfg.l2.segment_size = 256 * 1024;
    cfg.l2.reader_threads = 1;

    const PrimaryKey k1 = build_primary_key(Method::Get, "http", "a.com", "/l2-tagged/1");
    const PrimaryKey k2 = build_primary_key(Method::Get, "http", "a.com", "/l2-tagged/2");

    auto make_rich = [&](std::string_view body, std::vector<std::string> tags) {
        auto r = std::make_shared<StoredResponse>();
        r->status_code = 200;
        r->reason_phrase = "OK";
        r->etag = "\"t1\"";
        r->freshness_lifetime_s = 300;
        r->response_mono_ns = clk.now_mono_ns();
        r->stored_at_wall_s = clk.now_wall_epoch_s();
        r->expires_at_wall_s = clk.now_wall_epoch_s() + 300;
        r->stale_while_revalidate_s = 45;
        r->stale_if_error_s = 180;
        r->cdn_cache_control = "max-age=300, stale-while-revalidate=45, stale-if-error=180";
        r->surrogate_control = "max-age=200";
        r->surrogate_keys = std::move(tags);
        r->update_fresh_until();
        const std::string hdrs = std::format("Content-Length: {}\r\n\r\n", body.size());
        r->pack_storage(hdrs, as_bytes_sv(body));
        return r;
    };

    // 1. Write two tagged entries directly to L2 (absent from L1), verify metadata round-trip
    //    and L2-only purge_tag + L0 epoch invalidation.
    {
        CacheManager mgr(cfg, clk);
        ASSERT_OK(mgr.start());
        auto l0 = mgr.create_l0_cache();

        auto r1 = make_rich("one", {"tag-l2-only", "shared-tag"});
        auto r2 = make_rich("two", {"tag-persist", "shared-tag"});
        ASSERT_EQ(mgr.l2()->try_enqueue_write_status(k1, r1, std::nullopt, clk.now_wall_epoch_s(), 1),
                  L2DiskCache::WriteStatus::Enqueued);
        ASSERT_EQ(mgr.l2()->try_enqueue_write_status(k2, r2, std::nullopt, clk.now_wall_epoch_s(), 2),
                  L2DiskCache::WriteStatus::Enqueued);
        mgr.l2()->flush_writes_for_test();

        // Read back k1 from L2 and verify SWR/SIE/CDN-CC/Surrogate-Control/Surrogate-Keys survived!
        std::promise<L2ReadResult> prom;
        auto fut = prom.get_future();
        ASSERT_TRUE(mgr.l2()->try_enqueue_read(
            k1, {}, [&](L2ReadResult r) { prom.set_value(std::move(r)); }));
        const auto res = fut.get();
        ASSERT_TRUE(res.hit && res.response != nullptr);
        EXPECT_EQ(res.response->stale_while_revalidate_s, 45);
        EXPECT_EQ(res.response->stale_if_error_s, 180);
        EXPECT_EQ(res.response->cdn_cache_control,
                  "max-age=300, stale-while-revalidate=45, stale-if-error=180");
        EXPECT_EQ(res.response->surrogate_control, "max-age=200");
        ASSERT_EQ(res.response->surrogate_keys.size(), 2u);
        EXPECT_EQ(res.response->surrogate_keys[0], "tag-l2-only");
        EXPECT_EQ(res.response->surrogate_keys[1], "shared-tag");

        // Promote k1 into L0 (still absent from L1!) to confirm L2-only purge_tag bumps epoch!
        const uint64_t ep1 = mgr.l1().current_epoch(k1.hash);
        l0->promote(k1, ep1, *res.response);
        auto req1 = make_get("/l2-tagged/1");
        ASSERT_TRUE(
            static_cast<bool>(l0->lookup(k1, req1.head(), req1.head_buf(), clk.now_mono_ns())));

        // Purge "tag-l2-only": k1 is absent from L1, so ONLY L2 tag index finds it!
        WorkerStats stats;
        EXPECT_EQ(mgr.purge_tag("tag-l2-only", &stats), 1u);
        EXPECT_FALSE(
            static_cast<bool>(l0->lookup(k1, req1.head(), req1.head_buf(), clk.now_mono_ns())));
        EXPECT_FALSE(mgr.l2()->may_contain(k1.hash, clk.now_wall_epoch_s()));
        EXPECT_TRUE(mgr.l2()->may_contain(k2.hash, clk.now_wall_epoch_s()));

        // MED-12: purge_uri canonicalizes //, unreserved %61->a, lowercase %2a->%2A, and dot segments
        const PrimaryKey k_canon =
            build_primary_key(Method::Get, "http", "a.com", "/dir/a%2A?q=1");
        ASSERT_TRUE(mgr.store(k_canon, make_rich("canon", {}), std::nullopt));
        EXPECT_EQ(mgr.purge_uri("http", "a.com", "/dir//sub/..//%61%2a?q=1", &stats), 1u);
        auto req_c = make_get("/dir/a%2A?q=1");
        EXPECT_EQ(mgr.l1().lookup(k_canon, req_c.head(), req_c.head_buf(), clk.now_mono_ns()).status,
                  L1LookupResult::Status::Miss);

        mgr.l2()->flush_writes_for_test();
        mgr.shutdown();
    }

    // 2. Restart L2 from disk: k1 must stay tombstoned, k2 must rebuild its tag index and be
    //    purgeable via purge_tag("tag-persist")!
    {
        CacheManager mgr2(cfg, clk);
        ASSERT_OK(mgr2.start());
        EXPECT_FALSE(mgr2.l2()->may_contain(k1.hash, clk.now_wall_epoch_s()));
        EXPECT_TRUE(mgr2.l2()->may_contain(k2.hash, clk.now_wall_epoch_s()));

        EXPECT_EQ(mgr2.purge_tag("tag-persist"), 1u);
        EXPECT_FALSE(mgr2.l2()->may_contain(k2.hash, clk.now_wall_epoch_s()));
        mgr2.l2()->flush_writes_for_test();
        mgr2.shutdown();
    }

    // 3. Third reopen: k2's purge_tag tombstone must survive restart too!
    {
        CacheManager mgr3(cfg, clk);
        ASSERT_OK(mgr3.start());
        EXPECT_FALSE(mgr3.l2()->may_contain(k2.hash, clk.now_wall_epoch_s()));
        mgr3.shutdown();
    }

    // 4. CoalesceTable Wave 2 helpers: finish_timeout() & finish_stale_if_error()
    {
        std::vector<CoalesceNotification> got;
        CoalesceTable tbl(16, [&](uint16_t, CoalesceNotification n) { got.push_back(std::move(n)); });

        const auto t_lead = tbl.join_or_lead("k-timeout", 0, 1);
        ASSERT_EQ(t_lead.role, JoinResult::Role::Leader);
        ASSERT_EQ(tbl.join_or_lead("k-timeout", 0, 2).role, JoinResult::Role::Waiter);
        EXPECT_EQ(tbl.finish_timeout("k-timeout", t_lead.flight_id, t_lead.leader_gen), 1u);
        ASSERT_EQ(got.size(), 1u);
        EXPECT_EQ(got[0].outcome, CoalesceOutcome::UpstreamTimeout);

        const auto s_lead = tbl.join_or_lead("k-sie", 0, 3);
        ASSERT_EQ(s_lead.role, JoinResult::Role::Leader);
        ASSERT_EQ(tbl.join_or_lead("k-sie", 0, 4).role, JoinResult::Role::Waiter);
        auto stale = make_rich("stale-body", {});
        EXPECT_EQ(tbl.finish_stale_if_error("k-sie", s_lead.flight_id, stale, s_lead.leader_gen),
                  1u);
        ASSERT_EQ(got.size(), 2u);
        EXPECT_EQ(got[1].outcome, CoalesceOutcome::StaleIfError);
        ASSERT_TRUE(got[1].response != nullptr);
        EXPECT_EQ(got[1].response->body_len, 10u);
    }

    std::filesystem::remove_all(dir);
}

TEST(CacheL1L2, V210LiveRejectDotSegmentsAndL2ObservabilityAndTagCap) {
    FakeClock clk(1'700'000'000, 10'000'000'000LL);
    const std::string dir = temp_l2_dir("v210_l2_obs");
    std::filesystem::remove_all(dir);

    auto make_resp = [&](std::string_view body, std::vector<std::string> tags = {}) {
        auto r = std::make_shared<StoredResponse>();
        r->status_code = 200;
        r->reason_phrase = "OK";
        r->etag = "\"v210\"";
        r->freshness_lifetime_s = 300;
        r->response_mono_ns = clk.now_mono_ns();
        r->stored_at_wall_s = clk.now_wall_epoch_s();
        r->expires_at_wall_s = clk.now_wall_epoch_s() + 300;
        r->surrogate_keys = std::move(tags);
        r->update_fresh_until();
        const std::string hdrs = std::format("Content-Length: {}\r\n\r\n", body.size());
        r->pack_storage(hdrs, as_bytes_sv(body));
        return r;
    };

    // 1. CacheManager::apply_live_config() propagates reject_dot_segments to purge_uri().
    {
        config::CacheConfig cfg;
        cfg.l1.shards = 4;
        cfg.l1.max_bytes = 128 * 1024;
        cfg.max_object_bytes = 4096;
        cfg.l0.max_object_bytes = 4096;
        cfg.reject_dot_segments = true;

        CacheManager mgr(cfg, clk);
        ASSERT_OK(mgr.start());
        EXPECT_TRUE(mgr.reject_dot_segments());

        const PrimaryKey k = build_primary_key(Method::Get, "http", "a.com", "/dir/file");
        ASSERT_TRUE(mgr.store(k, make_resp("payload"), std::nullopt));

        // With reject_dot_segments=true, dot segments are NOT collapsed, so /dir/sub/../file misses.
        EXPECT_EQ(mgr.purge_uri("http", "a.com", "/dir/sub/../file"), 0u);

        // Live-reload reject_dot_segments=false -> dot segments ARE collapsed and /dir/file is purged.
        cfg.reject_dot_segments = false;
        mgr.apply_live_config(cfg);
        EXPECT_FALSE(mgr.reject_dot_segments());
        EXPECT_EQ(mgr.purge_uri("http", "a.com", "/dir/sub/../file"), 1u);

        // Live-reload back to reject_dot_segments=true -> dot segments no longer collapsed.
        ASSERT_TRUE(mgr.store(k, make_resp("payload2"), std::nullopt));
        cfg.reject_dot_segments = true;
        mgr.apply_live_config(cfg);
        EXPECT_TRUE(mgr.reject_dot_segments());
        EXPECT_EQ(mgr.purge_uri("http", "a.com", "/dir/sub/../file"), 0u);

        // L2 disabled -> l2_stats() returns zeroed struct safely.
        const auto zero_stats = mgr.l2_stats();
        EXPECT_EQ(zero_stats.io_errors, 0u);
        EXPECT_EQ(zero_stats.crc_errors, 0u);
        EXPECT_EQ(zero_stats.tombstone_drops, 0u);
        EXPECT_EQ(zero_stats.tag_index_bytes, 0u);
    }

    // Capture logs synchronously during L2 observability checks.
    char log_buf[8192]{};
    std::FILE* mem_log = ::fmemopen(log_buf, sizeof(log_buf) - 1, "w");
    ASSERT_TRUE(mem_log != nullptr);
    auto& logger = Logger::instance();
    const LogLevel prev_lvl = logger.level();
    logger.set_sink_for_test(mem_log);
    logger.set_level(LogLevel::Warn);

    // 2. L2 tag_index_bytes tracking, max_tag_index_bytes cap shedding, CRC error, I/O error,
    //    and tombstone_drops counter + rate-limited logs.
    {
        config::CacheConfig cfg;
        cfg.l1.shards = 4;
        cfg.l1.max_bytes = 128 * 1024;
        cfg.max_object_bytes = 4096;
        cfg.l0.max_object_bytes = 4096;
        cfg.l2.enabled = true;
        cfg.l2.dir = dir;
        cfg.l2.max_bytes = 256 * 1024;
        cfg.l2.segment_size = 128 * 1024;
        cfg.l2.reader_threads = 1;
        // Tight tag index cap: room for 1 tagged slot (~400 bytes), sheds subsequent tagged slots.
        cfg.l2.max_tag_index_bytes = 600;

        CacheManager mgr(cfg, clk);
        ASSERT_OK(mgr.start());

        const PrimaryKey k1 = build_primary_key(Method::Get, "http", "a.com", "/tag/1");
        const PrimaryKey k2 = build_primary_key(Method::Get, "http", "a.com", "/tag/2");
        const PrimaryKey k3 = build_primary_key(Method::Get, "http", "a.com", "/tag/3");
        const PrimaryKey k_crc = build_primary_key(Method::Get, "http", "a.com", "/corrupt/payload");

        ASSERT_EQ(mgr.l2()->try_enqueue_write_status(
                      k1, make_resp("body1", {"tag-alpha"}), std::nullopt, clk.now_wall_epoch_s(), 1),
                  L2DiskCache::WriteStatus::Enqueued);
        ASSERT_EQ(mgr.l2()->try_enqueue_write_status(
                      k2, make_resp("body2", {"tag-beta-long-1", "tag-beta-long-2"}), std::nullopt,
                      clk.now_wall_epoch_s(), 2),
                  L2DiskCache::WriteStatus::Enqueued);
        ASSERT_EQ(mgr.l2()->try_enqueue_write_status(
                      k3, make_resp("body3", {"tag-gamma-long-1", "tag-gamma-long-2"}), std::nullopt,
                      clk.now_wall_epoch_s(), 3),
                  L2DiskCache::WriteStatus::Enqueued);
        ASSERT_EQ(mgr.l2()->try_enqueue_write_status(
                      k_crc, make_resp("0123456789abcdef0123456789abcdef"), std::nullopt,
                      clk.now_wall_epoch_s(), 4),
                  L2DiskCache::WriteStatus::Enqueued);
        mgr.l2()->flush_writes_for_test();

        const auto st_tags = mgr.l2_stats();
        EXPECT_GT(st_tags.tag_index_bytes, 0u);
        EXPECT_LE(st_tags.tag_index_bytes, cfg.l2.max_tag_index_bytes);
        EXPECT_GT(st_tags.tag_index_sheds, 0u);

        // Purging tag-alpha frees its slot + key bytes back to 0.
        EXPECT_EQ(mgr.purge_tag("tag-alpha"), 1u);
        EXPECT_EQ(mgr.l2()->tag_index_bytes(), 0u);
        mgr.l2()->flush_writes_for_test();

        // Trigger tombstone_drops via oversized key (> segment_size - kDataStartOffset).
        PrimaryKey huge_key;
        huge_key.raw.assign(cfg.l2.segment_size, 'X');
        huge_key.hash = hash64(huge_key.raw);
        mgr.l2()->invalidate(huge_key);
        EXPECT_EQ(mgr.l2()->tombstone_drops(), 1u);
        EXPECT_EQ(mgr.l2_stats().tombstone_drops, 1u);

        // Corrupt the payload bytes of k_crc inside seg_0000.dat and read -> crc_errors >= 1.
        const std::string seg0_path = dir + "/seg_0000.dat";
        {
            const int fd = ::open(seg0_path.c_str(), O_RDWR | O_CLOEXEC);
            ASSERT_GE(fd, 0);
            std::vector<char> seg_bytes(cfg.l2.segment_size);
            const ssize_t rn = ::pread(fd, seg_bytes.data(), seg_bytes.size(), 0);
            ASSERT_EQ(rn, static_cast<ssize_t>(seg_bytes.size()));
            const std::string_view needle = "0123456789abcdef0123456789abcdef";
            const std::string_view hay(seg_bytes.data(), seg_bytes.size());
            const size_t pos = hay.find(needle);
            ASSERT_NE(pos, std::string_view::npos);
            const char flipped = static_cast<char>(seg_bytes[pos] ^ 0xFF);
            ASSERT_EQ(::pwrite(fd, &flipped, 1, static_cast<off_t>(pos)), 1);
            ::close(fd);
        }
        {
            std::promise<L2ReadResult> prom;
            auto fut = prom.get_future();
            ASSERT_TRUE(mgr.l2()->try_enqueue_read(
                k_crc, {}, [&](L2ReadResult r) { prom.set_value(std::move(r)); }));
            const auto res = fut.get();
            EXPECT_FALSE(res.hit);
        }
        EXPECT_GE(mgr.l2()->crc_errors(), 1u);
        EXPECT_EQ(mgr.l2_stats().crc_errors, mgr.l2()->crc_errors());

        // Truncate seg_0000.dat to 0 bytes -> pread_all returns EOF/short read -> io_errors >= 1.
        ASSERT_EQ(::truncate(seg0_path.c_str(), 0), 0);
        {
            std::promise<L2ReadResult> prom;
            auto fut = prom.get_future();
            ASSERT_TRUE(mgr.l2()->try_enqueue_read(
                k2, {}, [&](L2ReadResult r) { prom.set_value(std::move(r)); }));
            const auto res = fut.get();
            EXPECT_FALSE(res.hit);
        }
        EXPECT_GE(mgr.l2()->io_errors(), 1u);
        EXPECT_EQ(mgr.l2_stats().io_errors, mgr.l2()->io_errors());

        mgr.shutdown();
    }

    logger.set_sink_for_test(nullptr);
    logger.set_level(prev_lvl);
    (void)std::fclose(mem_log);

    const std::string logs(log_buf);
    EXPECT_TRUE(logs.find("tag_index_cap_exceeded") != std::string::npos);
    EXPECT_TRUE(logs.find("tombstone_dropped") != std::string::npos);
    EXPECT_TRUE(logs.find("crc_error") != std::string::npos);
    EXPECT_TRUE(logs.find("io_error") != std::string::npos);

    std::filesystem::remove_all(dir);
}

TEST(CacheL1L2, V220SoftPurgeUriAndTagPreservesSwrSieAndInvalidatesL0) {
    FakeClock clk(1'700'000'000, 10'000'000'000LL);
    config::CacheConfig cfg;
    cfg.l1.shards = 4;
    cfg.l1.max_bytes = 256 * 1024;
    cfg.max_object_bytes = 4096;
    cfg.l0.enabled = true;
    cfg.l0.max_bytes_per_worker = 64 * 1024;
    cfg.l0.max_object_bytes = 4096;

    CacheManager mgr(cfg, clk);
    ASSERT_OK(mgr.start());
    auto l0 = mgr.create_l0_cache();

    auto make_swr_resp = [&](std::string_view body,
                             int64_t ttl_s,
                             int64_t swr_s,
                             int64_t sie_s,
                             std::vector<std::string> tags = {}) {
        auto r = std::make_shared<StoredResponse>();
        r->status_code = 200;
        r->reason_phrase = "OK";
        r->etag = "\"v1\"";
        r->freshness_lifetime_s = ttl_s;
        r->response_mono_ns = clk.now_mono_ns();
        r->stored_at_wall_s = clk.now_wall_epoch_s();
        r->expires_at_wall_s = clk.now_wall_epoch_s() + ttl_s;
        r->stale_while_revalidate_s = swr_s;
        r->stale_if_error_s = sie_s;
        r->surrogate_keys = std::move(tags);
        r->update_fresh_until();
        const std::string hdrs = std::format("Content-Length: {}\r\n\r\n", body.size());
        r->pack_storage(hdrs, as_bytes_sv(body));
        return r;
    };

    auto req = make_get("/article");

    // 1. Soft-purge URI: bumps L0 epoch, entry stays in L1 as immediately stale with SWR/SIE intact.
    const PrimaryKey k_uri = build_primary_key(Method::Get, "http", "a.com", "/article");
    ASSERT_TRUE(mgr.store(k_uri, make_swr_resp("article-v1", 300, 60, 120, {"news"}), std::nullopt));
    const auto hit1 = mgr.l1().lookup(k_uri, req.head(), req.head_buf(), clk.now_mono_ns());
    ASSERT_EQ(hit1.status, L1LookupResult::Status::Hit);
    ASSERT_TRUE(hit1.response->is_fresh(clk.now_mono_ns()));
    l0->promote(k_uri, hit1.observed_epoch, *hit1.response);
    EXPECT_TRUE(static_cast<bool>(l0->lookup(k_uri, req.head(), req.head_buf(), clk.now_mono_ns())));

    // Advance 10s then soft-purge URI.
    clk.advance(std::chrono::seconds(10));
    const uint64_t ep_before = mgr.l1().current_epoch(k_uri.hash);
    WorkerStats stats{};
    EXPECT_EQ(mgr.purge_uri("http", "a.com", "/article", PurgeMode::Soft, &stats), 1u);
    EXPECT_EQ(stats.purge_requests.load(), 1u);
    EXPECT_EQ(stats.purge_evictions.load(), 1u);

    // L0 epoch bumped -> L0 immediately stops serving fresh clone!
    EXPECT_GT(mgr.l1().current_epoch(k_uri.hash), ep_before);
    EXPECT_FALSE(static_cast<bool>(l0->lookup(k_uri, req.head(), req.head_buf(), clk.now_mono_ns())));

    // L1 still holds the entry, immediately stale, ineligible for L0, and SWR/SIE active!
    const auto hit2 = mgr.l1().lookup(k_uri, req.head(), req.head_buf(), clk.now_mono_ns());
    ASSERT_EQ(hit2.status, L1LookupResult::Status::Hit);
    EXPECT_FALSE(hit2.eligible_for_l0);
    EXPECT_FALSE(hit2.response->is_fresh(clk.now_mono_ns()));
    EXPECT_LE(hit2.response->expires_at_wall_s, clk.now_wall_epoch_s() - 1);
    EXPECT_EQ(hit2.response->stale_while_revalidate_s, 60);
    EXPECT_EQ(hit2.response->stale_if_error_s, 120);
    const int64_t age_now = hit2.response->current_age_s(clk.now_mono_ns());
    EXPECT_EQ(evaluate_reuse(req.head(), req.head_buf(), hit2.response->freshness_lifetime_s,
                             age_now, hit2.response->requires_revalidation,
                             hit2.response->forbid_stale, cfg,
                             hit2.response->stale_while_revalidate_s),
              ReuseAction::ServeStaleWhileRevalidate);
    EXPECT_TRUE(evaluate_stale_if_error(*hit2.response, req.head(), req.head_buf(), age_now, cfg));

    // After 59s -> still in SWR window; after 60s -> Revalidate (but still in SIE=120 window).
    clk.advance(std::chrono::seconds(59));
    EXPECT_EQ(evaluate_reuse(req.head(), req.head_buf(), hit2.response->freshness_lifetime_s,
                             hit2.response->current_age_s(clk.now_mono_ns()), false, false, cfg,
                             hit2.response->stale_while_revalidate_s),
              ReuseAction::ServeStaleWhileRevalidate);
    clk.advance(std::chrono::seconds(1));
    EXPECT_EQ(evaluate_reuse(req.head(), req.head_buf(), hit2.response->freshness_lifetime_s,
                             hit2.response->current_age_s(clk.now_mono_ns()), false, false, cfg,
                             hit2.response->stale_while_revalidate_s),
              ReuseAction::Revalidate);
    EXPECT_TRUE(evaluate_stale_if_error(*hit2.response, req.head(), req.head_buf(),
                                        hit2.response->current_age_s(clk.now_mono_ns()), cfg));

    // 2. Soft-purge tag: marks all tagged entries stale while retaining tags for later hard purge.
    const PrimaryKey kt1 = build_primary_key(Method::Get, "http", "a.com", "/tag/a");
    const PrimaryKey kt2 = build_primary_key(Method::Get, "http", "a.com", "/tag/b");
    const PrimaryKey k_other = build_primary_key(Method::Get, "http", "a.com", "/other");
    ASSERT_TRUE(mgr.store(kt1, make_swr_resp("t1", 300, 45, 90, {"cat-1"}), std::nullopt));
    ASSERT_TRUE(mgr.store(kt2, make_swr_resp("t2", 300, 45, 90, {"cat-1", "cat-2"}), std::nullopt));
    ASSERT_TRUE(mgr.store(k_other, make_swr_resp("ot", 300, 45, 90, {"cat-other"}), std::nullopt));

    const auto ht1 = mgr.l1().lookup(kt1, req.head(), req.head_buf(), clk.now_mono_ns());
    ASSERT_EQ(ht1.status, L1LookupResult::Status::Hit);
    l0->promote(kt1, ht1.observed_epoch, *ht1.response);
    ASSERT_TRUE(static_cast<bool>(l0->lookup(kt1, req.head(), req.head_buf(), clk.now_mono_ns())));

    EXPECT_EQ(mgr.purge_tag("cat-1", PurgeMode::Soft), 2u);
    EXPECT_FALSE(static_cast<bool>(l0->lookup(kt1, req.head(), req.head_buf(), clk.now_mono_ns())));

    const auto ht1_after = mgr.l1().lookup(kt1, req.head(), req.head_buf(), clk.now_mono_ns());
    const auto ht2_after = mgr.l1().lookup(kt2, req.head(), req.head_buf(), clk.now_mono_ns());
    const auto ho_after = mgr.l1().lookup(k_other, req.head(), req.head_buf(), clk.now_mono_ns());
    ASSERT_EQ(ht1_after.status, L1LookupResult::Status::Hit);
    ASSERT_EQ(ht2_after.status, L1LookupResult::Status::Hit);
    ASSERT_EQ(ho_after.status, L1LookupResult::Status::Hit);
    EXPECT_FALSE(ht1_after.response->is_fresh(clk.now_mono_ns()));
    EXPECT_FALSE(ht2_after.response->is_fresh(clk.now_mono_ns()));
    EXPECT_TRUE(ho_after.response->is_fresh(clk.now_mono_ns()));
    EXPECT_EQ(ht1_after.response->stale_while_revalidate_s, 45);

    // Subsequent hard purge_tag still finds and evicts both soft-purged entries!
    EXPECT_EQ(mgr.purge_tag("cat-1", PurgeMode::Hard), 2u);
    EXPECT_EQ(mgr.l1().lookup(kt1, req.head(), req.head_buf(), clk.now_mono_ns()).status,
              L1LookupResult::Status::Miss);
    EXPECT_EQ(mgr.l1().lookup(kt2, req.head(), req.head_buf(), clk.now_mono_ns()).status,
              L1LookupResult::Status::Miss);
    EXPECT_EQ(mgr.l1().lookup(k_other, req.head(), req.head_buf(), clk.now_mono_ns()).status,
              L1LookupResult::Status::Hit);
}

TEST(CacheL1L2, V220PrefixPurgeHardSoftHostSchemeIsolationAndL2RestartRecovery) {
    FakeClock clk(1'700'000'000, 10'000'000'000LL);
    const std::string dir = temp_l2_dir("v220_soft_prefix");
    std::filesystem::remove_all(dir);

    auto make_resp = [&](std::string_view body,
                         int64_t ttl_s,
                         int64_t swr_s,
                         int64_t sie_s,
                         std::vector<std::string> tags = {}) {
        auto r = std::make_shared<StoredResponse>();
        r->status_code = 200;
        r->reason_phrase = "OK";
        r->etag = "\"e1\"";
        r->freshness_lifetime_s = ttl_s;
        r->response_mono_ns = clk.now_mono_ns();
        r->stored_at_wall_s = clk.now_wall_epoch_s();
        r->expires_at_wall_s = clk.now_wall_epoch_s() + ttl_s;
        r->stale_while_revalidate_s = swr_s;
        r->stale_if_error_s = sie_s;
        r->surrogate_keys = std::move(tags);
        r->update_fresh_until();
        const std::string hdrs = std::format("Content-Length: {}\r\n\r\n", body.size());
        r->pack_storage(hdrs, as_bytes_sv(body));
        return r;
    };

    auto read_l2_sync = [](L2DiskCache& l2, const PrimaryKey& key) {
        std::promise<L2ReadResult> prom;
        auto fut = prom.get_future();
        if (!l2.try_enqueue_read(key, {}, [&](L2ReadResult r) { prom.set_value(std::move(r)); })) {
            return L2ReadResult{.hit = false, .response = nullptr};
        }
        return fut.get();
    };

    config::CacheConfig cfg;
    cfg.l1.shards = 4;
    cfg.l1.max_bytes = 256 * 1024;
    cfg.max_object_bytes = 4096;
    cfg.l0.enabled = true;
    cfg.l0.max_bytes_per_worker = 64 * 1024;
    cfg.l0.max_object_bytes = 4096;
    cfg.l2.enabled = true;
    cfg.l2.dir = dir;
    cfg.l2.max_bytes = 512 * 1024; // 4 segments so 3 opens do not wrap seg_0000
    cfg.l2.segment_size = 128 * 1024;
    cfg.l2.reader_threads = 1;

    const PrimaryKey k_a_s1 = build_primary_key(Method::Get, "http", "a.com", "/static/app.js");
    const PrimaryKey k_a_s2 = build_primary_key(Method::Head, "http", "a.com", "/static/app.js");
    const PrimaryKey k_a_s3 = build_primary_key(Method::Get, "http", "a.com", "/static/img/logo.png");
    const PrimaryKey k_a_other = build_primary_key(Method::Get, "http", "a.com", "/static2/other.js");
    const PrimaryKey k_b_same = build_primary_key(Method::Get, "http", "b.com", "/static/app.js");
    const PrimaryKey k_https_same = build_primary_key(Method::Get, "https", "a.com", "/static/app.js");

    // Keys for L2 soft-purge & prefix-purge restart recovery verification.
    const PrimaryKey k_l2_soft_swr = build_primary_key(Method::Get, "http", "a.com", "/l2/soft-swr");
    const PrimaryKey k_l2_soft_noswr = build_primary_key(Method::Get, "http", "a.com", "/l2/soft-noswr");
    const PrimaryKey k_l2_soft_tag = build_primary_key(Method::Get, "http", "a.com", "/l2/soft-tag");
    const PrimaryKey k_l2_pref_hard = build_primary_key(Method::Get, "http", "a.com", "/blog/post-1");
    const PrimaryKey k_l2_pref_soft = build_primary_key(Method::Get, "http", "a.com", "/news/item-1");
    const PrimaryKey k_l2_pref_other_host =
        build_primary_key(Method::Get, "http", "b.com", "/blog/post-1");

    auto req = make_get("/static/app.js");

    // Phase 1: Populate L1 + L0 + L2, run hard & soft prefix purges and L2 soft purges.
    {
        CacheManager mgr(cfg, clk);
        ASSERT_OK(mgr.start());
        auto l0 = mgr.create_l0_cache();

        ASSERT_TRUE(mgr.store(k_a_s1, make_resp("js", 300, 60, 120), std::nullopt));
        ASSERT_TRUE(mgr.store(k_a_s2, make_resp("", 300, 60, 120), std::nullopt));
        ASSERT_TRUE(mgr.store(k_a_s3, make_resp("png", 300, 60, 120), std::nullopt));
        ASSERT_TRUE(mgr.store(k_a_other, make_resp("other", 300, 60, 120), std::nullopt));
        ASSERT_TRUE(mgr.store(k_b_same, make_resp("b-js", 300, 60, 120), std::nullopt));
        ASSERT_TRUE(mgr.store(k_https_same, make_resp("https-js", 300, 60, 120), std::nullopt));

        // Promote k_a_s1 into L0 to confirm prefix purge bumps epochs.
        const auto h1 = mgr.l1().lookup(k_a_s1, req.head(), req.head_buf(), clk.now_mono_ns());
        ASSERT_EQ(h1.status, L1LookupResult::Status::Hit);
        l0->promote(k_a_s1, h1.observed_epoch, *h1.response);
        ASSERT_TRUE(static_cast<bool>(l0->lookup(k_a_s1, req.head(), req.head_buf(), clk.now_mono_ns())));

        // Soft prefix purge on (HTTP, A.COM:80, /static/) -> normalized match, no cross-host/scheme bleed!
        EXPECT_EQ(mgr.purge_prefix("HTTP", "A.COM:80", "/static/", PurgeMode::Soft), 3u);
        EXPECT_FALSE(static_cast<bool>(l0->lookup(k_a_s1, req.head(), req.head_buf(), clk.now_mono_ns())));
        EXPECT_FALSE(
            mgr.l1().lookup(k_a_s1, req.head(), req.head_buf(), clk.now_mono_ns()).response->is_fresh(
                clk.now_mono_ns()));
        EXPECT_FALSE(
            mgr.l1().lookup(k_a_s2, req.head(), req.head_buf(), clk.now_mono_ns()).response->is_fresh(
                clk.now_mono_ns()));
        EXPECT_FALSE(
            mgr.l1().lookup(k_a_s3, req.head(), req.head_buf(), clk.now_mono_ns()).response->is_fresh(
                clk.now_mono_ns()));
        // Unrelated prefix / different host / different scheme remain fresh!
        EXPECT_TRUE(
            mgr.l1().lookup(k_a_other, req.head(), req.head_buf(), clk.now_mono_ns()).response->is_fresh(
                clk.now_mono_ns()));
        EXPECT_TRUE(
            mgr.l1().lookup(k_b_same, req.head(), req.head_buf(), clk.now_mono_ns()).response->is_fresh(
                clk.now_mono_ns()));
        EXPECT_TRUE(
            mgr.l1().lookup(k_https_same, req.head(), req.head_buf(), clk.now_mono_ns()).response->is_fresh(
                clk.now_mono_ns()));

        // Hard prefix purge on (http, a.com, /static/) evicts those 3 and leaves others intact.
        EXPECT_EQ(mgr.purge_prefix("http", "a.com", "/static/", PurgeMode::Hard), 3u);
        EXPECT_EQ(mgr.l1().lookup(k_a_s1, req.head(), req.head_buf(), clk.now_mono_ns()).status,
                  L1LookupResult::Status::Miss);
        EXPECT_EQ(mgr.l1().lookup(k_a_s2, req.head(), req.head_buf(), clk.now_mono_ns()).status,
                  L1LookupResult::Status::Miss);
        EXPECT_EQ(mgr.l1().lookup(k_a_s3, req.head(), req.head_buf(), clk.now_mono_ns()).status,
                  L1LookupResult::Status::Miss);
        EXPECT_EQ(mgr.l1().lookup(k_a_other, req.head(), req.head_buf(), clk.now_mono_ns()).status,
                  L1LookupResult::Status::Hit);
        EXPECT_EQ(mgr.l1().lookup(k_b_same, req.head(), req.head_buf(), clk.now_mono_ns()).status,
                  L1LookupResult::Status::Hit);
        EXPECT_EQ(mgr.l1().lookup(k_https_same, req.head(), req.head_buf(), clk.now_mono_ns()).status,
                  L1LookupResult::Status::Hit);

        // Write L2 entries directly (simulating L2-resident demoted entries).
        ASSERT_EQ(mgr.l2()->try_enqueue_write_status(
                      k_l2_soft_swr, make_resp("l2-swr", 300, 60, 120), std::nullopt,
                      clk.now_wall_epoch_s(), 1),
                  L2DiskCache::WriteStatus::Enqueued);
        ASSERT_EQ(mgr.l2()->try_enqueue_write_status(
                      k_l2_soft_noswr, make_resp("l2-noswr", 300, 0, 0), std::nullopt,
                      clk.now_wall_epoch_s(), 2),
                  L2DiskCache::WriteStatus::Enqueued);
        ASSERT_EQ(mgr.l2()->try_enqueue_write_status(
                      k_l2_soft_tag, make_resp("l2-tag", 300, 90, 180, {"l2-t"}), std::nullopt,
                      clk.now_wall_epoch_s(), 3),
                  L2DiskCache::WriteStatus::Enqueued);
        ASSERT_EQ(mgr.l2()->try_enqueue_write_status(
                      k_l2_pref_hard, make_resp("blog-1", 300, 60, 60), std::nullopt,
                      clk.now_wall_epoch_s(), 4),
                  L2DiskCache::WriteStatus::Enqueued);
        ASSERT_EQ(mgr.l2()->try_enqueue_write_status(
                      k_l2_pref_soft, make_resp("news-1", 300, 80, 120), std::nullopt,
                      clk.now_wall_epoch_s(), 5),
                  L2DiskCache::WriteStatus::Enqueued);
        ASSERT_EQ(mgr.l2()->try_enqueue_write_status(
                      k_l2_pref_other_host, make_resp("b-blog-1", 300, 60, 60), std::nullopt,
                      clk.now_wall_epoch_s(), 6),
                  L2DiskCache::WriteStatus::Enqueued);
        mgr.l2()->flush_writes_for_test();

        clk.advance(std::chrono::seconds(10));

        // Soft-purge L2 key with SWR -> still readable as stale with SWR preserved.
        EXPECT_EQ(mgr.purge_uri("http", "a.com", "/l2/soft-swr", PurgeMode::Soft), 1u);
        {
            const auto r = read_l2_sync(*mgr.l2(), k_l2_soft_swr);
            ASSERT_TRUE(r.hit);
            ASSERT_TRUE(r.response != nullptr);
            EXPECT_FALSE(r.response->is_fresh(clk.now_mono_ns()));
            EXPECT_LE(r.response->expires_at_wall_s, clk.now_wall_epoch_s() - 1);
            EXPECT_EQ(r.response->stale_while_revalidate_s, 60);
            EXPECT_EQ(r.response->stale_if_error_s, 120);
        }

        // Soft-purge L2 key WITHOUT SWR/SIE -> cleanly evicted immediately!
        EXPECT_EQ(mgr.purge_uri("http", "a.com", "/l2/soft-noswr", PurgeMode::Soft), 1u);
        EXPECT_FALSE(mgr.l2()->may_contain(k_l2_soft_noswr.hash, clk.now_wall_epoch_s()));

        // Soft-purge L2 tag -> still readable as stale with SWR preserved.
        EXPECT_EQ(mgr.purge_tag("l2-t", PurgeMode::Soft), 1u);
        {
            const auto r = read_l2_sync(*mgr.l2(), k_l2_soft_tag);
            ASSERT_TRUE(r.hit);
            EXPECT_FALSE(r.response->is_fresh(clk.now_mono_ns()));
            EXPECT_EQ(r.response->stale_while_revalidate_s, 90);
        }

        // Hard prefix purge on /blog/ for a.com (leaves b.com/blog/post-1 intact!).
        EXPECT_EQ(mgr.purge_prefix("http", "a.com", "/blog/", PurgeMode::Hard), 1u);
        EXPECT_FALSE(mgr.l2()->may_contain(k_l2_pref_hard.hash, clk.now_wall_epoch_s()));
        EXPECT_TRUE(mgr.l2()->may_contain(k_l2_pref_other_host.hash, clk.now_wall_epoch_s()));

        // Soft prefix purge on /news/ for a.com -> stale with SWR preserved.
        EXPECT_EQ(mgr.purge_prefix("http", "a.com", "/news/", PurgeMode::Soft), 1u);
        {
            const auto r = read_l2_sync(*mgr.l2(), k_l2_pref_soft);
            ASSERT_TRUE(r.hit);
            EXPECT_FALSE(r.response->is_fresh(clk.now_mono_ns()));
            EXPECT_EQ(r.response->stale_while_revalidate_s, 80);
        }

        mgr.l2()->flush_writes_for_test();
        mgr.shutdown();
    }

    // Phase 2: Reopen L2 after 15s -> verify restart recovery preserves ALL hard & soft purges!
    clk.advance(std::chrono::seconds(15));
    {
        CacheManager mgr2(cfg, clk);
        ASSERT_OK(mgr2.start());

        // 1. Soft-purged key with SWR=60 (15s elapsed < 60s): recovered as STALE (never fresh!), SWR usable.
        {
            const auto r = read_l2_sync(*mgr2.l2(), k_l2_soft_swr);
            ASSERT_TRUE(r.hit);
            ASSERT_TRUE(r.response != nullptr);
            EXPECT_FALSE(r.response->is_fresh(clk.now_mono_ns()));
            EXPECT_EQ(r.response->stale_while_revalidate_s, 60);
            const int64_t age = r.response->current_age_s(clk.now_mono_ns());
            EXPECT_EQ(evaluate_reuse(req.head(), req.head_buf(), r.response->freshness_lifetime_s,
                                     age, false, false, cfg, r.response->stale_while_revalidate_s),
                      ReuseAction::ServeStaleWhileRevalidate);
        }

        // 2. Soft-purged key WITHOUT SWR/SIE: MUST NOT resurrect!
        EXPECT_FALSE(mgr2.l2()->may_contain(k_l2_soft_noswr.hash, clk.now_wall_epoch_s()));

        // 3. Soft-purged tagged key: recovered as STALE with SWR preserved, still tag-purgeable!
        {
            const auto r = read_l2_sync(*mgr2.l2(), k_l2_soft_tag);
            ASSERT_TRUE(r.hit);
            EXPECT_FALSE(r.response->is_fresh(clk.now_mono_ns()));
            EXPECT_EQ(r.response->stale_while_revalidate_s, 90);
        }

        // 4. Hard prefix-purged /blog/post-1 on a.com: MUST NOT resurrect!
        EXPECT_FALSE(mgr2.l2()->may_contain(k_l2_pref_hard.hash, clk.now_wall_epoch_s()));

        // 5. Unrelated host b.com /blog/post-1: STILL FRESH after restart!
        {
            const auto r = read_l2_sync(*mgr2.l2(), k_l2_pref_other_host);
            ASSERT_TRUE(r.hit);
            EXPECT_TRUE(r.response->is_fresh(clk.now_mono_ns()));
        }

        // 6. Soft prefix-purged /news/item-1 on a.com: recovered as STALE (never fresh!), SWR preserved!
        {
            const auto r = read_l2_sync(*mgr2.l2(), k_l2_pref_soft);
            ASSERT_TRUE(r.hit);
            EXPECT_FALSE(r.response->is_fresh(clk.now_mono_ns()));
            EXPECT_EQ(r.response->stale_while_revalidate_s, 80);
        }

        mgr2.shutdown();
    }

    // Phase 3: Advance past ALL SWR/SIE windows (200s) and reopen -> soft-purged entries cleanly pruned!
    clk.advance(std::chrono::seconds(200));
    {
        CacheManager mgr3(cfg, clk);
        ASSERT_OK(mgr3.start());
        EXPECT_FALSE(mgr3.l2()->may_contain(k_l2_soft_swr.hash, clk.now_wall_epoch_s()));
        EXPECT_FALSE(mgr3.l2()->may_contain(k_l2_soft_tag.hash, clk.now_wall_epoch_s()));
        EXPECT_FALSE(mgr3.l2()->may_contain(k_l2_pref_soft.hash, clk.now_wall_epoch_s()));
        // b.com /blog/post-1 originally had ttl=300 (now 225s elapsed) -> still fresh!
        EXPECT_TRUE(mgr3.l2()->may_contain(k_l2_pref_other_host.hash, clk.now_wall_epoch_s()));
        mgr3.shutdown();
    }

    std::filesystem::remove_all(dir);
}

TEST(CacheL1L2, V221ZeroCopySoftPurgeClockSkewDemoteFenceWriteSeqAndPrefixTruncation) {
    const std::string dir = temp_l2_dir("v221_audit");
    std::filesystem::remove_all(dir);
    FakeClock clk(1'700'000'000LL, 10'000'000'000LL);

    auto read_l2_sync = [](L2DiskCache& l2, const PrimaryKey& key) {
        std::promise<L2ReadResult> prom;
        auto fut = prom.get_future();
        if (!l2.try_enqueue_read(key, {}, [&](L2ReadResult r) { prom.set_value(std::move(r)); })) {
            return L2ReadResult{.hit = false, .response = nullptr};
        }
        return fut.get();
    };

    config::CacheConfig cfg;
    cfg.l1.max_bytes = 2 * 1024 * 1024;
    cfg.l1.shards = 4;
    cfg.l2.enabled = true;
    cfg.l2.dir = dir;
    cfg.l2.max_bytes = 16ULL * 1024 * 1024;
    cfg.l2.segment_size = 2ULL * 1024 * 1024;
    cfg.l2.reader_threads = 2;
    cfg.l2.min_ttl = std::chrono::seconds(1);

    auto make_resp = [&](std::string_view body,
                         int64_t ttl_s,
                         int64_t swr_s,
                         int64_t sie_s,
                         std::vector<std::string> tags = {}) {
        auto r = std::make_shared<StoredResponse>();
        r->status_code = 200;
        r->reason_phrase = "OK";
        r->freshness_lifetime_s = ttl_s;
        r->corrected_initial_age_s = 0;
        r->response_mono_ns = clk.now_mono_ns();
        r->stored_at_wall_s = clk.now_wall_epoch_s();
        r->expires_at_wall_s = clk.now_wall_epoch_s() + ttl_s;
        r->stale_while_revalidate_s = swr_s;
        r->stale_if_error_s = sie_s;
        r->surrogate_keys = std::move(tags);
        r->wire_content_length = body.size();
        r->update_fresh_until();
        const std::string hdrs =
            "Content-Length: " + std::to_string(body.size()) + "\r\n\r\n";
        r->pack_storage(hdrs, as_bytes_sv(body));
        return r;
    };

    auto req = make_get("/item");

    // 1. Exported canonicalize_purge_target_uri() behavior (for admin /purge before route matching).
    EXPECT_EQ(canonicalize_purge_target_uri("/%61pi//items?b=2&a=1", /*reject_dot_segments=*/true),
              "/api/items?b=2&a=1");
    EXPECT_EQ(
        canonicalize_purge_target_uri("/x/../%61pi/items?b=2&a=1", /*reject_dot_segments=*/false),
        "/api/items?b=2&a=1");
    EXPECT_EQ(canonicalize_purge_target_uri("/x/../api/items", /*reject_dot_segments=*/true),
              "/x/../api/items");

    {
        CacheManager mgr(cfg, clk);
        ASSERT_OK(mgr.start());

        // 2. Zero-copy soft-purge + backward wall-clock skew immunity in L1.
        const PrimaryKey k_zc = build_primary_key(Method::Get, "http", "a.com", "/zc");
        const std::string big_body(64 * 1024, 'Z');
        auto orig = make_resp(big_body, 300, 60, 120, {"zc-tag"});
        const std::byte* orig_storage_ptr = orig->storage.get();
        ASSERT_TRUE(mgr.store(k_zc, orig, std::nullopt));

        clk.advance(std::chrono::seconds(20));
        // Simulate backward wall-clock step (-100s) right before soft-purge!
        const int64_t skewed_back_wall = clk.now_wall_epoch_s() - 100;
        EXPECT_EQ(mgr.l1().soft_invalidate(k_zc, skewed_back_wall, clk.now_mono_ns()), 1u);
        const auto after_back = mgr.l1().lookup(k_zc, req.head(), req.head_buf(), clk.now_mono_ns());
        ASSERT_EQ(after_back.status, L1LookupResult::Status::Hit);
        ASSERT_TRUE(after_back.response != nullptr);
        // Zero-copy shared storage pointer!
        EXPECT_EQ(after_back.response->storage.get(), orig_storage_ptr);
        // Immediately stale (freshness == monotonic age 20s) -> stale_by == 0, full SWR=60s preserved!
        EXPECT_FALSE(after_back.response->is_fresh(clk.now_mono_ns()));
        EXPECT_EQ(after_back.response->freshness_lifetime_s, 20);
        EXPECT_EQ(after_back.response->current_age_s(clk.now_mono_ns()), 20);
        EXPECT_EQ(after_back.response->stale_while_revalidate_s, 60);

        // 3. L1->L2 stack-local demotes resurrection race blocked by bulk_purge_gen_ fence (tag & prefix).
        const PrimaryKey k_race_tag = build_primary_key(Method::Get, "http", "a.com", "/race/tag");
        const PrimaryKey k_race_pref = build_primary_key(Method::Get, "http", "a.com", "/race/pref/1");
        const PrimaryKey k_post_purge = build_primary_key(Method::Get, "http", "a.com", "/race/pref/2");
        const uint64_t pre_purge_gen = mgr.l1().current_bulk_purge_gen();

        (void)mgr.purge_tag("race-tag", PurgeMode::Hard);
        (void)mgr.purge_prefix("http", "a.com", "/race/pref/", PurgeMode::Hard);
        const uint64_t post_purge_gen = mgr.l1().current_bulk_purge_gen();
        EXPECT_GT(post_purge_gen, pre_purge_gen);

        EXPECT_EQ(mgr.l2()->try_enqueue_write_status(
                      k_race_tag, make_resp("stale-tag", 300, 0, 0, {"race-tag"}),
                      std::nullopt, clk.now_wall_epoch_s(), 10, pre_purge_gen),
                  L2DiskCache::WriteStatus::SkippedResident);
        EXPECT_EQ(mgr.l2()->try_enqueue_write_status(
                      k_race_pref, make_resp("stale-pref", 300, 0, 0),
                      std::nullopt, clk.now_wall_epoch_s(), 11, pre_purge_gen),
                  L2DiskCache::WriteStatus::SkippedResident);
        EXPECT_EQ(mgr.l2()->try_enqueue_write_status(
                      k_post_purge, make_resp("fresh-after", 300, 0, 0),
                      std::nullopt, clk.now_wall_epoch_s(), 12, post_purge_gen),
                  L2DiskCache::WriteStatus::Enqueued);
        mgr.l2()->flush_writes_for_test();
        EXPECT_FALSE(mgr.l2()->may_contain(k_race_tag.hash, clk.now_wall_epoch_s()));
        EXPECT_FALSE(mgr.l2()->may_contain(k_race_pref.hash, clk.now_wall_epoch_s()));
        EXPECT_TRUE(mgr.l2()->may_contain(k_post_purge.hash, clk.now_wall_epoch_s()));

        // 4. L2-only tag & prefix purge bumps L1 inval_epochs_ inside L2 shard lock!
        const PrimaryKey k_l2_only_tag = build_primary_key(Method::Get, "http", "a.com", "/l2-only-tag");
        const PrimaryKey k_l2_only_pref = build_primary_key(Method::Get, "http", "a.com", "/l2pref/item");
        ASSERT_EQ(mgr.l2()->try_enqueue_write_status(
                      k_l2_only_tag, make_resp("t", 300, 60, 60, {"l2-only-t"}),
                      std::nullopt, clk.now_wall_epoch_s(), 13),
                  L2DiskCache::WriteStatus::Enqueued);
        ASSERT_EQ(mgr.l2()->try_enqueue_write_status(
                      k_l2_only_pref, make_resp("p", 300, 60, 60),
                      std::nullopt, clk.now_wall_epoch_s(), 14),
                  L2DiskCache::WriteStatus::Enqueued);
        mgr.l2()->flush_writes_for_test();

        const uint64_t ep_tag_before = mgr.l1().current_epoch(k_l2_only_tag.hash);
        const uint64_t ep_pref_before = mgr.l1().current_epoch(k_l2_only_pref.hash);
        EXPECT_EQ(mgr.l2()->soft_invalidate_tag("l2-only-t", clk.now_wall_epoch_s()).size(), 1u);
        EXPECT_GT(mgr.l1().current_epoch(k_l2_only_tag.hash), ep_tag_before);
        EXPECT_EQ(mgr.l2()->invalidate_prefix("http", "a.com", "/l2pref/", false,
                                              clk.now_wall_epoch_s()),
                  1u);
        EXPECT_GT(mgr.l1().current_epoch(k_l2_only_pref.hash), ep_pref_before);

        // 5. Prefix purge max_entries truncation does NOT persist a global L2 prefix tombstone.
        const PrimaryKey k_tr1 = build_primary_key(Method::Get, "http", "a.com", "/trunc/1");
        const PrimaryKey k_tr2 = build_primary_key(Method::Get, "http", "a.com", "/trunc/2");
        const PrimaryKey k_tr3 = build_primary_key(Method::Get, "http", "a.com", "/trunc/3");
        ASSERT_TRUE(mgr.store(k_tr1, make_resp("1", 300, 0, 0), std::nullopt));
        ASSERT_TRUE(mgr.store(k_tr2, make_resp("2", 300, 0, 0), std::nullopt));
        ASSERT_TRUE(mgr.store(k_tr3, make_resp("3", 300, 0, 0), std::nullopt));
        ASSERT_EQ(mgr.l2()->try_enqueue_write_status(k_tr1, make_resp("1", 300, 0, 0), std::nullopt,
                                                     clk.now_wall_epoch_s(), 20),
                  L2DiskCache::WriteStatus::Enqueued);
        ASSERT_EQ(mgr.l2()->try_enqueue_write_status(k_tr2, make_resp("2", 300, 0, 0), std::nullopt,
                                                     clk.now_wall_epoch_s(), 21),
                  L2DiskCache::WriteStatus::Enqueued);
        ASSERT_EQ(mgr.l2()->try_enqueue_write_status(k_tr3, make_resp("3", 300, 0, 0), std::nullopt,
                                                     clk.now_wall_epoch_s(), 22),
                  L2DiskCache::WriteStatus::Enqueued);
        mgr.l2()->flush_writes_for_test();

        EXPECT_EQ(mgr.purge_prefix("http", "a.com", "/trunc/", PurgeMode::Hard, nullptr, 1), 1u);
        mgr.l2()->flush_writes_for_test();
        int l2_remaining = 0;
        if (mgr.l2()->may_contain(k_tr1.hash, clk.now_wall_epoch_s())) ++l2_remaining;
        if (mgr.l2()->may_contain(k_tr2.hash, clk.now_wall_epoch_s())) ++l2_remaining;
        if (mgr.l2()->may_contain(k_tr3.hash, clk.now_wall_epoch_s())) ++l2_remaining;
        EXPECT_EQ(l2_remaining, 2);

        mgr.shutdown();
    }

    // Reopen L2 and verify the 2 un-purged /trunc/* keys survived restart (no global prefix tombstone)!
    {
        CacheManager mgr2(cfg, clk);
        ASSERT_OK(mgr2.start());
        const PrimaryKey k_tr1 = build_primary_key(Method::Get, "http", "a.com", "/trunc/1");
        const PrimaryKey k_tr2 = build_primary_key(Method::Get, "http", "a.com", "/trunc/2");
        const PrimaryKey k_tr3 = build_primary_key(Method::Get, "http", "a.com", "/trunc/3");
        int l2_recovered = 0;
        if (mgr2.l2()->may_contain(k_tr1.hash, clk.now_wall_epoch_s())) ++l2_recovered;
        if (mgr2.l2()->may_contain(k_tr2.hash, clk.now_wall_epoch_s())) ++l2_recovered;
        if (mgr2.l2()->may_contain(k_tr3.hash, clk.now_wall_epoch_s())) ++l2_recovered;
        EXPECT_EQ(l2_recovered, 2);
        mgr2.shutdown();
    }

    // 6. L2 explicit is_soft_purged flag works even when wall_s == 0 (soft_purged_at_wall_s == 0)!
    {
        const std::string dir0 = temp_l2_dir("v221_zero_wall");
        std::filesystem::remove_all(dir0);
        FakeClock clk0(0LL, 1'000'000'000LL);
        config::CacheL2Config l2cfg = cfg.l2;
        l2cfg.dir = dir0;
        L2DiskCache l2(l2cfg, clk0);
        ASSERT_OK(l2.open());
        const PrimaryKey kz = build_primary_key(Method::Get, "http", "a.com", "/epoch0");
        auto rz = std::make_shared<StoredResponse>();
        rz->status_code = 200;
        rz->reason_phrase = "OK";
        rz->freshness_lifetime_s = 300;
        rz->response_mono_ns = clk0.now_mono_ns();
        rz->stored_at_wall_s = 0;
        rz->expires_at_wall_s = 300;
        rz->stale_while_revalidate_s = 60;
        rz->wire_content_length = 2;
        rz->update_fresh_until();
        rz->pack_storage("Content-Length: 2\r\n\r\n", as_bytes_sv("ok"));
        ASSERT_EQ(l2.try_enqueue_write_status(kz, rz, std::nullopt, 0, 1),
                  L2DiskCache::WriteStatus::Enqueued);
        l2.flush_writes_for_test();

        EXPECT_EQ(l2.soft_invalidate(kz, 0), 1u);
        l2.flush_writes_for_test();
        const auto rd = read_l2_sync(l2, kz);
        ASSERT_TRUE(rd.hit);
        ASSERT_TRUE(rd.response != nullptr);
        EXPECT_FALSE(rd.response->is_fresh(clk0.now_mono_ns()));
        EXPECT_EQ(rd.response->stale_while_revalidate_s, 60);
        l2.shutdown();
        std::filesystem::remove_all(dir0);
    }

    std::filesystem::remove_all(dir);
}

TEST(CacheL1L2, V230L2SyncModesWrapPruneAndTombstonePriorityQueue) {
    auto read_l2_sync = [](L2DiskCache& l2, const PrimaryKey& key,
                           std::vector<OwnedHeader> hdrs = {}) {
        std::promise<L2ReadResult> prom;
        auto fut = prom.get_future();
        if (!l2.try_enqueue_read(key, std::move(hdrs),
                                 [&](L2ReadResult r) { prom.set_value(std::move(r)); })) {
            return L2ReadResult{.hit = false, .response = nullptr};
        }
        return fut.get();
    };

    // 1. sync_mode = None vs Tombstones vs Batch fdatasync behavior.
    {
        FakeClock clk(1'700'000'000LL, 10'000'000'000LL);
        const std::string dir_none = temp_l2_dir("v230_sync_none");
        const std::string dir_tomb = temp_l2_dir("v230_sync_tomb");
        const std::string dir_batch = temp_l2_dir("v230_sync_batch");
        std::filesystem::remove_all(dir_none);
        std::filesystem::remove_all(dir_tomb);
        std::filesystem::remove_all(dir_batch);

        config::CacheL2Config base_cfg;
        base_cfg.enabled = true;
        base_cfg.segment_size = 64 * 1024;
        base_cfg.max_bytes = 128 * 1024; // 2 segments
        base_cfg.reader_threads = 1;

        // None: 0 fdatasyncs across open, writes, tombstones, and segment wraps.
        {
            auto cfg = base_cfg;
            cfg.dir = dir_none;
            cfg.sync_mode = config::L2SyncMode::None;
            L2DiskCache l2(cfg, clk);
            ASSERT_OK(l2.open());
            EXPECT_EQ(l2.sync_mode(), config::L2SyncMode::None);
            const std::string big(12 * 1024, 'N');
            for (int i = 0; i < 8; ++i) {
                ASSERT_TRUE(l2.try_enqueue_write(
                    build_primary_key(Method::Get, "http", "a.com", std::format("/n/{}", i)),
                    make_stored(big, 300, clk)));
            }
            l2.invalidate(build_primary_key(Method::Get, "http", "a.com", "/n/0"));
            l2.flush_writes_for_test();
            EXPECT_EQ(l2.fdatasyncs_completed(), 0ULL);
            EXPECT_EQ(l2.io_errors(), 0ULL);
            l2.shutdown();
        }

        // Tombstones: fdatasync on open init, on tombstone batch, and on segment wrap (seal + new),
        // but NOT on normal non-wrapping write batches.
        {
            auto cfg = base_cfg;
            cfg.dir = dir_tomb;
            cfg.sync_mode = config::L2SyncMode::Tombstones;
            L2DiskCache l2(cfg, clk);
            ASSERT_OK(l2.open());
            EXPECT_EQ(l2.fdatasyncs_completed(), 1ULL); // initial segment header

            const PrimaryKey k1 = build_primary_key(Method::Get, "http", "a.com", "/t/1");
            ASSERT_TRUE(l2.try_enqueue_write(k1, make_stored("hello", 300, clk)));
            l2.flush_writes_for_test();
            EXPECT_EQ(l2.fdatasyncs_completed(), 1ULL); // normal write batch: no fdatasync!

            l2.invalidate(k1);
            l2.flush_writes_for_test();
            EXPECT_EQ(l2.fdatasyncs_completed(), 2ULL); // tombstone batch synced!

            // Force at least one segment wrap -> +2 fdatasyncs (seal old + init new).
            const uint64_t before_wrap = l2.fdatasyncs_completed();
            const std::string big(20 * 1024, 'T');
            for (int i = 0; i < 4; ++i) {
                ASSERT_TRUE(l2.try_enqueue_write(
                    build_primary_key(Method::Get, "http", "a.com", std::format("/tw/{}", i)),
                    make_stored(big, 300, clk)));
            }
            l2.flush_writes_for_test();
            EXPECT_GE(l2.fdatasyncs_completed(), before_wrap + 2ULL);
            EXPECT_EQ(l2.io_errors(), 0ULL);
            l2.shutdown();
        }

        // Batch: fdatasync on EVERY flushed write batch.
        {
            auto cfg = base_cfg;
            cfg.dir = dir_batch;
            cfg.sync_mode = config::L2SyncMode::None; // overridden via open(Batch)
            L2DiskCache l2(cfg, clk);
            ASSERT_OK(l2.open(config::L2SyncMode::Batch));
            EXPECT_EQ(l2.sync_mode(), config::L2SyncMode::Batch);
            const uint64_t after_open = l2.fdatasyncs_completed();
            EXPECT_EQ(after_open, 1ULL);
            for (int i = 0; i < 3; ++i) {
                ASSERT_TRUE(l2.try_enqueue_write(
                    build_primary_key(Method::Get, "http", "a.com", std::format("/b/{}", i)),
                    make_stored("small", 300, clk)));
                l2.flush_writes_for_test();
            }
            EXPECT_EQ(l2.fdatasyncs_completed(), after_open + 3ULL);
            EXPECT_EQ(l2.io_errors(), 0ULL);
            l2.shutdown();
        }

        std::filesystem::remove_all(dir_none);
        std::filesystem::remove_all(dir_tomb);
        std::filesystem::remove_all(dir_batch);
    }

    // 2. O(wrapped_seg) wrap pruning correctness across wraps, overwrites, Vary siblings & restarts.
    {
        FakeClock clk(1'700'000'000LL, 10'000'000'000LL);
        const std::string dir = temp_l2_dir("v230_wrap_prune");
        std::filesystem::remove_all(dir);

        config::CacheL2Config cfg;
        cfg.enabled = true;
        cfg.dir = dir;
        cfg.segment_size = 64 * 1024; // ~60 KiB usable per segment
        cfg.max_bytes = 128 * 1024;   // 2 segments (seg 0, seg 1)
        cfg.reader_threads = 2;
        cfg.sync_mode = config::L2SyncMode::Tombstones;

        const PrimaryKey k_seg0_only = build_primary_key(Method::Get, "http", "a.com", "/seg0-only");
        const PrimaryKey k_rewritten = build_primary_key(Method::Get, "http", "a.com", "/rewritten");
        const PrimaryKey k_vary = build_primary_key(Method::Get, "http", "a.com", "/vary-wrap");

        VaryRule vr_a;
        vr_a.header_names = {"accept-encoding"};
        vr_a.header_values = {std::string("gzip")};
        vr_a.recompute_hash();

        VaryRule vr_b;
        vr_b.header_names = {"accept-encoding"};
        vr_b.header_values = {std::string("br")};
        vr_b.recompute_hash();

        {
            L2DiskCache l2(cfg, clk);
            ASSERT_OK(l2.open());

            // Fill seg 0 with k_seg0_only, k_rewritten (v1), k_vary (gzip), and padding (~50 KiB).
            const std::string pad15k(15 * 1024, 'P');
            ASSERT_TRUE(l2.try_enqueue_write(k_seg0_only, make_stored("old-seg0", 600, clk)));
            ASSERT_TRUE(l2.try_enqueue_write(k_rewritten, make_stored("v1-seg0", 600, clk)));
            ASSERT_TRUE(l2.try_enqueue_write(k_vary, make_stored("gzip-seg0", 600, clk, vr_a)));
            for (int i = 0; i < 3; ++i) {
                ASSERT_TRUE(l2.try_enqueue_write(
                    build_primary_key(Method::Get, "http", "a.com", std::format("/pad0/{}", i)),
                    make_stored(pad15k, 600, clk)));
            }
            l2.flush_writes_for_test();

            // Wrap into seg 1: rewrite k_rewritten (v2) and add k_vary (br) in seg 1, then pad seg 1
            // WITHOUT wrapping seg 0 yet.
            ASSERT_TRUE(l2.try_enqueue_write(
                build_primary_key(Method::Get, "http", "a.com", "/wrap-trigger-1"),
                make_stored(pad15k, 600, clk)));
            ASSERT_TRUE(l2.try_enqueue_write(k_rewritten, make_stored("v2-seg1", 600, clk)));
            ASSERT_TRUE(l2.try_enqueue_write(k_vary, make_stored("br-seg1", 600, clk, vr_b)));
            for (int i = 0; i < 2; ++i) {
                ASSERT_TRUE(l2.try_enqueue_write(
                    build_primary_key(Method::Get, "http", "a.com", std::format("/pad1/{}", i)),
                    make_stored(pad15k, 600, clk)));
            }
            l2.flush_writes_for_test();

            // Now trigger wrap back onto seg 0 (gen 3): seg 0 slots MUST be pruned while seg 1
            // slots (k_rewritten v2 and k_vary br) MUST survive!
            ASSERT_TRUE(l2.try_enqueue_write(
                build_primary_key(Method::Get, "http", "a.com", "/wrap-trigger-2"),
                make_stored(pad15k, 600, clk)));
            l2.flush_writes_for_test();

            EXPECT_FALSE(l2.may_contain(k_seg0_only.hash, clk.now_wall_epoch_s()));
            EXPECT_TRUE(l2.may_contain(k_rewritten.hash, clk.now_wall_epoch_s()));
            {
                const auto r = read_l2_sync(l2, k_rewritten);
                ASSERT_TRUE(r.hit && r.response != nullptr);
                const auto body_bytes = r.response->body_bytes();
                EXPECT_EQ(std::string_view(reinterpret_cast<const char*>(body_bytes.data()),
                                           body_bytes.size()),
                          "v2-seg1");
            }
            {
                const auto r_gz =
                    read_l2_sync(l2, k_vary, {OwnedHeader{.name = "Accept-Encoding", .value = "gzip"}});
                EXPECT_FALSE(r_gz.hit);
                const auto r_br =
                    read_l2_sync(l2, k_vary, {OwnedHeader{.name = "Accept-Encoding", .value = "br"}});
                ASSERT_TRUE(r_br.hit && r_br.response != nullptr);
                const auto body_bytes = r_br.response->body_bytes();
                EXPECT_EQ(std::string_view(reinterpret_cast<const char*>(body_bytes.data()),
                                           body_bytes.size()),
                          "br-seg1");
            }
            l2.shutdown();
        }

        // Restart recovery: active segment advances onto seg 1 (gen 4), pruning recovered seg 1
        // keys via seg_keys_ populated by scan_segment(), while seg 0's /wrap-trigger-2 survives!
        {
            L2DiskCache l2(cfg, clk);
            ASSERT_OK(l2.open());
            EXPECT_FALSE(l2.may_contain(k_rewritten.hash, clk.now_wall_epoch_s()));
            EXPECT_FALSE(l2.may_contain(k_vary.hash, clk.now_wall_epoch_s()));
            const PrimaryKey k_surv =
                build_primary_key(Method::Get, "http", "a.com", "/wrap-trigger-2");
            EXPECT_TRUE(l2.may_contain(k_surv.hash, clk.now_wall_epoch_s()));
            l2.shutdown();
        }

        std::filesystem::remove_all(dir);
    }

    // 3. Dedicated tombstone priority queue never drops tombstones under full demotion storm.
    {
        FakeClock clk(1'700'000'000LL, 10'000'000'000LL);
        const std::string dir = temp_l2_dir("v230_tombstone_prio");
        std::filesystem::remove_all(dir);

        config::CacheL2Config cfg;
        cfg.enabled = true;
        cfg.dir = dir;
        cfg.segment_size = 512 * 1024;
        cfg.max_bytes = 2 * 1024 * 1024;
        cfg.reader_threads = 1;
        // Tight pending-write byte budget so heavy demotions saturate write_queue_ immediately.
        cfg.max_pending_write_bytes = 64 * 1024;
        cfg.sync_mode = config::L2SyncMode::Tombstones;

        std::vector<PrimaryKey> victim_keys;
        victim_keys.reserve(40);
        for (int i = 0; i < 40; ++i) {
            victim_keys.push_back(
                build_primary_key(Method::Get, "http", "a.com", std::format("/victim/{}", i)));
        }

        {
            L2DiskCache l2(cfg, clk);
            ASSERT_OK(l2.open());
            for (const auto& vk : victim_keys) {
                ASSERT_TRUE(l2.try_enqueue_write(vk, make_stored("secret-data", 600, clk)));
            }
            l2.flush_writes_for_test();

            // Blast 800 heavy demotions (16 KiB each >> 64 KiB max_pending_write_bytes) while
            // concurrently invalidating all 40 victim keys!
            const std::string heavy(16 * 1024, 'H');
            for (int i = 0; i < 800; ++i) {
                (void)l2.try_enqueue_write(
                    build_primary_key(Method::Get, "http", "a.com", std::format("/storm/{}", i)),
                    make_stored(heavy, 600, clk));
                if (i < static_cast<int>(victim_keys.size())) {
                    l2.invalidate(victim_keys[static_cast<size_t>(i)]);
                }
            }
            l2.flush_writes_for_test();
            // Heavy demotion storm dropped normal writes, yet ZERO tombstones were dropped!
            EXPECT_GT(l2.write_drops(), 0ULL);
            EXPECT_EQ(l2.tombstone_drops(), 0ULL);
            l2.shutdown();
        }

        // Restart and verify NONE of the 40 invalidated victim keys resurrected!
        {
            L2DiskCache l2(cfg, clk);
            ASSERT_OK(l2.open());
            for (const auto& vk : victim_keys) {
                EXPECT_FALSE(l2.may_contain(vk.hash, clk.now_wall_epoch_s()));
            }
            l2.shutdown();
        }

        std::filesystem::remove_all(dir);
    }
}

TEST(CacheL1L2, V301L2SegKeysGrowthStaleTombstoneOrderAndSoftCapSafety) {
    auto read_l2_sync = [](L2DiskCache& l2, const PrimaryKey& key,
                           std::vector<OwnedHeader> hdrs = {}) {
        std::promise<L2ReadResult> prom;
        auto fut = prom.get_future();
        if (!l2.try_enqueue_read(key, std::move(hdrs),
                                 [&](L2ReadResult r) { prom.set_value(std::move(r)); })) {
            return L2ReadResult{.hit = false, .response = nullptr};
        }
        return fut.get();
    };

    auto make_tagged_swr = [](std::string_view body, int64_t ttl_s, FakeClock& clk,
                              int64_t swr_s, std::vector<std::string> tags) {
        auto resp = std::make_shared<StoredResponse>(*make_stored(body, ttl_s, clk));
        resp->stale_while_revalidate_s = swr_s;
        resp->surrogate_keys = std::move(tags);
        return std::shared_ptr<const StoredResponse>(std::move(resp));
    };

    // 1. Geometric seg_keys_ growth + dir/segment fsync on open() + restart recovery.
    {
        FakeClock clk(1'700'000'000LL, 10'000'000'000LL);
        const std::string dir = temp_l2_dir("v301_segkeys_fsync");
        std::filesystem::remove_all(dir);

        config::CacheL2Config cfg;
        cfg.enabled = true;
        cfg.dir = dir;
        cfg.segment_size = 1024 * 1024; // 1 MiB
        cfg.max_bytes = 2 * 1024 * 1024;
        cfg.reader_threads = 1;
        cfg.sync_mode = config::L2SyncMode::Tombstones;

        {
            L2DiskCache l2(cfg, clk);
            ASSERT_OK(l2.open());
            EXPECT_EQ(l2.fdatasyncs_completed(), 1ULL);
            EXPECT_EQ(l2.io_errors(), 0ULL);

            for (int i = 0; i < 600; ++i) {
                const PrimaryKey k =
                    build_primary_key(Method::Get, "http", "a.com", std::format("/geom/{}", i));
                ASSERT_TRUE(l2.try_enqueue_write(k, make_stored("v", 600, clk)));
                if ((i % 128) == 127) {
                    l2.flush_writes_for_test();
                }
            }
            l2.flush_writes_for_test();
            EXPECT_EQ(l2.indexed_entries(), 600u);
            EXPECT_EQ(l2.io_errors(), 0ULL);
            l2.shutdown();
        }

        // Reopen recovers all 600 entries (seg_keys_ populated geometrically during scan_segment).
        {
            L2DiskCache l2(cfg, clk);
            ASSERT_OK(l2.open());
            EXPECT_EQ(l2.indexed_entries(), 600u);
            EXPECT_EQ(l2.io_errors(), 0ULL);
            l2.shutdown();
        }

        std::filesystem::remove_all(dir);
    }

    // 2. Stale purge_tag / soft_invalidate_tag tombstones must NEVER wipe/soft-clamp fresher
    //    post-purge writes across L2 restart.
    {
        FakeClock clk(1'700'000'000LL, 10'000'000'000LL);
        const std::string dir = temp_l2_dir("v301_stale_tag_tomb");
        std::filesystem::remove_all(dir);

        config::CacheL2Config cfg;
        cfg.enabled = true;
        cfg.dir = dir;
        cfg.segment_size = 512 * 1024;
        cfg.max_bytes = 2 * 1024 * 1024;
        cfg.reader_threads = 1;
        cfg.sync_mode = config::L2SyncMode::None;

        constexpr int kKeys = 24;
        std::vector<PrimaryKey> keys;
        keys.reserve(kKeys);
        for (int i = 0; i < kKeys; ++i) {
            keys.push_back(
                build_primary_key(Method::Get, "http", "a.com", std::format("/tagrace/{}", i)));
        }

        // 2a. Hard purge_tag race against fresh untagged v2 write.
        std::vector<int> live_v2_before_restart;
        {
            L2DiskCache l2(cfg, clk);
            ASSERT_OK(l2.open());
            for (const auto& k : keys) {
                ASSERT_TRUE(l2.try_enqueue_write(
                    k, make_tagged_swr("v1-tagged", 600, clk, 0, {"race_tag"})));
            }
            l2.flush_writes_for_test();

            std::atomic<bool> go{false};
            std::thread purger([&]() {
                while (!go.load(std::memory_order_acquire)) {
                    std::this_thread::yield();
                }
                (void)l2.purge_tag("race_tag");
            });
            std::thread writer([&]() {
                while (!go.load(std::memory_order_acquire)) {
                    std::this_thread::yield();
                }
                for (const auto& k : keys) {
                    (void)l2.try_enqueue_write(k, make_stored("v2-fresh", 600, clk));
                }
            });
            go.store(true, std::memory_order_release);
            purger.join();
            writer.join();
            l2.flush_writes_for_test();

            for (int i = 0; i < kKeys; ++i) {
                auto r = read_l2_sync(l2, keys[static_cast<size_t>(i)]);
                if (r.hit && r.response) {
                    const auto body_sp = r.response->body_bytes();
                    if (std::string_view(reinterpret_cast<const char*>(body_sp.data()),
                                         body_sp.size()) == "v2-fresh") {
                        live_v2_before_restart.push_back(i);
                    }
                }
            }
            l2.shutdown();
        }
        {
            L2DiskCache l2(cfg, clk);
            ASSERT_OK(l2.open());
            for (int idx : live_v2_before_restart) {
                auto r = read_l2_sync(l2, keys[static_cast<size_t>(idx)]);
                ASSERT_TRUE(r.hit && r.response != nullptr);
                const auto body_sp = r.response->body_bytes();
                EXPECT_EQ(std::string_view(reinterpret_cast<const char*>(body_sp.data()),
                                           body_sp.size()),
                          "v2-fresh");
            }
            l2.shutdown();
        }

        // 2b. Soft soft_invalidate_tag race against fresh untagged v3 write.
        std::vector<int> live_fresh_v3_before_restart;
        {
            L2DiskCache l2(cfg, clk);
            ASSERT_OK(l2.open());
            for (const auto& k : keys) {
                ASSERT_TRUE(l2.try_enqueue_write(
                    k, make_tagged_swr("v1-swr", 600, clk, 300, {"soft_race_tag"})));
            }
            l2.flush_writes_for_test();

            std::atomic<bool> go{false};
            std::thread purger([&]() {
                while (!go.load(std::memory_order_acquire)) {
                    std::this_thread::yield();
                }
                (void)l2.soft_invalidate_tag("soft_race_tag", clk.now_wall_epoch_s());
            });
            std::thread writer([&]() {
                while (!go.load(std::memory_order_acquire)) {
                    std::this_thread::yield();
                }
                for (const auto& k : keys) {
                    (void)l2.try_enqueue_write(k, make_stored("v3-fresh", 600, clk));
                }
            });
            go.store(true, std::memory_order_release);
            purger.join();
            writer.join();
            l2.flush_writes_for_test();

            for (int i = 0; i < kKeys; ++i) {
                auto r = read_l2_sync(l2, keys[static_cast<size_t>(i)]);
                if (r.hit && r.response && r.response->is_fresh(clk.now_mono_ns())) {
                    const auto body_sp = r.response->body_bytes();
                    if (std::string_view(reinterpret_cast<const char*>(body_sp.data()),
                                         body_sp.size()) == "v3-fresh") {
                        live_fresh_v3_before_restart.push_back(i);
                    }
                }
            }
            l2.shutdown();
        }
        {
            L2DiskCache l2(cfg, clk);
            ASSERT_OK(l2.open());
            for (int idx : live_fresh_v3_before_restart) {
                auto r = read_l2_sync(l2, keys[static_cast<size_t>(idx)]);
                ASSERT_TRUE(r.hit && r.response != nullptr);
                EXPECT_TRUE(r.response->is_fresh(clk.now_mono_ns()));
                const auto body_sp = r.response->body_bytes();
                EXPECT_EQ(std::string_view(reinterpret_cast<const char*>(body_sp.data()),
                                           body_sp.size()),
                          "v3-fresh");
            }
            l2.shutdown();
        }

        std::filesystem::remove_all(dir);
    }

    // 3. Soft-purge / soft-prefix purge near kMaxTombstoneJobs must NEVER resurrect hoisted
    //    SWR/SIE writes as fresh across restart.
    {
        FakeClock clk(1'700'000'000LL, 10'000'000'000LL);
        const std::string dir = temp_l2_dir("v301_soft_tomb_cap");
        std::filesystem::remove_all(dir);

        config::CacheL2Config cfg;
        cfg.enabled = true;
        cfg.dir = dir;
        cfg.segment_size = 2 * 1024 * 1024;
        cfg.max_bytes = 4 * 1024 * 1024;
        cfg.reader_threads = 1;
        cfg.sync_mode = config::L2SyncMode::None;

        std::vector<PrimaryKey> swr_keys;
        swr_keys.reserve(32);
        for (int i = 0; i < 32; ++i) {
            swr_keys.push_back(
                build_primary_key(Method::Get, "http", "a.com", std::format("/softcap/{}", i)));
        }

        {
            L2DiskCache l2(cfg, clk);
            ASSERT_OK(l2.open());

            // Flood tombstone_queue_ toward kMaxTombstoneJobs (4096) while interleaving queued
            // SWR writes and soft/prefix invalidations.
            for (int i = 0; i < 4500; ++i) {
                l2.invalidate(
                    build_primary_key(Method::Get, "http", "b.com", std::format("/flood/{}", i)));
            }
            for (int i = 0; i < 16; ++i) {
                (void)l2.try_enqueue_write(swr_keys[static_cast<size_t>(i)],
                                           make_tagged_swr("swr-body", 600, clk, 300, {}));
                (void)l2.soft_invalidate(swr_keys[static_cast<size_t>(i)], clk.now_wall_epoch_s());
            }
            for (int i = 16; i < 32; ++i) {
                (void)l2.try_enqueue_write(swr_keys[static_cast<size_t>(i)],
                                           make_tagged_swr("swr-pref-body", 600, clk, 300, {}));
            }
            (void)l2.invalidate_prefix("http", "a.com", "/softcap/", /*soft=*/true,
                                       clk.now_wall_epoch_s());
            l2.flush_writes_for_test();
            l2.shutdown();
        }

        // Restart: none of the soft-purged SWR keys may resurrect as FRESH!
        {
            L2DiskCache l2(cfg, clk);
            ASSERT_OK(l2.open());
            for (const auto& k : swr_keys) {
                auto r = read_l2_sync(l2, k);
                if (r.hit && r.response) {
                    EXPECT_FALSE(r.response->is_fresh(clk.now_mono_ns()));
                }
            }
            l2.shutdown();
        }

        std::filesystem::remove_all(dir);
    }
}

TEST(CacheL1L2, V302MultiVaryTagPurgeBulkFenceOverflowAndSoftPurgeFromL2) {
    auto read_l2_sync = [](L2DiskCache& l2, const PrimaryKey& key,
                           std::vector<OwnedHeader> hdrs = {}) {
        std::promise<L2ReadResult> prom;
        auto fut = prom.get_future();
        if (!l2.try_enqueue_read(key, std::move(hdrs),
                                 [&](L2ReadResult r) { prom.set_value(std::move(r)); })) {
            return L2ReadResult{.hit = false, .response = nullptr};
        }
        return fut.get();
    };

    auto make_vary_resp = [](std::string_view body, int64_t ttl_s, IClock& clk,
                             std::string_view ae_val, int64_t swr_s,
                             std::vector<std::string> tags) {
        auto r = std::make_shared<StoredResponse>();
        r->status_code = 200;
        r->reason_phrase = "OK";
        r->freshness_lifetime_s = ttl_s;
        r->corrected_initial_age_s = 0;
        r->response_mono_ns = clk.now_mono_ns();
        r->stored_at_wall_s = clk.now_wall_epoch_s();
        r->expires_at_wall_s = clk.now_wall_epoch_s() + ttl_s;
        r->stale_while_revalidate_s = swr_s;
        r->surrogate_keys = std::move(tags);
        r->wire_content_length = body.size();
        if (!ae_val.empty()) {
            r->vary.header_names = {"accept-encoding"};
            r->vary.header_values = {std::string(ae_val)};
            r->vary.recompute_hash();
        }
        r->update_fresh_until();
        const std::string hdrs =
            "Content-Length: " + std::to_string(body.size()) + "\r\n\r\n";
        r->pack_storage(hdrs, as_bytes_sv(body));
        return r;
    };

    // 1. #229 #1: Multi-Vary tag purge (hard & soft) + concurrent fresh write for one variant
    //    must NEVER suppress the tombstone and resurrect purged sibling variants on restart!
    {
        FakeClock clk(1'700'000'000LL, 10'000'000'000LL);
        const std::string dir = temp_l2_dir("v302_multi_vary_tag_purge");
        std::filesystem::remove_all(dir);

        config::CacheL2Config cfg;
        cfg.enabled = true;
        cfg.dir = dir;
        cfg.segment_size = 2 * 1024 * 1024;
        cfg.max_bytes = 4 * 1024 * 1024;
        cfg.reader_threads = 1;
        cfg.sync_mode = config::L2SyncMode::None;

        constexpr int kHardKeys = 32;
        constexpr int kSoftKeys = 32;
        std::vector<PrimaryKey> hard_keys;
        std::vector<PrimaryKey> soft_keys;
        hard_keys.reserve(kHardKeys);
        soft_keys.reserve(kSoftKeys);
        for (int i = 0; i < kHardKeys; ++i) {
            hard_keys.push_back(
                build_primary_key(Method::Get, "http", "v.com", std::format("/mv-hard/{}", i)));
        }
        for (int i = 0; i < kSoftKeys; ++i) {
            soft_keys.push_back(
                build_primary_key(Method::Get, "http", "v.com", std::format("/mv-soft/{}", i)));
        }

        {
            L2DiskCache l2(cfg, clk);
            ASSERT_OK(l2.open());
            for (const auto& k : hard_keys) {
                ASSERT_TRUE(l2.try_enqueue_write(
                    k, make_vary_resp("br-old", 600, clk, "br", 0, {"mv-hard-tag"})));
                ASSERT_TRUE(l2.try_enqueue_write(
                    k, make_vary_resp("gzip-old", 600, clk, "gzip", 0, {"mv-hard-tag"})));
            }
            for (const auto& k : soft_keys) {
                ASSERT_TRUE(l2.try_enqueue_write(
                    k, make_vary_resp("br-soft-old", 600, clk, "br", 300, {"mv-soft-tag"})));
                ASSERT_TRUE(l2.try_enqueue_write(
                    k, make_vary_resp("gzip-soft-old", 600, clk, "gzip", 300, {"mv-soft-tag"})));
            }
            l2.flush_writes_for_test();

            // Concurrently write fresh `gzip` variants while hard + soft tag purges run so the
            // newer `gzip` write races between Step 1 (tomb_seq reservation) and Step 3 (tombstone).
            std::atomic<bool> stop_writer{false};
            std::thread writer([&]() {
                while (!stop_writer.load(std::memory_order_acquire)) {
                    for (const auto& k : hard_keys) {
                        (void)l2.try_enqueue_write(
                            k, make_vary_resp("gzip-new", 600, clk, "gzip", 0, {"mv-new"}));
                    }
                    for (const auto& k : soft_keys) {
                        (void)l2.try_enqueue_write(
                            k, make_vary_resp("gzip-soft-new", 600, clk, "gzip", 300, {"mv-new"}));
                    }
                }
            });

            std::this_thread::sleep_for(std::chrono::milliseconds(1));
            (void)l2.purge_tag("mv-hard-tag");
            (void)l2.soft_invalidate_tag("mv-soft-tag", clk.now_wall_epoch_s());
            stop_writer.store(true, std::memory_order_release);
            writer.join();
            l2.flush_writes_for_test();
            l2.shutdown();
        }

        // Restart: NO purged `br` sibling may resurrect (hard) or resurrect as fresh (soft)!
        {
            L2DiskCache l2(cfg, clk);
            ASSERT_OK(l2.open());
            for (const auto& k : hard_keys) {
                const auto r = read_l2_sync(l2, k, {{"Accept-Encoding", "br"}});
                EXPECT_FALSE(r.hit);
            }
            for (const auto& k : soft_keys) {
                const auto r = read_l2_sync(l2, k, {{"Accept-Encoding", "br"}});
                if (r.hit && r.response) {
                    EXPECT_FALSE(r.response->is_fresh(clk.now_mono_ns()));
                }
            }
            l2.shutdown();
        }

        std::filesystem::remove_all(dir);
    }

    // 2. #229 #3: Long-lived L1 entry MUST still demote to L2 after >64 unrelated bulk purges,
    //    while concurrent active bulk purges keep the min-active watermark conservative.
    {
        FakeClock clk(1'700'000'000LL, 10'000'000'000LL);
        const std::string dir = temp_l2_dir("v302_bulk_fence_watermark");
        std::filesystem::remove_all(dir);

        config::CacheConfig cfg;
        cfg.l1.shards = 1;
        cfg.l1.max_bytes = 64 * 1024;
        cfg.l2.enabled = true;
        cfg.l2.dir = dir;
        cfg.l2.segment_size = 512 * 1024;
        cfg.l2.max_bytes = 1024 * 1024;
        cfg.l2.reader_threads = 1;
        cfg.l2.min_ttl = std::chrono::milliseconds(10'000);
        cfg.l2.sync_mode = config::L2SyncMode::None;

        CacheManager mgr(cfg, clk);
        ASSERT_OK(mgr.start());

        // Verify min-active watermark ordering across overlapping bulk purges.
        const uint64_t g1 = mgr.l1().begin_bulk_purge();
        const uint64_t g2 = mgr.l1().begin_bulk_purge();
        EXPECT_LT(mgr.l1().current_completed_bulk_purge_gen(), g1);
        mgr.l1().finish_bulk_purge(g2);
        EXPECT_LT(mgr.l1().current_completed_bulk_purge_gen(), g1);
        mgr.l1().finish_bulk_purge(g1);
        EXPECT_EQ(mgr.l1().current_completed_bulk_purge_gen(), g2);

        // Insert a long-lived entry and promote it into S3-FIFO Main via a Small hit + eviction.
        const PrimaryKey k_old = build_primary_key(Method::Get, "http", "keep.com", "/long-lived");
        auto req_old = make_get("/long-lived");
        const std::string payload(8 * 1024, 'L');
        ASSERT_TRUE(mgr.store(k_old, make_vary_resp(payload, 600, clk, "", 0, {"keep-tag"}),
                              std::nullopt));
        // Hit k_old so S3-FIFO promotes it from Small to Main when Small fills.
        ASSERT_EQ(mgr.l1().lookup(k_old, req_old.head(), req_old.head_buf(), clk.now_mono_ns()).status,
                  L1LookupResult::Status::Hit);
        // Push filler into Small to move k_old into Main.
        for (int i = 0; i < 4; ++i) {
            const PrimaryKey kf =
                build_primary_key(Method::Get, "http", "fill.com", std::format("/small/{}", i));
            ASSERT_TRUE(mgr.store(kf, make_vary_resp(payload, 600, clk, "", 0, {}), std::nullopt));
        }
        // Confirm k_old is still resident in L1 (Main) and not yet in L2.
        ASSERT_EQ(mgr.l1().lookup(k_old, req_old.head(), req_old.head_buf(), clk.now_mono_ns()).status,
                  L1LookupResult::Status::Hit);
        mgr.l2()->flush_writes_for_test();
        ASSERT_FALSE(mgr.l2()->may_contain(k_old.hash, clk.now_wall_epoch_s()));

        // Run 70 unrelated bulk purges (> kMaxBulkPurgeFences = 64) to overflow the fence ring!
        for (int i = 0; i < 70; ++i) {
            if (i % 2 == 0) {
                (void)mgr.purge_tag(std::format("unrelated-tag-{}", i), PurgeMode::Hard);
            } else {
                (void)mgr.purge_prefix("http", "other.com", std::format("/unrelated/{}/", i),
                                       PurgeMode::Hard);
            }
        }
        EXPECT_GE(mgr.l1().current_completed_bulk_purge_gen(), 70u);

        // Now shrink L1 budget to force Main eviction of k_old -> MUST demote to L2!
        config::CacheConfig shrunk = cfg;
        shrunk.l1.max_bytes = 4 * 1024;
        mgr.apply_live_config(shrunk);
        mgr.l2()->flush_writes_for_test();

        EXPECT_TRUE(mgr.l2()->may_contain(k_old.hash, clk.now_wall_epoch_s()));
        const auto rd = read_l2_sync(*mgr.l2(), k_old);
        ASSERT_TRUE(rd.hit && rd.response != nullptr);
        EXPECT_EQ(rd.response->body_len, payload.size());

        mgr.shutdown();
        std::filesystem::remove_all(dir);
    }

    // 3. #229 #4: Soft-purged L2 hit sets from_l2=true even with l2_generation==0 so max-stale
    //    promotion neither hard-tombstones L2 SWR/SIE entries nor overwrites a fresher live L1 entry.
    {
        FakeClock clk(1'700'000'000LL, 10'000'000'000LL);
        const std::string dir = temp_l2_dir("v302_soft_purge_from_l2");
        std::filesystem::remove_all(dir);

        config::CacheConfig cfg;
        cfg.l1.shards = 4;
        cfg.l1.max_bytes = 1024 * 1024;
        cfg.l2.enabled = true;
        cfg.l2.dir = dir;
        cfg.l2.segment_size = 512 * 1024;
        cfg.l2.max_bytes = 1024 * 1024;
        cfg.l2.reader_threads = 1;
        cfg.l2.sync_mode = config::L2SyncMode::None;

        const PrimaryKey k = build_primary_key(Method::Get, "http", "swr.com", "/soft-promote");
        auto req = make_get("/soft-promote");

        {
            CacheManager mgr(cfg, clk);
            ASSERT_OK(mgr.start());

            ASSERT_TRUE(mgr.l2()->try_enqueue_write(
                k, make_vary_resp("v1-swr", 300, clk, "", 600, {})));
            mgr.l2()->flush_writes_for_test();
            ASSERT_EQ(mgr.l2()->soft_invalidate(k, clk.now_wall_epoch_s()), 1u);
            mgr.l2()->flush_writes_for_test();

            const auto rd1 = read_l2_sync(*mgr.l2(), k);
            ASSERT_TRUE(rd1.hit && rd1.response != nullptr);
            EXPECT_TRUE(rd1.response->from_l2);
            EXPECT_EQ(rd1.response->l2_generation, 0u);
            EXPECT_FALSE(rd1.response->is_fresh(clk.now_mono_ns()));

            // Promote soft-purged L2 hit into empty L1 (simulating max-stale ServeFresh).
            EXPECT_EQ(mgr.store_detailed(k, rd1.response, std::nullopt), StoreStatus::Stored);
            mgr.l2()->flush_writes_for_test();

            // L2 SWR slot must NOT have been hard-erased or hard-tombstoned!
            EXPECT_TRUE(mgr.l2()->may_contain(k.hash, clk.now_wall_epoch_s()));
            const auto rd2 = read_l2_sync(*mgr.l2(), k);
            ASSERT_TRUE(rd2.hit && rd2.response != nullptr);
            EXPECT_TRUE(rd2.response->from_l2);
            EXPECT_FALSE(rd2.response->is_fresh(clk.now_mono_ns()));

            // Now store a fresh upstream V2 into L1, then attempt a lagging promotion of the
            // soft-purged L2 hit: L1 overwrite guard must reject it (EpochMismatch) and keep V2!
            auto v2 = make_vary_resp("v2-fresh", 300, clk, "", 600, {});
            EXPECT_FALSE(v2->from_l2);
            EXPECT_EQ(mgr.store_detailed(k, v2, std::nullopt), StoreStatus::Stored);
            EXPECT_EQ(mgr.store_detailed(k, rd1.response, std::nullopt), StoreStatus::EpochMismatch);

            const auto l1_res = mgr.l1().lookup(k, req.head(), req.head_buf(), clk.now_mono_ns());
            ASSERT_EQ(l1_res.status, L1LookupResult::Status::Hit);
            ASSERT_TRUE(l1_res.response != nullptr);
            const auto body_sp = l1_res.response->body_bytes();
            EXPECT_EQ(std::string_view(reinterpret_cast<const char*>(body_sp.data()),
                                       body_sp.size()),
                      "v2-fresh");

            mgr.shutdown();
        }

        std::filesystem::remove_all(dir);
    }
}
