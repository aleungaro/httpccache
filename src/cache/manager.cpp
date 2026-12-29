#include "cache/manager.hpp"

#include "util/string_util.hpp"

#include <unordered_set>

namespace httpccache::cache {

namespace {

bool is_rfc3986_unreserved(unsigned char ch) noexcept {
    return (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') ||
           ch == '-' || ch == '.' || ch == '_' || ch == '~';
}

void canonicalize_path_into(std::string& out, std::string_view path) {
    out.clear();
    if (path.empty()) {
        out.push_back('/');
        return;
    }
    if (path.find("//") == std::string_view::npos && path.find('%') == std::string_view::npos) {
        out.assign(path);
        return;
    }
    out.reserve(path.size());
    static constexpr char kUpperHex[] = "0123456789ABCDEF";
    for (size_t i = 0; i < path.size(); ++i) {
        char c = path[i];
        if (c == '%' && i + 2 < path.size()) {
            const auto hi = hex_value(path[i + 1]);
            const auto lo = hex_value(path[i + 2]);
            if (hi && lo) {
                const auto decoded = static_cast<unsigned char>((*hi << 4) | *lo);
                if (is_rfc3986_unreserved(decoded)) {
                    c = static_cast<char>(decoded);
                    i += 2;
                } else {
                    out.push_back('%');
                    out.push_back(kUpperHex[*hi]);
                    out.push_back(kUpperHex[*lo]);
                    i += 2;
                    continue;
                }
            }
        }
        if (c == '/' && !out.empty() && out.back() == '/') {
            continue;
        }
        out.push_back(c);
    }
    if (out.empty()) {
        out.push_back('/');
    }
}

std::string remove_dot_segments(std::string_view input) {
    std::vector<std::string_view> stack;
    const bool leading_slash = !input.empty() && input.front() == '/';
    bool trailing_slash = input.size() > 1 && input.back() == '/';

    size_t pos = 0;
    while (pos < input.size()) {
        if (input[pos] == '/') {
            ++pos;
            continue;
        }
        const size_t next = input.find('/', pos);
        const bool is_last = (next == std::string_view::npos);
        const std::string_view seg = is_last ? input.substr(pos) : input.substr(pos, next - pos);
        if (seg == ".") {
            if (is_last) trailing_slash = true;
        } else if (seg == "..") {
            if (!stack.empty()) {
                stack.pop_back();
            }
            if (is_last) trailing_slash = true;
        } else {
            stack.push_back(seg);
        }
        if (is_last) break;
        pos = next + 1;
    }

    std::string out;
    if (leading_slash) out.push_back('/');
    for (size_t i = 0; i < stack.size(); ++i) {
        if (i > 0) out.push_back('/');
        out.append(stack[i]);
    }
    if (trailing_slash && (out.empty() || out.back() != '/')) {
        out.push_back('/');
    }
    if (out.empty()) {
        out = "/";
    }
    return out;
}

L1Options make_l1_options(const config::CacheConfig& cfg) noexcept {
    return L1Options{
        .max_bytes = cfg.l1.max_bytes,
        .shards = cfg.l1.shards,
        .max_variants_per_key = cfg.max_variants_per_key,
        .max_object_bytes = cfg.max_object_bytes,
        .l0_max_object_bytes = cfg.l0.max_object_bytes,
        .min_l2_ttl_s = cfg.l2.min_ttl.count() / 1000,
    };
}

} // namespace

std::string canonicalize_purge_target_uri(std::string_view target_uri, bool reject_dot_segments) {
    if (target_uri == "*") {
        return "*";
    }
    const bool collapse_dot_segments = !reject_dot_segments;
    const size_t q = target_uri.find('?');
    const std::string_view raw_path =
        (q == std::string_view::npos) ? target_uri : target_uri.substr(0, q);
    const std::string_view raw_query =
        (q == std::string_view::npos) ? std::string_view{} : target_uri.substr(q);

    std::string out;
    if (collapse_dot_segments) {
        std::string canon;
        canonicalize_path_into(canon, raw_path);
        const std::string collapsed = remove_dot_segments(canon);
        canonicalize_path_into(out, collapsed);
    } else {
        canonicalize_path_into(out, raw_path);
    }
    if (!raw_query.empty()) {
        out.append(raw_query);
    }
    return out;
}

CacheManager::CacheManager(const config::CacheConfig& cfg, IClock& clock)
    : cfg_(cfg),
      clock_(clock),
      l1_(make_l1_options(cfg), inval_epochs_),
      coalesce_(cfg.max_waiters_per_flight),
      reject_dot_segments_(cfg.reject_dot_segments),
      max_inflight_fetch_bytes_(cfg.max_inflight_fetch_bytes) {
    if (cfg_.l2.enabled) {
        l2_ = std::make_unique<L2DiskCache>(cfg_.l2, clock_, &inval_epochs_, &l1_);
    }
}

CacheManager::~CacheManager() {
    shutdown();
}

VoidResult CacheManager::start() {
    if (l2_) {
        auto r = l2_->open(cfg_.l2.sync_mode);
        if (!r) return r;
        // SEC3-HIGH-05: Hydrate L1 HEAD-seen flag if L2 recovery found any persisted HEAD entries.
        if (l2_->has_recovered_head_entries()) {
            l1_.mark_head_entries_seen();
        }
    }
    return {};
}

void CacheManager::shutdown() {
    if (l2_) {
        l2_->shutdown();
    }
}

std::unique_ptr<L0HotCache> CacheManager::create_l0_cache() const {
    return std::make_unique<L0HotCache>(
        L0Options{
            .enabled = cfg_.l0.enabled,
            .budget_bytes = cfg_.l0.max_bytes_per_worker,
            .max_object_bytes = cfg_.l0.max_object_bytes,
            .max_variants_per_key = cfg_.l0.max_variants_per_key,
            .max_entries = cfg_.l0.max_entries_per_worker,
        },
        inval_epochs_);
}

StoreStatus CacheManager::store_detailed(const PrimaryKey& key,
                                         std::shared_ptr<const StoredResponse> resp,
                                         std::optional<uint64_t> expected_epoch,
                                         WorkerStats* stats,
                                         MonotonicNs now_mono_ns,
                                         int64_t now_wall_s) {
    std::vector<L1DemoteCandidate> demotes;
    // V162-LOW-01 + V163-LOW-01: Construct DemoteGuard BEFORE l1_.put_detailed() so a std::bad_alloc
    // mid-eviction still releases inflight_demotes_ for all already-pushed candidates.
    struct DemoteGuard {
        L1S3FifoCache& l1;
        const std::vector<L1DemoteCandidate>& vec;
        ~DemoteGuard() { l1.finish_demote_enqueue(vec.size()); }
    } demote_guard{l1_, demotes};

    L1EvictionCounters evicts{};
    const bool is_from_l2 = resp && (resp->from_l2 || resp->l2_generation != 0);
    // PERF-V1612: Hold a shared_ptr ref instead of deep-copying resp->vary on every fresh L2-enabled store.
    std::shared_ptr<const StoredResponse> resp_ref_for_l2 =
        (l2_ && resp && !is_from_l2) ? resp : nullptr;
    const MonotonicNs ts = now_mono_ns > 0 ? now_mono_ns : clock_.now_mono_ns();
    // V1610-HIGH-02: If a fresh upstream write (!is_from_l2) targets a key resident in L2,
    // bump inval_epochs_ atomically inside l1_.put_detailed() so in-flight L2 reads of stale V1
    // observe an epoch mismatch and neither serve nor promote V1 over fresh V2.
    const int64_t wall_for_l2 =
        (l2_ && !is_from_l2) ? (now_wall_s > 0 ? now_wall_s : clock_.now_wall_epoch_s()) : 0;
    const bool force_bump_epoch =
        (l2_ && !is_from_l2 && l2_->may_contain(key.hash, wall_for_l2));
    const L1PutResult put_res = l1_.put_detailed(
        key, std::move(resp), expected_epoch, ts, l2_ ? &demotes : nullptr,
        stats ? &evicts : nullptr, force_bump_epoch);
    if (stats) {
        if (evicts.small_evictions > 0) WorkerStats::inc(stats->l1_evictions_small, evicts.small_evictions);
        if (evicts.main_evictions > 0) WorkerStats::inc(stats->l1_evictions_main, evicts.main_evictions);
    }

    if (l2_) {
        // GAP-HIGH-08 + CONF-MED-05/06 + V161-HIGH-02/MED-06 + V162-MED-02 + V1610-HIGH-02:
        // Variant-scoped, reverse-pipeline sequence-ordered invalidation when a fresh upstream
        // response overwrites L1, excluding this thread's own demotes when checking for concurrent
        // stack-local demoters.
        if (put_res.status == StoreStatus::Stored && resp_ref_for_l2) {
            const bool has_other_demotes = l1_.has_other_inflight_demotes(demotes.size());
            const bool l2_superseded = l2_->invalidate_variant_before_seq(
                key, resp_ref_for_l2->vary, put_res.put_seq, has_other_demotes);
            if (l2_superseded && !put_res.bumped_epoch) {
                l1_.bump_epoch(key.hash);
            }
        } else if (put_res.status == StoreStatus::Rejected && resp_ref_for_l2) {
            // V1611-LOW-02: If a fresh cacheable response was rejected by L1 (e.g. charge > shard
            // budget after SIGHUP shrink), still invalidate any older L2 variant so stale V1 cannot
            // survive in L2 (guarded by expected_epoch if present).
            if (!expected_epoch.has_value() || l1_.current_epoch(key.hash) == *expected_epoch) {
                const bool l2_superseded = l2_->invalidate_variant_before_seq(
                    key, resp_ref_for_l2->vary, UINT64_MAX, /*record_overwrite_fence=*/false);
                if (l2_superseded || force_bump_epoch) {
                    l1_.bump_epoch(key.hash);
                }
            }
        }
        const int64_t wall =
            (!demotes.empty() && now_wall_s <= 0) ? clock_.now_wall_epoch_s() : now_wall_s;
        for (auto& cand : demotes) {
            const auto st = l2_->try_enqueue_write_status(
                std::move(cand.key), std::move(cand.response), cand.observed_epoch, wall,
                cand.put_seq, cand.bulk_purge_gen);
            if (st == L2DiskCache::WriteStatus::Enqueued) {
                if (stats) WorkerStats::inc(stats->l2_writes);
            } else if (st == L2DiskCache::WriteStatus::Dropped) {
                if (stats) WorkerStats::inc(stats->l2_write_drops);
            }
        }
    }
    return put_res.status;
}

void CacheManager::invalidate_keys(std::span<const PrimaryKey> keys, WorkerStats* stats) {
    for (const auto& k : keys) {
        l1_.invalidate(k);
        if (l2_) {
            l2_->invalidate(k);
        }
        if (stats) {
            WorkerStats::inc(stats->invalidations);
        }
    }
}

uint64_t CacheManager::purge_tag(std::string_view tag, PurgeMode mode, WorkerStats* stats) {
    if (stats) {
        WorkerStats::inc(stats->purge_requests);
    }
    if (tag.empty()) {
        return 0;
    }

    struct BulkPurgeGuard {
        L1S3FifoCache& l1;
        uint64_t gen;
        ~BulkPurgeGuard() noexcept { l1.finish_bulk_purge(gen); }
    };

    if (mode == PurgeMode::Soft) {
        const int64_t now_wall = clock_.now_wall_epoch_s();
        const MonotonicNs now_mono = clock_.now_mono_ns();
        const uint64_t purge_gen = l1_.begin_bulk_purge();
        BulkPurgeGuard purge_guard{l1_, purge_gen};
        if (l2_) {
            l2_->record_bulk_purge_tag_fence(tag, /*soft=*/true, now_wall, purge_gen);
        }
        const std::vector<PrimaryKey> l1_affected =
            l1_.soft_invalidate_tag(tag, now_wall, now_mono);
        uint64_t affected = static_cast<uint64_t>(l1_affected.size());
        if (l2_) {
            std::unordered_set<PrehashedKeyView, PrehashedKeyHash, PrehashedKeyEqual> seen_l1;
            seen_l1.reserve(l1_affected.size());
            std::vector<PrimaryKey> l1_unique;
            l1_unique.reserve(l1_affected.size());
            for (const auto& k : l1_affected) {
                if (seen_l1.emplace(PrehashedKeyView{k.raw, k.hash}).second) {
                    (void)l2_->soft_invalidate(k, now_wall);
                    l1_unique.push_back(k);
                }
            }
            const std::vector<PrimaryKey> l2_affected =
                l2_->soft_invalidate_tag(tag, now_wall, l1_unique);
            for (const auto& k : l2_affected) {
                if (!seen_l1.contains(PrehashedKeyView{k.raw, k.hash})) {
                    (void)l1_.soft_invalidate(k, now_wall, now_mono);
                    ++affected;
                }
            }
        }
        if (stats && affected > 0) {
            WorkerStats::inc(stats->purge_evictions, affected);
        }
        return affected;
    }

    const uint64_t purge_gen = l1_.begin_bulk_purge();
    BulkPurgeGuard purge_guard{l1_, purge_gen};
    if (l2_) {
        l2_->record_bulk_purge_tag_fence(tag, /*soft=*/false, 0, purge_gen);
    }
    const std::vector<PrimaryKey> l1_affected = l1_.purge_tag(tag);
    uint64_t evicted = static_cast<uint64_t>(l1_affected.size());
    if (l2_) {
        std::unordered_set<PrehashedKeyView, PrehashedKeyHash, PrehashedKeyEqual> seen_l1;
        seen_l1.reserve(l1_affected.size());
        std::vector<PrimaryKey> l1_unique;
        l1_unique.reserve(l1_affected.size());
        for (const auto& k : l1_affected) {
            if (seen_l1.emplace(PrehashedKeyView{k.raw, k.hash}).second) {
                l2_->invalidate(k);
                l1_unique.push_back(k);
            }
        }
        // HIGH-02: Purge L2-resident tagged entries (evicted from L1 or recovered on restart),
        // write on-disk tombstones, and invalidate L1/bump inval_epochs_ so worker L0s drop them!
        const std::vector<PrimaryKey> l2_affected = l2_->purge_tag(tag, l1_unique);
        for (const auto& k : l2_affected) {
            if (!seen_l1.contains(PrehashedKeyView{k.raw, k.hash})) {
                l1_.invalidate(k);
                ++evicted;
            }
        }
    }
    if (stats && evicted > 0) {
        WorkerStats::inc(stats->purge_evictions, evicted);
    }
    return evicted;
}

uint64_t CacheManager::purge_uri(std::string_view scheme,
                                 std::string_view normalized_authority,
                                 std::string_view target_uri,
                                 PurgeMode mode,
                                 WorkerStats* stats) {
    if (stats) {
        WorkerStats::inc(stats->purge_requests);
    }
    // MED-12: Canonicalize target_uri identically to live request target normalization.
    const std::string canon_uri =
        canonicalize_purge_target_uri(target_uri, reject_dot_segments_.load(std::memory_order_relaxed));
    const PrimaryKey get_key =
        build_primary_key(http::Method::Get, scheme, normalized_authority, canon_uri);
    const PrimaryKey head_key =
        build_primary_key(http::Method::Head, scheme, normalized_authority, canon_uri);

    uint64_t affected = 0;
    const int64_t now_wall =
        (l2_ || mode == PurgeMode::Soft) ? clock_.now_wall_epoch_s() : 0;
    const MonotonicNs now_mono = (mode == PurgeMode::Soft) ? clock_.now_mono_ns() : 0;

    auto purge_one = [&](const PrimaryKey& k) {
        if (mode == PurgeMode::Soft) {
            const size_t l1_soft = l1_.soft_invalidate(k, now_wall, now_mono);
            size_t l2_soft = 0;
            if (l2_) {
                l2_soft = l2_->soft_invalidate(k, now_wall);
            }
            if (l1_soft > 0) {
                affected += l1_soft;
            } else if (l2_soft > 0) {
                affected += l2_soft;
            }
            return;
        }
        const size_t l1_evicted = l1_.invalidate_counted(k);
        bool l2_had = false;
        if (l2_) {
            l2_had = l2_->may_contain(k.hash, now_wall);
            l2_->invalidate(k);
        }
        if (l1_evicted > 0) {
            affected += l1_evicted;
        } else if (l2_had) {
            ++affected;
        }
    };

    purge_one(get_key);
    purge_one(head_key);

    if (stats && affected > 0) {
        WorkerStats::inc(stats->purge_evictions, affected);
    }
    return affected;
}

uint64_t CacheManager::purge_prefix(std::string_view scheme,
                                    std::string_view normalized_authority,
                                    std::string_view uri_prefix,
                                    PurgeMode mode,
                                    WorkerStats* stats,
                                    size_t max_entries) {
    if (stats) {
        WorkerStats::inc(stats->purge_requests);
    }
    if (scheme.empty() || normalized_authority.empty() || uri_prefix.empty() || max_entries == 0) {
        return 0;
    }

    const std::string canon_prefix = canonicalize_purge_target_uri(
        uri_prefix, reject_dot_segments_.load(std::memory_order_relaxed));
    const bool soft = (mode == PurgeMode::Soft);
    const int64_t now_wall = clock_.now_wall_epoch_s();
    const MonotonicNs now_mono = soft ? clock_.now_mono_ns() : 0;

    struct BulkPurgeGuard {
        L1S3FifoCache& l1;
        uint64_t gen;
        ~BulkPurgeGuard() noexcept { l1.finish_bulk_purge(gen); }
    };
    const uint64_t purge_gen = l1_.begin_bulk_purge();
    BulkPurgeGuard purge_guard{l1_, purge_gen};
    if (l2_) {
        l2_->record_bulk_purge_prefix_fence(scheme, normalized_authority, canon_prefix, soft,
                                            now_wall, purge_gen);
    }

    std::vector<PrimaryKey> l1_keys;
    bool l1_truncated = false;
    const size_t l1_affected = l1_.invalidate_prefix(
        scheme, normalized_authority, canon_prefix, soft, now_wall, max_entries, now_mono,
        l2_ ? &l1_keys : nullptr, &l1_truncated);
    uint64_t affected = static_cast<uint64_t>(l1_affected);

    if (l2_) {
        std::unordered_set<PrehashedKeyView, PrehashedKeyHash, PrehashedKeyEqual> seen_l1;
        seen_l1.reserve(l1_keys.size());
        for (const auto& k : l1_keys) {
            (void)seen_l1.emplace(PrehashedKeyView{k.raw, k.hash});
        }
        if (l1_truncated) {
            // Avoid L1/L2 split-brain: when L1 hit max_entries and still has matching keys,
            // do NOT persist a global L2 prefix tombstone; only mirror the keys evicted from L1.
            for (const auto& k : l1_keys) {
                if (soft) {
                    (void)l2_->soft_invalidate(k, now_wall);
                } else {
                    l2_->invalidate(k);
                }
            }
        } else {
            std::vector<PrimaryKey> l2_keys;
            (void)l2_->invalidate_prefix(scheme, normalized_authority, canon_prefix, soft, now_wall,
                                         &l2_keys, /*persist_prefix_tombstone=*/true);
            for (const auto& k : l2_keys) {
                if (!seen_l1.contains(PrehashedKeyView{k.raw, k.hash})) {
                    if (soft) {
                        (void)l1_.soft_invalidate(k, now_wall, now_mono);
                    } else {
                        l1_.invalidate(k);
                    }
                    ++affected;
                }
            }
        }
    }

    if (stats && affected > 0) {
        WorkerStats::inc(stats->purge_evictions, affected);
    }
    return affected;
}

void CacheManager::apply_live_config(const config::CacheConfig& cfg) {
    std::vector<L1DemoteCandidate> demotes;
    struct DemoteGuard {
        L1S3FifoCache& l1;
        const std::vector<L1DemoteCandidate>& vec;
        ~DemoteGuard() { l1.finish_demote_enqueue(vec.size()); }
    } demote_guard{l1_, demotes};

    l1_.update_live_limits(cfg.max_variants_per_key, cfg.max_object_bytes);
    l1_.set_max_bytes(cfg.l1.max_bytes, clock_.now_mono_ns(), l2_ ? &demotes : nullptr);
    if (l2_) {
        const int64_t wall = !demotes.empty() ? clock_.now_wall_epoch_s() : 0;
        for (auto& cand : demotes) {
            (void)l2_->try_enqueue_write_status(std::move(cand.key), std::move(cand.response),
                                                cand.observed_epoch, wall, cand.put_seq,
                                                cand.bulk_purge_gen);
        }
    }
    coalesce_.set_max_waiters(cfg.max_waiters_per_flight);
    reject_dot_segments_.store(cfg.reject_dot_segments, std::memory_order_relaxed);
    max_inflight_fetch_bytes_.store(cfg.max_inflight_fetch_bytes, std::memory_order_relaxed);
}

bool CacheManager::try_reserve_inflight_bytes(size_t bytes) noexcept {
    if (bytes == 0) return true;
    const uint64_t limit = max_inflight_fetch_bytes_.load(std::memory_order_relaxed);
    uint64_t cur = inflight_fetch_bytes_.load(std::memory_order_relaxed);
    while (true) {
        if (bytes > limit || cur > limit - bytes) {
            return false;
        }
        if (inflight_fetch_bytes_.compare_exchange_weak(
                cur, cur + bytes, std::memory_order_acq_rel, std::memory_order_relaxed)) {
            return true;
        }
    }
}

void CacheManager::release_inflight_bytes(size_t bytes) noexcept {
    if (bytes == 0) return;
    inflight_fetch_bytes_.fetch_sub(bytes, std::memory_order_release);
}

} // namespace httpccache::cache
