#include "cache/l1_s3fifo.hpp"

#include "http/parser.hpp"
#include "util/string_util.hpp"

#include <algorithm>
#include <bit>

namespace httpccache::cache {

namespace {

[[nodiscard]] std::shared_ptr<const StoredResponse> make_soft_purged_response(
    const StoredResponse& orig,
    int64_t now_s,
    MonotonicNs now_mono_ns) {
    auto copy = std::make_shared<StoredResponse>();
    copy->status_code = orig.status_code;
    copy->reason_phrase = orig.reason_phrase;
    copy->etag = orig.etag;
    copy->last_modified = orig.last_modified;
    copy->last_modified_epoch_s = orig.last_modified_epoch_s;
    copy->upstream_via = orig.upstream_via;
    copy->vary = orig.vary;

    // Clamp freshness_lifetime_s directly to monotonic current_age_s(now_mono_ns) so backward or
    // forward wall-clock jumps neither wipe SWR/SIE windows nor leave soft-purged entries fresh.
    const int64_t effective_age_s = orig.current_age_s(now_mono_ns);

    copy->freshness_lifetime_s = std::min(orig.freshness_lifetime_s, effective_age_s);
    copy->corrected_initial_age_s = orig.corrected_initial_age_s;
    copy->response_mono_ns = orig.response_mono_ns;
    // Leave fresh_until_mono_ns == 0 so is_fresh() evaluates freshness_lifetime_s > current_age_s(),
    // which is immediately false, and clamp expires_at_wall_s <= now_s - 1.
    copy->fresh_until_mono_ns = 0;
    copy->stored_at_wall_s = orig.stored_at_wall_s;
    copy->expires_at_wall_s = std::min(orig.expires_at_wall_s, now_s - 1);
    copy->requires_revalidation = orig.requires_revalidation;
    copy->forbid_stale = orig.forbid_stale;
    copy->stale_while_revalidate_s = orig.stale_while_revalidate_s;
    copy->stale_if_error_s = orig.stale_if_error_s;
    copy->cdn_cache_control = orig.cdn_cache_control;
    copy->surrogate_control = orig.surrogate_control;
    copy->surrogate_keys = orig.surrogate_keys;
    copy->wire_content_length = orig.wire_content_length;
    copy->l2_generation = 0;
    copy->l2_seg_id = 0;
    copy->from_l2 = orig.from_l2;

    // Zero-copy share of immutable static_headers + body storage (eliminates up to 2 MiB memcpy
    // under exclusive shard.mu_ and avoids 2x RSS spike during large soft purges).
    copy->static_hdr_len = orig.static_hdr_len;
    copy->body_len = orig.body_len;
    copy->storage = orig.storage;
    return copy;
}

[[nodiscard]] std::string normalize_host_for_prefix(std::string_view host,
                                                    std::string_view norm_scheme) {
    std::string norm_host;
    if (http::HttpParser::validate_and_normalize_host(host, norm_scheme, norm_host)) {
        return norm_host;
    }
    return ascii_to_lower(host);
}

} // namespace

void L1S3FifoCache::IntrusiveList::push_front(CacheEntry* e) noexcept {
    e->prev = nullptr;
    e->next = head;
    if (head) {
        head->prev = e;
    } else {
        tail = e;
    }
    head = e;
    ++count;
}

L1S3FifoCache::CacheEntry* L1S3FifoCache::IntrusiveList::pop_back() noexcept {
    if (!tail) return nullptr;
    CacheEntry* e = tail;
    unlink(e);
    return e;
}

void L1S3FifoCache::IntrusiveList::unlink(CacheEntry* e) noexcept {
    if (e->prev) {
        e->prev->next = e->next;
    } else {
        head = e->next;
    }
    if (e->next) {
        e->next->prev = e->prev;
    } else {
        tail = e->prev;
    }
    e->prev = nullptr;
    e->next = nullptr;
    --count;
}

void L1S3FifoCache::GhostQueue::ensure_allocated() {
    if (!table_.empty() || cap_ == 0) return;
    ring_.assign(cap_, 0ULL);
    // PERF3-H5: Fix bit_ceil(cap * 2) (no +1 doubling power-of-2 capacities).
    const size_t tcap = std::max<size_t>(16, std::bit_ceil(cap_ * 2));
    table_.assign(tcap, TableSlot{});
}

void L1S3FifoCache::GhostQueue::rehash_table() noexcept {
    if (table_.empty()) return;
    const size_t mask = table_.size() - 1;
    std::fill(table_.begin(), table_.end(), TableSlot{});
    tombstones_ = 0;
    for (size_t i = 0; i < size_; ++i) {
        const size_t ridx = (head_ + i) % cap_;
        const uint64_t val = ring_[ridx];
        if (val < 2ULL) continue;
        size_t idx = static_cast<size_t>(val) & mask;
        while (table_[idx].encoded >= 2ULL) {
            idx = (idx + 1) & mask;
        }
        table_[idx] = TableSlot{.encoded = val, .ring_idx = static_cast<uint32_t>(ridx)};
    }
}

void L1S3FifoCache::GhostQueue::remove_from_table(uint64_t encoded) noexcept {
    if (table_.empty()) return;
    const size_t mask = table_.size() - 1;
    size_t idx = static_cast<size_t>(encoded) & mask;
    for (size_t probe = 0; probe < table_.size(); ++probe) {
        const uint64_t v = table_[idx].encoded;
        if (v == 0ULL) return;
        if (v == encoded) {
            table_[idx].encoded = 1ULL; // Tombstone
            ++tombstones_;
            return;
        }
        idx = (idx + 1) & mask;
    }
}

void L1S3FifoCache::GhostQueue::insert_into_table(uint64_t encoded, uint32_t ring_idx) noexcept {
    if (table_.empty()) return;
    if ((size_ + tombstones_ + 1) * 4 >= table_.size() * 3) {
        rehash_table();
    }
    const size_t mask = table_.size() - 1;
    size_t idx = static_cast<size_t>(encoded) & mask;
    size_t first_tomb = table_.size();
    for (size_t probe = 0; probe < table_.size(); ++probe) {
        const uint64_t v = table_[idx].encoded;
        if (v == 0ULL) {
            const size_t dst = (first_tomb < table_.size()) ? first_tomb : idx;
            if (table_[dst].encoded == 1ULL) --tombstones_;
            table_[dst] = TableSlot{.encoded = encoded, .ring_idx = ring_idx};
            return;
        }
        if (v == 1ULL && first_tomb == table_.size()) {
            first_tomb = idx;
        } else if (v == encoded) {
            table_[idx].ring_idx = ring_idx;
            return;
        }
        idx = (idx + 1) & mask;
    }
}

bool L1S3FifoCache::GhostQueue::erase_if_present(uint64_t fp) noexcept {
    if (table_.empty() || size_ == 0) return false;
    const uint64_t enc = encode(fp);
    const size_t mask = table_.size() - 1;
    size_t idx = static_cast<size_t>(enc) & mask;
    for (size_t probe = 0; probe < table_.size(); ++probe) {
        const uint64_t v = table_[idx].encoded;
        if (v == 0ULL) return false;
        if (v == enc) {
            // SEC3-MED-08: Clear ring slot in O(1) so rehash never resurrects erased ghosts!
            const uint32_t ridx = table_[idx].ring_idx;
            if (ridx < ring_.size() && ring_[ridx] == enc) {
                ring_[ridx] = 0ULL;
            }
            table_[idx].encoded = 1ULL;
            ++tombstones_;
            return true;
        }
        idx = (idx + 1) & mask;
    }
    return false;
}

void L1S3FifoCache::GhostQueue::push(uint64_t fp) {
    if (cap_ == 0) return;
    ensure_allocated();
    const uint64_t enc = encode(fp);
    // Check if already present
    const size_t mask = table_.size() - 1;
    size_t idx = static_cast<size_t>(enc) & mask;
    for (size_t probe = 0; probe < table_.size(); ++probe) {
        const uint64_t v = table_[idx].encoded;
        if (v == 0ULL) break;
        if (v == enc) return;
        idx = (idx + 1) & mask;
    }

    uint32_t dst_ring_idx = 0;
    if (size_ == cap_) {
        const uint64_t evicted = ring_[head_];
        if (evicted >= 2ULL) {
            remove_from_table(evicted);
        }
        dst_ring_idx = static_cast<uint32_t>(head_);
        ring_[head_] = enc;
        head_ = (head_ + 1) % cap_;
    } else {
        const size_t pos = (head_ + size_) % cap_;
        dst_ring_idx = static_cast<uint32_t>(pos);
        ring_[pos] = enc;
        ++size_;
    }
    insert_into_table(enc, dst_ring_idx);
}

L1S3FifoCache::L1S3FifoCache(L1Options opts, InvalEpochTable& inval_epochs)
    : opts_(opts), inval_epochs_(inval_epochs) {
    const uint32_t n = std::max<uint32_t>(1, opts_.shards);
    opts_.shards = n;
    opts_.max_variants_per_key =
        std::clamp<uint32_t>(opts_.max_variants_per_key, 1, kHardMaxVariantsPerKey);
    live_max_variants_.store(opts_.max_variants_per_key, std::memory_order_relaxed);
    live_max_object_bytes_.store(opts_.max_object_bytes, std::memory_order_relaxed);
    shard_mask_ = static_cast<uint64_t>(n - 1);

    const size_t per_shard_budget = static_cast<size_t>(opts_.max_bytes / n);
    // PERF5-H3: Guarantee Small queue fits at least 2 objects (up to 25% of shard budget) so
    // small L1 budgets never degrade Small to a 1-slot FIFO that drops every item before hit #2.
    const size_t cap_obj = static_cast<size_t>(
        std::min<uint64_t>(opts_.max_object_bytes, static_cast<uint64_t>(per_shard_budget)));
    const size_t small_budget = std::max<size_t>(
        1,
        std::max<size_t>(per_shard_budget / 10,
                         std::min<size_t>(per_shard_budget / 4, cap_obj * 2)));
    const size_t ghost_cap = std::clamp<size_t>(per_shard_budget / 4096, 64, 16384);

    shards_.reserve(n);
    for (uint32_t i = 0; i < n; ++i) {
        auto s = std::make_unique<Shard>();
        s->budget_bytes = per_shard_budget;
        s->small_budget_bytes = small_budget;
        s->ghost = GhostQueue(ghost_cap);
        shards_.push_back(std::move(s));
    }
}

L1S3FifoCache::~L1S3FifoCache() {
    for (auto& shard : shards_) {
        std::scoped_lock lk(shard->mu_);
        while (auto* e = shard->small.pop_back()) delete e;
        while (auto* e = shard->main.pop_back()) delete e;
        shard->tag_index.clear();
        shard->primary_index.clear();
    }
}

void L1S3FifoCache::index_tags(Shard& shard, CacheEntry* entry) {
    if (!entry || !entry->response || entry->response->surrogate_keys.empty()) {
        return;
    }
    const auto& keys = entry->response->surrogate_keys;
    entry->tag_positions.assign(keys.size(), CacheEntry::kNoTagPos);
    try {
        for (size_t ti = 0; ti < keys.size(); ++ti) {
            const auto& tag = keys[ti];
            if (tag.empty()) continue;
            bool dup = false;
            for (size_t prev = 0; prev < ti; ++prev) {
                if (keys[prev] == tag) {
                    dup = true;
                    break;
                }
            }
            if (dup) continue;
            auto it = shard.tag_index.find(tag);
            if (it == shard.tag_index.end()) {
                it = shard.tag_index.emplace(tag, std::vector<TagSlotRef>{}).first;
            }
            auto& vec = it->second;
            const size_t pos = vec.size();
            vec.push_back(TagSlotRef{.entry = entry, .tag_idx = static_cast<uint32_t>(ti)});
            entry->tag_positions[ti] = pos;
        }
    } catch (...) {
        unlink_from_tag_index(shard, entry);
        throw;
    }
}

void L1S3FifoCache::unlink_from_tag_index(Shard& shard, CacheEntry* entry) noexcept {
    if (!entry || !entry->response || entry->tag_positions.empty()) {
        return;
    }
    const auto& keys = entry->response->surrogate_keys;
    const size_t n = std::min(entry->tag_positions.size(), keys.size());
    for (size_t ti = 0; ti < n; ++ti) {
        const size_t pos = entry->tag_positions[ti];
        if (pos == CacheEntry::kNoTagPos) {
            continue;
        }
        entry->tag_positions[ti] = CacheEntry::kNoTagPos;
        const auto it = shard.tag_index.find(keys[ti]);
        if (it == shard.tag_index.end()) {
            continue;
        }
        auto& vec = it->second;
        if (pos < vec.size()) {
            const size_t last = vec.size() - 1;
            if (pos != last) {
                const TagSlotRef moved = vec[last];
                vec[pos] = moved;
                moved.entry->tag_positions[moved.tag_idx] = pos;
            }
            vec.pop_back();
        }
        if (vec.empty()) {
            shard.tag_index.erase(it);
        }
    }
}

void L1S3FifoCache::unlink_from_bucket(Shard& shard, CacheEntry* entry) noexcept {
    unlink_from_tag_index(shard, entry);
    const auto it =
        shard.primary_index.find(PrehashedKeyView{entry->primary_key, entry->primary_hash});
    if (it == shard.primary_index.end()) {
        return;
    }
    auto& bucket = it->second;
    const uint8_t cnt = bucket.size();
    for (uint8_t i = 0; i < cnt; ++i) {
        if (bucket.at(i) == entry) {
            bucket.erase_at(i);
            break;
        }
    }
    if (bucket.size() == 0) {
        shard.primary_index.erase(it);
    }
}

L1LookupResult L1S3FifoCache::lookup(const PrimaryKey& key,
                                     const http::ParsedHead& req,
                                     std::string_view req_base,
                                     MonotonicNs now_mono_ns) {
    // GAP-MED-10 + V165-LOW-04: Mark HEAD seen BEFORE reading epoch/lookup so concurrent POST
    // invalidations cannot skip HEAD invalidation; guard monotonic latch with acquire load to
    // avoid unconditional seq_cst RFO invalidations on every HEAD hit.
    if (key.raw.starts_with(std::string_view("HEAD\0", 5))) {
        mark_head_entries_seen();
    }

    L1LookupResult out;
    auto& shard = *shards_[shard_index(key.hash)];
    bool needs_hfm_cleanup = false;

    // PERF3-M1: Concurrent read-only L1 hits under std::shared_lock (0 exclusive lock contention).
    {
        std::shared_lock lk(shard.mu_);
        const auto it = shard.primary_index.find(PrehashedKeyView{key.raw, key.hash});
        if (it == shard.primary_index.end()) {
            return out;
        }

        const auto& bucket = it->second;
        out.observed_epoch =
            inval_epochs_[key.hash & (kNumEpochSlots - 1)].epoch.load(std::memory_order_acquire);

        for (int idx = static_cast<int>(bucket.size()) - 1; idx >= 0; --idx) {
            CacheEntry* e = bucket.at(static_cast<uint8_t>(idx));
            if (e->kind == EntryKind::HitForMiss) {
                if (now_mono_ns < e->hfm_expires_mono_ns) {
                    out.status = L1LookupResult::Status::HitForMiss;
                    return out;
                }
                needs_hfm_cleanup = true;
                continue;
            }

            if (e->vary.matches(req, req_base)) {
                uint8_t cur_freq = e->freq.load(std::memory_order_relaxed);
                if (cur_freq < 3) {
                    ++cur_freq;
                    e->freq.store(cur_freq, std::memory_order_relaxed);
                }
                out.status = L1LookupResult::Status::Hit;
                out.response = e->response;
                // PERF3-H5: Selective L0 admission (freq >= 2 || Main) prevents one-hit wonders
                // from 6x-cloning across every worker's L0 cache under Zipf workloads.
                out.eligible_for_l0 = !e->response->requires_revalidation &&
                                      e->response->is_fresh(now_mono_ns) &&
                                      e->response->body_len <= opts_.l0_max_object_bytes &&
                                      e->response->static_hdr_len <= 8192 &&
                                      (cur_freq >= 2 || e->queue == QueueTag::Main);
                break;
            }
        }

        const auto& known_vary = bucket.known_vary();
        if (out.status == L1LookupResult::Status::Miss && !known_vary.empty()) {
            out.known_vary_names = known_vary;
        }
    }

    if (needs_hfm_cleanup) [[unlikely]] {
        SmallDropBuf deferred_drops;
        std::unique_lock lk(shard.mu_);
        if (const auto it = shard.primary_index.find(PrehashedKeyView{key.raw, key.hash});
            it != shard.primary_index.end()) {
            auto& bucket = it->second;
            for (int idx = static_cast<int>(bucket.size()) - 1; idx >= 0; --idx) {
                CacheEntry* e = bucket.at(static_cast<uint8_t>(idx));
                if (e->kind == EntryKind::HitForMiss && now_mono_ns >= e->hfm_expires_mono_ns) {
                    if (e->queue == QueueTag::Small) {
                        shard.small.unlink(e);
                        shard.small_bytes -= e->charge_bytes;
                    } else {
                        shard.main.unlink(e);
                        shard.main_bytes -= e->charge_bytes;
                    }
                    bucket.erase_at(static_cast<uint8_t>(idx));
                    deferred_drops.push(e);
                }
            }
            if (bucket.size() == 0) {
                shard.primary_index.erase(it);
            }
            shard.sync_atomics();
        }
    }

    return out;
}

L1PutResult L1S3FifoCache::put_detailed(const PrimaryKey& key,
                                        std::shared_ptr<const StoredResponse> resp,
                                        std::optional<uint64_t> expected_epoch,
                                        MonotonicNs now_mono_ns,
                                        std::vector<L1DemoteCandidate>* demote_out,
                                        L1EvictionCounters* evict_out,
                                        bool force_bump_epoch) {
    if (!resp) {
        return L1PutResult{.status = StoreStatus::Rejected, .put_seq = 0, .bumped_epoch = false};
    }

    if (resp->body_len > live_max_object_bytes_.load(std::memory_order_relaxed)) {
        return L1PutResult{.status = StoreStatus::Rejected, .put_seq = 0, .bumped_epoch = false};
    }

    auto& shard = *shards_[shard_index(key.hash)];

    auto node = std::make_unique<CacheEntry>();
    node->primary_key = key.raw;
    node->primary_hash = key.hash;
    node->vary = resp->vary;
    node->variant_fp = mix64(key.hash, resp->vary.vary_sig_hash);
    node->kind = EntryKind::Response;
    node->freq.store(0, std::memory_order_relaxed);
    // V1611-LOW-01: Charge the stored copy's capacity (not caller's keep-alive high-water capacity).
    const size_t charge =
        sizeof(CacheEntry) + node->primary_key.capacity() + resp->total_charge_bytes();
    node->charge_bytes = charge;
    node->response = std::move(resp);

    if (key.raw.starts_with(std::string_view("HEAD\0", 5))) {
        mark_head_entries_seen();
    }

    // V165-LOW-01: Pre-allocate BucketOverflow + known_vary_names outside shard.mu_ so OOM
    // cannot leave an unevictable empty PrimaryBucket in shard.primary_index.
    std::unique_ptr<BucketOverflow> prealloc_overflow;
    if (!node->vary.header_names.empty()) {
        prealloc_overflow = std::make_unique<BucketOverflow>();
        prealloc_overflow->known_vary_names = node->vary.header_names;
    }

    SmallDropBuf deferred_drops;
    uint64_t assigned_seq = 0;
    bool bumped_epoch = false;

    {
        std::scoped_lock lk(shard.mu_);
        // SEC-21: check shard.budget_bytes strictly under shard.mu_ (raced with SIGHUP set_max_bytes).
        if (charge > shard.budget_bytes) {
            return L1PutResult{.status = StoreStatus::Rejected, .put_seq = 0, .bumped_epoch = false};
        }
        auto& epoch_slot = inval_epochs_[key.hash & (kNumEpochSlots - 1)];

        // Epoch guard: refuse stale write-back if an invalidation happened after fetch started.
        if (expected_epoch.has_value() &&
            epoch_slot.epoch.load(std::memory_order_acquire) != *expected_epoch) {
            return L1PutResult{
                .status = StoreStatus::EpochMismatch, .put_seq = 0, .bumped_epoch = false};
        }

        auto it = shard.primary_index.find(PrehashedKeyView{node->primary_key, node->primary_hash});
        // V1610-HIGH-02: Never let a lagging L2 promotion (from_l2 or l2_generation != 0)
        // overwrite a live L1 Response variant (which may be a fresher upstream store).
        if ((node->response->from_l2 || node->response->l2_generation != 0) &&
            it != shard.primary_index.end()) {
            const auto& existing_bucket = it->second;
            for (uint8_t i = 0; i < existing_bucket.size(); ++i) {
                const CacheEntry* existing = existing_bucket.at(i);
                if (existing->kind == EntryKind::Response &&
                    (existing->vary == node->vary ||
                     existing->vary.header_names != node->vary.header_names)) {
                    return L1PutResult{
                        .status = StoreStatus::EpochMismatch, .put_seq = 0, .bumped_epoch = false};
                }
            }
        }

        assigned_seq = shard.next_put_seq++;
        node->put_seq = assigned_seq;
        node->put_bulk_gen = bulk_purge_gen_.load(std::memory_order_acquire);

        if (it == shard.primary_index.end()) {
            it = shard.primary_index
                     .emplace(PrehashedKey{.raw = node->primary_key, .hash = node->primary_hash},
                              PrimaryBucket{})
                     .first;
        }
        auto& bucket = it->second;
        bucket.set_known_vary_noexcept(prealloc_overflow);

        // SEC2-MED-02: Evict matching variants AND any existing Response variant whose Vary
        // header schema differs from the new response (prevents un-varied entry shadowing).
        bool replaced_existing = false;
        for (uint8_t i = 0; i < bucket.size();) {
            CacheEntry* existing = bucket.at(i);
            if (existing->kind == EntryKind::HitForMiss || existing->vary == node->vary ||
                existing->vary.header_names != node->vary.header_names) {
                if (existing->queue == QueueTag::Small) {
                    shard.small.unlink(existing);
                    shard.small_bytes -= existing->charge_bytes;
                } else {
                    shard.main.unlink(existing);
                    shard.main_bytes -= existing->charge_bytes;
                }
                existing->queue = QueueTag::None;
                unlink_from_tag_index(shard, existing);
                bucket.erase_at(i);
                deferred_drops.push(existing);
                replaced_existing = true;
            } else {
                ++i;
            }
        }

        // Enforce per-key variant cap (evict lowest-freq / Small-first variant within bucket).
        const uint32_t max_vars = live_max_variants_.load(std::memory_order_relaxed);
        while (bucket.size() >= max_vars) {
            uint8_t victim_idx = 0;
            for (uint8_t i = 1; i < bucket.size(); ++i) {
                const CacheEntry* cur = bucket.at(i);
                const CacheEntry* best = bucket.at(victim_idx);
                const uint8_t cf = cur->freq.load(std::memory_order_relaxed);
                const uint8_t bf = best->freq.load(std::memory_order_relaxed);
                const bool cur_worse =
                    (cf < bf) ||
                    (cf == bf && cur->queue == QueueTag::Small &&
                     best->queue == QueueTag::Main);
                if (cur_worse) {
                    victim_idx = i;
                }
            }
            CacheEntry* victim = bucket.at(victim_idx);
            if (victim->queue == QueueTag::Small) {
                shard.small.unlink(victim);
                shard.small_bytes -= victim->charge_bytes;
            } else {
                shard.main.unlink(victim);
                shard.main_bytes -= victim->charge_bytes;
            }
            victim->queue = QueueTag::None;
            unlink_from_tag_index(shard, victim);
            bucket.erase_at(victim_idx);
            deferred_drops.push(victim);
            replaced_existing = true;
        }

        bucket.push(node.get());
        try {
            index_tags(shard, node.get());
        } catch (...) {
            unlink_from_bucket(shard, node.get());
            shard.sync_atomics();
            throw;
        }
        CacheEntry* raw = node.release();

        // S3-FIFO Admission: Ghost hit -> Main; otherwise -> Small.
        if (shard.ghost.erase_if_present(raw->variant_fp)) {
            raw->queue = QueueTag::Main;
            shard.main.push_front(raw);
            shard.main_bytes += raw->charge_bytes;
        } else {
            raw->queue = QueueTag::Small;
            shard.small.push_front(raw);
            shard.small_bytes += raw->charge_bytes;
        }

        if (replaced_existing || force_bump_epoch) {
            epoch_slot.epoch.fetch_add(1, std::memory_order_release);
            bumped_epoch = true;
        }

        evict_until_within_budget(shard, now_mono_ns, deferred_drops, demote_out, evict_out);
        shard.sync_atomics();
    }

    return L1PutResult{
        .status = StoreStatus::Stored, .put_seq = assigned_seq, .bumped_epoch = bumped_epoch};
}

void L1S3FifoCache::bump_epoch(uint64_t primary_hash) {
    auto& shard = *shards_[shard_index(primary_hash)];
    std::scoped_lock lk(shard.mu_);
    inval_epochs_[primary_hash & (kNumEpochSlots - 1)].epoch.fetch_add(1, std::memory_order_seq_cst);
}

void L1S3FifoCache::put_hit_for_miss(const PrimaryKey& key,
                                     int64_t ttl_s,
                                     MonotonicNs now_mono_ns) {
    if (ttl_s <= 0) return;

    auto& shard = *shards_[shard_index(key.hash)];

    auto node = std::make_unique<CacheEntry>();
    node->primary_key = key.raw;
    node->primary_hash = key.hash;
    node->variant_fp = mix64(key.hash, 0x517CC1B727220A95ULL);
    node->kind = EntryKind::HitForMiss;
    node->hfm_expires_mono_ns = now_mono_ns + ttl_s * 1'000'000'000LL;
    // GAP-LOW-13 + V1611-LOW-01: Charge PrimaryBucket + node overhead + stored copy's key capacity.
    const size_t charge =
        sizeof(CacheEntry) + sizeof(PrimaryBucket) + 64 + node->primary_key.capacity();
    node->charge_bytes = charge;

    SmallDropBuf deferred_drops;

    {
        std::scoped_lock lk(shard.mu_);
        if (charge > shard.budget_bytes) return;
        auto it = shard.primary_index.find(PrehashedKeyView{node->primary_key, node->primary_hash});
        if (it == shard.primary_index.end()) {
            it = shard.primary_index
                     .emplace(PrehashedKey{.raw = node->primary_key, .hash = node->primary_hash},
                              PrimaryBucket{})
                     .first;
        }
        auto& bucket = it->second;
        // Do not overwrite live cached Response variants with a HitForMiss marker.
        for (uint8_t i = 0; i < bucket.size(); ++i) {
            if (bucket.at(i)->kind == EntryKind::Response) {
                return;
            }
            if (bucket.at(i)->kind == EntryKind::HitForMiss) {
                bucket.at(i)->hfm_expires_mono_ns = node->hfm_expires_mono_ns;
                return;
            }
        }
        if (bucket.size() >= live_max_variants_.load(std::memory_order_relaxed)) {
            return;
        }
        CacheEntry* raw = node.release();
        bucket.push(raw);
        raw->queue = QueueTag::Small;
        shard.small.push_front(raw);
        shard.small_bytes += raw->charge_bytes;

        evict_until_within_budget(shard, now_mono_ns, deferred_drops, nullptr, nullptr);
        shard.sync_atomics();
    }
}

void L1S3FifoCache::invalidate(const PrimaryKey& key) {
    (void)invalidate_counted(key);
}

size_t L1S3FifoCache::invalidate_counted(const PrimaryKey& key) {
    auto& shard = *shards_[shard_index(key.hash)];
    SmallDropBuf deferred_drops;
    size_t evicted_responses = 0;

    {
        std::scoped_lock lk(shard.mu_);
        if (const auto it = shard.primary_index.find(PrehashedKeyView{key.raw, key.hash});
            it != shard.primary_index.end()) {
            auto& bucket = it->second;
            for (uint8_t i = 0; i < bucket.size(); ++i) {
                CacheEntry* e = bucket.at(i);
                if (e->queue == QueueTag::Small) {
                    shard.small.unlink(e);
                    shard.small_bytes -= e->charge_bytes;
                } else {
                    shard.main.unlink(e);
                    shard.main_bytes -= e->charge_bytes;
                }
                e->queue = QueueTag::None;
                unlink_from_tag_index(shard, e);
                if (e->kind == EntryKind::Response) {
                    ++evicted_responses;
                }
                deferred_drops.push(e);
            }
            shard.primary_index.erase(it);
            shard.sync_atomics();
        }
        // Always bump invalidation epoch under shard.mu_ for L0 linearizability and
        // in-flight GET write-back protection (even if key wasn't currently in L1!).
        // seq_cst pairs with seen_head_entries_ seq_cst store in lookup()/put() (GAP-MED-10).
        inval_epochs_[key.hash & (kNumEpochSlots - 1)].epoch.fetch_add(
            1, std::memory_order_seq_cst);
    }
    return evicted_responses;
}

size_t L1S3FifoCache::soft_invalidate(const PrimaryKey& key,
                                      int64_t now_s,
                                      MonotonicNs now_mono_ns) {
    auto& shard = *shards_[shard_index(key.hash)];
    std::vector<std::shared_ptr<const StoredResponse>> deferred_resps;
    size_t affected = 0;

    {
        std::scoped_lock lk(shard.mu_);
        if (const auto it = shard.primary_index.find(PrehashedKeyView{key.raw, key.hash});
            it != shard.primary_index.end()) {
            auto& bucket = it->second;
            deferred_resps.reserve(bucket.size());
            for (uint8_t i = 0; i < bucket.size(); ++i) {
                CacheEntry* e = bucket.at(i);
                if (e->kind != EntryKind::Response || !e->response) {
                    continue;
                }
                auto updated = make_soft_purged_response(*e->response, now_s, now_mono_ns);
                const size_t new_charge =
                    sizeof(CacheEntry) + e->primary_key.capacity() + updated->total_charge_bytes();
                if (e->queue == QueueTag::Small) {
                    shard.small_bytes = shard.small_bytes - e->charge_bytes + new_charge;
                } else if (e->queue == QueueTag::Main) {
                    shard.main_bytes = shard.main_bytes - e->charge_bytes + new_charge;
                }
                e->charge_bytes = new_charge;
                // Swap BEFORE push_back so OOM in deferred_resps can never leave e->response null.
                e->response.swap(updated);
                try {
                    deferred_resps.push_back(std::move(updated));
                } catch (...) {
                }
                ++affected;
            }
            if (affected > 0) {
                shard.sync_atomics();
            }
        }
        // Always bump invalidation epoch under shard.mu_ so worker L0 hot caches
        // immediately drop fresh clones (and in-flight fetches re-check).
        inval_epochs_[key.hash & (kNumEpochSlots - 1)].epoch.fetch_add(
            1, std::memory_order_seq_cst);
    }
    return affected;
}

std::vector<PrimaryKey> L1S3FifoCache::soft_invalidate_tag(std::string_view tag,
                                                           int64_t now_s,
                                                           MonotonicNs now_mono_ns) {
    std::vector<PrimaryKey> affected;
    if (tag.empty()) {
        return affected;
    }

    for (auto& shard : shards_) {
        std::vector<std::shared_ptr<const StoredResponse>> deferred_resps;
        {
            std::scoped_lock lk(shard->mu_);
            const auto tit = shard->tag_index.find(tag);
            if (tit == shard->tag_index.end()) {
                continue;
            }
            const auto& refs = tit->second;
            deferred_resps.reserve(refs.size());
            affected.reserve(affected.size() + refs.size());
            bool mutated = false;

            for (const TagSlotRef& ref : refs) {
                CacheEntry* e = ref.entry;
                if (!e || e->kind != EntryKind::Response || !e->response ||
                    e->queue == QueueTag::None) {
                    continue;
                }
                auto updated = make_soft_purged_response(*e->response, now_s, now_mono_ns);
                const size_t new_charge =
                    sizeof(CacheEntry) + e->primary_key.capacity() + updated->total_charge_bytes();
                if (e->queue == QueueTag::Small) {
                    shard->small_bytes = shard->small_bytes - e->charge_bytes + new_charge;
                } else if (e->queue == QueueTag::Main) {
                    shard->main_bytes = shard->main_bytes - e->charge_bytes + new_charge;
                }
                e->charge_bytes = new_charge;
                e->response.swap(updated);
                try {
                    deferred_resps.push_back(std::move(updated));
                } catch (...) {
                }
                inval_epochs_[e->primary_hash & (kNumEpochSlots - 1)].epoch.fetch_add(
                    1, std::memory_order_seq_cst);
                affected.push_back(PrimaryKey{.raw = e->primary_key, .hash = e->primary_hash});
                mutated = true;
            }
            if (mutated) {
                shard->sync_atomics();
            }
        }
    }
    return affected;
}

size_t L1S3FifoCache::invalidate_prefix(std::string_view scheme,
                                        std::string_view host,
                                        std::string_view uri_prefix,
                                        bool soft,
                                        int64_t now_s,
                                        size_t max_entries,
                                        MonotonicNs now_mono_ns,
                                        std::vector<PrimaryKey>* affected_keys_out,
                                        bool* truncated_out) {
    if (truncated_out) {
        *truncated_out = false;
    }
    if (scheme.empty() || host.empty() || uri_prefix.empty() || max_entries == 0) {
        return 0;
    }
    const std::string norm_scheme = ascii_to_lower(scheme);
    const std::string norm_host = normalize_host_for_prefix(host, norm_scheme);
    size_t affected = 0;
    bool truncated = false;

    for (auto& shard : shards_) {
        if (truncated) {
            break;
        }
        SmallDropBuf deferred_drops;
        std::vector<std::shared_ptr<const StoredResponse>> deferred_resps;
        {
            std::scoped_lock lk(shard->mu_);
            if (soft && !shard->primary_index.empty()) {
                deferred_resps.reserve(std::min<size_t>(shard->primary_index.size(), max_entries));
            }
            bool mutated = false;
            for (auto it = shard->primary_index.begin(); it != shard->primary_index.end();) {
                if (!primary_key_matches_prefix(it->first.raw, norm_scheme, norm_host, uri_prefix)) {
                    ++it;
                    continue;
                }
                auto& bucket = it->second;
                if (affected >= max_entries) {
                    // Check if this bucket actually contains a live Response entry before marking truncated.
                    bool has_live_resp = false;
                    for (uint8_t i = 0; i < bucket.size(); ++i) {
                        CacheEntry* e = bucket.at(i);
                        if (e->kind == EntryKind::Response && e->response) {
                            has_live_resp = true;
                            break;
                        }
                    }
                    if (has_live_resp) {
                        truncated = true;
                        break;
                    }
                    ++it;
                    continue;
                }
                const uint64_t key_hash = it->first.hash;
                if (!soft) {
                    bool any_resp = false;
                    for (uint8_t i = 0; i < bucket.size(); ++i) {
                        CacheEntry* e = bucket.at(i);
                        if (e->queue == QueueTag::Small) {
                            shard->small.unlink(e);
                            shard->small_bytes -= e->charge_bytes;
                        } else if (e->queue == QueueTag::Main) {
                            shard->main.unlink(e);
                            shard->main_bytes -= e->charge_bytes;
                        }
                        e->queue = QueueTag::None;
                        unlink_from_tag_index(*shard, e);
                        if (e->kind == EntryKind::Response) {
                            ++affected;
                            any_resp = true;
                        }
                        deferred_drops.push(e);
                    }
                    if (any_resp && affected_keys_out) {
                        affected_keys_out->push_back(
                            PrimaryKey{.raw = it->first.raw, .hash = key_hash});
                    }
                    inval_epochs_[key_hash & (kNumEpochSlots - 1)].epoch.fetch_add(
                        1, std::memory_order_seq_cst);
                    it = shard->primary_index.erase(it);
                    mutated = true;
                } else {
                    bool any_resp = false;
                    for (uint8_t i = 0; i < bucket.size(); ++i) {
                        CacheEntry* e = bucket.at(i);
                        if (e->kind != EntryKind::Response || !e->response) {
                            continue;
                        }
                        auto updated = make_soft_purged_response(*e->response, now_s, now_mono_ns);
                        const size_t new_charge = sizeof(CacheEntry) + e->primary_key.capacity() +
                                                  updated->total_charge_bytes();
                        if (e->queue == QueueTag::Small) {
                            shard->small_bytes = shard->small_bytes - e->charge_bytes + new_charge;
                        } else if (e->queue == QueueTag::Main) {
                            shard->main_bytes = shard->main_bytes - e->charge_bytes + new_charge;
                        }
                        e->charge_bytes = new_charge;
                        e->response.swap(updated);
                        try {
                            deferred_resps.push_back(std::move(updated));
                        } catch (...) {
                        }
                        ++affected;
                        any_resp = true;
                    }
                    if (any_resp) {
                        inval_epochs_[key_hash & (kNumEpochSlots - 1)].epoch.fetch_add(
                            1, std::memory_order_seq_cst);
                        if (affected_keys_out) {
                            affected_keys_out->push_back(
                                PrimaryKey{.raw = it->first.raw, .hash = key_hash});
                        }
                        mutated = true;
                    }
                    ++it;
                }
            }
            if (mutated) {
                shard->sync_atomics();
            }
        }
    }
    if (truncated_out) {
        *truncated_out = truncated;
    }
    return affected;
}

std::vector<PrimaryKey> L1S3FifoCache::purge_tag(std::string_view tag) {
    std::vector<PrimaryKey> affected;
    if (tag.empty()) {
        return affected;
    }

    for (auto& shard : shards_) {
        SmallDropBuf deferred_drops;
        {
            std::scoped_lock lk(shard->mu_);
            const auto tit = shard->tag_index.find(tag);
            if (tit == shard->tag_index.end()) {
                continue;
            }
            std::vector<TagSlotRef> entries = std::move(tit->second);
            shard->tag_index.erase(tit);
            affected.reserve(affected.size() + entries.size());

            for (const TagSlotRef& ref : entries) {
                CacheEntry* e = ref.entry;
                if (!e) {
                    continue;
                }
                if (ref.tag_idx < e->tag_positions.size()) {
                    e->tag_positions[ref.tag_idx] = CacheEntry::kNoTagPos;
                }
                if (e->queue == QueueTag::None) {
                    continue;
                }
                if (e->queue == QueueTag::Small) {
                    shard->small.unlink(e);
                    shard->small_bytes -= e->charge_bytes;
                } else {
                    shard->main.unlink(e);
                    shard->main_bytes -= e->charge_bytes;
                }
                e->queue = QueueTag::None;
                unlink_from_bucket(*shard, e);
                inval_epochs_[e->primary_hash & (kNumEpochSlots - 1)].epoch.fetch_add(
                    1, std::memory_order_seq_cst);
                std::unique_ptr<CacheEntry> owned_e(e);
                affected.push_back(PrimaryKey{.raw = std::move(owned_e->primary_key),
                                              .hash = owned_e->primary_hash});
                deferred_drops.push(owned_e.get());
                (void)owned_e.release();
            }
            shard->sync_atomics();
        }
    }
    return affected;
}

bool L1S3FifoCache::invalidate_variant(const PrimaryKey& key,
                                       const VaryRule& vary,
                                       std::optional<uint64_t> expected_epoch) {
    auto& shard = *shards_[shard_index(key.hash)];
    SmallDropBuf deferred_drops;

    {
        std::scoped_lock lk(shard.mu_);
        auto& epoch_slot = inval_epochs_[key.hash & (kNumEpochSlots - 1)];
        if (expected_epoch.has_value() &&
            epoch_slot.epoch.load(std::memory_order_acquire) != *expected_epoch) {
            return false;
        }
        if (const auto it = shard.primary_index.find(PrehashedKeyView{key.raw, key.hash});
            it != shard.primary_index.end()) {
            auto& bucket = it->second;
            for (uint8_t i = 0; i < bucket.size(); ++i) {
                CacheEntry* e = bucket.at(i);
                if (e->kind == EntryKind::Response && e->vary == vary) {
                    if (e->queue == QueueTag::Small) {
                        shard.small.unlink(e);
                        shard.small_bytes -= e->charge_bytes;
                    } else {
                        shard.main.unlink(e);
                        shard.main_bytes -= e->charge_bytes;
                    }
                    e->queue = QueueTag::None;
                    unlink_from_tag_index(shard, e);
                    bucket.erase_at(i);
                    deferred_drops.push(e);
                    break;
                }
            }
            if (bucket.size() == 0) {
                shard.primary_index.erase(it);
            }
            shard.sync_atomics();
        }
        epoch_slot.epoch.fetch_add(1, std::memory_order_release);
    }
    return true;
}

void L1S3FifoCache::set_max_bytes(uint64_t new_max_bytes,
                                  MonotonicNs now_mono_ns,
                                  std::vector<L1DemoteCandidate>* demote_out) {
    const size_t per_shard = static_cast<size_t>(new_max_bytes / opts_.shards);
    const size_t cap_obj = static_cast<size_t>(std::min<uint64_t>(
        live_max_object_bytes_.load(std::memory_order_relaxed), static_cast<uint64_t>(per_shard)));
    const size_t small_budget = std::max<size_t>(
        1,
        std::max<size_t>(per_shard / 10, std::min<size_t>(per_shard / 4, cap_obj * 2)));

    for (auto& shard : shards_) {
        SmallDropBuf deferred_drops;
        {
            std::scoped_lock lk(shard->mu_);
            shard->budget_bytes = per_shard;
            shard->small_budget_bytes = small_budget;
            evict_until_within_budget(*shard, now_mono_ns, deferred_drops, demote_out, nullptr);
            shard->sync_atomics();
        }
    }
}

void L1S3FifoCache::update_live_limits(uint32_t max_variants_per_key,
                                       uint64_t max_object_bytes) noexcept {
    live_max_variants_.store(
        std::clamp<uint32_t>(max_variants_per_key, 1, kHardMaxVariantsPerKey),
        std::memory_order_relaxed);
    live_max_object_bytes_.store(max_object_bytes, std::memory_order_relaxed);
}

void L1S3FifoCache::evict_until_within_budget(
    Shard& shard,
    MonotonicNs now_mono_ns,
    SmallDropBuf& deferred_drops,
    std::vector<L1DemoteCandidate>* demote_out,
    L1EvictionCounters* evict_out) {
    const size_t demote_start = demote_out ? demote_out->size() : 0;
    // PERF-V1612: Fixed 256-bit stack bitset eliminates heap allocation & sort under shard.mu_.
    EpochBumpMask bumped_mask{};
    while (shard.small_bytes + shard.main_bytes > shard.budget_bytes) {
        if (shard.small_bytes > shard.small_budget_bytes && !shard.small.empty()) {
            evict_from_small(shard, deferred_drops, evict_out);
        } else if (!shard.main.empty()) {
            evict_from_main(shard, now_mono_ns, deferred_drops, demote_out, evict_out, bumped_mask);
        } else if (!shard.small.empty()) {
            evict_from_small(shard, deferred_drops, evict_out);
        } else {
            break;
        }
    }

    // Batch-bump each distinct L0-eligible evicted epoch slot ONCE after the eviction loop so
    // sibling Vary variants (or epoch-colliding keys) evicted together don't invalidate each other's
    // demote_out observed_epoch before L2 commits them!
    bool any_bumped = false;
    for (size_t word_i = 0; word_i < bumped_mask.size(); ++word_i) {
        uint64_t w = bumped_mask[word_i];
        while (w != 0) {
            const size_t bit = static_cast<size_t>(std::countr_zero(w));
            const size_t slot_idx = word_i * 64 + bit;
            inval_epochs_[slot_idx].epoch.fetch_add(1, std::memory_order_release);
            any_bumped = true;
            w &= (w - 1);
        }
    }
    if (any_bumped && demote_out) {
        for (size_t i = demote_start; i < demote_out->size(); ++i) {
            auto& cand = (*demote_out)[i];
            const size_t slot_idx = static_cast<size_t>(cand.key.hash & (kNumEpochSlots - 1));
            cand.observed_epoch =
                inval_epochs_[slot_idx].epoch.load(std::memory_order_acquire);
        }
    }
}

void L1S3FifoCache::evict_from_small(Shard& shard,
                                     SmallDropBuf& deferred_drops,
                                     L1EvictionCounters* evict_out) {
    CacheEntry* e = shard.small.pop_back();
    if (!e) return;
    shard.small_bytes -= e->charge_bytes;

    if (e->freq.load(std::memory_order_relaxed) >= 1) {
        // Promote to Main queue
        e->freq.store(0, std::memory_order_relaxed);
        e->queue = QueueTag::Main;
        shard.main.push_front(e);
        shard.main_bytes += e->charge_bytes;
    } else {
        // One-hit wonder: record 64-bit fingerprint in Ghost (Response entries only, GAP-LOW-13),
        // do NOT spill to L2.
        // V164-HIGH-01: Unlink from primary_index first (noexcept) and guard ownership with
        // unique_ptr before ghost.push() / deferred_drops.push() so OOM cannot leave a popped
        // entry dangling in primary_index (corrupting small list / underflowing small_bytes) or
        // leak raw CacheEntry*.
        e->queue = QueueTag::None;
        unlink_from_bucket(shard, e);
        std::unique_ptr<CacheEntry> owned_e(e);
        if (owned_e->kind == EntryKind::Response) {
            shard.ghost.push(owned_e->variant_fp);
        }
        deferred_drops.push(owned_e.get());
        (void)owned_e.release();
        if (evict_out) ++evict_out->small_evictions;
    }
}

void L1S3FifoCache::evict_from_main(Shard& shard,
                                    MonotonicNs now_mono_ns,
                                    SmallDropBuf& deferred_drops,
                                    std::vector<L1DemoteCandidate>* demote_out,
                                    L1EvictionCounters* evict_out,
                                    EpochBumpMask& bumped_epoch_mask) {
    CacheEntry* e = shard.main.pop_back();
    if (!e) return;

    const uint8_t cur_freq = e->freq.load(std::memory_order_relaxed);
    if (cur_freq > 0) {
        e->freq.store(static_cast<uint8_t>(cur_freq - 1), std::memory_order_relaxed);
        shard.main.push_front(e);
    } else {
        shard.main_bytes -= e->charge_bytes;
        e->queue = QueueTag::None;
        unlink_from_bucket(shard, e);
        // V163-LOW-01: Guard unlinked entry against std::bad_alloc before handing to deferred_drops.
        std::unique_ptr<CacheEntry> owned_e(e);
        const size_t slot_idx = static_cast<size_t>(e->primary_hash & (kNumEpochSlots - 1));
        const uint64_t observed_ep =
            inval_epochs_[slot_idx].epoch.load(std::memory_order_acquire);
        // GAP-MED-09: Record L0-eligible fresh Main evictions for batched post-loop epoch bump
        // so worker L0s drop stale clones cleanly without clobbering sibling demote_out epochs.
        if (e->kind == EntryKind::Response && e->response && !e->response->requires_revalidation &&
            e->response->body_len <= opts_.l0_max_object_bytes &&
            e->response->static_hdr_len <= 8192 && e->response->is_fresh(now_mono_ns)) {
            bumped_epoch_mask[slot_idx >> 6] |= (uint64_t{1} << (slot_idx & 63));
        }
        if (demote_out && e->kind == EntryKind::Response && e->response &&
            !e->response->requires_revalidation &&
            e->response->remaining_ttl_s(now_mono_ns) >= opts_.min_l2_ttl_s) {
            const uint64_t demote_bulk_gen = std::max(
                e->put_bulk_gen, l1_completed_bulk_purge_gen_.load(std::memory_order_acquire));
            // V162-LOW-01: push_back BEFORE fetch_add so bad_alloc never leaks inflight_demotes_.
            demote_out->push_back(L1DemoteCandidate{
                .key = PrimaryKey{.raw = e->primary_key, .hash = e->primary_hash},
                .response = e->response,
                .observed_epoch = observed_ep,
                .put_seq = e->put_seq,
                .bulk_purge_gen = demote_bulk_gen,
            });
            inflight_demotes_.fetch_add(1, std::memory_order_release);
        }
        deferred_drops.push(owned_e.get());
        (void)owned_e.release();
        if (evict_out) ++evict_out->main_evictions;
    }
}

uint64_t L1S3FifoCache::begin_bulk_purge() {
    std::scoped_lock lk(bulk_purge_mu_);
    if (active_bulk_purges_.size() == active_bulk_purges_.capacity()) {
        active_bulk_purges_.reserve(std::max<size_t>(4u, active_bulk_purges_.capacity() * 2u));
    }
    const uint64_t gen = bulk_purge_gen_.fetch_add(1, std::memory_order_seq_cst) + 1;
    active_bulk_purges_.push_back(gen);
    last_tracked_bulk_purge_gen_ = gen;
    return gen;
}

void L1S3FifoCache::finish_bulk_purge(uint64_t gen) noexcept {
    std::scoped_lock lk(bulk_purge_mu_);
    if (const auto it = std::find(active_bulk_purges_.begin(), active_bulk_purges_.end(), gen);
        it != active_bulk_purges_.end()) {
        active_bulk_purges_.erase(it);
    }
    const uint64_t completed = active_bulk_purges_.empty()
                                   ? last_tracked_bulk_purge_gen_
                                   : (active_bulk_purges_.front() - 1u);
    if (completed > l1_completed_bulk_purge_gen_.load(std::memory_order_relaxed)) {
        l1_completed_bulk_purge_gen_.store(completed, std::memory_order_release);
    }
}

size_t L1S3FifoCache::total_bytes_used() const noexcept {
    size_t total = 0;
    for (const auto& s : shards_) {
        total += s->atomic_bytes.load(std::memory_order_relaxed);
    }
    return total;
}

size_t L1S3FifoCache::total_entries() const noexcept {
    size_t total = 0;
    for (const auto& s : shards_) {
        total += s->atomic_entries.load(std::memory_order_relaxed);
    }
    return total;
}

} // namespace httpccache::cache
