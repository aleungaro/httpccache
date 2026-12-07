#include "cache/l0_hot_cache.hpp"

#include <algorithm>

namespace httpccache::cache {

L0HotCache::L0HotCache(L0Options opts, const InvalEpochTable& inval_epochs)
    : opts_(opts), inval_epochs_(inval_epochs) {
    opts_.max_variants_per_key =
        std::clamp<uint32_t>(opts_.max_variants_per_key, 1, kHardMaxL0Variants);
}

L0HotCache::~L0HotCache() {
    clear();
}

void L0HotCache::clear() noexcept {
    while (clock_hand_) {
        L0Entry* cur = clock_hand_;
        unlink_from_ring(cur);
        delete cur;
    }
    index_.clear();
    used_bytes_ = 0;
    entry_count_ = 0;
}

void L0HotCache::link_before_hand(L0Entry* e) noexcept {
    if (!clock_hand_) {
        e->prev = e;
        e->next = e;
        clock_hand_ = e;
    } else {
        L0Entry* tail = clock_hand_->prev;
        tail->next = e;
        e->prev = tail;
        e->next = clock_hand_;
        clock_hand_->prev = e;
    }
    ++entry_count_;
}

void L0HotCache::unlink_from_ring(L0Entry* e) noexcept {
    if (e->next == e) {
        clock_hand_ = nullptr;
    } else {
        e->prev->next = e->next;
        e->next->prev = e->prev;
        if (clock_hand_ == e) {
            clock_hand_ = e->next;
        }
    }
    e->prev = nullptr;
    e->next = nullptr;
    --entry_count_;
}

void L0HotCache::evict_entry(L0Entry* e) noexcept {
    const auto it = index_.find(PrehashedKeyView{e->primary_key, e->primary_hash});
    if (it != index_.end()) {
        auto& bucket = it->second;
        for (uint8_t i = 0; i < bucket.count; ++i) {
            if (bucket.variants[i] == e) {
                bucket.variants[i] = bucket.variants[bucket.count - 1];
                bucket.variants[bucket.count - 1] = nullptr;
                --bucket.count;
                break;
            }
        }
        if (bucket.count == 0) {
            index_.erase(it);
        }
    }
    unlink_from_ring(e);
    used_bytes_ -= e->charge_bytes;
    delete e;
}

void L0HotCache::evict_one_clock() noexcept {
    while (clock_hand_) {
        if (clock_hand_->referenced == 0) {
            evict_entry(clock_hand_);
            return;
        }
        clock_hand_->referenced = 0;
        clock_hand_ = clock_hand_->next;
    }
}

LocalResponsePtr L0HotCache::lookup(const PrimaryKey& key,
                                    const http::ParsedHead& req,
                                    std::string_view req_base,
                                    MonotonicNs now_mono_ns) noexcept {
    if (!opts_.enabled) {
        return {};
    }

    const auto it = index_.find(PrehashedKeyView{key.raw, key.hash});
    if (it == index_.end()) {
        return {};
    }

    const uint16_t e_idx = static_cast<uint16_t>(key.hash & (kNumEpochSlots - 1));
    // Single read-only MESI S-state atomic load (0 interconnect writes).
    const uint64_t cur_epoch = inval_epochs_[e_idx].epoch.load(std::memory_order_acquire);

    // Note: evict_entry() may erase the bucket from index_ when count reaches 0, so
    // snapshot raw pointers carefully or iterate using index lookup safely.
    auto& bucket = it->second;
    for (uint8_t i = 0; i < bucket.count;) {
        L0Entry* e = bucket.variants[i];
        if (e->observed_epoch != cur_epoch || !e->resp->is_fresh(now_mono_ns)) {
            const bool last_in_bucket = (bucket.count == 1);
            evict_entry(e);
            if (last_in_bucket) {
                return {}; // Bucket was erased cleanly
            }
            continue; // Swap-with-last shifted next variant into slot i
        }
        if (e->resp->vary.matches(req, req_base)) {
            e->referenced = 1;
            return e->resp; // Non-atomic refcount increment!
        }
        ++i;
    }

    return {};
}

void L0HotCache::promote(const PrimaryKey& key, uint64_t snap_epoch, const StoredResponse& src) {
    if (!opts_.enabled) return;
    if (src.requires_revalidation) return;
    // PERF-01: compare body_len against max_object_bytes (with 8 KiB static header headroom)
    // so 64 KiB payloads promote cleanly into L0!
    if (src.body_len > opts_.max_object_bytes || src.static_hdr_len > 8192) return;

    const uint16_t e_idx = static_cast<uint16_t>(key.hash & (kNumEpochSlots - 1));
    if (inval_epochs_[e_idx].epoch.load(std::memory_order_acquire) != snap_epoch) {
        return; // Invalidated while outside L1 lock -> do not promote stale copy
    }

    LocalResponsePtr local_resp(LocalResponse::clone_from(src), /*add_ref=*/false);
    const size_t charge = sizeof(L0Entry) + key.raw.capacity() + local_resp->total_charge_bytes();
    if (charge > opts_.budget_bytes) {
        return;
    }

    // Re-check epoch right before insertion for strict linearizability.
    if (inval_epochs_[e_idx].epoch.load(std::memory_order_acquire) != snap_epoch) {
        return;
    }

    auto it = index_.find(PrehashedKeyView{key.raw, key.hash});
    if (it == index_.end()) {
        it = index_.emplace(PrehashedKey{.raw = key.raw, .hash = key.hash}, L0Bucket{}).first;
    }
    auto& bucket = it->second;
    // Replace existing identical variant if present.
    for (uint8_t i = 0; i < bucket.count; ++i) {
        if (bucket.variants[i]->resp->vary == src.vary) {
            L0Entry* old = bucket.variants[i];
            bucket.variants[i] = bucket.variants[bucket.count - 1];
            bucket.variants[bucket.count - 1] = nullptr;
            --bucket.count;
            unlink_from_ring(old);
            used_bytes_ -= old->charge_bytes;
            delete old;
            break;
        }
    }

    // Enforce per-key L0 variant cap.
    while (bucket.count >= opts_.max_variants_per_key) {
        L0Entry* victim = bucket.variants[0];
        bucket.variants[0] = bucket.variants[bucket.count - 1];
        bucket.variants[bucket.count - 1] = nullptr;
        --bucket.count;
        unlink_from_ring(victim);
        used_bytes_ -= victim->charge_bytes;
        delete victim;
    }

    auto* entry = new L0Entry();
    entry->primary_key = key.raw;
    entry->primary_hash = key.hash;
    entry->observed_epoch = snap_epoch;
    entry->epoch_idx = e_idx;
    entry->referenced = 1;
    entry->charge_bytes = charge;
    entry->resp = std::move(local_resp);

    bucket.variants[bucket.count++] = entry;
    link_before_hand(entry);
    used_bytes_ += charge;

    while (used_bytes_ > opts_.budget_bytes && entry_count_ > 1) {
        evict_one_clock();
    }
}

} // namespace httpccache::cache
