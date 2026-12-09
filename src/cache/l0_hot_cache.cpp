#include "cache/l0_hot_cache.hpp"

#include <algorithm>
#include <bit>

namespace httpccache::cache {

namespace {
constexpr size_t kMinL0TableCap = 64;
} // namespace

L0HotCache::L0HotCache(L0Options opts, const InvalEpochTable& inval_epochs)
    : opts_(opts), inval_epochs_(inval_epochs) {
    opts_.max_variants_per_key =
        std::clamp<uint32_t>(opts_.max_variants_per_key, 1, kHardMaxL0Variants);
    if (opts_.enabled) {
        table_.resize(kMinL0TableCap);
    }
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
    for (auto& s : table_) {
        s.first = nullptr;
        s.extra.reset();
        s.tag = 0;
        s.hash = 0;
    }
    occupied_slots_ = 0;
    tombstone_slots_ = 0;
    used_bytes_ = 0;
    entry_count_ = 0;
    admit_tags_.fill(0);
}

void L0HotCache::rehash(size_t new_cap) {
    new_cap = std::max(kMinL0TableCap, std::bit_ceil(new_cap));
    std::vector<FlatSlot> next(new_cap);
    const size_t mask = new_cap - 1;
    size_t new_occ = 0;

    for (auto& old : table_) {
        if (!old.is_occupied() || !old.first) continue;
        size_t idx = static_cast<size_t>(old.hash) & mask;
        while (next[idx].is_occupied()) {
            idx = (idx + 1) & mask;
        }
        next[idx] = std::move(old);
        ++new_occ;
    }
    table_ = std::move(next);
    occupied_slots_ = new_occ;
    tombstone_slots_ = 0;
}

void L0HotCache::maybe_grow() {
    if (table_.empty()) {
        table_.resize(kMinL0TableCap);
        return;
    }
    // Keep load factor (occupied + tombstones) <= 0.70 for O(1) linear probing.
    if ((occupied_slots_ + tombstone_slots_ + 1) * 10 >= table_.size() * 7) {
        const size_t target = (occupied_slots_ * 10 >= table_.size() * 5) ? (table_.size() * 2)
                                                                          : table_.size();
        rehash(target);
    }
}

L0HotCache::FlatSlot* L0HotCache::find_slot(std::string_view key, uint64_t hash) noexcept {
    if (table_.empty()) return nullptr;
    const size_t mask = table_.size() - 1;
    const uint8_t tag = make_tag(hash);
    size_t idx = static_cast<size_t>(hash) & mask;
    for (size_t probe = 0; probe < table_.size(); ++probe) {
        auto& s = table_[idx];
        if (s.is_empty()) {
            return nullptr;
        }
        if (s.tag == tag && s.hash == hash && s.first && s.first->primary_key == key) {
            return &s;
        }
        idx = (idx + 1) & mask;
    }
    return nullptr;
}

L0HotCache::FlatSlot* L0HotCache::find_or_insert_slot(std::string_view key, uint64_t hash) {
    maybe_grow();
    const size_t mask = table_.size() - 1;
    const uint8_t tag = make_tag(hash);
    size_t idx = static_cast<size_t>(hash) & mask;
    FlatSlot* first_tomb = nullptr;

    for (size_t probe = 0; probe < table_.size(); ++probe) {
        auto& s = table_[idx];
        if (s.is_empty()) {
            FlatSlot* dst = first_tomb ? first_tomb : &s;
            if (dst->is_tombstone()) {
                --tombstone_slots_;
            }
            dst->hash = hash;
            dst->tag = tag;
            dst->first = nullptr;
            dst->extra.reset();
            ++occupied_slots_;
            return dst;
        }
        if (s.is_tombstone()) {
            if (!first_tomb) first_tomb = &s;
        } else if (s.tag == tag && s.hash == hash && s.first && s.first->primary_key == key) {
            return &s;
        }
        idx = (idx + 1) & mask;
    }
    // Unreachable due to maybe_grow(), fallback safely.
    rehash(table_.size() * 2);
    return find_or_insert_slot(key, hash);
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

void L0HotCache::remove_from_slot(FlatSlot& slot, L0Entry* e) noexcept {
    if (slot.first == e) {
        if (slot.extra && slot.extra->count > 0) {
            slot.first = slot.extra->variants[slot.extra->count - 1];
            slot.extra->variants[slot.extra->count - 1] = nullptr;
            --slot.extra->count;
            if (slot.extra->count == 0) {
                slot.extra.reset();
            }
        } else {
            slot.first = nullptr;
            slot.extra.reset();
            slot.tag = 1; // Tombstone
            slot.hash = 0;
            --occupied_slots_;
            ++tombstone_slots_;
        }
        return;
    }
    if (slot.extra) {
        auto& ov = *slot.extra;
        for (uint8_t i = 0; i < ov.count; ++i) {
            if (ov.variants[i] == e) {
                ov.variants[i] = ov.variants[ov.count - 1];
                ov.variants[ov.count - 1] = nullptr;
                --ov.count;
                if (ov.count == 0) {
                    slot.extra.reset();
                }
                return;
            }
        }
    }
}

void L0HotCache::evict_entry(L0Entry* e) noexcept {
    if (FlatSlot* s = find_slot(e->primary_key, e->primary_hash)) {
        remove_from_slot(*s, e);
    }
    unlink_from_ring(e);
    used_bytes_ -= e->charge_bytes;
    delete e;
}

void L0HotCache::evict_one_clock() noexcept {
    while (clock_hand_) {
        // PERF4-H2: Immediately reap invalidated entries before sparing them on Clock sweeps.
        const uint64_t cur_ep =
            inval_epochs_[clock_hand_->epoch_idx].epoch.load(std::memory_order_acquire);
        if (clock_hand_->observed_epoch != cur_ep || clock_hand_->referenced == 0) {
            evict_entry(clock_hand_);
            return;
        }
        clock_hand_->referenced = 0;
        clock_hand_ = clock_hand_->next;
    }
}

void L0HotCache::reap_stale_epochs(size_t max_steps) noexcept {
    if (!clock_hand_ || entry_count_ == 0) return;
    const size_t steps = std::min(max_steps, entry_count_);
    for (size_t i = 0; i < steps && clock_hand_; ++i) {
        L0Entry* cur = clock_hand_;
        const uint64_t cur_ep =
            inval_epochs_[cur->epoch_idx].epoch.load(std::memory_order_acquire);
        if (cur->observed_epoch != cur_ep) {
            evict_entry(cur);
        } else {
            clock_hand_ = cur->next;
        }
    }
}

LocalResponsePtr L0HotCache::lookup(const PrimaryKey& key,
                                    const http::ParsedHead& req,
                                    std::string_view req_base,
                                    MonotonicNs now_mono_ns) {
    if (!opts_.enabled || table_.empty()) {
        return {};
    }

    FlatSlot* slot = find_slot(key.raw, key.hash);
    if (!slot) {
        return {};
    }

    const uint16_t e_idx = static_cast<uint16_t>(key.hash & (kNumEpochSlots - 1));
    // Single read-only MESI S-state atomic load (0 interconnect writes).
    const uint64_t cur_epoch = inval_epochs_[e_idx].epoch.load(std::memory_order_acquire);

    // Fast path: check inline primary variant (99.9% of requests have no Vary overflow!).
    while (slot->is_occupied() && slot->first) {
        L0Entry* e = slot->first;
        if (e->observed_epoch != cur_epoch || !e->resp->is_fresh(now_mono_ns)) {
            remove_from_slot(*slot, e);
            unlink_from_ring(e);
            used_bytes_ -= e->charge_bytes;
            delete e;
            continue;
        }
        if (e->resp->vary.matches(req, req_base)) {
            e->referenced = 1;
            return e->resp; // Non-atomic refcount increment!
        }
        break;
    }

    // Slow path: check additional Vary variants if present.
    if (slot->is_occupied() && slot->extra) {
        auto& ov = *slot->extra;
        for (uint8_t i = 0; i < ov.count;) {
            L0Entry* e = ov.variants[i];
            if (e->observed_epoch != cur_epoch || !e->resp->is_fresh(now_mono_ns)) {
                ov.variants[i] = ov.variants[ov.count - 1];
                ov.variants[ov.count - 1] = nullptr;
                --ov.count;
                unlink_from_ring(e);
                used_bytes_ -= e->charge_bytes;
                delete e;
                continue;
            }
            if (e->resp->vary.matches(req, req_base)) {
                e->referenced = 1;
                return e->resp;
            }
            ++i;
        }
        if (ov.count == 0) {
            slot->extra.reset();
        }
    }

    return {};
}

void L0HotCache::promote(const PrimaryKey& key, uint64_t snap_epoch, const StoredResponse& src) {
    if (!opts_.enabled) return;
    if (src.requires_revalidation) return;
    if (src.body_len > opts_.max_object_bytes || src.static_hdr_len > 8192) return;

    const uint16_t e_idx = static_cast<uint16_t>(key.hash & (kNumEpochSlots - 1));
    if (inval_epochs_[e_idx].epoch.load(std::memory_order_acquire) != snap_epoch) {
        return; // Invalidated while outside L1 lock -> do not promote stale copy
    }

    LocalResponsePtr local_resp(LocalResponse::clone_from(src), /*add_ref=*/false);

    // Re-check epoch right before insertion for strict linearizability.
    if (inval_epochs_[e_idx].epoch.load(std::memory_order_acquire) != snap_epoch) {
        return;
    }

    // V164-LOW-01 + V1611-LOW-01: Allocate L0Entry + copy primary_key under unique_ptr BEFORE
    // find_or_insert_slot(), charging the stored copy's capacity rather than caller's high-water.
    auto entry = std::make_unique<L0Entry>();
    entry->primary_key = key.raw;
    const size_t charge =
        sizeof(L0Entry) + entry->primary_key.capacity() + local_resp->total_charge_bytes();
    if (charge > opts_.budget_bytes) {
        return;
    }
    entry->primary_hash = key.hash;
    entry->observed_epoch = snap_epoch;
    entry->epoch_idx = e_idx;
    entry->referenced = 1;
    entry->charge_bytes = charge;
    entry->resp = std::move(local_resp);

    FlatSlot* slot = find_or_insert_slot(key.raw, key.hash);

    // SEC2-MED-02: Evict any existing variant that either matches src.vary OR has a different
    // Vary header schema (preventing an older un-varied entry from shadowing new variants!).
    auto should_evict_existing = [&](const L0Entry* existing) {
        return existing->resp->vary == src.vary ||
               existing->resp->vary.header_names != src.vary.header_names;
    };

    if (slot->extra) {
        auto& ov = *slot->extra;
        for (uint8_t i = 0; i < ov.count;) {
            if (should_evict_existing(ov.variants[i])) {
                L0Entry* old = ov.variants[i];
                ov.variants[i] = ov.variants[ov.count - 1];
                ov.variants[ov.count - 1] = nullptr;
                --ov.count;
                unlink_from_ring(old);
                used_bytes_ -= old->charge_bytes;
                delete old;
                continue;
            }
            ++i;
        }
        if (ov.count == 0) {
            slot->extra.reset();
        }
    }
    if (slot->first && should_evict_existing(slot->first)) {
        L0Entry* old = slot->first;
        if (slot->extra && slot->extra->count > 0) {
            slot->first = slot->extra->variants[slot->extra->count - 1];
            slot->extra->variants[slot->extra->count - 1] = nullptr;
            --slot->extra->count;
            if (slot->extra->count == 0) {
                slot->extra.reset();
            }
        } else {
            slot->first = nullptr;
        }
        unlink_from_ring(old);
        used_bytes_ -= old->charge_bytes;
        delete old;
    }

    // Enforce per-key L0 variant cap.
    auto total_variants = [&]() -> uint32_t {
        return (slot->first ? 1u : 0u) + (slot->extra ? static_cast<uint32_t>(slot->extra->count) : 0u);
    };
    while (total_variants() >= opts_.max_variants_per_key) {
        L0Entry* victim = slot->first;
        if (slot->extra && slot->extra->count > 0) {
            slot->first = slot->extra->variants[0];
            slot->extra->variants[0] = slot->extra->variants[slot->extra->count - 1];
            slot->extra->variants[slot->extra->count - 1] = nullptr;
            --slot->extra->count;
            if (slot->extra->count == 0) {
                slot->extra.reset();
            }
        } else {
            slot->first = nullptr;
        }
        if (victim) {
            unlink_from_ring(victim);
            used_bytes_ -= victim->charge_bytes;
            delete victim;
        }
    }

    L0Entry* raw = nullptr;
    if (!slot->first) {
        raw = entry.release();
        slot->first = raw;
    } else {
        if (!slot->extra) {
            slot->extra = std::make_unique<L0Overflow>();
        }
        raw = entry.release();
        slot->extra->variants[slot->extra->count++] = raw;
    }
    link_before_hand(raw);
    used_bytes_ += charge;

    while ((used_bytes_ > opts_.budget_bytes ||
            (opts_.max_entries > 0 && entry_count_ > opts_.max_entries)) &&
           entry_count_ > 1) {
        evict_one_clock();
    }
}

} // namespace httpccache::cache
