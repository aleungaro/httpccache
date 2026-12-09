#include "upstream/pool.hpp"

#include "upstream/health.hpp"

#include <algorithm>
#include <bit>
#include <limits>
#include <sys/epoll.h>

namespace httpccache::upstream {

namespace {
constexpr uint32_t kInvalidBucket = std::numeric_limits<uint32_t>::max();

struct TokenRollbackGuard {
    net::Reactor& reactor;
    net::FdToken tok{};
    void dismiss() noexcept { tok = {}; }
    ~TokenRollbackGuard() noexcept {
        if (tok.valid()) {
            reactor.remove_fd(tok);
        }
    }
};
} // namespace

void UpstreamPool::teardown_entry(IdleEntry& e) {
    reactor_.remove_fd(e.tok);
    if (e.transport) {
        e.transport->close();
        e.transport.reset();
    }
}

uint32_t UpstreamPool::get_or_create_bucket(const std::string& endpoint_key) {
    if (const auto it = key_to_bucket_.find(endpoint_key); it != key_to_bucket_.end()) {
        return it->second;
    }
    // V165-HIGH-03: Commit map + bucket mutations atomically on OOM and pre-reserve free_buckets_
    // so prune_except() never throws while reclaiming dead bucket slots.
    if (!free_buckets_.empty()) {
        const uint32_t id = free_buckets_.back();
        auto& b = buckets_[id];
        try {
            b.endpoint_key = endpoint_key;
            key_to_bucket_.emplace(endpoint_key, id);
        } catch (...) {
            b.endpoint_key.clear();
            throw;
        }
        free_buckets_.pop_back();
        b.purge_epoch = ++next_purge_epoch_;
        b.entries.clear();
        return id;
    }
    if (free_buckets_.capacity() < buckets_.size() + 1) {
        free_buckets_.reserve(std::bit_ceil(buckets_.size() + 1));
    }
    const uint32_t id = static_cast<uint32_t>(buckets_.size());
    buckets_.push_back(
        Bucket{.endpoint_key = endpoint_key, .purge_epoch = ++next_purge_epoch_, .entries = {}});
    try {
        key_to_bucket_.emplace(endpoint_key, id);
    } catch (...) {
        buckets_.pop_back();
        throw;
    }
    return id;
}

void UpstreamPool::sync_backends(const std::vector<ClusterInfo>& clusters) {
    uint32_t max_id = 0;
    bool has_any = false;
    for (const auto& cl : clusters) {
        for (const auto& b : cl.backends) {
            has_any = true;
            max_id = std::max(max_id, b.backend_id);
        }
    }
    dense_bucket_ids_.clear();
    if (!has_any) return;
    dense_bucket_ids_.assign(static_cast<size_t>(max_id) + 1, kInvalidBucket);
    for (const auto& cl : clusters) {
        for (const auto& b : cl.backends) {
            dense_bucket_ids_[b.backend_id] = get_or_create_bucket(b.endpoint_key);
        }
    }
}

uint64_t UpstreamPool::current_purge_epoch(uint32_t backend_id,
                                           std::string_view endpoint_key) noexcept {
    if (backend_id < dense_bucket_ids_.size()) {
        const uint32_t bid = dense_bucket_ids_[backend_id];
        if (bid < buckets_.size() && buckets_[bid].endpoint_key == endpoint_key) [[likely]] {
            return buckets_[bid].purge_epoch;
        }
    }
    if (const auto it = key_to_bucket_.find(endpoint_key); it != key_to_bucket_.end()) {
        return buckets_[it->second].purge_epoch;
    }
    return 0;
}

UpstreamPool::PooledConn UpstreamPool::acquire_from_bucket(uint32_t bid) {
    auto& bucket = buckets_[bid];
    auto& entries = bucket.entries;
    const MonotonicNs now_ns = reactor_.cached_mono_ns();

    while (!entries.empty()) {
        IdleEntry entry = std::move(entries.back());
        entries.pop_back();
        --total_idle_;

        if (entry.expire_mono_ns > 0 && now_ns >= entry.expire_mono_ns) {
            teardown_entry(entry);
            continue;
        }

        // SEC2-CRIT-02: Transport-level idle cleanliness probe (MSG_PEEK for TCP; SSL_pending +
        // MSG_PEEK for TLS) rejects stale EOF or unsolicited upstream bytes before reuse.
        if (!entry.transport || !entry.transport->is_idle_clean()) {
            teardown_entry(entry);
            continue;
        }

        return PooledConn{
            .transport = std::move(entry.transport),
            .tok = entry.tok,
            .purge_epoch = bucket.purge_epoch,
        };
    }

    return PooledConn{.transport = {}, .tok = {}, .purge_epoch = bucket.purge_epoch};
}

UpstreamPool::PooledConn UpstreamPool::acquire_by_id(uint32_t backend_id,
                                                     std::string_view endpoint_key) {
    if (backend_id < dense_bucket_ids_.size()) {
        const uint32_t bid = dense_bucket_ids_[backend_id];
        if (bid < buckets_.size() && buckets_[bid].endpoint_key == endpoint_key) [[likely]] {
            return acquire_from_bucket(bid);
        }
    }
    return acquire_with_token(endpoint_key);
}

UpstreamPool::PooledConn UpstreamPool::acquire_with_token(std::string_view endpoint_key) {
    const auto it = key_to_bucket_.find(endpoint_key);
    if (it == key_to_bucket_.end()) {
        return PooledConn{};
    }
    return acquire_from_bucket(it->second);
}

UniqueFd UpstreamPool::acquire(std::string_view endpoint_key) {
    auto conn = acquire_with_token(endpoint_key);
    if (conn.tok.valid()) {
        reactor_.remove_fd(conn.tok);
    }
    return conn.transport ? conn.transport->release_fd() : UniqueFd{};
}

void UpstreamPool::release_to_bucket(uint32_t bid,
                                     std::unique_ptr<net::Transport> transport,
                                     net::FdToken tok,
                                     uint32_t max_idle,
                                     std::chrono::milliseconds idle_timeout,
                                     std::optional<uint64_t> expected_purge_epoch) {
    // V165-HIGH-03: Guard tok so any exception/return removes reg_tok BEFORE parameter transport
    // closes its FD, and pre-reserve entries BEFORE registering/rebinding with reactor_.
    TokenRollbackGuard tok_guard{reactor_, tok};

    if (!transport || transport->fd() < 0 || max_idle == 0) {
        return;
    }

    auto& bucket = buckets_[bid];
    // SEC3-MED-04: Reject recycling transports checked out before a DNS IP change or health purge!
    if (expected_purge_epoch && *expected_purge_epoch != bucket.purge_epoch) {
        return;
    }

    auto& entries = bucket.entries;
    while (entries.size() >= max_idle) {
        teardown_entry(entries.front());
        entries.erase(entries.begin());
        --total_idle_;
    }
    entries.reserve(entries.size() + 1);

    const uint64_t eid = next_id_++;
    // PERF2-07: Capture only (this, uint32_t bid, uint64_t eid) = 24B (fits SBO -> 0 mallocs!).
    auto idle_cb = [this, bid, eid](uint32_t events) { evict_entry(bid, eid, events); };

    net::FdToken reg_tok = tok;
    if (reg_tok.valid()) {
        if (!reactor_.rebind_cb(reg_tok, EPOLLIN | EPOLLRDHUP, std::move(idle_cb))) {
            return;
        }
    } else {
        auto added = reactor_.add_fd(transport->fd(), EPOLLIN | EPOLLRDHUP, std::move(idle_cb));
        if (!added) {
            return;
        }
        reg_tok = *added;
        tok_guard.tok = reg_tok;
    }

    const MonotonicNs now_ns = reactor_.cached_mono_ns();
    const MonotonicNs deadline =
        idle_timeout.count() > 0 ? (now_ns + idle_timeout.count() * 1'000'000LL) : 0;

    entries.push_back(IdleEntry{
        .id = eid,
        .transport = std::move(transport),
        .tok = reg_tok,
        .expire_mono_ns = deadline,
    });
    tok_guard.dismiss();
    ++total_idle_;
}

void UpstreamPool::release_transport_by_id(uint32_t backend_id,
                                           const std::string& endpoint_key,
                                           std::unique_ptr<net::Transport> transport,
                                           net::FdToken tok,
                                           uint32_t max_idle,
                                           std::chrono::milliseconds idle_timeout,
                                           std::optional<uint64_t> expected_purge_epoch) {
    if (!transport || transport->fd() < 0 || max_idle == 0) {
        if (tok.valid()) reactor_.remove_fd(tok);
        return;
    }
    if (backend_id < dense_bucket_ids_.size()) {
        const uint32_t bid = dense_bucket_ids_[backend_id];
        if (bid < buckets_.size() && buckets_[bid].endpoint_key == endpoint_key) [[likely]] {
            release_to_bucket(
                bid, std::move(transport), tok, max_idle, idle_timeout, expected_purge_epoch);
            return;
        }
    }
    release_transport_with_token(
        endpoint_key, std::move(transport), tok, max_idle, idle_timeout, expected_purge_epoch);
}

void UpstreamPool::release_transport_with_token(const std::string& endpoint_key,
                                                std::unique_ptr<net::Transport> transport,
                                                net::FdToken tok,
                                                uint32_t max_idle,
                                                std::chrono::milliseconds idle_timeout,
                                                std::optional<uint64_t> expected_purge_epoch) {
    // V165-HIGH-03: Ensure tok is removed from reactor_ before transport closes if bucket alloc throws.
    TokenRollbackGuard tok_guard{reactor_, tok};
    if (!transport || transport->fd() < 0 || max_idle == 0) {
        return;
    }
    const uint32_t bid = get_or_create_bucket(endpoint_key);
    tok_guard.dismiss();
    release_to_bucket(bid, std::move(transport), tok, max_idle, idle_timeout, expected_purge_epoch);
}

void UpstreamPool::release_by_id(uint32_t backend_id,
                                 const std::string& endpoint_key,
                                 UniqueFd fd,
                                 net::FdToken tok,
                                 uint32_t max_idle,
                                 std::chrono::milliseconds idle_timeout,
                                 std::optional<uint64_t> expected_purge_epoch) {
    TokenRollbackGuard tok_guard{reactor_, tok};
    if (!fd.valid() || max_idle == 0) {
        return;
    }
    auto transport = std::make_unique<net::PlainTcpTransport>(std::move(fd));
    tok_guard.dismiss();
    release_transport_by_id(backend_id, endpoint_key, std::move(transport), tok, max_idle,
                            idle_timeout, expected_purge_epoch);
}

void UpstreamPool::release_with_token(const std::string& endpoint_key,
                                      UniqueFd fd,
                                      net::FdToken tok,
                                      uint32_t max_idle,
                                      std::chrono::milliseconds idle_timeout,
                                      std::optional<uint64_t> expected_purge_epoch) {
    TokenRollbackGuard tok_guard{reactor_, tok};
    if (!fd.valid() || max_idle == 0) {
        return;
    }
    auto transport = std::make_unique<net::PlainTcpTransport>(std::move(fd));
    tok_guard.dismiss();
    release_transport_with_token(
        endpoint_key, std::move(transport), tok, max_idle, idle_timeout, expected_purge_epoch);
}

void UpstreamPool::release(const std::string& endpoint_key,
                           UniqueFd fd,
                           uint32_t max_idle,
                           std::chrono::milliseconds idle_timeout) {
    release_with_token(endpoint_key, std::move(fd), net::FdToken{}, max_idle, idle_timeout);
}

void UpstreamPool::sweep_expired(MonotonicNs now_ns) {
    if (total_idle_ == 0) return;
    for (auto& b : buckets_) {
        auto& entries = b.entries;
        // PERF-V1612: Single-pass O(N) two-pointer compaction instead of repeated erase(begin+i).
        size_t write_i = 0;
        for (size_t read_i = 0; read_i < entries.size(); ++read_i) {
            if (entries[read_i].expire_mono_ns > 0 && now_ns >= entries[read_i].expire_mono_ns) {
                teardown_entry(entries[read_i]);
                --total_idle_;
            } else {
                if (write_i != read_i) {
                    entries[write_i] = std::move(entries[read_i]);
                }
                ++write_i;
            }
        }
        if (write_i < entries.size()) {
            entries.resize(write_i);
        }
    }
}

void UpstreamPool::evict_entry(uint32_t bucket_id, uint64_t entry_id, uint32_t events) {
    if (bucket_id >= buckets_.size()) return;
    auto& entries = buckets_[bucket_id].entries;
    for (size_t i = 0; i < entries.size(); ++i) {
        if (entries[i].id == entry_id) {
            // #62 MED-06: Preserve warm idle TLS 1.3 sockets when an EPOLLIN wakeup only delivered
            // post-handshake control records (e.g. NewSessionTicket) and is_idle_clean() drains
            // them cleanly with no error/hangup or unsolicited application data.
            if ((events & (EPOLLERR | EPOLLHUP | EPOLLRDHUP)) == 0u &&
                entries[i].transport && entries[i].transport->is_tls() &&
                entries[i].transport->is_idle_clean()) {
                return;
            }
            teardown_entry(entries[i]);
            entries.erase(entries.begin() + static_cast<ptrdiff_t>(i));
            --total_idle_;
            break;
        }
    }
}

void UpstreamPool::purge_endpoint(std::string_view endpoint_key) {
    const auto it = key_to_bucket_.find(endpoint_key);
    if (it == key_to_bucket_.end()) return;
    auto& bucket = buckets_[it->second];
    bucket.purge_epoch = ++next_purge_epoch_;
    total_idle_ -= bucket.entries.size();
    for (auto& e : bucket.entries) {
        teardown_entry(e);
    }
    bucket.entries.clear();
}

void UpstreamPool::prune_except(const std::unordered_set<std::string>& active_endpoints) {
    // GAP-LOW-18: Reclaim dead bucket slots after SIGHUP endpoint removal so repeated reloads
    // never leak buckets_ or key_to_bucket_ memory while preserving live bucket indices.
    for (uint32_t bid = 0; bid < static_cast<uint32_t>(buckets_.size()); ++bid) {
        auto& b = buckets_[bid];
        if (!b.endpoint_key.empty() && !active_endpoints.contains(b.endpoint_key)) {
            b.purge_epoch = ++next_purge_epoch_;
            total_idle_ -= b.entries.size();
            for (auto& e : b.entries) {
                teardown_entry(e);
            }
            b.entries.clear();
            key_to_bucket_.erase(b.endpoint_key);
            b.endpoint_key.clear();
            for (uint32_t& mapped : dense_bucket_ids_) {
                if (mapped == bid) {
                    mapped = kInvalidBucket;
                }
            }
            free_buckets_.push_back(bid);
        }
    }
}

void UpstreamPool::close_all() {
    for (auto& b : buckets_) {
        b.purge_epoch = ++next_purge_epoch_;
        for (auto& e : b.entries) {
            teardown_entry(e);
        }
        b.entries.clear();
    }
    total_idle_ = 0;
}

size_t UpstreamPool::total_idle() const noexcept {
    return total_idle_;
}

} // namespace httpccache::upstream
