#include "upstream/pool.hpp"

#include <cerrno>
#include <sys/epoll.h>
#include <sys/socket.h>

namespace httpccache::upstream {

void UpstreamPool::teardown_entry(IdleEntry& e) {
    reactor_.remove_fd(e.tok);
    e.fd.reset();
}

uint32_t UpstreamPool::get_or_create_bucket(const std::string& endpoint_key) {
    if (const auto it = key_to_bucket_.find(endpoint_key); it != key_to_bucket_.end()) {
        return it->second;
    }
    const uint32_t id = static_cast<uint32_t>(buckets_.size());
    buckets_.push_back(Bucket{.endpoint_key = endpoint_key, .entries = {}});
    key_to_bucket_.emplace(endpoint_key, id);
    return id;
}

UpstreamPool::PooledConn UpstreamPool::acquire_with_token(std::string_view endpoint_key) {
    const auto it = key_to_bucket_.find(endpoint_key);
    if (it == key_to_bucket_.end()) {
        return PooledConn{};
    }
    auto& entries = buckets_[it->second].entries;
    const MonotonicNs now_ns = reactor_.cached_mono_ns();

    while (!entries.empty()) {
        IdleEntry entry = std::move(entries.back());
        entries.pop_back();

        if (entry.expire_mono_ns > 0 && now_ns >= entry.expire_mono_ns) {
            teardown_entry(entry);
            continue;
        }

        // SEC2-CRIT-02: Probe socket with non-blocking MSG_PEEK; a clean idle HTTP/1.1 socket
        // must return EAGAIN/EWOULDBLOCK. >= 0 indicates stale EOF or unsolicited upstream data!
        char peek_byte = 0;
        const ssize_t prc = ::recv(entry.fd.get(), &peek_byte, 1, MSG_PEEK | MSG_DONTWAIT);
        if (prc >= 0 || (errno != EAGAIN && errno != EWOULDBLOCK)) {
            teardown_entry(entry);
            continue;
        }

        return PooledConn{.fd = std::move(entry.fd), .tok = entry.tok};
    }

    return PooledConn{};
}

UniqueFd UpstreamPool::acquire(std::string_view endpoint_key) {
    auto conn = acquire_with_token(endpoint_key);
    if (conn.tok.valid()) {
        reactor_.remove_fd(conn.tok);
    }
    return std::move(conn.fd);
}

void UpstreamPool::release_with_token(const std::string& endpoint_key,
                                      UniqueFd fd,
                                      net::FdToken tok,
                                      uint32_t max_idle,
                                      std::chrono::milliseconds idle_timeout) {
    if (!fd.valid() || max_idle == 0) {
        if (tok.valid()) reactor_.remove_fd(tok);
        return;
    }

    const uint32_t bid = get_or_create_bucket(endpoint_key);
    auto& entries = buckets_[bid].entries;
    while (entries.size() >= max_idle) {
        teardown_entry(entries.front());
        entries.erase(entries.begin());
    }

    const uint64_t eid = next_id_++;
    // PERF2-07: Capture only (this, uint32_t bid, uint64_t eid) = 24B (fits SBO -> 0 mallocs!).
    auto idle_cb = [this, bid, eid](uint32_t) { evict_entry(bid, eid); };

    net::FdToken reg_tok = tok;
    if (reg_tok.valid()) {
        reactor_.rebind_cb(reg_tok, EPOLLIN | EPOLLRDHUP, std::move(idle_cb));
    } else {
        auto added = reactor_.add_fd(fd.get(), EPOLLIN | EPOLLRDHUP, std::move(idle_cb));
        if (!added) {
            return;
        }
        reg_tok = *added;
    }

    const MonotonicNs now_ns = reactor_.cached_mono_ns();
    const MonotonicNs deadline =
        idle_timeout.count() > 0 ? (now_ns + idle_timeout.count() * 1'000'000LL) : 0;

    entries.push_back(IdleEntry{
        .id = eid,
        .fd = std::move(fd),
        .tok = reg_tok,
        .expire_mono_ns = deadline,
    });
}

void UpstreamPool::release(const std::string& endpoint_key,
                           UniqueFd fd,
                           uint32_t max_idle,
                           std::chrono::milliseconds idle_timeout) {
    release_with_token(endpoint_key, std::move(fd), net::FdToken{}, max_idle, idle_timeout);
}

void UpstreamPool::sweep_expired(MonotonicNs now_ns) {
    for (auto& b : buckets_) {
        auto& entries = b.entries;
        for (size_t i = 0; i < entries.size();) {
            if (entries[i].expire_mono_ns > 0 && now_ns >= entries[i].expire_mono_ns) {
                teardown_entry(entries[i]);
                entries.erase(entries.begin() + static_cast<ptrdiff_t>(i));
            } else {
                ++i;
            }
        }
    }
}

void UpstreamPool::evict_entry(uint32_t bucket_id, uint64_t entry_id) {
    if (bucket_id >= buckets_.size()) return;
    auto& entries = buckets_[bucket_id].entries;
    for (size_t i = 0; i < entries.size(); ++i) {
        if (entries[i].id == entry_id) {
            teardown_entry(entries[i]);
            entries.erase(entries.begin() + static_cast<ptrdiff_t>(i));
            break;
        }
    }
}

void UpstreamPool::purge_endpoint(std::string_view endpoint_key) {
    const auto it = key_to_bucket_.find(endpoint_key);
    if (it == key_to_bucket_.end()) return;
    auto& entries = buckets_[it->second].entries;
    for (auto& e : entries) {
        teardown_entry(e);
    }
    entries.clear();
}

void UpstreamPool::prune_except(const std::unordered_set<std::string>& active_endpoints) {
    for (auto& b : buckets_) {
        if (!b.endpoint_key.empty() && !active_endpoints.contains(b.endpoint_key)) {
            for (auto& e : b.entries) {
                teardown_entry(e);
            }
            b.entries.clear();
        }
    }
}

void UpstreamPool::close_all() {
    for (auto& b : buckets_) {
        for (auto& e : b.entries) {
            teardown_entry(e);
        }
        b.entries.clear();
    }
}

size_t UpstreamPool::total_idle() const noexcept {
    size_t total = 0;
    for (const auto& b : buckets_) {
        total += b.entries.size();
    }
    return total;
}

} // namespace httpccache::upstream
