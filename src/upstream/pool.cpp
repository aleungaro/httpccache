#include "upstream/pool.hpp"

#include <sys/epoll.h>

namespace httpccache::upstream {

void UpstreamPool::teardown_entry(IdleEntry& e) {
    reactor_.cancel_timer(e.timer);
    reactor_.remove_fd(e.tok);
    e.fd.reset();
}

UpstreamPool::PooledConn UpstreamPool::acquire_with_token(std::string_view endpoint_key) {
    const auto it = pools_.find(endpoint_key);
    if (it == pools_.end() || it->second.empty()) {
        return PooledConn{};
    }

    auto entry = std::move(it->second.back());
    it->second.pop_back();
    reactor_.cancel_timer(entry->timer);
    return PooledConn{.fd = std::move(entry->fd), .tok = entry->tok};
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

    auto& vec = pools_[endpoint_key];
    while (vec.size() >= max_idle) {
        teardown_entry(*vec.front());
        vec.erase(vec.begin());
    }

    auto entry = std::make_unique<IdleEntry>();
    entry->id = next_id_++;
    entry->endpoint_key = endpoint_key;
    entry->fd = std::move(fd);

    const uint64_t eid = entry->id;
    auto idle_cb = [this, endpoint_key, eid](uint32_t) {
        evict_entry(endpoint_key, eid);
    };

    if (tok.valid()) {
        // PERF-09: rebind existing epoll registration instead of DEL + ADD (0-1 epoll_ctl).
        reactor_.rebind_cb(tok, EPOLLIN | EPOLLRDHUP, std::move(idle_cb));
        entry->tok = tok;
    } else {
        auto added = reactor_.add_fd(entry->fd.get(), EPOLLIN | EPOLLRDHUP, std::move(idle_cb));
        if (!added) {
            return;
        }
        entry->tok = *added;
    }

    entry->timer = reactor_.schedule_after(idle_timeout, [this, endpoint_key, eid]() {
        evict_entry(endpoint_key, eid);
    });
    vec.push_back(std::move(entry));
}

void UpstreamPool::release(const std::string& endpoint_key,
                           UniqueFd fd,
                           uint32_t max_idle,
                           std::chrono::milliseconds idle_timeout) {
    release_with_token(endpoint_key, std::move(fd), net::FdToken{}, max_idle, idle_timeout);
}

void UpstreamPool::evict_entry(const std::string& endpoint_key, uint64_t entry_id) {
    const auto it = pools_.find(endpoint_key);
    if (it == pools_.end()) return;
    auto& vec = it->second;
    for (size_t i = 0; i < vec.size(); ++i) {
        if (vec[i]->id == entry_id) {
            teardown_entry(*vec[i]);
            vec.erase(vec.begin() + static_cast<ptrdiff_t>(i));
            break;
        }
    }
}

void UpstreamPool::purge_endpoint(std::string_view endpoint_key) {
    const auto it = pools_.find(endpoint_key);
    if (it == pools_.end()) return;
    for (auto& e : it->second) {
        teardown_entry(*e);
    }
    pools_.erase(it);
}

void UpstreamPool::prune_except(const std::unordered_set<std::string>& active_endpoints) {
    for (auto it = pools_.begin(); it != pools_.end();) {
        if (!active_endpoints.contains(it->first)) {
            for (auto& e : it->second) {
                teardown_entry(*e);
            }
            it = pools_.erase(it);
        } else {
            ++it;
        }
    }
}

void UpstreamPool::close_all() {
    for (auto& [_, vec] : pools_) {
        for (auto& e : vec) {
            teardown_entry(*e);
        }
    }
    pools_.clear();
}

size_t UpstreamPool::total_idle() const noexcept {
    size_t total = 0;
    for (const auto& [_, vec] : pools_) {
        total += vec.size();
    }
    return total;
}

} // namespace httpccache::upstream
