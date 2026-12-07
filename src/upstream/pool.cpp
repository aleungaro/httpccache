#include "upstream/pool.hpp"

#include <sys/epoll.h>

namespace httpccache::upstream {

void UpstreamPool::teardown_entry(IdleEntry& e) {
    reactor_.cancel_timer(e.timer);
    reactor_.remove_fd(e.tok);
    e.fd.reset();
}

UniqueFd UpstreamPool::acquire(std::string_view endpoint_key) {
    const auto it = pools_.find(endpoint_key);
    if (it == pools_.end() || it->second.empty()) {
        return UniqueFd{};
    }

    auto entry = std::move(it->second.back());
    it->second.pop_back();
    if (it->second.empty()) {
        pools_.erase(it);
    }

    reactor_.cancel_timer(entry->timer);
    reactor_.remove_fd(entry->tok);
    return std::move(entry->fd);
}

void UpstreamPool::release(const std::string& endpoint_key,
                           UniqueFd fd,
                           uint32_t max_idle,
                           std::chrono::milliseconds idle_timeout) {
    if (!fd.valid() || max_idle == 0) {
        return;
    }

    auto& vec = pools_[endpoint_key];
    // Evict oldest idle socket if at cap (LIFO keeps newest sockets warm).
    while (vec.size() >= max_idle) {
        teardown_entry(*vec.front());
        vec.erase(vec.begin());
    }

    auto entry = std::make_unique<IdleEntry>();
    entry->id = next_id_++;
    entry->endpoint_key = endpoint_key;
    entry->fd = std::move(fd);

    const uint64_t eid = entry->id;
    auto tok = reactor_.add_fd(entry->fd.get(), EPOLLIN | EPOLLRDHUP,
                               [this, endpoint_key, eid](uint32_t) {
        // Any readable byte or FIN/RST on an idle backend socket invalidates it immediately.
        evict_entry(endpoint_key, eid);
    });
    if (!tok) {
        return; // UniqueFd closes cleanly on return
    }
    entry->tok = *tok;
    entry->timer = reactor_.schedule_after(idle_timeout, [this, endpoint_key, eid]() {
        evict_entry(endpoint_key, eid);
    });

    vec.push_back(std::move(entry));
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
    if (vec.empty()) {
        pools_.erase(it);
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
