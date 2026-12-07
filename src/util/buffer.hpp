#pragma once

#include <algorithm>
#include <cassert>
#include <cstddef>
#include <cstring>
#include <span>
#include <string_view>
#include <vector>

namespace httpccache {

// Contiguous bounded byte buffer for non-blocking socket reads/writes.
// Enforces a hard capacity ceiling to keep per-connection memory strictly bounded.
class IoBuffer {
public:
    static constexpr size_t kDefaultInitialCapacity = 4096;
    static constexpr size_t kDefaultMaxCapacity = 64 * 1024;

    explicit IoBuffer(size_t max_capacity = kDefaultMaxCapacity,
                      size_t initial_capacity = 0)
        : max_capacity_(max_capacity) {
        if (initial_capacity > 0) {
            buf_.resize(std::min(initial_capacity, max_capacity_));
        }
    }

    [[nodiscard]] size_t size() const noexcept { return write_pos_ - read_pos_; }
    [[nodiscard]] bool empty() const noexcept { return read_pos_ == write_pos_; }
    [[nodiscard]] size_t max_capacity() const noexcept { return max_capacity_; }
    [[nodiscard]] size_t remaining_capacity() const noexcept { return max_capacity_ - size(); }

    [[nodiscard]] std::span<const std::byte> readable() const noexcept {
        return {buf_.data() + read_pos_, size()};
    }

    [[nodiscard]] std::string_view readable_str() const noexcept {
        return {reinterpret_cast<const char*>(buf_.data() + read_pos_), size()};
    }

    // Returns a writable slice of up to `desired` bytes (clamped to remaining_capacity()).
    // Returns an empty span if the buffer is already at max_capacity_.
    [[nodiscard]] std::span<std::byte> prepare_write(size_t desired) {
        const size_t avail_budget = remaining_capacity();
        if (avail_budget == 0 || desired == 0) {
            return {};
        }
        const size_t target = std::min(desired, avail_budget);

        if (buf_.size() - write_pos_ < target) {
            compact();
        }
        if (buf_.size() - write_pos_ < target) {
            const size_t needed = write_pos_ + target;
            size_t new_cap = buf_.empty() ? kDefaultInitialCapacity : buf_.size();
            while (new_cap < needed && new_cap < max_capacity_) {
                new_cap = (new_cap > max_capacity_ / 2) ? max_capacity_ : (new_cap * 2);
            }
            buf_.resize(std::min(new_cap, max_capacity_));
        }

        const size_t writable_now = std::min(buf_.size() - write_pos_, avail_budget);
        return {buf_.data() + write_pos_, writable_now};
    }

    void commit(size_t n) noexcept {
        assert(write_pos_ + n <= buf_.size());
        write_pos_ += n;
    }

    void consume(size_t n) noexcept {
        assert(n <= size());
        read_pos_ += n;
        if (read_pos_ == write_pos_) {
            read_pos_ = 0;
            write_pos_ = 0;
        }
    }

    [[nodiscard]] bool append(std::span<const std::byte> data) {
        if (data.empty()) {
            return true;
        }
        if (data.size() > remaining_capacity()) {
            return false;
        }
        auto dst = prepare_write(data.size());
        if (dst.size() < data.size()) {
            return false;
        }
        std::memcpy(dst.data(), data.data(), data.size());
        commit(data.size());
        return true;
    }

    [[nodiscard]] bool append(std::string_view sv) {
        return append(std::as_bytes(std::span<const char>{sv.data(), sv.size()}));
    }

    void clear() noexcept {
        read_pos_ = 0;
        write_pos_ = 0;
    }

    void compact() noexcept {
        if (read_pos_ == 0) {
            return;
        }
        const size_t unread = size();
        if (unread > 0) {
            std::memmove(buf_.data(), buf_.data() + read_pos_, unread);
        }
        read_pos_ = 0;
        write_pos_ = unread;
    }

    void shrink_if_over(size_t threshold) {
        if (empty() && buf_.capacity() > threshold) {
            release_memory();
        }
    }

    void release_memory() {
        clear();
        buf_.clear();
        buf_.shrink_to_fit();
    }

private:
    std::vector<std::byte> buf_;
    size_t read_pos_{0};
    size_t write_pos_{0};
    size_t max_capacity_{kDefaultMaxCapacity};
};

} // namespace httpccache
