#pragma once

#include <algorithm>
#include <cassert>
#include <cstddef>
#include <cstring>
#include <memory>
#include <span>
#include <string_view>
#include <utility>

namespace httpccache {

// Contiguous bounded byte buffer for non-blocking socket reads/writes.
// Enforces a hard capacity ceiling to keep per-connection memory strictly bounded.
// PERF3-H5: Uses make_unique_for_overwrite to avoid wasted zero-fills before read/memcpy.
class IoBuffer {
public:
    static constexpr size_t kDefaultInitialCapacity = 4096;
    static constexpr size_t kDefaultMaxCapacity = 64 * 1024;

    explicit IoBuffer(size_t max_capacity = kDefaultMaxCapacity,
                      size_t initial_capacity = 0)
        : max_capacity_(max_capacity) {
        if (initial_capacity > 0) {
            const size_t cap = std::min(initial_capacity, max_capacity_);
            buf_ = std::make_unique_for_overwrite<std::byte[]>(cap);
            cap_ = cap;
        }
    }

    // GAP-MED-14: Explicit move resets moved-from positions/capacity so moved-from IoBuffer is
    // strictly valid & empty instead of carrying dangling offsets with buf_ == nullptr.
    IoBuffer(IoBuffer&& other) noexcept
        : buf_(std::move(other.buf_)),
          cap_(std::exchange(other.cap_, 0)),
          read_pos_(std::exchange(other.read_pos_, 0)),
          write_pos_(std::exchange(other.write_pos_, 0)),
          max_capacity_(other.max_capacity_) {}

    IoBuffer& operator=(IoBuffer&& other) noexcept {
        if (this != &other) {
            buf_ = std::move(other.buf_);
            cap_ = std::exchange(other.cap_, 0);
            read_pos_ = std::exchange(other.read_pos_, 0);
            write_pos_ = std::exchange(other.write_pos_, 0);
            max_capacity_ = other.max_capacity_;
        }
        return *this;
    }
    IoBuffer(const IoBuffer&) = delete;
    IoBuffer& operator=(const IoBuffer&) = delete;

    [[nodiscard]] size_t size() const noexcept { return write_pos_ - read_pos_; }
    [[nodiscard]] bool empty() const noexcept { return read_pos_ == write_pos_; }
    [[nodiscard]] size_t max_capacity() const noexcept { return max_capacity_; }
    [[nodiscard]] size_t remaining_capacity() const noexcept { return max_capacity_ - size(); }

    [[nodiscard]] std::span<const std::byte> readable() const noexcept {
        return {buf_.get() + read_pos_, size()};
    }

    [[nodiscard]] std::string_view readable_str() const noexcept {
        return {reinterpret_cast<const char*>(buf_.get() + read_pos_), size()};
    }

    // Returns a writable slice of up to `desired` bytes (clamped to remaining_capacity()).
    // Returns an empty span if the buffer is already at max_capacity_.
    [[nodiscard]] std::span<std::byte> prepare_write(size_t desired) {
        const size_t avail_budget = remaining_capacity();
        if (avail_budget == 0 || desired == 0) {
            return {};
        }
        const size_t target = std::min(desired, avail_budget);

        if (cap_ - write_pos_ < target) {
            compact();
        }
        if (cap_ - write_pos_ < target) {
            const size_t needed = write_pos_ + target;
            size_t new_cap = (cap_ == 0) ? kDefaultInitialCapacity : cap_;
            while (new_cap < needed && new_cap < max_capacity_) {
                new_cap = (new_cap > max_capacity_ / 2) ? max_capacity_ : (new_cap * 2);
            }
            new_cap = std::min(new_cap, max_capacity_);
            auto next = std::make_unique_for_overwrite<std::byte[]>(new_cap);
            const size_t unread = size();
            if (unread > 0) {
                std::memcpy(next.get(), buf_.get() + read_pos_, unread);
            }
            buf_ = std::move(next);
            cap_ = new_cap;
            read_pos_ = 0;
            write_pos_ = unread;
        }

        // V1610-MED-01: Clamp returned writable slice to `target` (<= desired) so streaming
        // per-tick read caps are honored even after the buffer has grown to max_capacity_.
        const size_t writable_now = std::min(cap_ - write_pos_, target);
        return {buf_.get() + write_pos_, writable_now};
    }

    void commit(size_t n) noexcept {
        assert(write_pos_ + n <= cap_);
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
            std::memmove(buf_.get(), buf_.get() + read_pos_, unread);
        }
        read_pos_ = 0;
        write_pos_ = unread;
    }

    void shrink_if_over(size_t threshold) {
        if (empty() && cap_ > threshold) {
            release_memory();
        }
    }

    void release_memory() {
        clear();
        buf_.reset();
        cap_ = 0;
    }

private:
    std::unique_ptr<std::byte[]> buf_;
    size_t cap_{0};
    size_t read_pos_{0};
    size_t write_pos_{0};
    size_t max_capacity_{kDefaultMaxCapacity};
};

} // namespace httpccache
