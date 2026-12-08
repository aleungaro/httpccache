#pragma once

#include <unistd.h>
#include <utility>

namespace httpccache {

class UniqueFd {
public:
    UniqueFd() noexcept = default;
    explicit UniqueFd(int fd) noexcept : fd_(fd) {}

    ~UniqueFd() noexcept { reset(); }

    UniqueFd(const UniqueFd&) = delete;
    UniqueFd& operator=(const UniqueFd&) = delete;

    UniqueFd(UniqueFd&& other) noexcept : fd_(std::exchange(other.fd_, -1)) {}

    UniqueFd& operator=(UniqueFd&& other) noexcept {
        if (this != &other) {
            reset(std::exchange(other.fd_, -1));
        }
        return *this;
    }

    [[nodiscard]] int get() const noexcept { return fd_; }
    [[nodiscard]] bool valid() const noexcept { return fd_ >= 0; }
    [[nodiscard]] explicit operator bool() const noexcept { return valid(); }

    [[nodiscard]] int release() noexcept { return std::exchange(fd_, -1); }

    void reset(int new_fd = -1) noexcept {
        if (fd_ == new_fd) return;
        if (fd_ >= 0) {
            // On Linux, close() always releases the file descriptor even on EINTR.
            (void)::close(fd_);
        }
        fd_ = new_fd;
    }

    void swap(UniqueFd& other) noexcept { std::swap(fd_, other.fd_); }

private:
    int fd_{-1};
};

} // namespace httpccache
