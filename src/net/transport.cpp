#include "net/transport.hpp"

#include <cerrno>
#include <cstring>
#include <sys/socket.h>
#include <unistd.h>

namespace httpccache::net {

IoResult PlainTcpTransport::read(std::span<std::byte> dst) noexcept {
    if (!fd_.valid()) {
        return IoResult{.status = IoStatus::Error, .bytes = 0, .err = EBADF};
    }
    while (true) {
        const ssize_t n = ::read(fd_.get(), dst.data(), dst.size());
        if (n > 0) {
            return IoResult{.status = IoStatus::Ok, .bytes = static_cast<size_t>(n), .err = 0};
        }
        if (n == 0) {
            return IoResult{.status = IoStatus::Eof, .bytes = 0, .err = 0};
        }
        if (errno == EINTR) {
            continue;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return IoResult{.status = IoStatus::WouldBlock, .bytes = 0, .err = 0};
        }
        return IoResult{.status = IoStatus::Error, .bytes = 0, .err = errno};
    }
}

namespace {

constexpr size_t kStackCoalesceCap = 16 * 1024;

// PERF4-M5: Isolate the 16 KiB stack buffer into a non-inlined helper so the common 1-iovec
// ::send() and >16 KiB ::sendmsg() paths in PlainTcpTransport::writev() pay ZERO 4-page
// -fstack-clash-protection probe overhead!
[[gnu::noinline]] IoResult writev_coalesce_16k(int fd, std::span<const struct iovec> iovs) noexcept {
    std::byte stack_buf[kStackCoalesceCap];
    const size_t total = iovs[0].iov_len + iovs[1].iov_len;
    if (iovs[0].iov_len > 0) {
        std::memcpy(stack_buf, iovs[0].iov_base, iovs[0].iov_len);
    }
    if (iovs[1].iov_len > 0) {
        std::memcpy(stack_buf + iovs[0].iov_len, iovs[1].iov_base, iovs[1].iov_len);
    }
    while (true) {
        const ssize_t n = ::send(fd, stack_buf, total, MSG_NOSIGNAL);
        if (n >= 0) {
            return IoResult{.status = IoStatus::Ok, .bytes = static_cast<size_t>(n), .err = 0};
        }
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return IoResult{.status = IoStatus::WouldBlock, .bytes = 0, .err = 0};
        }
        return IoResult{.status = IoStatus::Error, .bytes = 0, .err = errno};
    }
}

} // namespace

IoResult PlainTcpTransport::writev(std::span<const struct iovec> iovs) noexcept {
    if (!fd_.valid()) {
        return IoResult{.status = IoStatus::Error, .bytes = 0, .err = EBADF};
    }
    if (iovs.empty()) {
        return IoResult{.status = IoStatus::Ok, .bytes = 0, .err = 0};
    }

    // PERF-03 + PERF3-M1 + PERF4-M5: Fast path for 1-iovec writes or 2-iovec writes <= 16 KiB.
    if (iovs.size() == 1) {
        while (true) {
            const ssize_t n = ::send(fd_.get(), iovs[0].iov_base, iovs[0].iov_len, MSG_NOSIGNAL);
            if (n >= 0) {
                return IoResult{.status = IoStatus::Ok, .bytes = static_cast<size_t>(n), .err = 0};
            }
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                return IoResult{.status = IoStatus::WouldBlock, .bytes = 0, .err = 0};
            }
            return IoResult{.status = IoStatus::Error, .bytes = 0, .err = errno};
        }
    }
    if (iovs.size() == 2 && iovs[0].iov_len <= kStackCoalesceCap &&
        iovs[1].iov_len <= kStackCoalesceCap - iovs[0].iov_len) {
        return writev_coalesce_16k(fd_.get(), iovs);
    }

    struct msghdr msg{};
    msg.msg_iov = const_cast<struct iovec*>(iovs.data());
    msg.msg_iovlen = iovs.size();

    while (true) {
        const ssize_t n = ::sendmsg(fd_.get(), &msg, MSG_NOSIGNAL);
        if (n >= 0) {
            return IoResult{.status = IoStatus::Ok, .bytes = static_cast<size_t>(n), .err = 0};
        }
        if (errno == EINTR) {
            continue;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return IoResult{.status = IoStatus::WouldBlock, .bytes = 0, .err = 0};
        }
        return IoResult{.status = IoStatus::Error, .bytes = 0, .err = errno};
    }
}

void PlainTcpTransport::shutdown_write() noexcept {
    if (fd_.valid()) {
        (void)::shutdown(fd_.get(), SHUT_WR);
    }
}

void PlainTcpTransport::close() noexcept {
    fd_.reset();
}

} // namespace httpccache::net
