#include "net/transport.hpp"

#include <cerrno>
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

IoResult PlainTcpTransport::writev(std::span<const struct iovec> iovs) noexcept {
    if (!fd_.valid()) {
        return IoResult{.status = IoStatus::Error, .bytes = 0, .err = EBADF};
    }
    if (iovs.empty()) {
        return IoResult{.status = IoStatus::Ok, .bytes = 0, .err = 0};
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
