#include "net/transport.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <climits>
#include <cstring>
#include <sys/socket.h>
#include <unistd.h>

namespace httpccache::net {

#ifdef HTTPCCACHE_FAULT_INJECTION
FaultInjector& global_fault_injector() noexcept {
    static FaultInjector g_fi{};
    return g_fi;
}
#endif

namespace {

[[nodiscard]] bool probe_fd_idle_clean(int raw_fd) noexcept {
    if (raw_fd < 0) {
        return false;
    }
    // SEC2-CRIT-02: Probe socket with non-blocking MSG_PEEK; a clean idle HTTP/1.1 socket
    // must return EAGAIN/EWOULDBLOCK. >= 0 indicates stale EOF or unsolicited upstream data!
    char peek_byte = 0;
    const ssize_t prc = ::recv(raw_fd, &peek_byte, 1, MSG_PEEK | MSG_DONTWAIT);
    return prc < 0 && (errno == EAGAIN || errno == EWOULDBLOCK);
}

} // namespace

bool Transport::is_idle_clean() const noexcept {
    if (!handshake_done() || has_pending_read_bytes()) {
        return false;
    }
    return probe_fd_idle_clean(fd());
}

bool PlainTcpTransport::is_idle_clean() const noexcept {
    return probe_fd_idle_clean(fd_.get());
}

IoResult PlainTcpTransport::read(std::span<std::byte> dst) noexcept {
    if (!fd_.valid()) {
        return IoResult{.status = IoStatus::Error, .bytes = 0, .err = EBADF};
    }
    if (dst.empty()) {
        return IoResult{.status = IoStatus::Ok, .bytes = 0, .err = 0};
    }
#ifdef HTTPCCACHE_FAULT_INJECTION
    if (auto& fi = global_fault_injector(); fi.enabled.load(std::memory_order_acquire)) {
        const uint32_t call_no = fi.read_calls.fetch_add(1, std::memory_order_relaxed) + 1;
        if (auto* hook = fi.on_read.load(std::memory_order_relaxed)) {
            IoResult injected{};
            if (hook(fd_.get(), dst, injected)) {
                return injected;
            }
        }
        const uint32_t wb = fi.read_wouldblock_every.load(std::memory_order_relaxed);
        if (wb > 0 && (call_no % wb) == 0) {
            return IoResult{.status = IoStatus::WouldBlock, .bytes = 0, .err = 0};
        }
        const size_t cap = fi.max_read_bytes.load(std::memory_order_relaxed);
        if (cap > 0 && dst.size() > cap) {
            dst = dst.first(cap);
        }
    }
#endif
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
    [[gnu::uninitialized]] std::byte stack_buf[kStackCoalesceCap];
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
    size_t total_len = 0;
    for (const auto& iv : iovs) {
        total_len += iv.iov_len;
    }
    if (total_len == 0) {
        return IoResult{.status = IoStatus::Ok, .bytes = 0, .err = 0};
    }

#ifdef HTTPCCACHE_FAULT_INJECTION
    std::array<struct iovec, 16> clamped_iovs{};
    if (auto& fi = global_fault_injector(); fi.enabled.load(std::memory_order_acquire)) {
        const uint32_t call_no = fi.write_calls.fetch_add(1, std::memory_order_relaxed) + 1;
        size_t limit = fi.max_write_bytes.load(std::memory_order_relaxed);
        if (auto* hook = fi.on_writev.load(std::memory_order_relaxed)) {
            IoResult injected{};
            if (hook(fd_.get(), limit, injected)) {
                return injected;
            }
        }
        const uint32_t wb = fi.write_wouldblock_every.load(std::memory_order_relaxed);
        if (wb > 0 && (call_no % wb) == 0) {
            return IoResult{.status = IoStatus::WouldBlock, .bytes = 0, .err = 0};
        }
        if (limit > 0 && limit < total_len) {
            size_t rem = limit;
            size_t cnt = 0;
            for (const auto& iv : iovs) {
                if (rem == 0 || cnt >= clamped_iovs.size()) break;
                if (iv.iov_len == 0) continue;
                const size_t take = std::min(iv.iov_len, rem);
                clamped_iovs[cnt++] = iovec{.iov_base = iv.iov_base, .iov_len = take};
                rem -= take;
            }
            iovs = std::span<const struct iovec>{clamped_iovs.data(), cnt};
        }
    }
#endif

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
    msg.msg_iovlen = std::min<size_t>(iovs.size(), static_cast<size_t>(IOV_MAX));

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
