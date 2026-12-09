#pragma once

#include "util/unique_fd.hpp"

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <sys/uio.h>
#ifdef HTTPCCACHE_FAULT_INJECTION
#include <atomic>
#endif

namespace httpccache::net {

enum class IoStatus : uint8_t {
    Ok = 0,
    WouldBlock,
    Eof,
    WantRead,
    WantWrite,
    Error,
};

struct IoResult {
    IoStatus status{IoStatus::Ok};
    size_t bytes{0};
    int err{0};

    [[nodiscard]] static constexpr IoResult ok(size_t n = 0) noexcept {
        return IoResult{.status = IoStatus::Ok, .bytes = n, .err = 0};
    }
    [[nodiscard]] static constexpr IoResult would_block() noexcept {
        return IoResult{.status = IoStatus::WouldBlock, .bytes = 0, .err = 0};
    }
    [[nodiscard]] static constexpr IoResult want_read() noexcept {
        return IoResult{.status = IoStatus::WantRead, .bytes = 0, .err = 0};
    }
    [[nodiscard]] static constexpr IoResult want_write() noexcept {
        return IoResult{.status = IoStatus::WantWrite, .bytes = 0, .err = 0};
    }
    [[nodiscard]] static constexpr IoResult eof() noexcept {
        return IoResult{.status = IoStatus::Eof, .bytes = 0, .err = 0};
    }
    [[nodiscard]] static constexpr IoResult error(int e) noexcept {
        return IoResult{.status = IoStatus::Error, .bytes = 0, .err = e};
    }
};

// Abstract async transport seam (PlainTcpTransport zero-overhead default; TlsTransport in Wave B).
class Transport {
public:
    virtual ~Transport() = default;

    [[nodiscard]] virtual int fd() const noexcept = 0;
    [[nodiscard]] virtual IoResult read(std::span<std::byte> dst) noexcept = 0;
    [[nodiscard]] virtual IoResult writev(std::span<const struct iovec> iovs) noexcept = 0;
    virtual void shutdown_write() noexcept = 0;
    virtual void close() noexcept = 0;

    // Async handshake, ALPN, buffered-read drain, and pool idle cleanliness hooks.
    [[nodiscard]] virtual IoResult handshake() noexcept { return IoResult::ok(0); }
    [[nodiscard]] virtual bool handshake_done() const noexcept { return true; }
    [[nodiscard]] virtual std::string_view alpn_protocol() const noexcept { return "http/1.1"; }
    [[nodiscard]] virtual bool has_pending_read_bytes() const noexcept { return false; }
    [[nodiscard]] virtual bool is_idle_clean() const noexcept;
    [[nodiscard]] virtual bool is_tls() const noexcept { return false; }
    virtual void set_fd(UniqueFd fd) noexcept { (void)fd; }
    [[nodiscard]] virtual UniqueFd release_fd() noexcept { return UniqueFd{}; }
};

class PlainTcpTransport final : public Transport {
public:
    PlainTcpTransport() noexcept = default;
    explicit PlainTcpTransport(UniqueFd fd) noexcept : fd_(std::move(fd)) {}

    [[nodiscard]] int fd() const noexcept override { return fd_.get(); }
    void set_fd(UniqueFd fd) noexcept override { fd_ = std::move(fd); }
    [[nodiscard]] UniqueFd release_fd() noexcept override { return std::move(fd_); }

    [[nodiscard]] IoResult read(std::span<std::byte> dst) noexcept override;
    [[nodiscard]] IoResult writev(std::span<const struct iovec> iovs) noexcept override;
    void shutdown_write() noexcept override;
    void close() noexcept override;
    [[nodiscard]] bool is_idle_clean() const noexcept override;

private:
    UniqueFd fd_;
};

#ifdef HTTPCCACHE_FAULT_INJECTION
// VER-01: Test-only deterministic transport fault injector (compiled ONLY into test fault lib;
// completely absent from production httpccache binary -> 0 bytes / 0 cycles prod overhead).
struct FaultInjector {
    std::atomic<bool> enabled{false};
    std::atomic<size_t> max_read_bytes{0};           // 0 = unlimited
    std::atomic<size_t> max_write_bytes{0};          // 0 = unlimited
    std::atomic<uint32_t> read_wouldblock_every{0};  // 0 = never; N = every Nth read -> WouldBlock
    std::atomic<uint32_t> write_wouldblock_every{0}; // 0 = never; N = every Nth writev -> WouldBlock
    std::atomic<uint32_t> read_calls{0};
    std::atomic<uint32_t> write_calls{0};
    std::atomic<bool (*)(int, std::span<std::byte>&, IoResult&) noexcept> on_read{nullptr};
    std::atomic<bool (*)(int, size_t&, IoResult&) noexcept> on_writev{nullptr};

    void reset() noexcept {
        enabled.store(false, std::memory_order_release);
        max_read_bytes.store(0, std::memory_order_relaxed);
        max_write_bytes.store(0, std::memory_order_relaxed);
        read_wouldblock_every.store(0, std::memory_order_relaxed);
        write_wouldblock_every.store(0, std::memory_order_relaxed);
        read_calls.store(0, std::memory_order_relaxed);
        write_calls.store(0, std::memory_order_relaxed);
        on_read.store(nullptr, std::memory_order_relaxed);
        on_writev.store(nullptr, std::memory_order_relaxed);
    }
};

[[nodiscard]] FaultInjector& global_fault_injector() noexcept;
#endif

} // namespace httpccache::net
