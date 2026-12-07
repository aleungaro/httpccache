#pragma once

#include "util/unique_fd.hpp"

#include <cstddef>
#include <cstdint>
#include <span>
#include <sys/uio.h>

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
};

// Abstract transport seam (PlainTcpTransport in v1; cleanly supports TlsTransport in v2).
class Transport {
public:
    virtual ~Transport() = default;

    [[nodiscard]] virtual int fd() const noexcept = 0;
    [[nodiscard]] virtual IoResult read(std::span<std::byte> dst) noexcept = 0;
    [[nodiscard]] virtual IoResult writev(std::span<const struct iovec> iovs) noexcept = 0;
    virtual void shutdown_write() noexcept = 0;
    virtual void close() noexcept = 0;
};

class PlainTcpTransport final : public Transport {
public:
    explicit PlainTcpTransport(UniqueFd fd) noexcept : fd_(std::move(fd)) {}

    [[nodiscard]] int fd() const noexcept override { return fd_.get(); }
    [[nodiscard]] UniqueFd release_fd() noexcept { return std::move(fd_); }

    [[nodiscard]] IoResult read(std::span<std::byte> dst) noexcept override;
    [[nodiscard]] IoResult writev(std::span<const struct iovec> iovs) noexcept override;
    void shutdown_write() noexcept override;
    void close() noexcept override;

private:
    UniqueFd fd_;
};

} // namespace httpccache::net
