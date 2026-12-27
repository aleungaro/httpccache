#pragma once

#ifdef HTTPCCACHE_ENABLE_TLS

#include "net/tls_context.hpp"
#include "net/transport.hpp"
#include "util/error.hpp"

#include <memory>
#include <string>
#include <string_view>

#include <openssl/types.h>

namespace httpccache::net {

// Non-blocking OpenSSL TLS transport implementing net::Transport for both ingress
// (server mode) and upstream HTTPS/mTLS (client mode, with SNI & strict SAN verification).
class TlsTransport final : public Transport {
public:
    ~TlsTransport() noexcept override;

    TlsTransport(const TlsTransport&) = delete;
    TlsTransport& operator=(const TlsTransport&) = delete;
    TlsTransport(TlsTransport&&) = delete;
    TlsTransport& operator=(TlsTransport&&) = delete;

    [[nodiscard]] static Result<std::unique_ptr<TlsTransport>> create_server(
        UniqueFd fd,
        std::shared_ptr<const TlsServerContext> ctx);

    [[nodiscard]] static Result<std::unique_ptr<TlsTransport>> create_client(
        UniqueFd fd,
        std::shared_ptr<const TlsClientContext> ctx,
        std::string_view target_host);

    [[nodiscard]] int fd() const noexcept override { return fd_.get(); }
    [[nodiscard]] IoResult read(std::span<std::byte> dst) noexcept override;
    [[nodiscard]] IoResult writev(std::span<const struct iovec> iovs) noexcept override;
    void shutdown_write() noexcept override;
    void close() noexcept override;

    [[nodiscard]] IoResult handshake() noexcept override;
    [[nodiscard]] bool handshake_done() const noexcept override { return handshake_done_; }
    [[nodiscard]] std::string_view alpn_protocol() const noexcept override {
        return negotiated_alpn_;
    }
    [[nodiscard]] std::string_view negotiated_alpn() const noexcept {
        return negotiated_alpn_;
    }
    [[nodiscard]] bool has_pending_read_bytes() const noexcept override;
    [[nodiscard]] bool is_idle_clean() const noexcept override;
    [[nodiscard]] bool is_tls() const noexcept override { return true; }
    [[nodiscard]] UniqueFd release_fd() noexcept override;

    [[nodiscard]] SSL* native_handle() const noexcept { return ssl_; }

private:
    TlsTransport() noexcept = default;

    UniqueFd fd_;
    std::shared_ptr<const TlsServerContext> server_ctx_;
    std::shared_ptr<const TlsClientContext> client_ctx_;
    SSL* ssl_{nullptr};
    bool is_server_{false};
    bool handshake_done_{false};
    std::string negotiated_alpn_{"http/1.1"};
};

} // namespace httpccache::net

#endif // HTTPCCACHE_ENABLE_TLS
