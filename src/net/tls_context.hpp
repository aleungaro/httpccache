#pragma once

#ifdef HTTPCCACHE_ENABLE_TLS

#include "config/config.hpp"
#include "util/error.hpp"

#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <vector>

#include <openssl/types.h>

namespace httpccache::net {

// Format and drain the OpenSSL thread-local error queue into a readable string.
[[nodiscard]] std::string format_openssl_errors();

// Encode a list of ALPN protocol IDs (e.g. {"h2", "http/1.1"}) into TLS wire format.
[[nodiscard]] Result<std::vector<unsigned char>> encode_alpn_wire(
    const std::vector<std::string>& protocols);

// Immutable server-side OpenSSL context shared across workers via std::shared_ptr<const TlsServerContext>
// for lock-free SIGHUP certificate/key/CA hot-reloads.
class TlsServerContext {
public:
    ~TlsServerContext() noexcept;

    TlsServerContext(const TlsServerContext&) = delete;
    TlsServerContext& operator=(const TlsServerContext&) = delete;
    TlsServerContext(TlsServerContext&&) = delete;
    TlsServerContext& operator=(TlsServerContext&&) = delete;

    [[nodiscard]] static Result<std::shared_ptr<TlsServerContext>> create(
        const config::ServerTlsConfig& cfg,
        std::vector<std::string> alpn_protocols = {"http/1.1"});

    // Update ALPN protocol preference list before publishing the context to workers.
    [[nodiscard]] VoidResult set_alpn_protocols(std::vector<std::string> protocols);

    [[nodiscard]] SSL_CTX* native_handle() const noexcept { return ctx_; }
    [[nodiscard]] const std::vector<std::string>& alpn_protocols() const noexcept {
        return alpn_protocols_;
    }
    [[nodiscard]] std::span<const unsigned char> alpn_wire() const noexcept {
        return alpn_wire_;
    }

private:
    TlsServerContext() noexcept = default;

    static int alpn_select_cb(SSL* ssl,
                              const unsigned char** out,
                              unsigned char* outlen,
                              const unsigned char* in,
                              unsigned int inlen,
                              void* arg) noexcept;

    SSL_CTX* ctx_{nullptr};
    std::vector<std::string> alpn_protocols_;
    std::vector<unsigned char> alpn_wire_;
};

// Immutable client-side OpenSSL context per TLS upstream cluster (shared by workers & HealthChecker).
class TlsClientContext {
public:
    ~TlsClientContext() noexcept;

    TlsClientContext(const TlsClientContext&) = delete;
    TlsClientContext& operator=(const TlsClientContext&) = delete;
    TlsClientContext(TlsClientContext&&) = delete;
    TlsClientContext& operator=(TlsClientContext&&) = delete;

    [[nodiscard]] static Result<std::shared_ptr<TlsClientContext>> create(
        const config::UpstreamConfig& cfg,
        std::vector<std::string> alpn_protocols = {"http/1.1"});

    [[nodiscard]] SSL_CTX* native_handle() const noexcept { return ctx_; }
    [[nodiscard]] bool verify_peer() const noexcept { return verify_peer_; }
    [[nodiscard]] const std::string& configured_sni() const noexcept { return sni_; }
    [[nodiscard]] uint64_t content_fingerprint() const noexcept { return content_fingerprint_; }

private:
    TlsClientContext() noexcept = default;

    SSL_CTX* ctx_{nullptr};
    bool verify_peer_{true};
    std::string sni_;
    uint64_t content_fingerprint_{0};
};

} // namespace httpccache::net

#endif // HTTPCCACHE_ENABLE_TLS
