#pragma once

#ifdef HTTPCCACHE_ENABLE_TLS

#include "config/config.hpp"
#include "util/error.hpp"

#include <cstdint>
#include <functional>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include <openssl/types.h>

namespace httpccache::net {

// Format and drain the OpenSSL thread-local error queue into a readable string.
[[nodiscard]] std::string format_openssl_errors();

// Encode a list of ALPN protocol IDs (e.g. {"h2", "http/1.1"}) into TLS wire format.
[[nodiscard]] Result<std::vector<unsigned char>> encode_alpn_wire(
    const std::vector<std::string>& protocols);

// Validate that a private key file is a regular file (following symlinks such as
// Kubernetes Secret ..data/ mounts) and is neither group-writable nor world-accessible
// (rejecting mode bits 0027, i.e., allowing 0600/0640/0400/0440).
[[nodiscard]] VoidResult validate_private_key_file(std::string_view path);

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
    // Earliest leaf certificate notAfter expiration timestamp in Unix epoch seconds across the
    // default certificate and all SNI certificates (0 on parse error).
    [[nodiscard]] int64_t cert_not_after_epoch() const noexcept {
        return cert_not_after_epoch_;
    }
    [[nodiscard]] size_t sni_context_count() const noexcept { return sni_entries_.size(); }

private:
    struct SniContextEntry {
        SSL_CTX* ctx{nullptr};
        std::vector<unsigned char> ocsp_staple{};

        SniContextEntry() noexcept = default;
        ~SniContextEntry() noexcept;
        SniContextEntry(const SniContextEntry&) = delete;
        SniContextEntry& operator=(const SniContextEntry&) = delete;
        SniContextEntry(SniContextEntry&&) = delete;
        SniContextEntry& operator=(SniContextEntry&&) = delete;
    };

    struct TransparentStringHash {
        using is_transparent = void;
        [[nodiscard]] size_t operator()(std::string_view sv) const noexcept {
            return std::hash<std::string_view>{}(sv);
        }
        [[nodiscard]] size_t operator()(const std::string& s) const noexcept {
            return std::hash<std::string_view>{}(s);
        }
    };

    TlsServerContext() noexcept = default;

    [[nodiscard]] const std::vector<unsigned char>* ocsp_staple_for_ctx(
        const SSL_CTX* active_ctx) const noexcept;

    static int alpn_select_cb(SSL* ssl,
                              const unsigned char** out,
                              unsigned char* outlen,
                              const unsigned char* in,
                              unsigned int inlen,
                              void* arg) noexcept;

    static int sni_select_cb(SSL* ssl, int* al, void* arg) noexcept;
    static int ocsp_status_cb(SSL* ssl, void* arg) noexcept;

    SSL_CTX* ctx_{nullptr};
    std::vector<unsigned char> default_ocsp_staple_;
    std::vector<std::unique_ptr<SniContextEntry>> sni_entries_;
    std::unordered_map<std::string, SSL_CTX*, TransparentStringHash, std::equal_to<>>
        sni_exact_map_;
    std::unordered_map<std::string, SSL_CTX*, TransparentStringHash, std::equal_to<>>
        sni_wildcard_map_;
    std::unordered_map<const SSL_CTX*, const std::vector<unsigned char>*> ocsp_by_ctx_;
    std::vector<std::string> alpn_protocols_;
    std::vector<unsigned char> alpn_wire_;
    int64_t cert_not_after_epoch_{0};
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
        std::vector<std::string> alpn_protocols = {});

    [[nodiscard]] SSL_CTX* native_handle() const noexcept { return ctx_; }
    [[nodiscard]] bool verify_peer() const noexcept { return verify_peer_; }
    [[nodiscard]] bool http2_enabled() const noexcept { return http2_; }
    [[nodiscard]] const std::string& configured_sni() const noexcept { return sni_; }
    [[nodiscard]] const std::vector<std::string>& alpn_protocols() const noexcept {
        return alpn_protocols_;
    }
    [[nodiscard]] uint64_t content_fingerprint() const noexcept { return content_fingerprint_; }

private:
    TlsClientContext() noexcept = default;

    SSL_CTX* ctx_{nullptr};
    bool verify_peer_{true};
    bool http2_{false};
    std::string sni_;
    std::vector<std::string> alpn_protocols_;
    uint64_t content_fingerprint_{0};
};

} // namespace httpccache::net

#endif // HTTPCCACHE_ENABLE_TLS
