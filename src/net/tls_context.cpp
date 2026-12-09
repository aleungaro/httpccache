#include "net/tls_context.hpp"

#ifdef HTTPCCACHE_ENABLE_TLS

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <format>
#include <mutex>
#include <sys/stat.h>
#include <unistd.h>

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

namespace httpccache::net {

namespace {

constexpr const char* kModernTls12Ciphers =
    "ECDHE+AESGCM:ECDHE+CHACHA20:DHE+AESGCM:DHE+CHACHA20";

void ensure_openssl_initialized() noexcept {
    // #61 MED-04: Disable OpenSSL's atexit() handler so detached DNS/reload threads on SIGTERM
    // cannot race with OPENSSL_cleanup() during process exit.
    static std::once_flag init_once;
    std::call_once(init_once, []() noexcept {
        (void)OPENSSL_init_ssl(OPENSSL_INIT_NO_ATEXIT, nullptr);
    });
}

struct EvpMdCtxDeleter {
    void operator()(EVP_MD_CTX* p) const noexcept {
        if (p != nullptr) {
            EVP_MD_CTX_free(p);
        }
    }
};

void hash_bytes(EVP_MD_CTX* md, const void* data, size_t len) noexcept {
    if (len > 0) {
        (void)EVP_DigestUpdate(md, data, len);
    }
}

void hash_string(EVP_MD_CTX* md, std::string_view sv) noexcept {
    const uint64_t sz = static_cast<uint64_t>(sv.size());
    hash_bytes(md, &sz, sizeof(sz));
    hash_bytes(md, sv.data(), sv.size());
}

void hash_file_contents(EVP_MD_CTX* md, const std::string& path) noexcept {
    hash_string(md, path);
    if (path.empty()) {
        return;
    }
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        const uint8_t missing = 0;
        hash_bytes(md, &missing, sizeof(missing));
        return;
    }
    const uint8_t present = 1;
    hash_bytes(md, &present, sizeof(present));

    struct stat st{};
    if (::fstat(fd, &st) == 0) {
        const uint64_t size_u64 = st.st_size > 0 ? static_cast<uint64_t>(st.st_size) : 0u;
        hash_bytes(md, &size_u64, sizeof(size_u64));
    }

    // Stream file bytes (up to 4 MiB safety cap) so in-place cert/CA rotation changes fingerprint
    // even within the same inode or filesystem mtime granularity.
    constexpr size_t kMaxHashedFileBytes = 4 * 1024 * 1024;
    std::array<unsigned char, 4096> buf;
    size_t total = 0;
    while (total < kMaxHashedFileBytes) {
        const size_t want = std::min(buf.size(), kMaxHashedFileBytes - total);
        const ssize_t n = ::read(fd, buf.data(), want);
        if (n > 0) {
            hash_bytes(md, buf.data(), static_cast<size_t>(n));
            total += static_cast<size_t>(n);
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        break;
    }
    (void)::close(fd);
}

[[nodiscard]] uint64_t compute_client_tls_fingerprint(
    const config::UpstreamConfig& cfg,
    const std::vector<std::string>& alpn_protocols) noexcept {
    static std::atomic<uint64_t> fallback_seq{1};
    std::unique_ptr<EVP_MD_CTX, EvpMdCtxDeleter> md(EVP_MD_CTX_new());
    if (!md || EVP_DigestInit_ex(md.get(), EVP_sha256(), nullptr) != 1) {
        return fallback_seq.fetch_add(1, std::memory_order_relaxed);
    }

    const uint8_t verify_flag = cfg.tls_verify ? 1u : 0u;
    hash_bytes(md.get(), &verify_flag, sizeof(verify_flag));
    hash_string(md.get(), cfg.tls_sni);

    if (cfg.tls_verify) {
        hash_file_contents(md.get(), cfg.tls_ca_file);
    } else {
        hash_string(md.get(), "");
    }
    hash_file_contents(md.get(), cfg.tls_client_cert);
    hash_file_contents(md.get(), cfg.tls_client_key);

    const uint64_t alpn_count = static_cast<uint64_t>(alpn_protocols.size());
    hash_bytes(md.get(), &alpn_count, sizeof(alpn_count));
    for (const auto& p : alpn_protocols) {
        hash_string(md.get(), p);
    }

    unsigned char digest[EVP_MAX_MD_SIZE]{};
    unsigned int digest_len = 0;
    if (EVP_DigestFinal_ex(md.get(), digest, &digest_len) != 1 || digest_len < sizeof(uint64_t)) {
        return fallback_seq.fetch_add(1, std::memory_order_relaxed);
    }
    uint64_t out = 0;
    std::memcpy(&out, digest, sizeof(out));
    return out;
}

} // namespace

std::string format_openssl_errors() {
    std::string out;
    char buf[256];
    unsigned long code = 0;
    while ((code = ERR_get_error()) != 0UL) {
        ERR_error_string_n(code, buf, sizeof(buf));
        if (!out.empty()) {
            out.append("; ");
        }
        out.append(buf);
    }
    if (out.empty()) {
        out = "unknown OpenSSL error";
    }
    return out;
}

Result<std::vector<unsigned char>> encode_alpn_wire(const std::vector<std::string>& protocols) {
    std::vector<unsigned char> wire;
    size_t total = 0;
    for (const auto& p : protocols) {
        if (p.empty() || p.size() > 255) {
            return std::unexpected(Error::make(
                ErrorCode::ConfigError,
                std::format("invalid ALPN protocol length ({})", p.size())));
        }
        total += 1 + p.size();
    }
    wire.reserve(total);
    for (const auto& p : protocols) {
        wire.push_back(static_cast<unsigned char>(p.size()));
        for (char c : p) {
            wire.push_back(static_cast<unsigned char>(c));
        }
    }
    return wire;
}

TlsServerContext::~TlsServerContext() noexcept {
    if (ctx_ != nullptr) {
        SSL_CTX_free(ctx_);
        ctx_ = nullptr;
    }
}

int TlsServerContext::alpn_select_cb(SSL* /*ssl*/,
                                     const unsigned char** out,
                                     unsigned char* outlen,
                                     const unsigned char* in,
                                     unsigned int inlen,
                                     void* arg) noexcept {
    const auto* self = static_cast<const TlsServerContext*>(arg);
    if (!self || self->alpn_wire_.empty()) {
        return SSL_TLSEXT_ERR_NOACK;
    }
    unsigned char* selected = nullptr;
    const int rc = SSL_select_next_proto(
        &selected, outlen,
        self->alpn_wire_.data(), static_cast<unsigned int>(self->alpn_wire_.size()),
        in, inlen);
    if (rc == OPENSSL_NPN_NEGOTIATED && selected != nullptr) {
        *out = selected;
        return SSL_TLSEXT_ERR_OK;
    }
    return SSL_TLSEXT_ERR_NOACK;
}

VoidResult TlsServerContext::set_alpn_protocols(std::vector<std::string> protocols) {
    auto wire = encode_alpn_wire(protocols);
    if (!wire) {
        return std::unexpected(std::move(wire.error()));
    }
    alpn_protocols_ = std::move(protocols);
    alpn_wire_ = std::move(*wire);
    if (ctx_ != nullptr) {
        if (alpn_wire_.empty()) {
            SSL_CTX_set_alpn_select_cb(ctx_, nullptr, nullptr);
        } else {
            SSL_CTX_set_alpn_select_cb(ctx_, &TlsServerContext::alpn_select_cb, this);
        }
    }
    return {};
}

Result<std::shared_ptr<TlsServerContext>> TlsServerContext::create(
    const config::ServerTlsConfig& cfg,
    std::vector<std::string> alpn_protocols) {
    ensure_openssl_initialized();
    ERR_clear_error();

    std::shared_ptr<TlsServerContext> obj(new TlsServerContext());
    obj->ctx_ = SSL_CTX_new(TLS_server_method());
    if (!obj->ctx_) {
        return std::unexpected(Error::make(
            ErrorCode::ConfigError,
            std::format("SSL_CTX_new(TLS_server_method) failed: {}", format_openssl_errors())));
    }

    const int min_ver = (cfg.min_version == "1.2") ? TLS1_2_VERSION : TLS1_3_VERSION;
    if (SSL_CTX_set_min_proto_version(obj->ctx_, min_ver) != 1) {
        return std::unexpected(Error::make(
            ErrorCode::ConfigError,
            std::format("SSL_CTX_set_min_proto_version({}) failed: {}",
                        cfg.min_version, format_openssl_errors())));
    }

    (void)SSL_CTX_set_options(
        obj->ctx_,
        static_cast<uint64_t>(SSL_OP_NO_COMPRESSION | SSL_OP_CIPHER_SERVER_PREFERENCE |
                              SSL_OP_NO_RENEGOTIATION));
    (void)SSL_CTX_set_mode(
        obj->ctx_,
        static_cast<long>(SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER |
                          SSL_MODE_RELEASE_BUFFERS));

    // #63 LOW-04: Restrict TLS 1.2 cipher suites to modern AEAD + PFS suites.
    if (SSL_CTX_set_cipher_list(obj->ctx_, kModernTls12Ciphers) != 1) {
        return std::unexpected(Error::make(
            ErrorCode::ConfigError,
            std::format("SSL_CTX_set_cipher_list failed: {}", format_openssl_errors())));
    }

    // #63 MED-03: Assign a unique per-context session ID context so TLS 1.2 mTLS session
    // resumption succeeds without SSL_R_SESSION_ID_CONTEXT_UNINITIALIZED.
    {
        static std::atomic<uint64_t> g_sid_ctx_seq{1};
        const uint64_t seq = g_sid_ctx_seq.fetch_add(1, std::memory_order_relaxed);
        std::array<unsigned char, 16> sid_ctx{};
        static constexpr char kSidPrefix[8] = {'h', 't', 't', 'p', 'c', 'c', ':', '1'};
        std::memcpy(sid_ctx.data(), kSidPrefix, 8);
        std::memcpy(sid_ctx.data() + 8, &seq, sizeof(seq));
        if (SSL_CTX_set_session_id_context(
                obj->ctx_, sid_ctx.data(), static_cast<unsigned int>(sid_ctx.size())) != 1) {
            return std::unexpected(Error::make(
                ErrorCode::ConfigError,
                std::format("SSL_CTX_set_session_id_context failed: {}", format_openssl_errors())));
        }
    }

    if (SSL_CTX_use_certificate_chain_file(obj->ctx_, cfg.cert_file.c_str()) != 1) {
        return std::unexpected(Error::make(
            ErrorCode::ConfigError,
            std::format("failed to load server TLS cert '{}': {}",
                        cfg.cert_file, format_openssl_errors())));
    }
    if (SSL_CTX_use_PrivateKey_file(obj->ctx_, cfg.key_file.c_str(), SSL_FILETYPE_PEM) != 1) {
        return std::unexpected(Error::make(
            ErrorCode::ConfigError,
            std::format("failed to load server TLS private key '{}': {}",
                        cfg.key_file, format_openssl_errors())));
    }
    if (SSL_CTX_check_private_key(obj->ctx_) != 1) {
        return std::unexpected(Error::make(
            ErrorCode::ConfigError,
            std::format("server TLS private key '{}' does not match cert '{}': {}",
                        cfg.key_file, cfg.cert_file, format_openssl_errors())));
    }

    if (!cfg.client_ca_file.empty()) {
        if (SSL_CTX_load_verify_locations(obj->ctx_, cfg.client_ca_file.c_str(), nullptr) != 1) {
            return std::unexpected(Error::make(
                ErrorCode::ConfigError,
                std::format("failed to load server TLS client_ca_file '{}': {}",
                            cfg.client_ca_file, format_openssl_errors())));
        }
        STACK_OF(X509_NAME)* ca_list = SSL_load_client_CA_file(cfg.client_ca_file.c_str());
        if (ca_list == nullptr) {
            return std::unexpected(Error::make(
                ErrorCode::ConfigError,
                std::format("failed to parse client CA names from '{}': {}",
                            cfg.client_ca_file, format_openssl_errors())));
        }
        SSL_CTX_set_client_CA_list(obj->ctx_, ca_list);

        const int verify_mode =
            cfg.require_client_cert
                ? (SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT)
                : SSL_VERIFY_PEER;
        SSL_CTX_set_verify(obj->ctx_, verify_mode, nullptr);
    } else if (cfg.require_client_cert) {
        return std::unexpected(Error::make(
            ErrorCode::ConfigError,
            "server.tls.require_client_cert requires non-empty client_ca_file"));
    }

    if (auto r = obj->set_alpn_protocols(std::move(alpn_protocols)); !r) {
        return std::unexpected(std::move(r.error()));
    }

    return obj;
}

TlsClientContext::~TlsClientContext() noexcept {
    if (ctx_ != nullptr) {
        SSL_CTX_free(ctx_);
        ctx_ = nullptr;
    }
}

Result<std::shared_ptr<TlsClientContext>> TlsClientContext::create(
    const config::UpstreamConfig& cfg,
    std::vector<std::string> alpn_protocols) {
    ensure_openssl_initialized();
    ERR_clear_error();

    std::shared_ptr<TlsClientContext> obj(new TlsClientContext());
    obj->verify_peer_ = cfg.tls_verify;
    obj->sni_ = cfg.tls_sni;

    obj->ctx_ = SSL_CTX_new(TLS_client_method());
    if (!obj->ctx_) {
        return std::unexpected(Error::make(
            ErrorCode::ConfigError,
            std::format("SSL_CTX_new(TLS_client_method) failed for upstream '{}': {}",
                        cfg.name, format_openssl_errors())));
    }

    if (SSL_CTX_set_min_proto_version(obj->ctx_, TLS1_2_VERSION) != 1) {
        return std::unexpected(Error::make(
            ErrorCode::ConfigError,
            std::format("SSL_CTX_set_min_proto_version(1.2) failed for upstream '{}': {}",
                        cfg.name, format_openssl_errors())));
    }

    // #63 LOW-04: Disable TLS 1.2 renegotiation and restrict ciphers to modern AEAD + PFS suites.
    (void)SSL_CTX_set_options(
        obj->ctx_, static_cast<uint64_t>(SSL_OP_NO_COMPRESSION | SSL_OP_NO_RENEGOTIATION));
    (void)SSL_CTX_set_mode(
        obj->ctx_,
        static_cast<long>(SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER |
                          SSL_MODE_RELEASE_BUFFERS));

    if (SSL_CTX_set_cipher_list(obj->ctx_, kModernTls12Ciphers) != 1) {
        return std::unexpected(Error::make(
            ErrorCode::ConfigError,
            std::format("SSL_CTX_set_cipher_list failed for upstream '{}': {}",
                        cfg.name, format_openssl_errors())));
    }

    if (cfg.tls_verify) {
        if (!cfg.tls_ca_file.empty()) {
            if (SSL_CTX_load_verify_locations(obj->ctx_, cfg.tls_ca_file.c_str(), nullptr) != 1) {
                return std::unexpected(Error::make(
                    ErrorCode::ConfigError,
                    std::format("failed to load upstream '{}' tls_ca_file '{}': {}",
                                cfg.name, cfg.tls_ca_file, format_openssl_errors())));
            }
        } else {
            if (SSL_CTX_set_default_verify_paths(obj->ctx_) != 1) {
                return std::unexpected(Error::make(
                    ErrorCode::ConfigError,
                    std::format("failed to load default CA paths for upstream '{}': {}",
                                cfg.name, format_openssl_errors())));
            }
        }
        SSL_CTX_set_verify(obj->ctx_, SSL_VERIFY_PEER, nullptr);
    } else {
        SSL_CTX_set_verify(obj->ctx_, SSL_VERIFY_NONE, nullptr);
    }

    if (!cfg.tls_client_cert.empty()) {
        if (SSL_CTX_use_certificate_chain_file(obj->ctx_, cfg.tls_client_cert.c_str()) != 1) {
            return std::unexpected(Error::make(
                ErrorCode::ConfigError,
                std::format("failed to load upstream '{}' tls_client_cert '{}': {}",
                            cfg.name, cfg.tls_client_cert, format_openssl_errors())));
        }
        if (SSL_CTX_use_PrivateKey_file(
                obj->ctx_, cfg.tls_client_key.c_str(), SSL_FILETYPE_PEM) != 1) {
            return std::unexpected(Error::make(
                ErrorCode::ConfigError,
                std::format("failed to load upstream '{}' tls_client_key '{}': {}",
                            cfg.name, cfg.tls_client_key, format_openssl_errors())));
        }
        if (SSL_CTX_check_private_key(obj->ctx_) != 1) {
            return std::unexpected(Error::make(
                ErrorCode::ConfigError,
                std::format("upstream '{}' tls_client_key does not match tls_client_cert: {}",
                            cfg.name, format_openssl_errors())));
        }
    }

    if (!alpn_protocols.empty()) {
        auto wire = encode_alpn_wire(alpn_protocols);
        if (!wire) {
            return std::unexpected(std::move(wire.error()));
        }
        if (SSL_CTX_set_alpn_protos(
                obj->ctx_, wire->data(), static_cast<unsigned int>(wire->size())) != 0) {
            return std::unexpected(Error::make(
                ErrorCode::ConfigError,
                std::format("SSL_CTX_set_alpn_protos failed for upstream '{}': {}",
                            cfg.name, format_openssl_errors())));
        }
    }

    obj->content_fingerprint_ = compute_client_tls_fingerprint(cfg, alpn_protocols);
    return obj;
}

} // namespace httpccache::net

#endif // HTTPCCACHE_ENABLE_TLS
