#include "net/tls_context.hpp"

#ifdef HTTPCCACHE_ENABLE_TLS

#include <format>

#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

namespace httpccache::net {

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

    (void)SSL_CTX_set_options(obj->ctx_, static_cast<uint64_t>(SSL_OP_NO_COMPRESSION));
    (void)SSL_CTX_set_mode(
        obj->ctx_,
        static_cast<long>(SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER |
                          SSL_MODE_RELEASE_BUFFERS));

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

    return obj;
}

} // namespace httpccache::net

#endif // HTTPCCACHE_ENABLE_TLS
