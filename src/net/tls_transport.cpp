#include "net/tls_transport.hpp"

#ifdef HTTPCCACHE_ENABLE_TLS

#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <cerrno>
#include <climits>
#include <cstring>
#include <format>
#include <sys/socket.h>

#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

namespace httpccache::net {

namespace {

constexpr size_t kTlsRecordCoalesceCap = 16 * 1024;
constexpr size_t kTlsSingleWriteCap = 1024 * 1024;

[[nodiscard]] std::string_view strip_ipv6_brackets(std::string_view host) noexcept {
    if (host.size() >= 2 && host.front() == '[' && host.back() == ']') {
        return host.substr(1, host.size() - 2);
    }
    return host;
}

[[nodiscard]] bool is_ip_literal(const std::string& host) noexcept {
    if (host.empty() || host.find('\0') != std::string::npos) {
        return false;
    }
    struct in_addr v4{};
    if (::inet_pton(AF_INET, host.c_str(), &v4) == 1) {
        return true;
    }
    struct in6_addr v6{};
    return ::inet_pton(AF_INET6, host.c_str(), &v6) == 1;
}

[[nodiscard]] IoResult map_ssl_io_error(SSL* ssl, int rc, int fallback_errno) noexcept {
    const int ssl_err = SSL_get_error(ssl, rc);
    switch (ssl_err) {
        case SSL_ERROR_WANT_READ:
            return IoResult::want_read();
        case SSL_ERROR_WANT_WRITE:
            return IoResult::want_write();
        case SSL_ERROR_ZERO_RETURN:
            return IoResult::eof();
        case SSL_ERROR_SYSCALL: {
            const int sys_err = errno;
            ERR_clear_error();
            if (rc == 0 && sys_err == 0) {
                return IoResult::eof();
            }
            if (sys_err == EAGAIN || sys_err == EWOULDBLOCK) {
                return IoResult::would_block();
            }
            return IoResult::error(sys_err != 0 ? sys_err : fallback_errno);
        }
        default:
            ERR_clear_error();
            return IoResult::error(EPROTO);
    }
}

// #63 PERF-01: Isolate the 16 KiB coalescing stack buffer into a non-inlined helper with
// [[gnu::uninitialized]] so single-iovec / >=16 KiB writes pay zero stack-clash probe overhead
// and coalesced writes pay zero 16 KiB zero-fill overhead.
[[gnu::noinline]] IoResult ssl_write_coalesce_16k(SSL* ssl,
                                                  std::span<const struct iovec> iovs,
                                                  size_t first) noexcept {
    [[gnu::uninitialized]] std::byte coalesce_buf[kTlsRecordCoalesceCap];
    size_t copied = 0;
    for (size_t i = first; i < iovs.size() && copied < kTlsRecordCoalesceCap; ++i) {
        if (iovs[i].iov_len == 0) continue;
        const size_t take = std::min(iovs[i].iov_len, kTlsRecordCoalesceCap - copied);
        std::memcpy(coalesce_buf + copied, iovs[i].iov_base, take);
        copied += take;
    }

    const int rc = SSL_write(ssl, coalesce_buf, static_cast<int>(copied));
    if (rc > 0) {
        return IoResult::ok(static_cast<size_t>(rc));
    }
    return map_ssl_io_error(ssl, rc, EPIPE);
}

} // namespace

TlsTransport::~TlsTransport() noexcept {
    close();
}

Result<std::unique_ptr<TlsTransport>> TlsTransport::create_server(
    UniqueFd fd,
    std::shared_ptr<const TlsServerContext> ctx) {
    if (!fd.valid() || !ctx || ctx->native_handle() == nullptr) {
        return std::unexpected(
            Error::make(ErrorCode::InvalidArgument, "invalid fd or TlsServerContext"));
    }

    ERR_clear_error();
    std::unique_ptr<TlsTransport> t(new TlsTransport());
    t->server_ctx_ = std::move(ctx);
    t->is_server_ = true;
    t->ssl_ = SSL_new(t->server_ctx_->native_handle());
    if (!t->ssl_) {
        return std::unexpected(Error::make(
            ErrorCode::IoError, std::format("SSL_new(server) failed: {}", format_openssl_errors())));
    }

    (void)SSL_set_mode(
        t->ssl_,
        static_cast<long>(SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER |
                          SSL_MODE_RELEASE_BUFFERS));
    if (SSL_set_fd(t->ssl_, fd.get()) != 1) {
        return std::unexpected(Error::make(
            ErrorCode::IoError, std::format("SSL_set_fd(server) failed: {}", format_openssl_errors())));
    }
    SSL_set_accept_state(t->ssl_);
    t->fd_ = std::move(fd);
    return t;
}

Result<std::unique_ptr<TlsTransport>> TlsTransport::create_client(
    UniqueFd fd,
    std::shared_ptr<const TlsClientContext> ctx,
    std::string_view target_host) {
    if (!fd.valid() || !ctx || ctx->native_handle() == nullptr) {
        return std::unexpected(
            Error::make(ErrorCode::InvalidArgument, "invalid fd or TlsClientContext"));
    }

    ERR_clear_error();
    std::unique_ptr<TlsTransport> t(new TlsTransport());
    t->client_ctx_ = std::move(ctx);
    t->is_server_ = false;
    t->ssl_ = SSL_new(t->client_ctx_->native_handle());
    if (!t->ssl_) {
        return std::unexpected(Error::make(
            ErrorCode::IoError, std::format("SSL_new(client) failed: {}", format_openssl_errors())));
    }

    (void)SSL_set_mode(
        t->ssl_,
        static_cast<long>(SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER |
                          SSL_MODE_RELEASE_BUFFERS));

    const std::string_view raw_host =
        !t->client_ctx_->configured_sni().empty()
            ? std::string_view(t->client_ctx_->configured_sni())
            : target_host;
    const std::string effective_host(strip_ipv6_brackets(raw_host));
    const bool host_is_ip = is_ip_literal(effective_host);

    // RFC 6066 §3: Send SNI only for DNS hostnames (never for IP literals).
    if (!effective_host.empty() && !host_is_ip) {
        if (SSL_ctrl(t->ssl_, SSL_CTRL_SET_TLSEXT_HOSTNAME, TLSEXT_NAMETYPE_host_name,
                     const_cast<char*>(effective_host.c_str())) != 1) {
            return std::unexpected(Error::make(
                ErrorCode::IoError,
                std::format("SSL_set_tlsext_host_name('{}') failed: {}",
                            effective_host, format_openssl_errors())));
        }
    }

    // Strict peer certificate SAN / hostname / IP verification when tls_verify is enabled.
    if (t->client_ctx_->verify_peer()) {
        X509_VERIFY_PARAM* param = SSL_get0_param(t->ssl_);
        if (!param) {
            return std::unexpected(Error::make(
                ErrorCode::IoError, "SSL_get0_param returned null"));
        }
        X509_VERIFY_PARAM_set_hostflags(param, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
        if (effective_host.empty()) {
            return std::unexpected(Error::make(
                ErrorCode::ConfigError, "cannot verify TLS peer with empty target host"));
        }
        const int vr = host_is_ip
                           ? X509_VERIFY_PARAM_set1_ip_asc(param, effective_host.c_str())
                           : X509_VERIFY_PARAM_set1_host(
                                 param, effective_host.data(), effective_host.size());
        if (vr != 1) {
            return std::unexpected(Error::make(
                ErrorCode::ConfigError,
                std::format("failed to configure TLS SAN verification for '{}': {}",
                            effective_host, format_openssl_errors())));
        }
    }

    if (SSL_set_fd(t->ssl_, fd.get()) != 1) {
        return std::unexpected(Error::make(
            ErrorCode::IoError, std::format("SSL_set_fd(client) failed: {}", format_openssl_errors())));
    }
    SSL_set_connect_state(t->ssl_);
    t->fd_ = std::move(fd);
    return t;
}

IoResult TlsTransport::handshake() noexcept {
    if (handshake_done_) {
        return IoResult::ok(0);
    }
    if (!ssl_ || !fd_.valid()) {
        return IoResult::error(EBADF);
    }

    ERR_clear_error();
    const int rc = is_server_ ? SSL_accept(ssl_) : SSL_connect(ssl_);
    if (rc == 1) {
        handshake_done_ = true;
        const unsigned char* alpn_data = nullptr;
        unsigned int alpn_len = 0;
        SSL_get0_alpn_selected(ssl_, &alpn_data, &alpn_len);
        try {
            if (alpn_data != nullptr && alpn_len > 0) {
                negotiated_alpn_.assign(reinterpret_cast<const char*>(alpn_data), alpn_len);
            } else {
                negotiated_alpn_ = "http/1.1";
            }
        } catch (...) {
            return IoResult::error(ENOMEM);
        }
        return IoResult::ok(0);
    }

    return map_ssl_io_error(ssl_, rc, ECONNRESET);
}

IoResult TlsTransport::read(std::span<std::byte> dst) noexcept {
    if (!ssl_ || !fd_.valid()) {
        return IoResult::error(EBADF);
    }
    if (dst.empty()) {
        return IoResult::ok(0);
    }

    const int to_read = static_cast<int>(std::min<size_t>(dst.size(), static_cast<size_t>(INT_MAX)));
    ERR_clear_error();
    const int rc = SSL_read(ssl_, dst.data(), to_read);
    if (rc > 0) {
        return IoResult::ok(static_cast<size_t>(rc));
    }
    return map_ssl_io_error(ssl_, rc, EIO);
}

IoResult TlsTransport::writev(std::span<const struct iovec> iovs) noexcept {
    if (!ssl_ || !fd_.valid()) {
        return IoResult::error(EBADF);
    }

    size_t first = 0;
    while (first < iovs.size() && iovs[first].iov_len == 0) {
        ++first;
    }
    if (first == iovs.size()) {
        return IoResult::ok(0);
    }

    size_t non_empty = 0;
    for (size_t i = first; i < iovs.size(); ++i) {
        if (iovs[i].iov_len > 0) {
            ++non_empty;
        }
    }

    ERR_clear_error();
    // Single non-empty iovec or first iovec already >= 16 KiB: write directly without copying.
    if (non_empty == 1 || iovs[first].iov_len >= kTlsRecordCoalesceCap) {
        const int to_write = static_cast<int>(
            std::min<size_t>(iovs[first].iov_len, kTlsSingleWriteCap));
        const int rc = SSL_write(ssl_, iovs[first].iov_base, to_write);
        if (rc > 0) {
            return IoResult::ok(static_cast<size_t>(rc));
        }
        return map_ssl_io_error(ssl_, rc, EPIPE);
    }

    // Coalesce multiple small iovecs up to one TLS 1.3 max plaintext record (16 KiB) to avoid
    // fragmented TLS records and extra per-record AEAD overhead.
    return ssl_write_coalesce_16k(ssl_, iovs, first);
}

void TlsTransport::shutdown_write() noexcept {
    if (ssl_ != nullptr && fd_.valid() && handshake_done_) {
        ERR_clear_error();
        (void)SSL_shutdown(ssl_);
        ERR_clear_error();
    }
}

void TlsTransport::close() noexcept {
    if (ssl_ != nullptr) {
        SSL_free(ssl_);
        ssl_ = nullptr;
    }
    fd_.reset();
    handshake_done_ = false;
}

bool TlsTransport::has_pending_read_bytes() const noexcept {
    // Only report already-decrypted application bytes ready for immediate SSL_read().
    // SSL_has_pending() remains 1 on incomplete TLS records even after SSL_ERROR_WANT_READ,
    // which would cause callers that reschedule deferred reads to livelock at 100% CPU.
    return ssl_ != nullptr && SSL_pending(ssl_) > 0;
}

bool TlsTransport::is_idle_clean() const noexcept {
    if (!ssl_ || !fd_.valid() || !handshake_done_) {
        return false;
    }
    // Already-decrypted application bytes buffered in OpenSSL -> not idle clean.
    if (SSL_pending(ssl_) > 0) {
        return false;
    }
    char peek_byte = 0;
    if (SSL_has_pending(ssl_) == 0) {
        const ssize_t prc = ::recv(fd_.get(), &peek_byte, 1, MSG_PEEK | MSG_DONTWAIT);
        if (prc < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            return true;
        }
        if (prc <= 0) {
            return false;
        }
    }
    // #63 LOW-04: Either OpenSSL buffered unprocessed records (SSL_has_pending) or the kernel
    // socket has readable bytes (e.g. TLS 1.3 post-handshake NewSessionTicket). Probe with
    // non-blocking SSL_peek() to drain control records cleanly without consuming application data.
    ERR_clear_error();
    char tls_byte = 0;
    const int src = SSL_peek(ssl_, &tls_byte, 1);
    if (src <= 0 && SSL_get_error(ssl_, src) == SSL_ERROR_WANT_READ &&
        SSL_pending(ssl_) == 0 && SSL_has_pending(ssl_) == 0) {
        const ssize_t prc2 = ::recv(fd_.get(), &peek_byte, 1, MSG_PEEK | MSG_DONTWAIT);
        return prc2 < 0 && (errno == EAGAIN || errno == EWOULDBLOCK);
    }
    ERR_clear_error();
    return false;
}

UniqueFd TlsTransport::release_fd() noexcept {
    if (ssl_ != nullptr) {
        SSL_free(ssl_);
        ssl_ = nullptr;
    }
    handshake_done_ = false;
    return std::move(fd_);
}

} // namespace httpccache::net

#endif // HTTPCCACHE_ENABLE_TLS
