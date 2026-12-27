#include "net/tls_context.hpp"

#ifdef HTTPCCACHE_ENABLE_TLS

#include "util/secret_file.hpp"
#include "util/unique_fd.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <format>
#include <mutex>
#include <sys/stat.h>
#include <unistd.h>

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ocsp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>

namespace httpccache::net {

namespace {

constexpr const char* kModernTls12Ciphers = "ECDHE+AESGCM:ECDHE+CHACHA20";

constexpr size_t kMaxPrivateKeyFileBytes = 256 * 1024;
constexpr size_t kMaxOcspStapleBytes = 65536;
constexpr size_t kMaxCrlFileBytes = 16 * 1024 * 1024;

struct BufferCleanseGuard {
    void* ptr{nullptr};
    size_t len{0};
    ~BufferCleanseGuard() noexcept {
        if (ptr != nullptr && len > 0) {
            OPENSSL_cleanse(ptr, len);
        }
    }
};

struct BioDeleter {
    void operator()(BIO* b) const noexcept {
        if (b != nullptr) {
            (void)BIO_free(b);
        }
    }
};

struct EvpPkeyDeleter {
    void operator()(EVP_PKEY* k) const noexcept {
        if (k != nullptr) {
            EVP_PKEY_free(k);
        }
    }
};

struct OcspResponseDeleter {
    void operator()(OCSP_RESPONSE* r) const noexcept {
        if (r != nullptr) {
            OCSP_RESPONSE_free(r);
        }
    }
};

struct X509CrlDeleter {
    void operator()(X509_CRL* c) const noexcept {
        if (c != nullptr) {
            X509_CRL_free(c);
        }
    }
};

[[nodiscard]] std::string ascii_to_lower(std::string_view sv) {
    std::string out(sv);
    for (char& ch : out) {
        if (ch >= 'A' && ch <= 'Z') {
            ch = static_cast<char>(ch - 'A' + 'a');
        }
    }
    return out;
}

int no_passphrase_cb(char* /*buf*/, int /*size*/, int /*rwflag*/, void* /*userdata*/) noexcept {
    return -1;
}

[[nodiscard]] Result<std::pair<UniqueFd, struct stat>> open_validated_private_key_fd(
    std::string_view path) {
    if (path.empty()) {
        return std::unexpected(
            Error::make(ErrorCode::ConfigError, "TLS private key path must not be empty"));
    }
    if (path.find('\0') != std::string_view::npos) {
        return std::unexpected(
            Error::make(ErrorCode::ConfigError, "TLS private key path contains NUL byte"));
    }
    const std::string path_str(path);

    // Follow symlinks (so Kubernetes Secret ..data/ mounts work cleanly), use O_NONBLOCK so
    // opening a FIFO never blocks before fstat() rejects non-regular files.
    UniqueFd fd(::open(path_str.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK));
    if (!fd.valid()) {
        const int err = errno;
        return std::unexpected(Error::make(
            ErrorCode::ConfigError,
            std::format("failed to open TLS private key '{}': {}", path_str, std::strerror(err))));
    }

    struct stat st{};
    if (::fstat(fd.get(), &st) != 0) {
        const int err = errno;
        return std::unexpected(Error::make(
            ErrorCode::ConfigError,
            std::format("failed to stat TLS private key '{}': {}", path_str, std::strerror(err))));
    }

    if (auto r = util::validate_secret_file_stat(
            st, std::format("TLS private key '{}'", path_str));
        !r) {
        return std::unexpected(std::move(r.error()));
    }

    return std::make_pair(std::move(fd), st);
}

[[nodiscard]] VoidResult load_validated_private_key(SSL_CTX* ctx,
                                                    std::string_view path,
                                                    std::string_view label) {
    auto opened = open_validated_private_key_fd(path);
    if (!opened) {
        return std::unexpected(std::move(opened.error()));
    }
    UniqueFd& fd = opened->first;
    const struct stat& st = opened->second;

    if (st.st_size > static_cast<off_t>(kMaxPrivateKeyFileBytes)) {
        return std::unexpected(Error::make(
            ErrorCode::ConfigError,
            std::format("{} '{}' exceeds maximum size of {} bytes",
                        label, path, kMaxPrivateKeyFileBytes)));
    }

    const size_t expected_size = st.st_size > 0 ? static_cast<size_t>(st.st_size) : 0u;
    const size_t buf_cap =
        std::min<size_t>(std::max<size_t>(expected_size + 1, 4096u), kMaxPrivateKeyFileBytes + 1);
    std::vector<unsigned char> key_buf(buf_cap);
    BufferCleanseGuard key_guard{key_buf.data(), key_buf.size()};

    size_t total = 0;
    while (total < key_buf.size()) {
        const ssize_t n = ::read(fd.get(), key_buf.data() + total, key_buf.size() - total);
        if (n > 0) {
            total += static_cast<size_t>(n);
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n < 0) {
            const int err = errno;
            return std::unexpected(Error::make(
                ErrorCode::ConfigError,
                std::format("failed to read {} '{}': {}", label, path, std::strerror(err))));
        }
        break;
    }

    if (total == 0) {
        return std::unexpected(Error::make(
            ErrorCode::ConfigError, std::format("{} '{}' is empty", label, path)));
    }
    if (total > kMaxPrivateKeyFileBytes) {
        return std::unexpected(Error::make(
            ErrorCode::ConfigError,
            std::format("{} '{}' exceeds maximum size of {} bytes",
                        label, path, kMaxPrivateKeyFileBytes)));
    }

    std::unique_ptr<BIO, BioDeleter> bio(
        BIO_new_mem_buf(key_buf.data(), static_cast<int>(total)));
    if (!bio) {
        return std::unexpected(Error::make(
            ErrorCode::ConfigError,
            std::format("failed to allocate BIO for {} '{}': {}",
                        label, path, format_openssl_errors())));
    }

    std::unique_ptr<EVP_PKEY, EvpPkeyDeleter> pkey(
        PEM_read_bio_PrivateKey(bio.get(), nullptr, &no_passphrase_cb, nullptr));
    if (!pkey) {
        return std::unexpected(Error::make(
            ErrorCode::ConfigError,
            std::format("failed to load {} '{}': {}", label, path, format_openssl_errors())));
    }

    if (SSL_CTX_use_PrivateKey(ctx, pkey.get()) != 1) {
        return std::unexpected(Error::make(
            ErrorCode::ConfigError,
            std::format("failed to apply {} '{}': {}", label, path, format_openssl_errors())));
    }

    return {};
}

[[nodiscard]] Result<std::vector<unsigned char>> load_ocsp_staple_file(
    std::string_view path,
    std::string_view label) {
    if (path.empty()) {
        return std::unexpected(
            Error::make(ErrorCode::ConfigError, std::format("{} path must not be empty", label)));
    }
    if (path.find('\0') != std::string_view::npos) {
        return std::unexpected(
            Error::make(ErrorCode::ConfigError, std::format("{} path contains NUL byte", label)));
    }
    const std::string path_str(path);

    UniqueFd fd(::open(path_str.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK));
    if (!fd.valid()) {
        const int err = errno;
        return std::unexpected(Error::make(
            ErrorCode::ConfigError,
            std::format("failed to open {} '{}': {}", label, path_str, std::strerror(err))));
    }

    struct stat st{};
    if (::fstat(fd.get(), &st) != 0) {
        const int err = errno;
        return std::unexpected(Error::make(
            ErrorCode::ConfigError,
            std::format("failed to stat {} '{}': {}", label, path_str, std::strerror(err))));
    }
    if (!S_ISREG(st.st_mode)) {
        return std::unexpected(Error::make(
            ErrorCode::ConfigError, std::format("{} '{}' must be a regular file", label, path_str)));
    }
    if (st.st_size > static_cast<off_t>(kMaxOcspStapleBytes)) {
        return std::unexpected(Error::make(
            ErrorCode::ConfigError,
            std::format("{} '{}' exceeds maximum size of {} bytes",
                        label, path_str, kMaxOcspStapleBytes)));
    }

    const size_t expected_size = st.st_size > 0 ? static_cast<size_t>(st.st_size) : 0u;
    const size_t buf_cap =
        std::min<size_t>(std::max<size_t>(expected_size + 1, 1024u), kMaxOcspStapleBytes + 1);
    std::vector<unsigned char> buf(buf_cap);

    size_t total = 0;
    while (total < buf.size()) {
        const ssize_t n = ::read(fd.get(), buf.data() + total, buf.size() - total);
        if (n > 0) {
            total += static_cast<size_t>(n);
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n < 0) {
            const int err = errno;
            return std::unexpected(Error::make(
                ErrorCode::ConfigError,
                std::format("failed to read {} '{}': {}", label, path_str, std::strerror(err))));
        }
        break;
    }

    if (total == 0) {
        return std::unexpected(
            Error::make(ErrorCode::ConfigError, std::format("{} '{}' is empty", label, path_str)));
    }
    if (total > kMaxOcspStapleBytes) {
        return std::unexpected(Error::make(
            ErrorCode::ConfigError,
            std::format("{} '{}' exceeds maximum size of {} bytes",
                        label, path_str, kMaxOcspStapleBytes)));
    }
    buf.resize(total);

    ERR_clear_error();
    const unsigned char* p = buf.data();
    std::unique_ptr<OCSP_RESPONSE, OcspResponseDeleter> resp(
        d2i_OCSP_RESPONSE(nullptr, &p, static_cast<long>(buf.size())));
    if (!resp) {
        return std::unexpected(Error::make(
            ErrorCode::ConfigError,
            std::format("failed to parse DER OCSP response from {} '{}': {}",
                        label, path_str, format_openssl_errors())));
    }
    if (static_cast<size_t>(p - buf.data()) != buf.size()) {
        return std::unexpected(Error::make(
            ErrorCode::ConfigError,
            std::format("{} '{}' contains trailing bytes after DER OCSP response",
                        label, path_str)));
    }

    return buf;
}

[[nodiscard]] VoidResult load_crl_into_ctx(SSL_CTX* ctx,
                                           std::string_view path,
                                           std::string_view label) {
    if (path.empty()) {
        return std::unexpected(
            Error::make(ErrorCode::ConfigError, std::format("{} path must not be empty", label)));
    }
    if (path.find('\0') != std::string_view::npos) {
        return std::unexpected(
            Error::make(ErrorCode::ConfigError, std::format("{} path contains NUL byte", label)));
    }
    const std::string path_str(path);

    UniqueFd fd(::open(path_str.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK));
    if (!fd.valid()) {
        const int err = errno;
        return std::unexpected(Error::make(
            ErrorCode::ConfigError,
            std::format("failed to open {} '{}': {}", label, path_str, std::strerror(err))));
    }

    struct stat st{};
    if (::fstat(fd.get(), &st) != 0) {
        const int err = errno;
        return std::unexpected(Error::make(
            ErrorCode::ConfigError,
            std::format("failed to stat {} '{}': {}", label, path_str, std::strerror(err))));
    }
    if (!S_ISREG(st.st_mode)) {
        return std::unexpected(Error::make(
            ErrorCode::ConfigError, std::format("{} '{}' must be a regular file", label, path_str)));
    }
    if (st.st_size > static_cast<off_t>(kMaxCrlFileBytes)) {
        return std::unexpected(Error::make(
            ErrorCode::ConfigError,
            std::format("{} '{}' exceeds maximum size of {} bytes",
                        label, path_str, kMaxCrlFileBytes)));
    }

    const size_t expected_size = st.st_size > 0 ? static_cast<size_t>(st.st_size) : 0u;
    const size_t buf_cap =
        std::min<size_t>(std::max<size_t>(expected_size + 1, 4096u), kMaxCrlFileBytes + 1);
    std::vector<unsigned char> buf(buf_cap);

    size_t total = 0;
    while (total < buf.size()) {
        const ssize_t n = ::read(fd.get(), buf.data() + total, buf.size() - total);
        if (n > 0) {
            total += static_cast<size_t>(n);
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n < 0) {
            const int err = errno;
            return std::unexpected(Error::make(
                ErrorCode::ConfigError,
                std::format("failed to read {} '{}': {}", label, path_str, std::strerror(err))));
        }
        break;
    }

    if (total == 0) {
        return std::unexpected(
            Error::make(ErrorCode::ConfigError, std::format("{} '{}' is empty", label, path_str)));
    }
    if (total > kMaxCrlFileBytes) {
        return std::unexpected(Error::make(
            ErrorCode::ConfigError,
            std::format("{} '{}' exceeds maximum size of {} bytes",
                        label, path_str, kMaxCrlFileBytes)));
    }

    ERR_clear_error();
    std::unique_ptr<BIO, BioDeleter> bio(BIO_new_mem_buf(buf.data(), static_cast<int>(total)));
    if (!bio) {
        return std::unexpected(Error::make(
            ErrorCode::ConfigError,
            std::format("failed to allocate BIO for {} '{}': {}",
                        label, path_str, format_openssl_errors())));
    }

    // Parse every PEM block directly from the already-validated memory BIO (zero TOCTOU,
    // zero re-open by path, and strictly rejects any non-CRL PEM block such as CERTIFICATE
    // that X509_STORE_load_file() would silently trust as a root CA).
    struct OpenSslFreeDeleter {
        void operator()(void* p) const noexcept {
            if (p != nullptr) {
                OPENSSL_free(p);
            }
        }
    };
    std::vector<std::unique_ptr<X509_CRL, X509CrlDeleter>> parsed_crls;
    while (true) {
        char* raw_name = nullptr;
        char* raw_header = nullptr;
        unsigned char* raw_data = nullptr;
        long raw_len = 0;
        const int rc = PEM_read_bio(bio.get(), &raw_name, &raw_header, &raw_data, &raw_len);
        std::unique_ptr<char, OpenSslFreeDeleter> pem_name(raw_name);
        std::unique_ptr<char, OpenSslFreeDeleter> pem_header(raw_header);
        std::unique_ptr<unsigned char, OpenSslFreeDeleter> pem_data(raw_data);
        if (rc != 1) {
            const unsigned long err_code = ERR_peek_last_error();
            if (ERR_GET_LIB(err_code) == ERR_LIB_PEM &&
                ERR_GET_REASON(err_code) == PEM_R_NO_START_LINE) {
                ERR_clear_error();
                break;
            }
            return std::unexpected(Error::make(
                ErrorCode::ConfigError,
                std::format("failed to parse PEM CRL from {} '{}': {}",
                            label, path_str, format_openssl_errors())));
        }
        if (!pem_name || std::strcmp(pem_name.get(), PEM_STRING_X509_CRL) != 0) {
            return std::unexpected(Error::make(
                ErrorCode::ConfigError,
                std::format("{} '{}' contains non-CRL PEM block '{}' (only '{}' allowed)",
                            label, path_str, pem_name ? pem_name.get() : "<null>",
                            PEM_STRING_X509_CRL)));
        }
        if (!pem_data || raw_len <= 0) {
            return std::unexpected(Error::make(
                ErrorCode::ConfigError,
                std::format("{} '{}' contains empty X509 CRL PEM block", label, path_str)));
        }
        const unsigned char* p = pem_data.get();
        std::unique_ptr<X509_CRL, X509CrlDeleter> crl(d2i_X509_CRL(nullptr, &p, raw_len));
        if (!crl) {
            return std::unexpected(Error::make(
                ErrorCode::ConfigError,
                std::format("failed to decode X509 CRL DER from {} '{}': {}",
                            label, path_str, format_openssl_errors())));
        }
        if (static_cast<long>(p - pem_data.get()) != raw_len) {
            return std::unexpected(Error::make(
                ErrorCode::ConfigError,
                std::format("{} '{}' contains trailing bytes inside X509 CRL PEM block",
                            label, path_str)));
        }
        parsed_crls.push_back(std::move(crl));
    }

    if (parsed_crls.empty()) {
        return std::unexpected(Error::make(
            ErrorCode::ConfigError,
            std::format("failed to parse PEM CRL from {} '{}': no '{}' block found",
                        label, path_str, PEM_STRING_X509_CRL)));
    }

    X509_STORE* store = SSL_CTX_get_cert_store(ctx);
    if (!store) {
        return std::unexpected(Error::make(
            ErrorCode::ConfigError,
            std::format("SSL_CTX_get_cert_store returned null while loading {} '{}'",
                        label, path_str)));
    }
    for (const auto& crl : parsed_crls) {
        if (X509_STORE_add_crl(store, crl.get()) != 1) {
            return std::unexpected(Error::make(
                ErrorCode::ConfigError,
                std::format("failed to add CRL from {} '{}': {}",
                            label, path_str, format_openssl_errors())));
        }
    }
    if (X509_STORE_set_flags(
            store, static_cast<unsigned long>(X509_V_FLAG_CRL_CHECK | X509_V_FLAG_CRL_CHECK_ALL)) !=
        1) {
        return std::unexpected(Error::make(
            ErrorCode::ConfigError,
            std::format("failed to enable CRL verification flags for {} '{}': {}",
                        label, path_str, format_openssl_errors())));
    }

    return {};
}

[[nodiscard]] VoidResult configure_server_ssl_ctx(SSL_CTX* ctx,
                                                  const config::ServerTlsConfig& cfg,
                                                  std::string_view cert_file,
                                                  std::string_view key_file,
                                                  std::string_view cert_label,
                                                  std::string_view key_label) {
    const int min_ver = (cfg.min_version == "1.2") ? TLS1_2_VERSION : TLS1_3_VERSION;
    if (SSL_CTX_set_min_proto_version(ctx, min_ver) != 1) {
        return std::unexpected(Error::make(
            ErrorCode::ConfigError,
            std::format("SSL_CTX_set_min_proto_version({}) failed: {}",
                        cfg.min_version, format_openssl_errors())));
    }

    uint64_t tls_opts = static_cast<uint64_t>(SSL_OP_NO_COMPRESSION |
                                              SSL_OP_CIPHER_SERVER_PREFERENCE |
                                              SSL_OP_NO_RENEGOTIATION);
    if (!cfg.session_tickets) {
        tls_opts |= static_cast<uint64_t>(SSL_OP_NO_TICKET);
    }
    (void)SSL_CTX_set_options(ctx, tls_opts);
    if (!cfg.session_tickets) {
        (void)SSL_CTX_set_num_tickets(ctx, 0);
    }
    (void)SSL_CTX_set_mode(
        ctx,
        static_cast<long>(SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER |
                          SSL_MODE_RELEASE_BUFFERS));

    // #63 LOW-04: Restrict TLS 1.2 cipher suites to modern AEAD + PFS suites.
    if (SSL_CTX_set_cipher_list(ctx, kModernTls12Ciphers) != 1) {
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
                ctx, sid_ctx.data(), static_cast<unsigned int>(sid_ctx.size())) != 1) {
            return std::unexpected(Error::make(
                ErrorCode::ConfigError,
                std::format("SSL_CTX_set_session_id_context failed: {}", format_openssl_errors())));
        }
    }

    const std::string cert_str(cert_file);
    if (cert_str.empty() || SSL_CTX_use_certificate_chain_file(ctx, cert_str.c_str()) != 1) {
        return std::unexpected(Error::make(
            ErrorCode::ConfigError,
            std::format("failed to load {} '{}': {}",
                        cert_label, cert_str, format_openssl_errors())));
    }

    if (auto r = load_validated_private_key(ctx, key_file, key_label); !r) {
        return std::unexpected(std::move(r.error()));
    }
    if (SSL_CTX_check_private_key(ctx) != 1) {
        return std::unexpected(Error::make(
            ErrorCode::ConfigError,
            std::format("{} '{}' does not match {} '{}': {}",
                        key_label, key_file, cert_label, cert_str, format_openssl_errors())));
    }

    if (!cfg.client_ca_file.empty()) {
        if (SSL_CTX_load_verify_locations(ctx, cfg.client_ca_file.c_str(), nullptr) != 1) {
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
        SSL_CTX_set_client_CA_list(ctx, ca_list);

        if (!cfg.crl_file.empty()) {
            if (auto r = load_crl_into_ctx(ctx, cfg.crl_file, "server TLS crl_file"); !r) {
                return std::unexpected(std::move(r.error()));
            }
        }

        const int verify_mode =
            cfg.require_client_cert
                ? (SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT)
                : SSL_VERIFY_PEER;
        SSL_CTX_set_verify(ctx, verify_mode, nullptr);
    } else if (cfg.require_client_cert) {
        return std::unexpected(Error::make(
            ErrorCode::ConfigError,
            "server.tls.require_client_cert requires non-empty client_ca_file"));
    } else if (!cfg.crl_file.empty()) {
        return std::unexpected(Error::make(
            ErrorCode::ConfigError,
            "server.tls.crl_file requires non-empty client_ca_file"));
    }

    return {};
}

[[nodiscard]] int64_t extract_cert_not_after_epoch(const SSL_CTX* ctx) noexcept {
    if (ctx == nullptr) {
        return 0;
    }
    const X509* leaf = SSL_CTX_get0_certificate(ctx);
    if (leaf == nullptr) {
        return 0;
    }
    const ASN1_TIME* not_after = X509_get0_notAfter(leaf);
    if (not_after == nullptr) {
        return 0;
    }
    struct tm tm_utc{};
    if (ASN1_TIME_to_tm(not_after, &tm_utc) != 1) {
        return 0;
    }
    const time_t epoch = ::timegm(&tm_utc);
    if (epoch <= 0) {
        return 0;
    }
    return static_cast<int64_t>(epoch);
}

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

void hash_file_contents(EVP_MD_CTX* md,
                        const std::string& path,
                        bool is_private_key = false) noexcept {
    hash_string(md, path);
    if (path.empty()) {
        return;
    }
    UniqueFd fd(::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK));
    if (!fd.valid()) {
        const uint8_t missing = 0;
        hash_bytes(md, &missing, sizeof(missing));
        return;
    }

    struct stat st{};
    if (::fstat(fd.get(), &st) != 0 || !S_ISREG(st.st_mode)) {
        const uint8_t invalid = 0;
        hash_bytes(md, &invalid, sizeof(invalid));
        return;
    }
    if (is_private_key) {
        bool key_ok = false;
        try {
            key_ok = static_cast<bool>(util::validate_secret_file_stat(st, "TLS private key"));
        } catch (...) {
            key_ok = false;
        }
        if (!key_ok) {
            const uint8_t insecure = 0;
            hash_bytes(md, &insecure, sizeof(insecure));
            return;
        }
    }

    const uint8_t present = 1;
    hash_bytes(md, &present, sizeof(present));

    const uint64_t size_u64 = st.st_size > 0 ? static_cast<uint64_t>(st.st_size) : 0u;
    hash_bytes(md, &size_u64, sizeof(size_u64));

    // Stream file bytes (up to 16 MiB safety cap, matching kMaxCrlFileBytes) so in-place
    // cert/CA/CRL rotation changes fingerprint even within the same inode or mtime granularity.
    // Cleanse the stack buffer on every exit path so private-key PEM bytes never linger on stack.
    constexpr size_t kMaxHashedFileBytes = kMaxCrlFileBytes;
    std::array<unsigned char, 4096> buf{};
    BufferCleanseGuard cleanse_guard{buf.data(), buf.size()};
    size_t total = 0;
    while (total < kMaxHashedFileBytes) {
        const size_t want = std::min(buf.size(), kMaxHashedFileBytes - total);
        const ssize_t n = ::read(fd.get(), buf.data(), want);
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
    const uint8_t http2_flag = cfg.http2 ? 1u : 0u;
    hash_bytes(md.get(), &http2_flag, sizeof(http2_flag));
    hash_string(md.get(), cfg.tls_sni);

    if (cfg.tls_verify) {
        hash_file_contents(md.get(), cfg.tls_ca_file, /*is_private_key=*/false);
        hash_file_contents(md.get(), cfg.tls_crl_file, /*is_private_key=*/false);
    } else {
        hash_string(md.get(), "");
        hash_string(md.get(), "");
    }
    hash_file_contents(md.get(), cfg.tls_client_cert, /*is_private_key=*/false);
    hash_file_contents(md.get(), cfg.tls_client_key, /*is_private_key=*/true);

    const uint64_t alpn_count = static_cast<uint64_t>(alpn_protocols.size());
    hash_bytes(md.get(), &alpn_count, sizeof(alpn_count));
    for (const auto& p : alpn_protocols) {
        hash_string(md.get(), p);
    }

    unsigned char digest[EVP_MAX_MD_SIZE]{};
    BufferCleanseGuard digest_guard{digest, sizeof(digest)};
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

VoidResult validate_private_key_file(std::string_view path) {
    auto opened = open_validated_private_key_fd(path);
    if (!opened) {
        return std::unexpected(std::move(opened.error()));
    }
    return {};
}

TlsServerContext::SniContextEntry::~SniContextEntry() noexcept {
    if (ctx != nullptr) {
        SSL_CTX_free(ctx);
        ctx = nullptr;
    }
}

TlsServerContext::~TlsServerContext() noexcept {
    sni_exact_map_.clear();
    sni_wildcard_map_.clear();
    ocsp_by_ctx_.clear();
    sni_entries_.clear();
    if (ctx_ != nullptr) {
        SSL_CTX_free(ctx_);
        ctx_ = nullptr;
    }
}

const std::vector<unsigned char>* TlsServerContext::ocsp_staple_for_ctx(
    const SSL_CTX* active_ctx) const noexcept {
    if (active_ctx == ctx_) {
        return default_ocsp_staple_.empty() ? nullptr : &default_ocsp_staple_;
    }
    if (const auto it = ocsp_by_ctx_.find(active_ctx); it != ocsp_by_ctx_.end()) {
        return (it->second && !it->second->empty()) ? it->second : nullptr;
    }
    return nullptr;
}

int TlsServerContext::sni_select_cb(SSL* ssl, int* /*al*/, void* arg) noexcept {
    const auto* self = static_cast<const TlsServerContext*>(arg);
    if (!ssl || !self) {
        return SSL_TLSEXT_ERR_NOACK;
    }
    const char* servername = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
    if (!servername || servername[0] == '\0') {
        return SSL_TLSEXT_ERR_NOACK;
    }

    char lower_buf[256];
    size_t len = 0;
    while (servername[len] != '\0') {
        if (len + 1 >= sizeof(lower_buf)) {
            return SSL_TLSEXT_ERR_NOACK;
        }
        char ch = servername[len];
        if (ch >= 'A' && ch <= 'Z') {
            ch = static_cast<char>(ch - 'A' + 'a');
        }
        lower_buf[len++] = ch;
    }
    const std::string_view host(lower_buf, len);

    SSL_CTX* matched = nullptr;
    if (const auto it = self->sni_exact_map_.find(host); it != self->sni_exact_map_.end()) {
        matched = it->second;
    } else if (!self->sni_wildcard_map_.empty()) {
        // RFC 6066 §3 / RFC 9110: single-label wildcard '*.domain' matches 'a.domain',
        // NOT 'domain' and NOT 'a.b.domain'.
        const size_t dot = host.find('.');
        if (dot != std::string_view::npos && dot > 0 && dot + 1 < host.size()) {
            const std::string_view parent = host.substr(dot + 1);
            if (const auto wit = self->sni_wildcard_map_.find(parent);
                wit != self->sni_wildcard_map_.end()) {
                matched = wit->second;
            }
        }
    }

    if (matched != nullptr) {
        if (SSL_set_SSL_CTX(ssl, matched) == nullptr) {
            return SSL_TLSEXT_ERR_ALERT_FATAL;
        }
        return SSL_TLSEXT_ERR_OK;
    }
    return SSL_TLSEXT_ERR_NOACK;
}

int TlsServerContext::ocsp_status_cb(SSL* ssl, void* arg) noexcept {
    const auto* self = static_cast<const TlsServerContext*>(arg);
    if (!ssl || !self) {
        return SSL_TLSEXT_ERR_NOACK;
    }
    const std::vector<unsigned char>* staple = self->ocsp_staple_for_ctx(SSL_get_SSL_CTX(ssl));
    if (!staple || staple->empty()) {
        return SSL_TLSEXT_ERR_NOACK;
    }
    auto* copy = static_cast<unsigned char*>(OPENSSL_malloc(staple->size()));
    if (!copy) {
        return SSL_TLSEXT_ERR_NOACK;
    }
    std::memcpy(copy, staple->data(), staple->size());
    if (SSL_ctrl(ssl, SSL_CTRL_SET_TLSEXT_STATUS_REQ_OCSP_RESP,
                 static_cast<long>(staple->size()), copy) != 1) {
        OPENSSL_free(copy);
        return SSL_TLSEXT_ERR_NOACK;
    }
    return SSL_TLSEXT_ERR_OK;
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
    auto apply_alpn = [this](SSL_CTX* target) noexcept {
        if (target == nullptr) {
            return;
        }
        if (alpn_wire_.empty()) {
            SSL_CTX_set_alpn_select_cb(target, nullptr, nullptr);
        } else {
            SSL_CTX_set_alpn_select_cb(target, &TlsServerContext::alpn_select_cb, this);
        }
    };
    apply_alpn(ctx_);
    for (const auto& entry : sni_entries_) {
        if (entry) {
            apply_alpn(entry->ctx);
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

    if (auto r = configure_server_ssl_ctx(obj->ctx_, cfg, cfg.cert_file, cfg.key_file,
                                          "server TLS cert", "server TLS private key");
        !r) {
        return std::unexpected(std::move(r.error()));
    }
    obj->cert_not_after_epoch_ = extract_cert_not_after_epoch(obj->ctx_);

    if (!cfg.ocsp_staple_file.empty()) {
        auto staple = load_ocsp_staple_file(cfg.ocsp_staple_file, "server TLS ocsp_staple_file");
        if (!staple) {
            return std::unexpected(std::move(staple.error()));
        }
        obj->default_ocsp_staple_ = std::move(*staple);
    }

    if (!cfg.certificates.empty()) {
        obj->sni_entries_.reserve(cfg.certificates.size());
        for (size_t i = 0; i < cfg.certificates.size(); ++i) {
            const auto& sc = cfg.certificates[i];
            if (sc.domains.empty()) {
                return std::unexpected(Error::make(
                    ErrorCode::ConfigError,
                    std::format("server.tls.certificates[{}].domains must not be empty", i)));
            }
            auto entry = std::make_unique<SniContextEntry>();
            entry->ctx = SSL_CTX_new(TLS_server_method());
            if (!entry->ctx) {
                return std::unexpected(Error::make(
                    ErrorCode::ConfigError,
                    std::format("SSL_CTX_new(TLS_server_method) failed for SNI cert[{}]: {}",
                                i, format_openssl_errors())));
            }
            if (auto r = configure_server_ssl_ctx(
                    entry->ctx, cfg, sc.cert_file, sc.key_file,
                    std::format("server TLS SNI cert[{}]", i),
                    std::format("server TLS SNI private key[{}]", i));
                !r) {
                return std::unexpected(std::move(r.error()));
            }

            const int64_t child_exp = extract_cert_not_after_epoch(entry->ctx);
            if (child_exp > 0 &&
                (obj->cert_not_after_epoch_ == 0 || child_exp < obj->cert_not_after_epoch_)) {
                obj->cert_not_after_epoch_ = child_exp;
            }

            if (!sc.ocsp_staple_file.empty()) {
                auto staple = load_ocsp_staple_file(
                    sc.ocsp_staple_file,
                    std::format("server TLS SNI[{}] ocsp_staple_file", i));
                if (!staple) {
                    return std::unexpected(std::move(staple.error()));
                }
                entry->ocsp_staple = std::move(*staple);
                obj->ocsp_by_ctx_.emplace(entry->ctx, &entry->ocsp_staple);
            }

            for (const auto& raw_domain : sc.domains) {
                const std::string domain = ascii_to_lower(raw_domain);
                if (domain.empty()) {
                    return std::unexpected(Error::make(
                        ErrorCode::ConfigError,
                        std::format("server.tls.certificates[{}] contains empty domain", i)));
                }
                if (domain.starts_with("*.")) {
                    const std::string suffix = domain.substr(2);
                    if (suffix.empty() || suffix.front() == '.' || suffix.back() == '.' ||
                        suffix.find('*') != std::string::npos) {
                        return std::unexpected(Error::make(
                            ErrorCode::ConfigError,
                            std::format("server.tls.certificates[{}] invalid wildcard domain '{}'",
                                        i, raw_domain)));
                    }
                    if (!obj->sni_wildcard_map_.try_emplace(suffix, entry->ctx).second) {
                        return std::unexpected(Error::make(
                            ErrorCode::ConfigError,
                            std::format("server.tls.certificates[{}] duplicate wildcard domain '{}'",
                                        i, raw_domain)));
                    }
                } else {
                    if (domain.find('*') != std::string::npos) {
                        return std::unexpected(Error::make(
                            ErrorCode::ConfigError,
                            std::format("server.tls.certificates[{}] invalid domain '{}'",
                                        i, raw_domain)));
                    }
                    if (!obj->sni_exact_map_.try_emplace(domain, entry->ctx).second) {
                        return std::unexpected(Error::make(
                            ErrorCode::ConfigError,
                            std::format("server.tls.certificates[{}] duplicate domain '{}'",
                                        i, raw_domain)));
                    }
                }
            }

            obj->sni_entries_.push_back(std::move(entry));
        }

        if (SSL_CTX_callback_ctrl(
                obj->ctx_, SSL_CTRL_SET_TLSEXT_SERVERNAME_CB,
                reinterpret_cast<void (*)(void)>(&TlsServerContext::sni_select_cb)) != 1 ||
            SSL_CTX_ctrl(obj->ctx_, SSL_CTRL_SET_TLSEXT_SERVERNAME_ARG, 0, obj.get()) != 1) {
            return std::unexpected(Error::make(
                ErrorCode::ConfigError,
                std::format("failed to register SNI servername callback: {}",
                            format_openssl_errors())));
        }
    }

    if (!obj->default_ocsp_staple_.empty() || !obj->ocsp_by_ctx_.empty()) {
        auto register_ocsp_cb = [&obj](SSL_CTX* target) -> VoidResult {
            if (SSL_CTX_callback_ctrl(
                    target, SSL_CTRL_SET_TLSEXT_STATUS_REQ_CB,
                    reinterpret_cast<void (*)(void)>(&TlsServerContext::ocsp_status_cb)) != 1 ||
                SSL_CTX_ctrl(target, SSL_CTRL_SET_TLSEXT_STATUS_REQ_CB_ARG, 0, obj.get()) != 1) {
                return std::unexpected(Error::make(
                    ErrorCode::ConfigError,
                    std::format("failed to register OCSP status callback: {}",
                                format_openssl_errors())));
            }
            return {};
        };
        if (auto r = register_ocsp_cb(obj->ctx_); !r) {
            return std::unexpected(std::move(r.error()));
        }
        for (const auto& entry : obj->sni_entries_) {
            if (entry && !entry->ocsp_staple.empty()) {
                if (auto r = register_ocsp_cb(entry->ctx); !r) {
                    return std::unexpected(std::move(r.error()));
                }
            }
        }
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
    obj->http2_ = cfg.http2;
    obj->sni_ = cfg.tls_sni;

    if (alpn_protocols.empty()) {
        if (cfg.http2) {
            alpn_protocols = {"h2", "http/1.1"};
        } else {
            alpn_protocols = {"http/1.1"};
        }
    }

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
        if (!cfg.tls_crl_file.empty()) {
            if (auto r = load_crl_into_ctx(
                    obj->ctx_, cfg.tls_crl_file,
                    std::format("upstream '{}' tls_crl_file", cfg.name));
                !r) {
                return std::unexpected(std::move(r.error()));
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
        if (auto r = load_validated_private_key(
                obj->ctx_, cfg.tls_client_key,
                std::format("upstream '{}' tls_client_key", cfg.name));
            !r) {
            return std::unexpected(std::move(r.error()));
        }
        if (SSL_CTX_check_private_key(obj->ctx_) != 1) {
            return std::unexpected(Error::make(
                ErrorCode::ConfigError,
                std::format("upstream '{}' tls_client_key does not match tls_client_cert: {}",
                            cfg.name, format_openssl_errors())));
        }
    } else if (!cfg.tls_client_key.empty()) {
        return std::unexpected(Error::make(
            ErrorCode::ConfigError,
            std::format("upstream '{}' tls_client_key requires non-empty tls_client_cert",
                        cfg.name)));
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

    obj->alpn_protocols_ = alpn_protocols;
    obj->content_fingerprint_ = compute_client_tls_fingerprint(cfg, obj->alpn_protocols_);
    return obj;
}

} // namespace httpccache::net

#endif // HTTPCCACHE_ENABLE_TLS
