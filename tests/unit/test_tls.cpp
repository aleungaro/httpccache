#include "test_framework.hpp"

#include "config/config.hpp"
#include "net/socket.hpp"
#include "net/tls_context.hpp"
#include "net/tls_transport.hpp"
#include "proxy/server.hpp"
#include "upstream/health.hpp"

#include <arpa/inet.h>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <format>
#include <fstream>
#include <memory>
#include <mutex>
#include <netinet/in.h>
#include <poll.h>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ocsp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

using namespace httpccache;

namespace {

namespace fs = std::filesystem;

struct BioDeleter {
    void operator()(BIO* b) const noexcept { BIO_free_all(b); }
};
struct EvpPkeyDeleter {
    void operator()(EVP_PKEY* k) const noexcept { EVP_PKEY_free(k); }
};
struct X509Deleter {
    void operator()(X509* x) const noexcept { X509_free(x); }
};
struct SslCtxDeleter {
    void operator()(SSL_CTX* c) const noexcept { SSL_CTX_free(c); }
};
struct SslDeleter {
    void operator()(SSL* s) const noexcept { SSL_free(s); }
};

using UniqueBio = std::unique_ptr<BIO, BioDeleter>;
using UniquePkey = std::unique_ptr<EVP_PKEY, EvpPkeyDeleter>;
using UniqueX509 = std::unique_ptr<X509, X509Deleter>;
using UniqueSslCtx = std::unique_ptr<SSL_CTX, SslCtxDeleter>;
using UniqueSsl = std::unique_ptr<SSL, SslDeleter>;

struct CertBundle {
    UniquePkey key;
    UniqueX509 cert;
    std::string cert_path;
    std::string key_path;
};

bool add_x509_ext(X509* issuer, X509* subject, int nid, const char* value) {
    X509V3_CTX v3ctx;
    X509V3_set_ctx_nodb(&v3ctx);
    X509V3_set_ctx(&v3ctx, issuer, subject, nullptr, nullptr, 0);
    X509_EXTENSION* ext = X509V3_EXT_conf_nid(nullptr, &v3ctx, nid, value);
    if (!ext) return false;
    const int rc = X509_add_ext(subject, ext, -1);
    X509_EXTENSION_free(ext);
    return rc == 1;
}

UniquePkey gen_ec_p256_key() {
    return UniquePkey(EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256"));
}

bool write_pem_pair(const CertBundle& b) {
    {
        UniqueBio bio(BIO_new_file(b.cert_path.c_str(), "wb"));
        if (!bio || PEM_write_bio_X509(bio.get(), b.cert.get()) != 1) return false;
    }
    {
        UniqueBio bio(BIO_new_file(b.key_path.c_str(), "wb"));
        if (!bio ||
            PEM_write_bio_PrivateKey(bio.get(), b.key.get(), nullptr, nullptr, 0, nullptr, nullptr) !=
                1) {
            return false;
        }
    }
    if (::chmod(b.key_path.c_str(), 0600) != 0) {
        return false;
    }
    return true;
}

bool make_cert_with_validity(const std::string& dir,
                             const std::string& stem,
                             const char* cn,
                             long serial,
                             bool is_ca,
                             const char* san,
                             const char* eku,
                             const CertBundle* issuer,
                             long validity_secs,
                             CertBundle& out) {
    out.key = gen_ec_p256_key();
    out.cert = UniqueX509(X509_new());
    if (!out.key || !out.cert) return false;

    if (X509_set_version(out.cert.get(), 2) != 1) return false;
    if (ASN1_INTEGER_set(X509_get_serialNumber(out.cert.get()), serial) != 1) return false;
    if (!X509_gmtime_adj(X509_getm_notBefore(out.cert.get()), -60L)) return false;
    if (!X509_gmtime_adj(X509_getm_notAfter(out.cert.get()), validity_secs)) return false;
    if (X509_set_pubkey(out.cert.get(), out.key.get()) != 1) return false;

    struct X509NameDeleter {
        void operator()(X509_NAME* n) const noexcept { X509_NAME_free(n); }
    };
    std::unique_ptr<X509_NAME, X509NameDeleter> subj(X509_NAME_new());
    if (!subj) return false;
    if (X509_NAME_add_entry_by_txt(subj.get(), "CN", MBSTRING_ASC,
                                   reinterpret_cast<const unsigned char*>(cn), -1, -1, 0) != 1) {
        return false;
    }
    if (X509_set_subject_name(out.cert.get(), subj.get()) != 1) {
        return false;
    }

    X509* issuer_cert = issuer ? issuer->cert.get() : out.cert.get();
    EVP_PKEY* issuer_key = issuer ? issuer->key.get() : out.key.get();
    if (X509_set_issuer_name(out.cert.get(), X509_get_subject_name(issuer_cert)) != 1) {
        return false;
    }

    if (is_ca) {
        if (!add_x509_ext(issuer_cert, out.cert.get(), NID_basic_constraints, "critical,CA:TRUE")) {
            return false;
        }
        if (!add_x509_ext(issuer_cert, out.cert.get(), NID_key_usage,
                          "critical,keyCertSign,cRLSign")) {
            return false;
        }
    } else {
        if (!add_x509_ext(issuer_cert, out.cert.get(), NID_basic_constraints, "critical,CA:FALSE")) {
            return false;
        }
        if (!add_x509_ext(issuer_cert, out.cert.get(), NID_key_usage,
                          "critical,digitalSignature")) {
            return false;
        }
        if (eku && !add_x509_ext(issuer_cert, out.cert.get(), NID_ext_key_usage, eku)) {
            return false;
        }
        if (san && !add_x509_ext(issuer_cert, out.cert.get(), NID_subject_alt_name, san)) {
            return false;
        }
    }

    if (X509_sign(out.cert.get(), issuer_key, EVP_sha256()) == 0) {
        return false;
    }

    out.cert_path = (fs::path(dir) / (stem + ".crt")).string();
    out.key_path = (fs::path(dir) / (stem + ".key")).string();
    return write_pem_pair(out);
}

bool make_cert(const std::string& dir,
               const std::string& stem,
               const char* cn,
               long serial,
               bool is_ca,
               const char* san,
               const char* eku,
               const CertBundle* issuer,
               CertBundle& out) {
    return make_cert_with_validity(
        dir, stem, cn, serial, is_ca, san, eku, issuer, 86400L, out);
}

bool make_ocsp_response_der(const CertBundle& ca,
                            const CertBundle& leaf,
                            std::vector<unsigned char>& out_der) {
    struct OcspCertIdDeleter {
        void operator()(OCSP_CERTID* p) const noexcept { OCSP_CERTID_free(p); }
    };
    struct OcspBasicRespDeleter {
        void operator()(OCSP_BASICRESP* p) const noexcept { OCSP_BASICRESP_free(p); }
    };
    struct OcspRespDeleter {
        void operator()(OCSP_RESPONSE* p) const noexcept { OCSP_RESPONSE_free(p); }
    };
    struct Asn1TimeDeleter {
        void operator()(ASN1_GENERALIZEDTIME* p) const noexcept { ASN1_GENERALIZEDTIME_free(p); }
    };

    std::unique_ptr<OCSP_BASICRESP, OcspBasicRespDeleter> basic(OCSP_BASICRESP_new());
    std::unique_ptr<OCSP_CERTID, OcspCertIdDeleter> cid(
        OCSP_cert_to_id(EVP_sha256(), leaf.cert.get(), ca.cert.get()));
    std::unique_ptr<ASN1_GENERALIZEDTIME, Asn1TimeDeleter> thisupd(
        ASN1_GENERALIZEDTIME_adj(nullptr, std::time(nullptr), 0, -60L));
    std::unique_ptr<ASN1_GENERALIZEDTIME, Asn1TimeDeleter> nextupd(
        ASN1_GENERALIZEDTIME_adj(nullptr, std::time(nullptr), 1, 0));
    if (!basic || !cid || !thisupd || !nextupd) return false;

    if (!OCSP_basic_add1_status(basic.get(), cid.get(), V_OCSP_CERTSTATUS_GOOD, 0, nullptr,
                                thisupd.get(), nextupd.get())) {
        return false;
    }
    if (OCSP_basic_sign(basic.get(), ca.cert.get(), ca.key.get(), EVP_sha256(), nullptr, 0) != 1) {
        return false;
    }
    std::unique_ptr<OCSP_RESPONSE, OcspRespDeleter> resp(
        OCSP_response_create(OCSP_RESPONSE_STATUS_SUCCESSFUL, basic.get()));
    if (!resp) return false;

    const int der_len = i2d_OCSP_RESPONSE(resp.get(), nullptr);
    if (der_len <= 0) return false;
    out_der.resize(static_cast<size_t>(der_len));
    unsigned char* p = out_der.data();
    if (i2d_OCSP_RESPONSE(resp.get(), &p) != der_len) return false;
    return true;
}

bool write_pem_crl(const CertBundle& ca,
                   const std::vector<long>& revoked_serials,
                   const std::string& crl_path) {
    struct X509CrlDeleter {
        void operator()(X509_CRL* c) const noexcept { X509_CRL_free(c); }
    };
    struct X509RevokedDeleter {
        void operator()(X509_REVOKED* r) const noexcept { X509_REVOKED_free(r); }
    };
    struct Asn1TimeDeleter {
        void operator()(ASN1_TIME* t) const noexcept { ASN1_TIME_free(t); }
    };
    struct Asn1IntDeleter {
        void operator()(ASN1_INTEGER* i) const noexcept { ASN1_INTEGER_free(i); }
    };

    std::unique_ptr<X509_CRL, X509CrlDeleter> crl(X509_CRL_new());
    if (!crl) return false;
    if (X509_CRL_set_version(crl.get(), 1) != 1) return false;
    if (X509_CRL_set_issuer_name(crl.get(), X509_get_subject_name(ca.cert.get())) != 1) {
        return false;
    }

    std::unique_ptr<ASN1_TIME, Asn1TimeDeleter> last_upd(ASN1_TIME_new());
    std::unique_ptr<ASN1_TIME, Asn1TimeDeleter> next_upd(ASN1_TIME_new());
    if (!last_upd || !next_upd) return false;
    if (!X509_gmtime_adj(last_upd.get(), -60L)) return false;
    if (!X509_gmtime_adj(next_upd.get(), 86400L)) return false;
    if (X509_CRL_set1_lastUpdate(crl.get(), last_upd.get()) != 1) return false;
    if (X509_CRL_set1_nextUpdate(crl.get(), next_upd.get()) != 1) return false;

    for (long serial : revoked_serials) {
        std::unique_ptr<X509_REVOKED, X509RevokedDeleter> rev(X509_REVOKED_new());
        std::unique_ptr<ASN1_INTEGER, Asn1IntDeleter> sn(ASN1_INTEGER_new());
        std::unique_ptr<ASN1_TIME, Asn1TimeDeleter> rev_date(ASN1_TIME_new());
        if (!rev || !sn || !rev_date) return false;
        if (ASN1_INTEGER_set(sn.get(), serial) != 1) return false;
        if (!X509_gmtime_adj(rev_date.get(), -30L)) return false;
        if (X509_REVOKED_set_serialNumber(rev.get(), sn.get()) != 1) return false;
        if (X509_REVOKED_set_revocationDate(rev.get(), rev_date.get()) != 1) return false;
        if (X509_CRL_add0_revoked(crl.get(), rev.get()) != 1) return false;
        (void)rev.release();
    }

    if (X509_CRL_sort(crl.get()) != 1) return false;
    if (X509_CRL_sign(crl.get(), ca.key.get(), EVP_sha256()) == 0) return false;

    UniqueBio bio(BIO_new_file(crl_path.c_str(), "wb"));
    return bio && PEM_write_bio_X509_CRL(bio.get(), crl.get()) == 1;
}

struct EphemeralPki {
    fs::path dir;
    CertBundle ca1;
    CertBundle ca2;
    CertBundle server1;
    CertBundle server2;
    CertBundle server_wrong_san;
    CertBundle server_untrusted;
    CertBundle client1;
    CertBundle client2;

    EphemeralPki() {
        static std::atomic<uint64_t> counter{0};
        const auto id = counter.fetch_add(1, std::memory_order_relaxed);
        dir = fs::temp_directory_path() /
              std::format("httpccache_tls_test_{}_{}", static_cast<long>(::getpid()), id);
        fs::create_directories(dir);
    }

    ~EphemeralPki() {
        std::error_code ec;
        fs::remove_all(dir, ec);
    }

    bool init() {
        const std::string d = dir.string();
        if (!make_cert(d, "ca1", "Test-Root-CA-1", 1, true, nullptr, nullptr, nullptr, ca1)) {
            return false;
        }
        if (!make_cert(d, "ca2", "Test-Root-CA-2", 2, true, nullptr, nullptr, nullptr, ca2)) {
            return false;
        }
        if (!make_cert(d, "server1", "localhost", 1001, false,
                       "DNS:localhost,IP:127.0.0.1", "serverAuth", &ca1, server1)) {
            return false;
        }
        if (!make_cert(d, "server2", "reloaded.localhost", 2002, false,
                       "DNS:localhost,DNS:reloaded.localhost,IP:127.0.0.1", "serverAuth", &ca1,
                       server2)) {
            return false;
        }
        if (!make_cert(d, "server_wrong_san", "wrong.example", 1003, false,
                       "DNS:wrong.example", "serverAuth", &ca1, server_wrong_san)) {
            return false;
        }
        if (!make_cert(d, "server_untrusted", "localhost", 1004, false,
                       "DNS:localhost,IP:127.0.0.1", "serverAuth", &ca2, server_untrusted)) {
            return false;
        }
        if (!make_cert(d, "client1", "mtls-client-1", 3001, false, nullptr, "clientAuth", &ca1,
                       client1)) {
            return false;
        }
        if (!make_cert(d, "client2", "mtls-client-2", 3002, false, nullptr, "clientAuth", &ca2,
                       client2)) {
            return false;
        }
        return true;
    }
};

struct TestOrigin {
    bool use_tls{false};
    std::string cert_file;
    std::string key_file;
    std::string client_ca_file;
    bool require_client_cert{false};

    std::atomic<bool> stop{false};
    std::atomic<uint32_t> accepted_conns{0};
    std::atomic<uint32_t> requests_handled{0};
    std::atomic<uint16_t> health_status{200};
    std::string response_cache_control{"public, max-age=60"};

    std::mutex req_mu;
    std::string last_request_head;

    UniqueFd listen_fd;
    uint16_t port{0};
    UniqueSslCtx ssl_ctx;
    std::thread accept_thread;
    std::mutex threads_mu;
    std::vector<std::thread> conn_threads;

    ~TestOrigin() { shutdown(); }

    bool start() {
        if (use_tls) {
            ssl_ctx.reset(SSL_CTX_new(TLS_server_method()));
            if (!ssl_ctx) return false;
            if (SSL_CTX_set_min_proto_version(ssl_ctx.get(), TLS1_2_VERSION) != 1) return false;
            if (SSL_CTX_use_certificate_chain_file(ssl_ctx.get(), cert_file.c_str()) != 1) {
                return false;
            }
            if (SSL_CTX_use_PrivateKey_file(ssl_ctx.get(), key_file.c_str(), SSL_FILETYPE_PEM) !=
                1) {
                return false;
            }
            if (require_client_cert && !client_ca_file.empty()) {
                if (SSL_CTX_load_verify_locations(ssl_ctx.get(), client_ca_file.c_str(), nullptr) !=
                    1) {
                    return false;
                }
                STACK_OF(X509_NAME)* list = SSL_load_client_CA_file(client_ca_file.c_str());
                if (!list) return false;
                SSL_CTX_set_client_CA_list(ssl_ctx.get(), list);
                SSL_CTX_set_verify(
                    ssl_ctx.get(), SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, nullptr);
            }
        }

        auto lfd = net::create_listen_socket(
            config::EndpointAddr{.host = "127.0.0.1", .port = 0}, /*reuseport=*/false, 64);
        if (!lfd) return false;
        listen_fd = std::move(*lfd);
        port = net::get_bound_port(listen_fd.get());
        if (port == 0) return false;

        accept_thread = std::thread([this]() { run_accept(); });
        return true;
    }

    void shutdown() {
        stop.store(true, std::memory_order_release);
        if (listen_fd.valid()) {
            ::shutdown(listen_fd.get(), SHUT_RDWR);
        }
        if (accept_thread.joinable()) {
            accept_thread.join();
        }
        std::vector<std::thread> to_join;
        {
            std::scoped_lock lk(threads_mu);
            to_join.swap(conn_threads);
        }
        for (auto& t : to_join) {
            if (t.joinable()) t.join();
        }
        listen_fd.reset();
    }

    void run_accept() {
        while (!stop.load(std::memory_order_acquire)) {
            struct pollfd pfd{.fd = listen_fd.get(), .events = POLLIN, .revents = 0};
            const int prc = ::poll(&pfd, 1, 50);
            if (prc <= 0) continue;

            std::string peer;
            auto cfd = net::accept_nonblocking(listen_fd.get(), peer);
            if (!cfd || !cfd->valid()) continue;

            int raw_fd = cfd->release();
            std::scoped_lock lk(threads_mu);
            conn_threads.emplace_back([this, raw_fd]() { handle_conn(UniqueFd(raw_fd)); });
        }
    }

    static bool wait_fd(int fd, short events, int timeout_ms) {
        struct pollfd pfd{.fd = fd, .events = events, .revents = 0};
        return ::poll(&pfd, 1, timeout_ms) > 0;
    }

    bool read_some(int fd, SSL* ssl, char* buf, size_t cap, ssize_t& out_n) {
        while (!stop.load(std::memory_order_acquire)) {
            if (ssl) {
                ERR_clear_error();
                const int rc = SSL_read(ssl, buf, static_cast<int>(cap));
                if (rc > 0) {
                    out_n = rc;
                    return true;
                }
                const int err = SSL_get_error(ssl, rc);
                if (err == SSL_ERROR_WANT_READ) {
                    (void)wait_fd(fd, POLLIN, 50);
                    continue;
                }
                if (err == SSL_ERROR_WANT_WRITE) {
                    (void)wait_fd(fd, POLLOUT, 50);
                    continue;
                }
                return false;
            }
            const ssize_t n = ::read(fd, buf, cap);
            if (n > 0) {
                out_n = n;
                return true;
            }
            if (n == 0) return false;
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                (void)wait_fd(fd, POLLIN, 50);
                continue;
            }
            return false;
        }
        return false;
    }

    bool write_all(int fd, SSL* ssl, std::string_view data) {
        size_t off = 0;
        while (off < data.size() && !stop.load(std::memory_order_acquire)) {
            if (ssl) {
                ERR_clear_error();
                const int rc = SSL_write(
                    ssl, data.data() + off, static_cast<int>(data.size() - off));
                if (rc > 0) {
                    off += static_cast<size_t>(rc);
                    continue;
                }
                const int err = SSL_get_error(ssl, rc);
                if (err == SSL_ERROR_WANT_WRITE) {
                    (void)wait_fd(fd, POLLOUT, 50);
                    continue;
                }
                if (err == SSL_ERROR_WANT_READ) {
                    (void)wait_fd(fd, POLLIN, 50);
                    continue;
                }
                return false;
            }
            const ssize_t n = ::send(fd, data.data() + off, data.size() - off, MSG_NOSIGNAL);
            if (n > 0) {
                off += static_cast<size_t>(n);
                continue;
            }
            if (n < 0 && errno == EINTR) continue;
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                (void)wait_fd(fd, POLLOUT, 50);
                continue;
            }
            return false;
        }
        return off == data.size();
    }

    void handle_conn(UniqueFd fd) {
        UniqueSsl ssl;
        if (use_tls) {
            ssl.reset(SSL_new(ssl_ctx.get()));
            if (!ssl) return;
            SSL_set_fd(ssl.get(), fd.get());
            while (!stop.load(std::memory_order_acquire)) {
                ERR_clear_error();
                const int rc = SSL_accept(ssl.get());
                if (rc == 1) break;
                const int err = SSL_get_error(ssl.get(), rc);
                if (err == SSL_ERROR_WANT_READ) {
                    (void)wait_fd(fd.get(), POLLIN, 50);
                } else if (err == SSL_ERROR_WANT_WRITE) {
                    (void)wait_fd(fd.get(), POLLOUT, 50);
                } else {
                    return;
                }
            }
            if (stop.load(std::memory_order_acquire)) return;
        }

        std::string buf;
        char tmp[4096];
        bool counted_app_conn = false;
        while (!stop.load(std::memory_order_acquire)) {
            size_t end_pos = buf.find("\r\n\r\n");
            while (end_pos == std::string::npos) {
                ssize_t n = 0;
                if (!read_some(fd.get(), ssl.get(), tmp, sizeof(tmp), n)) {
                    return;
                }
                buf.append(tmp, static_cast<size_t>(n));
                end_pos = buf.find("\r\n\r\n");
            }
            const std::string req_head = buf.substr(0, end_pos + 4);
            buf.erase(0, end_pos + 4);

            size_t content_len = 0;
            {
                std::string low = req_head;
                for (char& ch : low) {
                    if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch - 'A' + 'a');
                }
                if (const size_t p = low.find("content-length:"); p != std::string::npos) {
                    const size_t eol = low.find("\r\n", p);
                    std::string v = low.substr(p + 15, eol == std::string::npos ? std::string::npos
                                                                                : (eol - (p + 15)));
                    while (!v.empty() && (v.front() == ' ' || v.front() == '\t')) {
                        v.erase(v.begin());
                    }
                    content_len = static_cast<size_t>(std::stoull(v));
                }
            }
            while (buf.size() < content_len) {
                ssize_t n = 0;
                if (!read_some(fd.get(), ssl.get(), tmp, sizeof(tmp), n)) {
                    return;
                }
                buf.append(tmp, static_cast<size_t>(n));
            }
            const std::string req_body = buf.substr(0, content_len);
            buf.erase(0, content_len);

            const bool is_health = req_head.starts_with("GET /healthz ");
            if (!is_health) {
                if (!counted_app_conn) {
                    counted_app_conn = true;
                    accepted_conns.fetch_add(1, std::memory_order_relaxed);
                }
                {
                    std::scoped_lock lk(req_mu);
                    last_request_head = req_head;
                }
                const uint32_t seq = requests_handled.fetch_add(1, std::memory_order_relaxed) + 1;
                std::string body;
                std::string cc = response_cache_control;
                if (req_head.starts_with("POST /upload ")) {
                    body = req_body;
                    cc = "no-store";
                } else if (req_head.starts_with("GET /big-down ") ||
                           req_head.starts_with("GET /big-cached ")) {
                    body.resize(128u * 1024u);
                    for (size_t i = 0; i < body.size(); ++i) {
                        body[i] = static_cast<char>('A' + (i % 26));
                    }
                    cc = req_head.starts_with("GET /big-down ") ? "no-store"
                                                                : "public, max-age=60";
                } else {
                    body = std::format("origin-body-{}", seq);
                }
                const std::string resp = std::format(
                    "HTTP/1.1 200 OK\r\n"
                    "Content-Length: {}\r\n"
                    "Cache-Control: {}\r\n"
                    "Connection: keep-alive\r\n\r\n{}",
                    body.size(), cc, body);
                if (!write_all(fd.get(), ssl.get(), resp)) return;
            } else {
                const uint16_t code = health_status.load(std::memory_order_acquire);
                const std::string body = (code == 200) ? "ok\n" : "down\n";
                const std::string resp = std::format(
                    "HTTP/1.1 {} {}\r\n"
                    "Content-Length: {}\r\n"
                    "Connection: close\r\n\r\n{}",
                    code, code == 200 ? "OK" : "Service Unavailable", body.size(), body);
                (void)write_all(fd.get(), ssl.get(), resp);
                return;
            }
        }
    }
};

struct TlsClientReply {
    bool handshake_ok{false};
    int tls_version{0};
    long peer_serial{-1};
    std::string peer_cn;
    std::string alpn;
    std::vector<unsigned char> ocsp_staple;
    std::string raw_response;
};

TlsClientReply send_https_request(uint16_t port,
                                  std::string_view req,
                                  const std::string& ca_file,
                                  const std::string& client_cert = {},
                                  const std::string& client_key = {},
                                  std::string_view sni = "localhost",
                                  bool verify_hostname = true,
                                  bool request_ocsp_staple = false) {
    TlsClientReply out;

    UniqueSslCtx ctx(SSL_CTX_new(TLS_client_method()));
    if (!ctx) return out;
    if (SSL_CTX_set_min_proto_version(ctx.get(), TLS1_2_VERSION) != 1) return out;
    if (!ca_file.empty()) {
        if (SSL_CTX_load_verify_locations(ctx.get(), ca_file.c_str(), nullptr) != 1) return out;
        SSL_CTX_set_verify(ctx.get(), SSL_VERIFY_PEER, nullptr);
    } else {
        SSL_CTX_set_verify(ctx.get(), SSL_VERIFY_NONE, nullptr);
    }
    if (!client_cert.empty() && !client_key.empty()) {
        if (SSL_CTX_use_certificate_chain_file(ctx.get(), client_cert.c_str()) != 1) return out;
        if (SSL_CTX_use_PrivateKey_file(ctx.get(), client_key.c_str(), SSL_FILETYPE_PEM) != 1) {
            return out;
        }
    }

    const unsigned char alpn_wire[] = {8, 'h', 't', 't', 'p', '/', '1', '.', '1'};
    (void)SSL_CTX_set_alpn_protos(ctx.get(), alpn_wire, sizeof(alpn_wire));

    UniqueFd fd(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
    if (!fd.valid()) return out;
    struct timeval tv{.tv_sec = 5, .tv_usec = 0};
    (void)::setsockopt(fd.get(), SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)::setsockopt(fd.get(), SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    (void)::inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr);
    if (::connect(fd.get(), reinterpret_cast<struct sockaddr*>(&sa), sizeof(sa)) != 0) {
        return out;
    }

    UniqueSsl ssl(SSL_new(ctx.get()));
    if (!ssl) return out;
    if (!sni.empty()) {
        std::string sni_str(sni);
        (void)SSL_ctrl(ssl.get(), SSL_CTRL_SET_TLSEXT_HOSTNAME, TLSEXT_NAMETYPE_host_name,
                       const_cast<char*>(sni_str.c_str()));
        if (!ca_file.empty() && verify_hostname) {
            X509_VERIFY_PARAM* param = SSL_get0_param(ssl.get());
            (void)X509_VERIFY_PARAM_set1_host(param, sni_str.data(), sni_str.size());
        }
    }
    if (request_ocsp_staple) {
        (void)SSL_ctrl(
            ssl.get(), SSL_CTRL_SET_TLSEXT_STATUS_REQ_TYPE, TLSEXT_STATUSTYPE_ocsp, nullptr);
    }
    SSL_set_fd(ssl.get(), fd.get());

    ERR_clear_error();
    if (SSL_connect(ssl.get()) != 1) {
        return out;
    }
    out.handshake_ok = true;
    out.tls_version = SSL_version(ssl.get());

    if (request_ocsp_staple) {
        const unsigned char* resp_ptr = nullptr;
        const long resp_len =
            SSL_ctrl(ssl.get(), SSL_CTRL_GET_TLSEXT_STATUS_REQ_OCSP_RESP, 0, &resp_ptr);
        if (resp_len > 0 && resp_ptr != nullptr) {
            out.ocsp_staple.assign(resp_ptr, resp_ptr + resp_len);
        }
    }

    const unsigned char* alpn_data = nullptr;
    unsigned int alpn_len = 0;
    SSL_get0_alpn_selected(ssl.get(), &alpn_data, &alpn_len);
    if (alpn_data && alpn_len > 0) {
        out.alpn.assign(reinterpret_cast<const char*>(alpn_data), alpn_len);
    }

    UniqueX509 peer(SSL_get1_peer_certificate(ssl.get()));
    if (peer) {
        out.peer_serial = ASN1_INTEGER_get(X509_get0_serialNumber(peer.get()));
        const X509_NAME* subj = X509_get_subject_name(peer.get());
        if (subj) {
            const int idx = X509_NAME_get_index_by_NID(subj, NID_commonName, -1);
            if (idx >= 0) {
                const X509_NAME_ENTRY* entry = X509_NAME_get_entry(subj, idx);
                const ASN1_STRING* data = entry ? X509_NAME_ENTRY_get_data(entry) : nullptr;
                if (data) {
                    unsigned char* utf8 = nullptr;
                    const int len = ASN1_STRING_to_UTF8(&utf8, data);
                    if (len > 0 && utf8) {
                        out.peer_cn.assign(
                            reinterpret_cast<const char*>(utf8), static_cast<size_t>(len));
                    }
                    OPENSSL_free(utf8);
                }
            }
        }
    }

    size_t off = 0;
    while (off < req.size()) {
        const int w = SSL_write(ssl.get(), req.data() + off, static_cast<int>(req.size() - off));
        if (w <= 0) return out;
        off += static_cast<size_t>(w);
    }

    char buf[4096];
    while (true) {
        const int r = SSL_read(ssl.get(), buf, sizeof(buf));
        if (r > 0) {
            out.raw_response.append(buf, static_cast<size_t>(r));
        } else {
            break;
        }
    }
    return out;
}

std::string send_http_request(uint16_t port, std::string_view req) {
    UniqueFd fd(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
    if (!fd.valid()) return {};
    struct timeval tv{.tv_sec = 5, .tv_usec = 0};
    (void)::setsockopt(fd.get(), SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)::setsockopt(fd.get(), SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    (void)::inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr);
    if (::connect(fd.get(), reinterpret_cast<struct sockaddr*>(&sa), sizeof(sa)) != 0) {
        return {};
    }

    size_t off = 0;
    while (off < req.size()) {
        const ssize_t w = ::send(fd.get(), req.data() + off, req.size() - off, MSG_NOSIGNAL);
        if (w <= 0) return {};
        off += static_cast<size_t>(w);
    }

    std::string resp;
    char buf[4096];
    while (true) {
        const ssize_t r = ::read(fd.get(), buf, sizeof(buf));
        if (r > 0) {
            resp.append(buf, static_cast<size_t>(r));
        } else {
            break;
        }
    }
    return resp;
}

config::Config make_base_config(uint16_t origin_port) {
    config::Config cfg;
    cfg.server.listen = config::EndpointAddr{.host = "127.0.0.1", .port = 0};
    cfg.server.workers = 1;
    cfg.server.reuseport = false;
    cfg.server.cpu_affinity = false;
    cfg.server.shutdown_grace = std::chrono::milliseconds(1'500);
    cfg.server.default_scheme = "http";
    cfg.server.log_level = LogLevel::Error;

    cfg.cache.l1.shards = 4;
    cfg.cache.l1.max_bytes = 8ULL * 1024 * 1024;
    cfg.cache.max_object_bytes = 256 * 1024;
    cfg.cache.l0.enabled = true;
    cfg.cache.l0.max_bytes_per_worker = 1024 * 1024;
    cfg.cache.l0.max_object_bytes = 64 * 1024;

    config::UpstreamConfig up;
    up.name = "origin";
    up.servers.push_back(config::EndpointAddr{.host = "127.0.0.1", .port = origin_port});
    up.connect_timeout = std::chrono::milliseconds(2'000);
    up.header_timeout = std::chrono::milliseconds(3'000);
    up.body_timeout = std::chrono::milliseconds(3'000);
    up.health_check_interval = std::chrono::milliseconds(60'000);
    up.health_check_timeout = std::chrono::milliseconds(1'000);
    cfg.upstreams.push_back(std::move(up));

    config::RouteConfig rt;
    rt.host = "*";
    rt.prefix = "/";
    rt.upstream = "origin";
    rt.cache_enabled = true;
    cfg.routes.push_back(std::move(rt));
    return cfg;
}

} // namespace

TEST(TlsIngress, CacheMissHitL0AndHttpsScheme) {
    EphemeralPki pki;
    ASSERT_TRUE(pki.init());

    TestOrigin origin;
    origin.use_tls = false;
    ASSERT_TRUE(origin.start());

    auto cfg = make_base_config(origin.port);
    cfg.server.tls.enabled = true;
    cfg.server.tls.cert_file = pki.server1.cert_path;
    cfg.server.tls.key_file = pki.server1.key_path;
    cfg.server.tls.min_version = "1.3";

    ASSERT_OK(config::validate_config(cfg));

    proxy::Server server(std::make_shared<const config::Config>(cfg));
    ASSERT_OK(server.start());
    const uint16_t port = server.bound_port();
    ASSERT_GT(port, 0u);

    constexpr std::string_view req =
        "GET /hello HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";

    // 1st request: TLS 1.3 ingress -> cache MISS -> stored
    const auto r1 = send_https_request(port, req, pki.ca1.cert_path);
    ASSERT_TRUE(r1.handshake_ok);
    EXPECT_EQ(r1.tls_version, TLS1_3_VERSION);
    EXPECT_EQ(r1.alpn, "http/1.1");
    EXPECT_EQ(r1.peer_serial, 1001L);
    EXPECT_TRUE(r1.raw_response.find("HTTP/1.1 200 OK") != std::string::npos);
    EXPECT_TRUE(r1.raw_response.find("origin-body-1") != std::string::npos);
    EXPECT_TRUE(r1.raw_response.find("fwd=miss") != std::string::npos);
    EXPECT_EQ(origin.requests_handled.load(), 1u);

    // Verify TLS ingress overrode default_scheme ("http") to "https" for X-Forwarded-Proto.
    {
        std::scoped_lock lk(origin.req_mu);
        EXPECT_TRUE(origin.last_request_head.find("X-Forwarded-Proto: https") != std::string::npos);
    }

    // 2nd & 3rd requests: served from cache (L1 / L0 hit) without hitting origin again!
    const auto r2 = send_https_request(port, req, pki.ca1.cert_path);
    ASSERT_TRUE(r2.handshake_ok);
    EXPECT_TRUE(r2.raw_response.find("HTTP/1.1 200 OK") != std::string::npos);
    EXPECT_TRUE(r2.raw_response.find("origin-body-1") != std::string::npos);
    EXPECT_TRUE(r2.raw_response.find("; hit") != std::string::npos);

    const auto r3 = send_https_request(port, req, pki.ca1.cert_path);
    ASSERT_TRUE(r3.handshake_ok);
    EXPECT_TRUE(r3.raw_response.find("origin-body-1") != std::string::npos);
    EXPECT_TRUE(r3.raw_response.find("; hit") != std::string::npos);
    EXPECT_EQ(origin.requests_handled.load(), 1u);

    const auto stats = server.stats_snapshot();
    EXPECT_GE(stats.l0_hits + stats.l1_hits, 2u);

    server.shutdown_gracefully();
}

TEST(TlsIngress, MtlsRequiresValidClientCert) {
    EphemeralPki pki;
    ASSERT_TRUE(pki.init());

    TestOrigin origin;
    origin.use_tls = false;
    ASSERT_TRUE(origin.start());

    auto cfg = make_base_config(origin.port);
    cfg.server.tls.enabled = true;
    cfg.server.tls.cert_file = pki.server1.cert_path;
    cfg.server.tls.key_file = pki.server1.key_path;
    cfg.server.tls.min_version = "1.3";
    cfg.server.tls.client_ca_file = pki.ca1.cert_path;
    cfg.server.tls.require_client_cert = true;

    proxy::Server server(std::make_shared<const config::Config>(cfg));
    ASSERT_OK(server.start());
    const uint16_t port = server.bound_port();

    constexpr std::string_view req =
        "GET /secret HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";

    // Valid client cert signed by CA1 -> succeeds.
    const auto ok_r = send_https_request(
        port, req, pki.ca1.cert_path, pki.client1.cert_path, pki.client1.key_path);
    ASSERT_TRUE(ok_r.handshake_ok);
    EXPECT_TRUE(ok_r.raw_response.find("HTTP/1.1 200 OK") != std::string::npos);

    // Missing client cert -> TLS 1.3 post-handshake certificate alert fails request/handshake.
    const auto no_cert_r = send_https_request(port, req, pki.ca1.cert_path);
    EXPECT_TRUE(!no_cert_r.handshake_ok || no_cert_r.raw_response.empty());

    // Untrusted client cert (signed by CA2) -> rejected.
    const auto bad_cert_r = send_https_request(
        port, req, pki.ca1.cert_path, pki.client2.cert_path, pki.client2.key_path);
    EXPECT_TRUE(!bad_cert_r.handshake_ok || bad_cert_r.raw_response.empty());

    server.shutdown_gracefully();
}

TEST(TlsUpstream, HttpsSanVerificationAndPoolReuse) {
    EphemeralPki pki;
    ASSERT_TRUE(pki.init());

    // 1. Valid HTTPS origin with SAN DNS:localhost, IP:127.0.0.1
    TestOrigin good_origin;
    good_origin.use_tls = true;
    good_origin.cert_file = pki.server1.cert_path;
    good_origin.key_file = pki.server1.key_path;
    good_origin.response_cache_control = "no-store";
    ASSERT_TRUE(good_origin.start());

    auto cfg = make_base_config(good_origin.port);
    cfg.upstreams[0].tls = true;
    cfg.upstreams[0].tls_sni = "localhost";
    cfg.upstreams[0].tls_ca_file = pki.ca1.cert_path;
    cfg.upstreams[0].tls_verify = true;

    proxy::Server server(std::make_shared<const config::Config>(cfg));
    ASSERT_OK(server.start());
    const uint16_t port = server.bound_port();

    // Send 3 uncached requests sequentially -> must reuse 1 warm TLS connection from UpstreamPool!
    for (int i = 1; i <= 3; ++i) {
        const std::string req = std::format(
            "GET /item/{} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", i);
        const std::string resp = send_http_request(port, req);
        EXPECT_TRUE(resp.find("HTTP/1.1 200 OK") != std::string::npos);
        EXPECT_TRUE(resp.find(std::format("origin-body-{}", i)) != std::string::npos);
    }
    EXPECT_EQ(good_origin.requests_handled.load(), 3u);
    EXPECT_EQ(good_origin.accepted_conns.load(), 1u);

    server.shutdown_gracefully();
    good_origin.shutdown();

    // 2. Wrong SAN cert signed by trusted CA1 -> strict SAN verification rejects -> 502
    TestOrigin wrong_san_origin;
    wrong_san_origin.use_tls = true;
    wrong_san_origin.cert_file = pki.server_wrong_san.cert_path;
    wrong_san_origin.key_file = pki.server_wrong_san.key_path;
    ASSERT_TRUE(wrong_san_origin.start());

    auto wrong_san_cfg = make_base_config(wrong_san_origin.port);
    wrong_san_cfg.upstreams[0].tls = true;
    wrong_san_cfg.upstreams[0].tls_sni = "localhost";
    wrong_san_cfg.upstreams[0].tls_ca_file = pki.ca1.cert_path;
    wrong_san_cfg.upstreams[0].tls_verify = true;

    proxy::Server srv_wrong_san(std::make_shared<const config::Config>(wrong_san_cfg));
    ASSERT_OK(srv_wrong_san.start());
    const std::string r_bad_san = send_http_request(
        srv_wrong_san.bound_port(),
        "GET /bad-san HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    EXPECT_TRUE(r_bad_san.find("HTTP/1.1 502 ") != std::string::npos);
    EXPECT_EQ(wrong_san_origin.requests_handled.load(), 0u);
    srv_wrong_san.shutdown_gracefully();
    wrong_san_origin.shutdown();

    // 3. Untrusted CA2 cert -> strict CA verification rejects -> 502
    TestOrigin untrusted_origin;
    untrusted_origin.use_tls = true;
    untrusted_origin.cert_file = pki.server_untrusted.cert_path;
    untrusted_origin.key_file = pki.server_untrusted.key_path;
    ASSERT_TRUE(untrusted_origin.start());

    auto untrusted_cfg = make_base_config(untrusted_origin.port);
    untrusted_cfg.upstreams[0].tls = true;
    untrusted_cfg.upstreams[0].tls_sni = "localhost";
    untrusted_cfg.upstreams[0].tls_ca_file = pki.ca1.cert_path;
    untrusted_cfg.upstreams[0].tls_verify = true;

    proxy::Server srv_untrusted(std::make_shared<const config::Config>(untrusted_cfg));
    ASSERT_OK(srv_untrusted.start());
    const std::string r_untrusted = send_http_request(
        srv_untrusted.bound_port(),
        "GET /untrusted HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    EXPECT_TRUE(r_untrusted.find("HTTP/1.1 502 ") != std::string::npos);
    EXPECT_EQ(untrusted_origin.requests_handled.load(), 0u);
    srv_untrusted.shutdown_gracefully();
}

TEST(TlsUpstream, MtlsClientCertToOrigin) {
    EphemeralPki pki;
    ASSERT_TRUE(pki.init());

    TestOrigin mtls_origin;
    mtls_origin.use_tls = true;
    mtls_origin.cert_file = pki.server1.cert_path;
    mtls_origin.key_file = pki.server1.key_path;
    mtls_origin.client_ca_file = pki.ca1.cert_path;
    mtls_origin.require_client_cert = true;
    mtls_origin.response_cache_control = "no-store";
    ASSERT_TRUE(mtls_origin.start());

    // Valid mTLS client cert -> 200 OK
    auto good_cfg = make_base_config(mtls_origin.port);
    good_cfg.upstreams[0].tls = true;
    good_cfg.upstreams[0].tls_sni = "localhost";
    good_cfg.upstreams[0].tls_ca_file = pki.ca1.cert_path;
    good_cfg.upstreams[0].tls_verify = true;
    good_cfg.upstreams[0].tls_client_cert = pki.client1.cert_path;
    good_cfg.upstreams[0].tls_client_key = pki.client1.key_path;

    proxy::Server good_srv(std::make_shared<const config::Config>(good_cfg));
    ASSERT_OK(good_srv.start());
    const std::string r_ok = send_http_request(
        good_srv.bound_port(),
        "GET /mtls-up HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    EXPECT_TRUE(r_ok.find("HTTP/1.1 200 OK") != std::string::npos);
    EXPECT_EQ(mtls_origin.requests_handled.load(), 1u);
    good_srv.shutdown_gracefully();

    // Missing / untrusted client cert -> 502 Bad Gateway
    auto bad_cfg = make_base_config(mtls_origin.port);
    bad_cfg.upstreams[0].tls = true;
    bad_cfg.upstreams[0].tls_sni = "localhost";
    bad_cfg.upstreams[0].tls_ca_file = pki.ca1.cert_path;
    bad_cfg.upstreams[0].tls_verify = true;
    bad_cfg.upstreams[0].tls_client_cert = pki.client2.cert_path;
    bad_cfg.upstreams[0].tls_client_key = pki.client2.key_path;

    proxy::Server bad_srv(std::make_shared<const config::Config>(bad_cfg));
    ASSERT_OK(bad_srv.start());
    const std::string r_fail = send_http_request(
        bad_srv.bound_port(),
        "GET /mtls-up-fail HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    EXPECT_TRUE(r_fail.find("HTTP/1.1 502 ") != std::string::npos);
    EXPECT_EQ(mtls_origin.requests_handled.load(), 1u);
    bad_srv.shutdown_gracefully();
}

TEST(TlsReload, HotReloadServerCertificateWithoutDowntime) {
    EphemeralPki pki;
    ASSERT_TRUE(pki.init());

    TestOrigin origin;
    origin.use_tls = false;
    ASSERT_TRUE(origin.start());

    auto cfg = make_base_config(origin.port);
    cfg.server.tls.enabled = true;
    cfg.server.tls.cert_file = pki.server1.cert_path;
    cfg.server.tls.key_file = pki.server1.key_path;
    cfg.server.tls.min_version = "1.3";

    proxy::Server server(std::make_shared<const config::Config>(cfg));
    ASSERT_OK(server.start());
    const uint16_t port = server.bound_port();

    constexpr std::string_view req =
        "GET /reload-test HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";

    // Initial cert: serial 1001, CN=localhost
    const auto before = send_https_request(port, req, pki.ca1.cert_path);
    ASSERT_TRUE(before.handshake_ok);
    EXPECT_EQ(before.peer_serial, 1001L);
    EXPECT_EQ(before.peer_cn, "localhost");
    EXPECT_TRUE(before.raw_response.find("HTTP/1.1 200 OK") != std::string::npos);

    // Invalid reload (non-existent cert file) must fail cleanly without disrupting active workers!
    auto bad_cfg = cfg;
    bad_cfg.server.tls.cert_file = (pki.dir / "does_not_exist.crt").string();
    EXPECT_ERR(server.reload_from_config(bad_cfg));

    const auto still_old = send_https_request(port, req, pki.ca1.cert_path);
    ASSERT_TRUE(still_old.handshake_ok);
    EXPECT_EQ(still_old.peer_serial, 1001L);

    // Valid hot-reload to cert #2 (serial 2002, CN=reloaded.localhost)
    auto cfg2 = cfg;
    cfg2.server.tls.cert_file = pki.server2.cert_path;
    cfg2.server.tls.key_file = pki.server2.key_path;
    ASSERT_OK(server.reload_from_config(cfg2));

    // Poll briefly until worker processes EvReloadSnapshot from its inbox.
    TlsClientReply after;
    for (int attempt = 0; attempt < 50; ++attempt) {
        after = send_https_request(port, req, pki.ca1.cert_path);
        if (after.handshake_ok && after.peer_serial == 2002L) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    ASSERT_TRUE(after.handshake_ok);
    EXPECT_EQ(after.peer_serial, 2002L);
    EXPECT_EQ(after.peer_cn, "reloaded.localhost");
    EXPECT_TRUE(after.raw_response.find("HTTP/1.1 200 OK") != std::string::npos);

    server.shutdown_gracefully();
}

TEST(TlsHealthCheck, HttpsActiveProbeHealthyAndUnhealthy) {
    EphemeralPki pki;
    ASSERT_TRUE(pki.init());

    TestOrigin https_origin;
    https_origin.use_tls = true;
    https_origin.cert_file = pki.server1.cert_path;
    https_origin.key_file = pki.server1.key_path;
    https_origin.health_status.store(503, std::memory_order_release);
    ASSERT_TRUE(https_origin.start());

    config::UpstreamConfig ucfg;
    ucfg.name = "https-hc";
    ucfg.servers.push_back(config::EndpointAddr{.host = "127.0.0.1", .port = https_origin.port});
    ucfg.tls = true;
    ucfg.tls_sni = "localhost";
    ucfg.tls_ca_file = pki.ca1.cert_path;
    ucfg.tls_verify = true;
    ucfg.health_check_path = "/healthz";
    ucfg.health_check_interval = std::chrono::milliseconds(100);
    ucfg.health_check_timeout = std::chrono::milliseconds(1'000);
    ucfg.health_fall = 2;
    ucfg.health_rise = 2;

    auto tls_ctx = net::TlsClientContext::create(ucfg);
    ASSERT_OK(tls_ctx);

    auto resolved = net::resolve_endpoint(ucfg.servers[0]);
    ASSERT_OK(resolved);

    auto health = std::make_shared<upstream::SharedBackendHealth>();
    std::atomic<uint32_t> unhealthy_cb_count{0};
    upstream::HealthChecker hc([&](const std::string&) {
        unhealthy_cb_count.fetch_add(1, std::memory_order_relaxed);
    });

    upstream::ProbeTarget pt;
    pt.endpoint_key = ucfg.servers[0].to_string();
    pt.endpoint = ucfg.servers[0];
    pt.resolved = *resolved;
    pt.health_check_path = "/healthz";
    pt.interval = std::chrono::milliseconds(100);
    pt.timeout = std::chrono::milliseconds(1'000);
    pt.fall = 2;
    pt.rise = 2;
    pt.health = health;
    pt.tls_ctx = *tls_ctx;

    ASSERT_OK(hc.start({pt}));

    // Origin returns 503 over HTTPS -> must transition healthy -> unhealthy after 2 failures.
    for (int i = 0; i < 60 && health->active_healthy.load(std::memory_order_acquire); ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    EXPECT_FALSE(health->active_healthy.load(std::memory_order_acquire));
    EXPECT_GE(unhealthy_cb_count.load(), 1u);

    // Flip origin /healthz to 200 OK over HTTPS -> must recover to healthy after 2 successes.
    https_origin.health_status.store(200, std::memory_order_release);
    for (int i = 0; i < 60 && !health->active_healthy.load(std::memory_order_acquire); ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    EXPECT_TRUE(health->active_healthy.load(std::memory_order_acquire));

    hc.stop();
}

TEST(TlsUpstream, CrossClusterTlsPoolIsolationOnSharedHostPort) {
    // V200-CRIT-02 (#62 CRIT-01 / #63 HIGH-01): Two clusters pointing at the exact same
    // host:port with different TLS verification/mTLS profiles must NEVER share UpstreamPool
    // sockets or bypass tls_verify=true / mTLS identity isolation.
    EphemeralPki pki;
    ASSERT_TRUE(pki.init());

    TestOrigin wrong_san_origin;
    wrong_san_origin.use_tls = true;
    wrong_san_origin.cert_file = pki.server_wrong_san.cert_path;
    wrong_san_origin.key_file = pki.server_wrong_san.key_path;
    wrong_san_origin.response_cache_control = "no-store";
    ASSERT_TRUE(wrong_san_origin.start());

    auto cfg = make_base_config(wrong_san_origin.port);
    cfg.upstreams.clear();
    cfg.routes.clear();

    config::UpstreamConfig u_insecure;
    u_insecure.name = "insecure_cluster";
    u_insecure.servers.push_back(
        config::EndpointAddr{.host = "127.0.0.1", .port = wrong_san_origin.port});
    u_insecure.tls = true;
    u_insecure.tls_verify = false;
    u_insecure.health_check_interval = std::chrono::milliseconds(60'000);
    cfg.upstreams.push_back(u_insecure);

    config::UpstreamConfig u_strict;
    u_strict.name = "strict_cluster";
    u_strict.servers.push_back(
        config::EndpointAddr{.host = "127.0.0.1", .port = wrong_san_origin.port});
    u_strict.tls = true;
    u_strict.tls_verify = true;
    u_strict.tls_sni = "localhost";
    u_strict.tls_ca_file = pki.ca1.cert_path;
    u_strict.health_check_interval = std::chrono::milliseconds(60'000);
    cfg.upstreams.push_back(u_strict);

    cfg.routes.push_back(config::RouteConfig{
        .host = "insecure.local", .prefix = "/", .upstream = "insecure_cluster", .cache_enabled = false});
    cfg.routes.push_back(config::RouteConfig{
        .host = "strict.local", .prefix = "/", .upstream = "strict_cluster", .cache_enabled = false});

    proxy::Server server(std::make_shared<const config::Config>(cfg));
    ASSERT_OK(server.start());
    const uint16_t port = server.bound_port();

    // 1. Insecure cluster succeeds and recycles its TLS socket into UpstreamPool.
    const std::string r1 = send_http_request(
        port, "GET /a HTTP/1.1\r\nHost: insecure.local\r\nConnection: close\r\n\r\n");
    EXPECT_TRUE(r1.find("HTTP/1.1 200 OK") != std::string::npos);
    EXPECT_EQ(wrong_san_origin.requests_handled.load(), 1u);

    // 2. Strict cluster on the EXACT SAME host:port MUST NOT reuse insecure's pooled socket;
    //    must dial fresh with tls_verify=true and reject wrong SAN with 502!
    const std::string r2 = send_http_request(
        port, "GET /b HTTP/1.1\r\nHost: strict.local\r\nConnection: close\r\n\r\n");
    EXPECT_TRUE(r2.find("HTTP/1.1 502 ") != std::string::npos);
    EXPECT_EQ(wrong_san_origin.requests_handled.load(), 1u);

    server.shutdown_gracefully();
}

TEST(TlsUpstream, InPlaceCertRotationPurgesPooledTlsSockets) {
    // V200-CRIT-02 (#63 MED-02): Rotating tls_client_cert/key IN-PLACE at the same file path
    // on reload must change content_fingerprint() and purge stale idle UpstreamPool sockets.
    EphemeralPki pki;
    ASSERT_TRUE(pki.init());

    TestOrigin mtls_origin;
    mtls_origin.use_tls = true;
    mtls_origin.cert_file = pki.server1.cert_path;
    mtls_origin.key_file = pki.server1.key_path;
    mtls_origin.client_ca_file = pki.ca1.cert_path;
    mtls_origin.require_client_cert = true;
    mtls_origin.response_cache_control = "no-store";
    ASSERT_TRUE(mtls_origin.start());

    const std::string active_cert = (pki.dir / "active_client.crt").string();
    const std::string active_key = (pki.dir / "active_client.key").string();
    fs::copy_file(pki.client1.cert_path, active_cert, fs::copy_options::overwrite_existing);
    fs::copy_file(pki.client1.key_path, active_key, fs::copy_options::overwrite_existing);
    ASSERT_EQ(::chmod(active_key.c_str(), 0600), 0);

    auto cfg = make_base_config(mtls_origin.port);
    cfg.upstreams[0].tls = true;
    cfg.upstreams[0].tls_sni = "localhost";
    cfg.upstreams[0].tls_ca_file = pki.ca1.cert_path;
    cfg.upstreams[0].tls_verify = true;
    cfg.upstreams[0].tls_client_cert = active_cert;
    cfg.upstreams[0].tls_client_key = active_key;

    proxy::Server server(std::make_shared<const config::Config>(cfg));
    ASSERT_OK(server.start());
    const uint16_t port = server.bound_port();

    // 1. Valid client1 cert succeeds and leaves a warm mTLS socket in UpstreamPool.
    const std::string r1 = send_http_request(
        port, "GET /before-rot HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    EXPECT_TRUE(r1.find("HTTP/1.1 200 OK") != std::string::npos);
    EXPECT_EQ(mtls_origin.requests_handled.load(), 1u);
    EXPECT_EQ(mtls_origin.accepted_conns.load(), 1u);

    // 2. Overwrite active_client.{crt,key} IN PLACE with untrusted client2 cert and hot-reload!
    fs::copy_file(pki.client2.cert_path, active_cert, fs::copy_options::overwrite_existing);
    fs::copy_file(pki.client2.key_path, active_key, fs::copy_options::overwrite_existing);
    ASSERT_EQ(::chmod(active_key.c_str(), 0600), 0);
    ASSERT_OK(server.reload_from_config(cfg));

    // Poll briefly for worker to process EvReloadSnapshot & purge the stale pooled mTLS socket.
    std::string r2;
    for (int attempt = 0; attempt < 40; ++attempt) {
        std::this_thread::sleep_for(std::chrono::milliseconds(15));
        r2 = send_http_request(
            port, "GET /after-rot HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        if (r2.find("HTTP/1.1 502 ") != std::string::npos) {
            break;
        }
    }
    EXPECT_TRUE(r2.find("HTTP/1.1 502 ") != std::string::npos);

    server.shutdown_gracefully();
}

TEST(TlsIngress, Large128KiBUploadAndHttpsDownloadNoSslPendingDeadlock) {
    // V200-HIGH-01 (#62 HIGH-03 / #63 HIGH-04): >96 KiB HTTPS upload & HTTPS upstream passthrough
    // and cached download must drain OpenSSL SSL_pending() buffers cleanly without epoll deadlock.
    EphemeralPki pki;
    ASSERT_TRUE(pki.init());

    TestOrigin https_origin;
    https_origin.use_tls = true;
    https_origin.cert_file = pki.server1.cert_path;
    https_origin.key_file = pki.server1.key_path;
    ASSERT_TRUE(https_origin.start());

    auto cfg = make_base_config(https_origin.port);
    cfg.server.tls.enabled = true;
    cfg.server.tls.cert_file = pki.server1.cert_path;
    cfg.server.tls.key_file = pki.server1.key_path;
    cfg.server.tls.min_version = "1.3";
    cfg.upstreams[0].tls = true;
    cfg.upstreams[0].tls_sni = "localhost";
    cfg.upstreams[0].tls_ca_file = pki.ca1.cert_path;
    cfg.upstreams[0].tls_verify = true;

    proxy::Server server(std::make_shared<const config::Config>(cfg));
    ASSERT_OK(server.start());
    const uint16_t port = server.bound_port();

    std::string payload(128u * 1024u, '\0');
    for (size_t i = 0; i < payload.size(); ++i) {
        payload[i] = static_cast<char>('A' + (i % 26));
    }

    // 1. 128 KiB HTTPS upload -> HTTPS upstream echo
    const std::string up_req = std::format(
        "POST /upload HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        payload.size(), payload);
    const auto up_reply = send_https_request(port, up_req, pki.ca1.cert_path);
    ASSERT_TRUE(up_reply.handshake_ok);
    EXPECT_TRUE(up_reply.raw_response.find("HTTP/1.1 200 OK") != std::string::npos);
    const size_t up_hdr_end = up_reply.raw_response.find("\r\n\r\n");
    ASSERT_TRUE(up_hdr_end != std::string::npos);
    EXPECT_EQ(up_reply.raw_response.substr(up_hdr_end + 4), payload);

    // 2. 128 KiB HTTPS upstream passthrough download (no-store)
    const auto down_reply = send_https_request(
        port, "GET /big-down HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        pki.ca1.cert_path);
    ASSERT_TRUE(down_reply.handshake_ok);
    EXPECT_TRUE(down_reply.raw_response.find("HTTP/1.1 200 OK") != std::string::npos);
    const size_t down_hdr_end = down_reply.raw_response.find("\r\n\r\n");
    ASSERT_TRUE(down_hdr_end != std::string::npos);
    EXPECT_EQ(down_reply.raw_response.substr(down_hdr_end + 4), payload);

    // 3. 128 KiB HTTPS cached miss + cached hit (exercises Path A1 TLS multi-record write loop)
    const auto cache_miss = send_https_request(
        port, "GET /big-cached HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        pki.ca1.cert_path);
    ASSERT_TRUE(cache_miss.handshake_ok);
    const size_t cm_end = cache_miss.raw_response.find("\r\n\r\n");
    ASSERT_TRUE(cm_end != std::string::npos);
    EXPECT_EQ(cache_miss.raw_response.substr(cm_end + 4), payload);

    const auto cache_hit = send_https_request(
        port, "GET /big-cached HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        pki.ca1.cert_path);
    ASSERT_TRUE(cache_hit.handshake_ok);
    EXPECT_TRUE(cache_hit.raw_response.find("; hit") != std::string::npos);
    const size_t ch_end = cache_hit.raw_response.find("\r\n\r\n");
    ASSERT_TRUE(ch_end != std::string::npos);
    EXPECT_EQ(cache_hit.raw_response.substr(ch_end + 4), payload);

    server.shutdown_gracefully();
}

TEST(TlsContext, CertNotAfterEpochReturnsFutureTimestamp) {
    EphemeralPki pki;
    ASSERT_TRUE(pki.init());

    config::ServerTlsConfig scfg;
    scfg.enabled = true;
    scfg.cert_file = pki.server1.cert_path;
    scfg.key_file = pki.server1.key_path;
    scfg.min_version = "1.3";

    const int64_t now = static_cast<int64_t>(std::time(nullptr));
    auto ctx = net::TlsServerContext::create(scfg);
    ASSERT_OK(ctx);

    const int64_t not_after = (*ctx)->cert_not_after_epoch();
    // EphemeralPki issues certs with notAfter = now + 86400s.
    EXPECT_GT(not_after, now + 80'000);
    EXPECT_LT(not_after, now + 90'000);
}

TEST(TlsContext, PrivateKeyPermissionsAndKubernetesSymlinkValidation) {
    EphemeralPki pki;
    ASSERT_TRUE(pki.init());

    const fs::path server_key_copy = pki.dir / "perm_server.key";
    fs::copy_file(pki.server1.key_path, server_key_copy, fs::copy_options::overwrite_existing);

    const fs::path client_key_copy = pki.dir / "perm_client.key";
    fs::copy_file(pki.client1.key_path, client_key_copy, fs::copy_options::overwrite_existing);

    config::ServerTlsConfig scfg;
    scfg.enabled = true;
    scfg.cert_file = pki.server1.cert_path;
    scfg.key_file = server_key_copy.string();
    scfg.min_version = "1.3";

    config::UpstreamConfig ucfg;
    ucfg.name = "mtls_perm_check";
    ucfg.tls = true;
    ucfg.tls_verify = true;
    ucfg.tls_ca_file = pki.ca1.cert_path;
    ucfg.tls_client_cert = pki.client1.cert_path;
    ucfg.tls_client_key = client_key_copy.string();

    // World-readable (0644) must be rejected for both server and upstream client keys.
    ASSERT_EQ(::chmod(server_key_copy.c_str(), 0644), 0);
    ASSERT_EQ(::chmod(client_key_copy.c_str(), 0644), 0);
    EXPECT_ERR(net::validate_private_key_file(server_key_copy.string()));
    EXPECT_ERR(net::TlsServerContext::create(scfg));
    EXPECT_ERR(net::TlsClientContext::create(ucfg));

    // Group-writable (0660) must be rejected for both server and upstream client keys.
    ASSERT_EQ(::chmod(server_key_copy.c_str(), 0660), 0);
    ASSERT_EQ(::chmod(client_key_copy.c_str(), 0660), 0);
    EXPECT_ERR(net::validate_private_key_file(server_key_copy.string()));
    EXPECT_ERR(net::TlsServerContext::create(scfg));
    EXPECT_ERR(net::TlsClientContext::create(ucfg));

    // Strict 0600 must succeed.
    ASSERT_EQ(::chmod(server_key_copy.c_str(), 0600), 0);
    ASSERT_EQ(::chmod(client_key_copy.c_str(), 0600), 0);
    EXPECT_OK(net::validate_private_key_file(server_key_copy.string()));
    EXPECT_OK(net::TlsServerContext::create(scfg));
    EXPECT_OK(net::TlsClientContext::create(ucfg));

    // Group-readable 0640 must also succeed (e.g., shared TLS group / K8s fsGroup).
    ASSERT_EQ(::chmod(server_key_copy.c_str(), 0640), 0);
    ASSERT_EQ(::chmod(client_key_copy.c_str(), 0640), 0);
    EXPECT_OK(net::validate_private_key_file(server_key_copy.string()));
    EXPECT_OK(net::TlsServerContext::create(scfg));
    EXPECT_OK(net::TlsClientContext::create(ucfg));

    // Read-only 0400 and 0440 (K8s Secret defaultMode) must also succeed.
    ASSERT_EQ(::chmod(server_key_copy.c_str(), 0400), 0);
    EXPECT_OK(net::validate_private_key_file(server_key_copy.string()));
    ASSERT_EQ(::chmod(server_key_copy.c_str(), 0440), 0);
    EXPECT_OK(net::validate_private_key_file(server_key_copy.string()));
    ASSERT_EQ(::chmod(server_key_copy.c_str(), 0600), 0);

    // Non-regular files (directories and FIFOs) must be rejected cleanly without blocking.
    EXPECT_ERR(net::validate_private_key_file(pki.dir.string()));
    const fs::path fifo_path = pki.dir / "not_a_key.fifo";
    ASSERT_EQ(::mkfifo(fifo_path.c_str(), 0600), 0);
    EXPECT_ERR(net::validate_private_key_file(fifo_path.string()));
    scfg.key_file = fifo_path.string();
    EXPECT_ERR(net::TlsServerContext::create(scfg));

    // Kubernetes Secret ..data/ double-symlink layout: allowed when target is regular 0600/0640,
    // rejected when target is world-readable (0644).
    const fs::path k8s_dir = pki.dir / "k8s_secret";
    const fs::path k8s_ts = k8s_dir / "..2026_12_09";
    fs::create_directories(k8s_ts);
    const fs::path k8s_target = k8s_ts / "tls.key";
    fs::copy_file(pki.server1.key_path, k8s_target, fs::copy_options::overwrite_existing);
    ASSERT_EQ(::chmod(k8s_target.c_str(), 0640), 0);
    fs::create_directory_symlink("..2026_12_09", k8s_dir / "..data");
    const fs::path k8s_key_link = k8s_dir / "tls.key";
    fs::create_symlink("..data/tls.key", k8s_key_link);

    scfg.key_file = k8s_key_link.string();
    EXPECT_OK(net::TlsServerContext::create(scfg));

    ASSERT_EQ(::chmod(k8s_target.c_str(), 0644), 0);
    EXPECT_ERR(net::TlsServerContext::create(scfg));
}

TEST(TlsContext, SessionTicketsToggleControlsSslOpNoTicket) {
    EphemeralPki pki;
    ASSERT_TRUE(pki.init());

    config::ServerTlsConfig scfg;
    scfg.enabled = true;
    scfg.cert_file = pki.server1.cert_path;
    scfg.key_file = pki.server1.key_path;
    scfg.min_version = "1.3";

    // Default session_tickets == false -> sets SSL_OP_NO_TICKET and 0 TLS 1.3 tickets.
    EXPECT_FALSE(scfg.session_tickets);
    auto ctx_no_tickets = net::TlsServerContext::create(scfg);
    ASSERT_OK(ctx_no_tickets);
    EXPECT_NE(SSL_CTX_get_options((*ctx_no_tickets)->native_handle()) & SSL_OP_NO_TICKET, 0u);
    EXPECT_EQ(SSL_CTX_get_num_tickets((*ctx_no_tickets)->native_handle()), 0u);

    // Explicit session_tickets == true -> clears SSL_OP_NO_TICKET and permits tickets.
    scfg.session_tickets = true;
    auto ctx_with_tickets = net::TlsServerContext::create(scfg);
    ASSERT_OK(ctx_with_tickets);
    EXPECT_EQ(SSL_CTX_get_options((*ctx_with_tickets)->native_handle()) & SSL_OP_NO_TICKET, 0u);
    EXPECT_GT(SSL_CTX_get_num_tickets((*ctx_with_tickets)->native_handle()), 0u);
}

TEST(TlsReload, AutoWatcherRotatesServerCertWithoutSighup) {
    EphemeralPki pki;
    ASSERT_TRUE(pki.init());

    TestOrigin origin;
    origin.use_tls = false;
    ASSERT_TRUE(origin.start());

    const fs::path live_cert = pki.dir / "watched_server.crt";
    const fs::path live_key = pki.dir / "watched_server.key";
    fs::copy_file(pki.server1.cert_path, live_cert, fs::copy_options::overwrite_existing);
    fs::copy_file(pki.server1.key_path, live_key, fs::copy_options::overwrite_existing);
    ASSERT_EQ(::chmod(live_key.c_str(), 0600), 0);

    auto cfg = make_base_config(origin.port);
    cfg.server.tls.enabled = true;
    cfg.server.tls.cert_file = live_cert.string();
    cfg.server.tls.key_file = live_key.string();
    cfg.server.tls.min_version = "1.3";
    cfg.server.tls.auto_reload_interval_ms = 1000; // minimum supported watch interval

    proxy::Server server(std::make_shared<const config::Config>(cfg));
    ASSERT_OK(server.start());
    const uint16_t port = server.bound_port();

    constexpr std::string_view req =
        "GET /auto-watch HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";

    // 1. Initial handshake observes server1 (serial 1001, CN=localhost).
    const auto before = send_https_request(port, req, pki.ca1.cert_path);
    ASSERT_TRUE(before.handshake_ok);
    EXPECT_EQ(before.peer_serial, 1001L);
    EXPECT_EQ(before.peer_cn, "localhost");

    // 2. Simulate a transient mid-swap mismatch: replace only cert (leaving server1 key).
    // Watcher must log Warn, retain the active snapshot, and keep serving serial 1001.
    {
        const fs::path cert_tmp = pki.dir / "watched_server.crt.tmp";
        fs::copy_file(pki.server2.cert_path, cert_tmp, fs::copy_options::overwrite_existing);
        fs::rename(cert_tmp, live_cert);
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(1150));
    const auto mid_swap = send_https_request(port, req, pki.ca1.cert_path);
    ASSERT_TRUE(mid_swap.handshake_ok);
    EXPECT_EQ(mid_swap.peer_serial, 1001L);

    // 3. Complete the atomic rotation by swapping live_key (chmod 0600) — NO SIGHUP!
    {
        const fs::path key_tmp = pki.dir / "watched_server.key.tmp";
        fs::copy_file(pki.server2.key_path, key_tmp, fs::copy_options::overwrite_existing);
        ASSERT_EQ(::chmod(key_tmp.c_str(), 0600), 0);
        fs::rename(key_tmp, live_key);
    }

    // 4. Poll until the automatic watcher picks up the rotated pair and serves serial 2002.
    TlsClientReply after;
    for (int attempt = 0; attempt < 80; ++attempt) {
        after = send_https_request(port, req, pki.ca1.cert_path);
        if (after.handshake_ok && after.peer_serial == 2002L) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    ASSERT_TRUE(after.handshake_ok);
    EXPECT_EQ(after.peer_serial, 2002L);
    EXPECT_EQ(after.peer_cn, "reloaded.localhost");
    EXPECT_TRUE(after.raw_response.find("HTTP/1.1 200 OK") != std::string::npos);

    // 5. Verify shutdown_gracefully() wakes the watcher immediately without waiting for the 1s tick.
    const auto t0 = std::chrono::steady_clock::now();
    server.shutdown_gracefully();
    const auto shutdown_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0)
            .count();
    EXPECT_LT(shutdown_ms, 800);
}

TEST(TlsReload, V221AutoWatcherRotatesAdminTlsCertAndReportsExpiry) {
    // v2.2.1 (#126 #4, #10, #13): Admin TLS certs are watched by auto_reload_interval_ms,
    // hot-reloaded via AdminServer::update_tls_context(), and reported in
    // httpccache_tls_cert_not_after_seconds (even when server.tls.enabled == false).
    EphemeralPki pki;
    ASSERT_TRUE(pki.init());

    TestOrigin origin;
    origin.use_tls = false;
    ASSERT_TRUE(origin.start());

    const fs::path adm_cert = pki.dir / "watched_admin.crt";
    const fs::path adm_key = pki.dir / "watched_admin.key";
    fs::copy_file(pki.server1.cert_path, adm_cert, fs::copy_options::overwrite_existing);
    fs::copy_file(pki.server1.key_path, adm_key, fs::copy_options::overwrite_existing);
    ASSERT_EQ(::chmod(adm_key.c_str(), 0600), 0);

    auto cfg = make_base_config(origin.port);
    cfg.server.tls.enabled = false;
    cfg.server.tls.auto_reload_interval_ms = 1000;
    cfg.admin.enabled = true;
    cfg.admin.listen = config::EndpointAddr{.host = "127.0.0.1", .port = 0};
    cfg.admin.tls_enabled = true;
    cfg.admin.tls_cert_file = adm_cert.string();
    cfg.admin.tls_key_file = adm_key.string();

    proxy::Server server(std::make_shared<const config::Config>(cfg));
    ASSERT_OK(server.start());
    const uint16_t admin_port = server.admin_bound_port();
    ASSERT_GT(admin_port, 0u);

    constexpr std::string_view metrics_req =
        "GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";

    // 1. Admin HTTPS serves server1 (serial 1001) and reports non-zero cert expiry.
    const auto before = send_https_request(admin_port, metrics_req, pki.ca1.cert_path);
    ASSERT_TRUE(before.handshake_ok);
    EXPECT_EQ(before.peer_serial, 1001L);
    EXPECT_TRUE(before.raw_response.find("httpccache_tls_cert_not_after_seconds ") !=
                std::string::npos);
    EXPECT_TRUE(before.raw_response.find("httpccache_tls_cert_not_after_seconds 0\n") ==
                std::string::npos);

    // 2. Atomically rotate admin cert+key to server2 (serial 2002) — NO SIGHUP!
    {
        const fs::path ctmp = pki.dir / "watched_admin.crt.tmp";
        const fs::path ktmp = pki.dir / "watched_admin.key.tmp";
        fs::copy_file(pki.server2.cert_path, ctmp, fs::copy_options::overwrite_existing);
        fs::copy_file(pki.server2.key_path, ktmp, fs::copy_options::overwrite_existing);
        ASSERT_EQ(::chmod(ktmp.c_str(), 0600), 0);
        fs::rename(ctmp, adm_cert);
        fs::rename(ktmp, adm_key);
    }

    // 3. Poll admin HTTPS until auto-watcher rotates AdminServer to serial 2002.
    TlsClientReply after;
    for (int attempt = 0; attempt < 80; ++attempt) {
        after = send_https_request(admin_port, metrics_req, pki.ca1.cert_path);
        if (after.handshake_ok && after.peer_serial == 2002L) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    ASSERT_TRUE(after.handshake_ok);
    EXPECT_EQ(after.peer_serial, 2002L);
    EXPECT_EQ(after.peer_cn, "reloaded.localhost");
    EXPECT_TRUE(after.raw_response.find("httpccache_config_reload_success 1") != std::string::npos);

    server.shutdown_gracefully();
}

TEST(TlsContext, V230SecretFileParityMask07137AndEcdheOnlyTls12Ciphers) {
    EphemeralPki pki;
    ASSERT_TRUE(pki.init());

    // 1. Secret-file parity (07137): group-exec (0650), owner-exec (0700), and sticky/special
    //    (01600) must now be rejected identically to admin auth_token_file!
    const fs::path key_copy = pki.dir / "parity_server.key";
    fs::copy_file(pki.server1.key_path, key_copy, fs::copy_options::overwrite_existing);

    config::ServerTlsConfig scfg;
    scfg.enabled = true;
    scfg.cert_file = pki.server1.cert_path;
    scfg.key_file = key_copy.string();
    scfg.min_version = "1.2";

    config::UpstreamConfig ucfg;
    ucfg.name = "parity_up";
    ucfg.tls = true;
    ucfg.tls_verify = true;
    ucfg.tls_ca_file = pki.ca1.cert_path;
    ucfg.tls_client_cert = pki.server1.cert_path;
    ucfg.tls_client_key = key_copy.string();

    for (mode_t bad_mode : {mode_t{0650}, mode_t{0700}, mode_t{01600}, mode_t{0660}, mode_t{0644}}) {
        ASSERT_EQ(::chmod(key_copy.c_str(), bad_mode), 0);
        EXPECT_ERR(net::validate_private_key_file(key_copy.string()));
        EXPECT_ERR(net::TlsServerContext::create(scfg));
        EXPECT_ERR(net::TlsClientContext::create(ucfg));
    }

    ASSERT_EQ(::chmod(key_copy.c_str(), 0640), 0);
    auto sctx = net::TlsServerContext::create(scfg);
    ASSERT_OK(sctx);
    auto cctx = net::TlsClientContext::create(ucfg);
    ASSERT_OK(cctx);

    // 2. TLS 1.2 cipher list must be ECDHE AEAD-only (zero DHE+* ciphers).
    auto check_ecdhe_only = [&](SSL_CTX* ctx) {
        STACK_OF(SSL_CIPHER)* ciphers = SSL_CTX_get_ciphers(ctx);
        ASSERT_TRUE(ciphers != nullptr);
        int tls12_count = 0;
        const int n = sk_SSL_CIPHER_num(ciphers);
        for (int i = 0; i < n; ++i) {
            const SSL_CIPHER* c = sk_SSL_CIPHER_value(ciphers, i);
            ASSERT_TRUE(c != nullptr);
            const std::string_view ver = SSL_CIPHER_get_version(c);
            const std::string_view name = SSL_CIPHER_get_name(c);
            if (ver == "TLSv1.2") {
                ++tls12_count;
                EXPECT_TRUE(name.starts_with("ECDHE-"));
                EXPECT_FALSE(name.starts_with("DHE-"));
            }
        }
        EXPECT_GT(tls12_count, 0);
    };
    check_ecdhe_only((*sctx)->native_handle());
    check_ecdhe_only((*cctx)->native_handle());
}

TEST(TlsPki, SniMultiCertExactWildcardAndDefaultFallback) {
    EphemeralPki pki;
    ASSERT_TRUE(pki.init());

    CertBundle exact_cert;
    CertBundle wild_cert;
    const std::string d = pki.dir.string();
    // Default server1 expires in +86400s, wildcard in +43200s, exact in +7200s (minimum!).
    ASSERT_TRUE(make_cert_with_validity(d, "sni_exact", "api.example.test", 6001, false,
                                        "DNS:api.example.test", "serverAuth", &pki.ca1, 7200L,
                                        exact_cert));
    ASSERT_TRUE(make_cert_with_validity(d, "sni_wild", "*.cdn.example.test", 6002, false,
                                        "DNS:*.cdn.example.test", "serverAuth", &pki.ca1, 43200L,
                                        wild_cert));

    // Insecure SNI private key permissions (0644) must be rejected cleanly.
    {
        const fs::path bad_sni_key = pki.dir / "bad_sni.key";
        fs::copy_file(exact_cert.key_path, bad_sni_key, fs::copy_options::overwrite_existing);
        ASSERT_EQ(::chmod(bad_sni_key.c_str(), 0644), 0);

        config::ServerTlsConfig bad_tls;
        bad_tls.enabled = true;
        bad_tls.cert_file = pki.server1.cert_path;
        bad_tls.key_file = pki.server1.key_path;
        bad_tls.min_version = "1.3";
        bad_tls.certificates.push_back(config::SniCertificateConfig{
            .domains = {"api.example.test"},
            .cert_file = exact_cert.cert_path,
            .key_file = bad_sni_key.string(),
        });
        EXPECT_ERR(net::TlsServerContext::create(bad_tls));
    }

    TestOrigin origin;
    origin.use_tls = false;
    ASSERT_TRUE(origin.start());

    auto cfg = make_base_config(origin.port);
    cfg.server.tls.enabled = true;
    cfg.server.tls.cert_file = pki.server1.cert_path;
    cfg.server.tls.key_file = pki.server1.key_path;
    cfg.server.tls.min_version = "1.3";
    cfg.server.tls.certificates.push_back(config::SniCertificateConfig{
        .domains = {"api.example.test"},
        .cert_file = exact_cert.cert_path,
        .key_file = exact_cert.key_path,
    });
    cfg.server.tls.certificates.push_back(config::SniCertificateConfig{
        .domains = {"*.cdn.example.test"},
        .cert_file = wild_cert.cert_path,
        .key_file = wild_cert.key_path,
    });

    ASSERT_OK(config::validate_config(cfg));

    // Verify cert_not_after_epoch() picks the earliest non-zero expiry across default + SNI certs.
    const int64_t now = static_cast<int64_t>(std::time(nullptr));
    auto direct_ctx = net::TlsServerContext::create(cfg.server.tls);
    ASSERT_OK(direct_ctx);
    EXPECT_EQ((*direct_ctx)->sni_context_count(), 2u);
    const int64_t min_exp = (*direct_ctx)->cert_not_after_epoch();
    EXPECT_GT(min_exp, now + 6'000);
    EXPECT_LT(min_exp, now + 9'000);

    proxy::Server server(std::make_shared<const config::Config>(cfg));
    ASSERT_OK(server.start());
    const uint16_t port = server.bound_port();
    ASSERT_GT(port, 0u);

    constexpr std::string_view req =
        "GET /sni HTTP/1.1\r\nHost: api.example.test\r\nConnection: close\r\n\r\n";

    // 1. Exact SNI match (and case-insensitive ClientHello SNI).
    const auto exact_r = send_https_request(
        port, req, pki.ca1.cert_path, {}, {}, "api.example.test", /*verify_hostname=*/true);
    ASSERT_TRUE(exact_r.handshake_ok);
    EXPECT_EQ(exact_r.peer_serial, 6001L);
    EXPECT_EQ(exact_r.peer_cn, "api.example.test");
    EXPECT_EQ(exact_r.alpn, "http/1.1");
    EXPECT_TRUE(exact_r.raw_response.find("HTTP/1.1 200 OK") != std::string::npos);

    const auto exact_upper_r = send_https_request(
        port, req, pki.ca1.cert_path, {}, {}, "API.EXAMPLE.TEST", /*verify_hostname=*/true);
    ASSERT_TRUE(exact_upper_r.handshake_ok);
    EXPECT_EQ(exact_upper_r.peer_serial, 6001L);

    // 2. Single-label wildcard match (*.cdn.example.test -> img.cdn.example.test).
    const auto wild_r = send_https_request(
        port, req, pki.ca1.cert_path, {}, {}, "img.cdn.example.test", /*verify_hostname=*/true);
    ASSERT_TRUE(wild_r.handshake_ok);
    EXPECT_EQ(wild_r.peer_serial, 6002L);
    EXPECT_EQ(wild_r.peer_cn, "*.cdn.example.test");
    EXPECT_EQ(wild_r.alpn, "http/1.1");
    EXPECT_TRUE(wild_r.raw_response.find("HTTP/1.1 200 OK") != std::string::npos);

    // 3. Multi-label subdomain deep.sub.cdn.example.test MUST NOT match *.cdn.example.test ->
    //    falls back to default cert (serial 1001, CN=localhost).
    const auto deep_r = send_https_request(
        port, req, pki.ca1.cert_path, {}, {}, "deep.sub.cdn.example.test",
        /*verify_hostname=*/false);
    ASSERT_TRUE(deep_r.handshake_ok);
    EXPECT_EQ(deep_r.peer_serial, 1001L);
    EXPECT_EQ(deep_r.peer_cn, "localhost");

    // 4. Bare apex cdn.example.test MUST NOT match *.cdn.example.test -> default cert.
    const auto apex_r = send_https_request(
        port, req, pki.ca1.cert_path, {}, {}, "cdn.example.test", /*verify_hostname=*/false);
    ASSERT_TRUE(apex_r.handshake_ok);
    EXPECT_EQ(apex_r.peer_serial, 1001L);

    // 5. Unknown host -> falls back to default cert (serial 1001).
    const auto unknown_r = send_https_request(
        port, req, pki.ca1.cert_path, {}, {}, "unknown.example.test", /*verify_hostname=*/false);
    ASSERT_TRUE(unknown_r.handshake_ok);
    EXPECT_EQ(unknown_r.peer_serial, 1001L);

    server.shutdown_gracefully();
}

TEST(TlsPki, OcspStapleDeliveredToClient) {
    EphemeralPki pki;
    ASSERT_TRUE(pki.init());

    CertBundle sni_cert;
    ASSERT_TRUE(make_cert(pki.dir.string(), "ocsp_sni", "ocsp.example.test", 7001, false,
                          "DNS:ocsp.example.test", "serverAuth", &pki.ca1, sni_cert));

    std::vector<unsigned char> default_der;
    std::vector<unsigned char> sni_der;
    ASSERT_TRUE(make_ocsp_response_der(pki.ca1, pki.server1, default_der));
    ASSERT_TRUE(make_ocsp_response_der(pki.ca1, sni_cert, sni_der));
    ASSERT_FALSE(default_der.empty());
    ASSERT_FALSE(sni_der.empty());
    ASSERT_NE(default_der, sni_der);

    const fs::path default_ocsp_path = pki.dir / "default.ocsp.der";
    const fs::path sni_ocsp_path = pki.dir / "sni.ocsp.der";
    {
        std::ofstream f(default_ocsp_path, std::ios::binary);
        f.write(reinterpret_cast<const char*>(default_der.data()),
                static_cast<std::streamsize>(default_der.size()));
    }
    {
        std::ofstream f(sni_ocsp_path, std::ios::binary);
        f.write(reinterpret_cast<const char*>(sni_der.data()),
                static_cast<std::streamsize>(sni_der.size()));
    }

    // Corrupt DER file, empty file, and FIFO must all be rejected cleanly at config load.
    {
        const fs::path corrupt_path = pki.dir / "corrupt.ocsp.der";
        {
            std::ofstream f(corrupt_path, std::ios::binary);
            f << "not-valid-asn1-der-ocsp-bytes";
        }
        const fs::path empty_path = pki.dir / "empty.ocsp.der";
        {
            std::ofstream f(empty_path, std::ios::binary);
        }
        const fs::path fifo_path = pki.dir / "ocsp.fifo";
        ASSERT_EQ(::mkfifo(fifo_path.c_str(), 0600), 0);

        config::ServerTlsConfig bad_tls;
        bad_tls.enabled = true;
        bad_tls.cert_file = pki.server1.cert_path;
        bad_tls.key_file = pki.server1.key_path;
        bad_tls.min_version = "1.3";

        bad_tls.ocsp_staple_file = corrupt_path.string();
        EXPECT_ERR(net::TlsServerContext::create(bad_tls));

        bad_tls.ocsp_staple_file = empty_path.string();
        EXPECT_ERR(net::TlsServerContext::create(bad_tls));

        bad_tls.ocsp_staple_file = fifo_path.string();
        EXPECT_ERR(net::TlsServerContext::create(bad_tls));
    }

    TestOrigin origin;
    origin.use_tls = false;
    ASSERT_TRUE(origin.start());

    auto cfg = make_base_config(origin.port);
    cfg.server.tls.enabled = true;
    cfg.server.tls.cert_file = pki.server1.cert_path;
    cfg.server.tls.key_file = pki.server1.key_path;
    cfg.server.tls.min_version = "1.3";
    cfg.server.tls.ocsp_staple_file = default_ocsp_path.string();
    cfg.server.tls.certificates.push_back(config::SniCertificateConfig{
        .domains = {"ocsp.example.test"},
        .cert_file = sni_cert.cert_path,
        .key_file = sni_cert.key_path,
        .ocsp_staple_file = sni_ocsp_path.string(),
    });
    ASSERT_OK(config::validate_config(cfg));

    proxy::Server server(std::make_shared<const config::Config>(cfg));
    ASSERT_OK(server.start());
    const uint16_t port = server.bound_port();
    ASSERT_GT(port, 0u);

    constexpr std::string_view req =
        "GET /ocsp HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";

    // Default cert delivers exact default OCSP DER bytes.
    const auto def_r = send_https_request(
        port, req, pki.ca1.cert_path, {}, {}, "localhost", /*verify_hostname=*/true,
        /*request_ocsp_staple=*/true);
    ASSERT_TRUE(def_r.handshake_ok);
    EXPECT_EQ(def_r.peer_serial, 1001L);
    EXPECT_EQ(def_r.ocsp_staple, default_der);
    EXPECT_TRUE(def_r.raw_response.find("HTTP/1.1 200 OK") != std::string::npos);

    // SNI cert delivers its own distinct OCSP DER bytes.
    const auto sni_r = send_https_request(
        port, req, pki.ca1.cert_path, {}, {}, "ocsp.example.test", /*verify_hostname=*/true,
        /*request_ocsp_staple=*/true);
    ASSERT_TRUE(sni_r.handshake_ok);
    EXPECT_EQ(sni_r.peer_serial, 7001L);
    EXPECT_EQ(sni_r.ocsp_staple, sni_der);
    EXPECT_TRUE(sni_r.raw_response.find("HTTP/1.1 200 OK") != std::string::npos);

    server.shutdown_gracefully();
}

TEST(TlsPki, CrlRevokesClientMtlsAndUpstreamCerts) {
    EphemeralPki pki;
    ASSERT_TRUE(pki.init());

    const std::string d = pki.dir.string();
    CertBundle client_ok;
    CertBundle client_revoked;
    CertBundle origin_ok;
    CertBundle origin_revoked;
    CertBundle sni_srv;
    ASSERT_TRUE(make_cert(d, "crl_cli_ok", "crl-client-ok", 8101, false, nullptr, "clientAuth",
                          &pki.ca1, client_ok));
    ASSERT_TRUE(make_cert(d, "crl_cli_rev", "crl-client-revoked", 8102, false, nullptr,
                          "clientAuth", &pki.ca1, client_revoked));
    ASSERT_TRUE(make_cert(d, "crl_up_ok", "localhost", 8201, false, "DNS:localhost,IP:127.0.0.1",
                          "serverAuth", &pki.ca1, origin_ok));
    ASSERT_TRUE(make_cert(d, "crl_up_rev", "localhost", 8202, false, "DNS:localhost,IP:127.0.0.1",
                          "serverAuth", &pki.ca1, origin_revoked));
    ASSERT_TRUE(make_cert(d, "crl_sni", "sni.crl.test", 8301, false, "DNS:sni.crl.test",
                          "serverAuth", &pki.ca1, sni_srv));

    const std::string crl_path = (pki.dir / "ca1.crl.pem").string();
    ASSERT_TRUE(write_pem_crl(pki.ca1, {8102L, 8202L}, crl_path));

    // Invalid CRL configs (missing client_ca_file, non-CRL PEM, FIFO) must fail cleanly.
    {
        config::ServerTlsConfig bad_tls;
        bad_tls.enabled = true;
        bad_tls.cert_file = pki.server1.cert_path;
        bad_tls.key_file = pki.server1.key_path;
        bad_tls.min_version = "1.3";
        bad_tls.crl_file = crl_path;
        EXPECT_ERR(net::TlsServerContext::create(bad_tls));

        bad_tls.client_ca_file = pki.ca1.cert_path;
        bad_tls.crl_file = pki.ca1.cert_path; // cert PEM, not a CRL!
        EXPECT_ERR(net::TlsServerContext::create(bad_tls));

        const fs::path crl_fifo = pki.dir / "crl.fifo";
        ASSERT_EQ(::mkfifo(crl_fifo.c_str(), 0600), 0);
        bad_tls.crl_file = crl_fifo.string();
        EXPECT_ERR(net::TlsServerContext::create(bad_tls));
    }

    // 1. Ingress mTLS CRL enforcement (both default cert and SNI child cert).
    {
        TestOrigin origin;
        origin.use_tls = false;
        ASSERT_TRUE(origin.start());

        auto cfg = make_base_config(origin.port);
        cfg.server.tls.enabled = true;
        cfg.server.tls.cert_file = pki.server1.cert_path;
        cfg.server.tls.key_file = pki.server1.key_path;
        cfg.server.tls.min_version = "1.3";
        cfg.server.tls.client_ca_file = pki.ca1.cert_path;
        cfg.server.tls.require_client_cert = true;
        cfg.server.tls.crl_file = crl_path;
        cfg.server.tls.certificates.push_back(config::SniCertificateConfig{
            .domains = {"sni.crl.test"},
            .cert_file = sni_srv.cert_path,
            .key_file = sni_srv.key_path,
        });
        ASSERT_OK(config::validate_config(cfg));

        proxy::Server server(std::make_shared<const config::Config>(cfg));
        ASSERT_OK(server.start());
        const uint16_t port = server.bound_port();
        ASSERT_GT(port, 0u);

        constexpr std::string_view req =
            "GET /crl-mtls HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";

        // Unrevoked leaf #1 succeeds on default cert and SNI cert.
        const auto ok_def = send_https_request(
            port, req, pki.ca1.cert_path, client_ok.cert_path, client_ok.key_path, "localhost");
        ASSERT_TRUE(ok_def.handshake_ok);
        EXPECT_TRUE(ok_def.raw_response.find("HTTP/1.1 200 OK") != std::string::npos);

        const auto ok_sni = send_https_request(
            port, req, pki.ca1.cert_path, client_ok.cert_path, client_ok.key_path, "sni.crl.test");
        ASSERT_TRUE(ok_sni.handshake_ok);
        EXPECT_EQ(ok_sni.peer_serial, 8301L);
        EXPECT_TRUE(ok_sni.raw_response.find("HTTP/1.1 200 OK") != std::string::npos);

        // Revoked leaf #2 is rejected on BOTH default cert and SNI cert!
        const auto rev_def = send_https_request(
            port, req, pki.ca1.cert_path, client_revoked.cert_path, client_revoked.key_path,
            "localhost");
        EXPECT_TRUE(!rev_def.handshake_ok || rev_def.raw_response.empty());

        const auto rev_sni = send_https_request(
            port, req, pki.ca1.cert_path, client_revoked.cert_path, client_revoked.key_path,
            "sni.crl.test");
        EXPECT_TRUE(!rev_sni.handshake_ok || rev_sni.raw_response.empty());

        server.shutdown_gracefully();
    }

    // 2. Upstream TLS CRL enforcement (TlsClientContext).
    {
        TestOrigin up_ok;
        up_ok.use_tls = true;
        up_ok.cert_file = origin_ok.cert_path;
        up_ok.key_file = origin_ok.key_path;
        up_ok.response_cache_control = "no-store";
        ASSERT_TRUE(up_ok.start());

        auto cfg_ok = make_base_config(up_ok.port);
        cfg_ok.upstreams[0].tls = true;
        cfg_ok.upstreams[0].tls_sni = "localhost";
        cfg_ok.upstreams[0].tls_ca_file = pki.ca1.cert_path;
        cfg_ok.upstreams[0].tls_crl_file = crl_path;
        cfg_ok.upstreams[0].tls_verify = true;

        proxy::Server srv_ok(std::make_shared<const config::Config>(cfg_ok));
        ASSERT_OK(srv_ok.start());
        const std::string r_ok = send_http_request(
            srv_ok.bound_port(),
            "GET /up-ok HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        EXPECT_TRUE(r_ok.find("HTTP/1.1 200 OK") != std::string::npos);
        EXPECT_EQ(up_ok.requests_handled.load(), 1u);
        srv_ok.shutdown_gracefully();
        up_ok.shutdown();

        TestOrigin up_rev;
        up_rev.use_tls = true;
        up_rev.cert_file = origin_revoked.cert_path;
        up_rev.key_file = origin_revoked.key_path;
        up_rev.response_cache_control = "no-store";
        ASSERT_TRUE(up_rev.start());

        auto cfg_rev = make_base_config(up_rev.port);
        cfg_rev.upstreams[0].tls = true;
        cfg_rev.upstreams[0].tls_sni = "localhost";
        cfg_rev.upstreams[0].tls_ca_file = pki.ca1.cert_path;
        cfg_rev.upstreams[0].tls_crl_file = crl_path;
        cfg_rev.upstreams[0].tls_verify = true;

        proxy::Server srv_rev(std::make_shared<const config::Config>(cfg_rev));
        ASSERT_OK(srv_rev.start());
        const std::string r_rev = send_http_request(
            srv_rev.bound_port(),
            "GET /up-rev HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        EXPECT_TRUE(r_rev.find("HTTP/1.1 502 ") != std::string::npos);
        EXPECT_EQ(up_rev.requests_handled.load(), 0u);
        srv_rev.shutdown_gracefully();
    }

    // 3. compute_client_tls_fingerprint() changes when tls_crl_file is added or updated in-place.
    {
        config::UpstreamConfig ucfg;
        ucfg.name = "crl_fp";
        ucfg.tls = true;
        ucfg.tls_verify = true;
        ucfg.tls_sni = "localhost";
        ucfg.tls_ca_file = pki.ca1.cert_path;

        auto ctx_no_crl = net::TlsClientContext::create(ucfg);
        ASSERT_OK(ctx_no_crl);

        const std::string rot_crl = (pki.dir / "rotatable.crl.pem").string();
        ASSERT_TRUE(write_pem_crl(pki.ca1, {8102L}, rot_crl));
        ucfg.tls_crl_file = rot_crl;

        auto ctx_crl_v1 = net::TlsClientContext::create(ucfg);
        ASSERT_OK(ctx_crl_v1);
        EXPECT_NE((*ctx_no_crl)->content_fingerprint(), (*ctx_crl_v1)->content_fingerprint());

        // Overwrite CRL IN-PLACE with a different revocation list -> fingerprint must change!
        ASSERT_TRUE(write_pem_crl(pki.ca1, {8102L, 8202L, 9999L}, rot_crl));
        auto ctx_crl_v2 = net::TlsClientContext::create(ucfg);
        ASSERT_OK(ctx_crl_v2);
        EXPECT_NE((*ctx_crl_v1)->content_fingerprint(), (*ctx_crl_v2)->content_fingerprint());
    }
}

TEST(Tls, ClientAlpnHttp2NegotiationAndFingerprint) {
    EphemeralPki pki;
    ASSERT_TRUE(pki.init());

    // Helper: perform a local non-blocking TLS handshake between TlsServerContext and
    // TlsClientContext over a socketpair and return the client's negotiated_alpn().
    auto run_alpn_handshake = [](const std::shared_ptr<const net::TlsServerContext>& srv_ctx,
                                 const std::shared_ptr<const net::TlsClientContext>& cli_ctx,
                                 std::string& out_client_alpn,
                                 std::string& out_server_alpn) -> bool {
        int sv[2] = {-1, -1};
        if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sv) != 0) {
            return false;
        }
        auto srv_t = net::TlsTransport::create_server(UniqueFd(sv[0]), srv_ctx);
        auto cli_t = net::TlsTransport::create_client(UniqueFd(sv[1]), cli_ctx, "localhost");
        if (!srv_t || !cli_t) {
            return false;
        }

        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while (!(*srv_t)->handshake_done() || !(*cli_t)->handshake_done()) {
            if (std::chrono::steady_clock::now() >= deadline) {
                return false;
            }
            if (!(*cli_t)->handshake_done()) {
                const auto r = (*cli_t)->handshake();
                if (r.status == net::IoStatus::Error || r.status == net::IoStatus::Eof) {
                    return false;
                }
            }
            if (!(*srv_t)->handshake_done()) {
                const auto r = (*srv_t)->handshake();
                if (r.status == net::IoStatus::Error || r.status == net::IoStatus::Eof) {
                    return false;
                }
            }
            if (!(*srv_t)->handshake_done() || !(*cli_t)->handshake_done()) {
                struct pollfd pfds[2]{};
                pfds[0].fd = (*cli_t)->fd();
                pfds[0].events = POLLIN | POLLOUT;
                pfds[1].fd = (*srv_t)->fd();
                pfds[1].events = POLLIN | POLLOUT;
                (void)::poll(pfds, 2, 10);
            }
        }

        out_client_alpn = std::string((*cli_t)->negotiated_alpn());
        out_server_alpn = std::string((*srv_t)->negotiated_alpn());
        return true;
    };

    config::ServerTlsConfig stls;
    stls.enabled = true;
    stls.cert_file = pki.server1.cert_path;
    stls.key_file = pki.server1.key_path;
    stls.min_version = "1.3";

    auto srv_h2 = net::TlsServerContext::create(stls, {"h2", "http/1.1"});
    ASSERT_OK(srv_h2);
    auto srv_h1 = net::TlsServerContext::create(stls, {"http/1.1"});
    ASSERT_OK(srv_h1);

    config::UpstreamConfig ucfg_h2;
    ucfg_h2.name = "alpn_h2";
    ucfg_h2.tls = true;
    ucfg_h2.http2 = true;
    ucfg_h2.tls_verify = true;
    ucfg_h2.tls_sni = "localhost";
    ucfg_h2.tls_ca_file = pki.ca1.cert_path;

    auto cli_h2 = net::TlsClientContext::create(ucfg_h2);
    ASSERT_OK(cli_h2);
    EXPECT_TRUE((*cli_h2)->http2_enabled());

    config::UpstreamConfig ucfg_h1 = ucfg_h2;
    ucfg_h1.http2 = false;
    auto cli_h1 = net::TlsClientContext::create(ucfg_h1);
    ASSERT_OK(cli_h1);
    EXPECT_FALSE((*cli_h1)->http2_enabled());

    // 1. Fingerprint changes when upstream.http2 toggles.
    EXPECT_NE((*cli_h2)->content_fingerprint(), (*cli_h1)->content_fingerprint());

    // 2. Client with http2=true negotiates "h2" against an H2 server.
    {
        std::string c_alpn;
        std::string s_alpn;
        ASSERT_TRUE(run_alpn_handshake(*srv_h2, *cli_h2, c_alpn, s_alpn));
        EXPECT_EQ(c_alpn, "h2");
        EXPECT_EQ(s_alpn, "h2");
    }

    // 3. Client with http2=true falls back to "http/1.1" against an H1-only server.
    {
        std::string c_alpn;
        std::string s_alpn;
        ASSERT_TRUE(run_alpn_handshake(*srv_h1, *cli_h2, c_alpn, s_alpn));
        EXPECT_EQ(c_alpn, "http/1.1");
        EXPECT_EQ(s_alpn, "http/1.1");
    }

    // 4. Client with http2=false negotiates "http/1.1" even against an H2-capable server.
    {
        std::string c_alpn;
        std::string s_alpn;
        ASSERT_TRUE(run_alpn_handshake(*srv_h2, *cli_h1, c_alpn, s_alpn));
        EXPECT_EQ(c_alpn, "http/1.1");
        EXPECT_EQ(s_alpn, "http/1.1");
    }
}

TEST(Tls, V301CrlRejectsCaInjectionSupportsMultiCrlAndHashesPast4MiB) {
    EphemeralPki pki;
    ASSERT_TRUE(pki.init());

    CertBundle rogue_ca;
    ASSERT_TRUE(make_cert(pki.dir.string(), "rogue_ca", "Rogue CA", 9001L, true, nullptr, nullptr,
                          nullptr, rogue_ca));

    const std::string crl1_path = (pki.dir / "ca1.crl.pem").string();
    const std::string crl2_path = (pki.dir / "ca2.crl.pem").string();
    ASSERT_TRUE(write_pem_crl(pki.ca1, {9101L}, crl1_path));
    ASSERT_TRUE(write_pem_crl(pki.ca2, {9201L}, crl2_path));

    auto read_all = [](const std::string& p) {
        std::ifstream f(p, std::ios::binary);
        return std::string((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    };
    const std::string crl1_pem = read_all(crl1_path);
    const std::string crl2_pem = read_all(crl2_path);
    const std::string rogue_ca_pem = read_all(rogue_ca.cert_path);
    ASSERT_FALSE(crl1_pem.empty());
    ASSERT_FALSE(crl2_pem.empty());
    ASSERT_FALSE(rogue_ca_pem.empty());

    // 1. CRL file with injected CERTIFICATE block (after a valid CRL) MUST be rejected on both
    //    TlsServerContext and TlsClientContext (never trusted as a root CA via X509_STORE_load_file).
    const std::string poisoned_crl = (pki.dir / "poisoned.crl.pem").string();
    {
        std::ofstream f(poisoned_crl, std::ios::binary | std::ios::trunc);
        f << crl1_pem << "\n" << rogue_ca_pem;
    }
    {
        config::ServerTlsConfig stls;
        stls.enabled = true;
        stls.cert_file = pki.server1.cert_path;
        stls.key_file = pki.server1.key_path;
        stls.client_ca_file = pki.ca1.cert_path;
        stls.require_client_cert = true;
        stls.crl_file = poisoned_crl;
        auto r = net::TlsServerContext::create(stls);
        ASSERT_ERR(r);
        EXPECT_NE(r.error().message.find("non-CRL PEM block"), std::string::npos);
    }
    {
        config::UpstreamConfig ucfg;
        ucfg.name = "poison_up";
        ucfg.tls = true;
        ucfg.tls_verify = true;
        ucfg.tls_ca_file = pki.ca1.cert_path;
        ucfg.tls_crl_file = poisoned_crl;
        auto r = net::TlsClientContext::create(ucfg);
        ASSERT_ERR(r);
        EXPECT_NE(r.error().message.find("non-CRL PEM block"), std::string::npos);
    }

    // 2. CRL file with valid 1st CRL + truncated/corrupt 2nd CRL block MUST be rejected.
    const std::string corrupt2_crl = (pki.dir / "corrupt2.crl.pem").string();
    {
        std::ofstream f(corrupt2_crl, std::ios::binary | std::ios::trunc);
        f << crl1_pem << "\n-----BEGIN X509 CRL-----\nNOTVALIDBASE64!!!\n-----END X509 CRL-----\n";
    }
    {
        config::UpstreamConfig ucfg;
        ucfg.name = "corrupt2_up";
        ucfg.tls = true;
        ucfg.tls_verify = true;
        ucfg.tls_ca_file = pki.ca1.cert_path;
        ucfg.tls_crl_file = corrupt2_crl;
        EXPECT_ERR(net::TlsClientContext::create(ucfg));
    }

    // 3. Multi-CRL bundle (2 valid CRLs from 2 CAs) loads cleanly into X509_STORE.
    const std::string multi_crl = (pki.dir / "multi.crl.pem").string();
    {
        std::ofstream f(multi_crl, std::ios::binary | std::ios::trunc);
        f << crl1_pem << "\n" << crl2_pem;
    }
    {
        config::UpstreamConfig ucfg;
        ucfg.name = "multi_up";
        ucfg.tls = true;
        ucfg.tls_verify = true;
        ucfg.tls_ca_file = pki.ca1.cert_path;
        ucfg.tls_crl_file = multi_crl;
        ASSERT_OK(net::TlsClientContext::create(ucfg));
    }

    // 4. Duplicate SNI domain rejected by TlsServerContext::create().
    {
        config::ServerTlsConfig stls;
        stls.enabled = true;
        stls.cert_file = pki.server1.cert_path;
        stls.key_file = pki.server1.key_path;
        stls.certificates.push_back(config::SniCertificateConfig{
            .domains = {"dup.example.com"},
            .cert_file = pki.server1.cert_path,
            .key_file = pki.server1.key_path,
        });
        stls.certificates.push_back(config::SniCertificateConfig{
            .domains = {"DUP.example.com"},
            .cert_file = pki.server2.cert_path,
            .key_file = pki.server2.key_path,
        });
        auto r = net::TlsServerContext::create(stls);
        ASSERT_ERR(r);
        EXPECT_NE(r.error().message.find("duplicate"), std::string::npos);
    }

    // 5. content_fingerprint() hashes past 4 MiB (up to 16 MiB) for large CRL files of equal size.
    {
        const std::string big_crl = (pki.dir / "big_5mb.crl.pem").string();
        std::string payload = crl1_pem;
        payload.push_back('\n');
        // Pad with harmless PEM comments past 4 MiB (4.5 MiB total)
        const size_t target_size = 4u * 1024u * 1024u + 512u * 1024u;
        payload.reserve(target_size + 64u);
        while (payload.size() + 64u < target_size) {
            payload.append("# padding line for 4MiB+ fingerprint boundary verification...\n");
        }
        const size_t mut_pos = payload.size() - 5u;

        {
            std::ofstream f(big_crl, std::ios::binary | std::ios::trunc);
            f.write(payload.data(), static_cast<std::streamsize>(payload.size()));
        }
        config::UpstreamConfig ucfg;
        ucfg.name = "big_crl_fp";
        ucfg.tls = true;
        ucfg.tls_verify = true;
        ucfg.tls_ca_file = pki.ca1.cert_path;
        ucfg.tls_crl_file = big_crl;

        auto ctx1 = net::TlsClientContext::create(ucfg);
        ASSERT_OK(ctx1);

        // Mutate a single byte PAST 4 MiB keeping total file size identical!
        payload[mut_pos] = (payload[mut_pos] == 'A') ? 'B' : 'A';
        {
            std::ofstream f(big_crl, std::ios::binary | std::ios::trunc);
            f.write(payload.data(), static_cast<std::streamsize>(payload.size()));
        }
        auto ctx2 = net::TlsClientContext::create(ucfg);
        ASSERT_OK(ctx2);
        EXPECT_NE((*ctx1)->content_fingerprint(), (*ctx2)->content_fingerprint());
    }
}

TEST(Tls, V301HasPendingReadBytesFalseOnPartialTlsRecordNoLivelock) {
    EphemeralPki pki;
    ASSERT_TRUE(pki.init());

    config::ServerTlsConfig stls;
    stls.enabled = true;
    stls.cert_file = pki.server1.cert_path;
    stls.key_file = pki.server1.key_path;
    stls.min_version = "1.3";
    auto srv_ctx = net::TlsServerContext::create(stls, {"http/1.1"});
    ASSERT_OK(srv_ctx);

    config::UpstreamConfig ucfg;
    ucfg.name = "partial_rec";
    ucfg.tls = true;
    ucfg.tls_verify = true;
    ucfg.tls_sni = "localhost";
    ucfg.tls_ca_file = pki.ca1.cert_path;
    auto cli_ctx = net::TlsClientContext::create(ucfg);
    ASSERT_OK(cli_ctx);

    int sv[2] = {-1, -1};
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sv), 0);
    auto srv_t = net::TlsTransport::create_server(UniqueFd(sv[0]), *srv_ctx);
    auto cli_t = net::TlsTransport::create_client(UniqueFd(sv[1]), *cli_ctx, "localhost");
    ASSERT_OK(srv_t);
    ASSERT_OK(cli_t);

    // Complete handshake over non-blocking socketpair.
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (!(*srv_t)->handshake_done() || !(*cli_t)->handshake_done()) {
        ASSERT_TRUE(std::chrono::steady_clock::now() < deadline);
        if (!(*cli_t)->handshake_done()) (void)(*cli_t)->handshake();
        if (!(*srv_t)->handshake_done()) (void)(*srv_t)->handshake();
        struct pollfd pfds[2]{{(*cli_t)->fd(), POLLIN | POLLOUT, 0},
                              {(*srv_t)->fd(), POLLIN | POLLOUT, 0}};
        (void)::poll(pfds, 2, 10);
    }

    // 1. Send a partial TLS application record header (5-byte record header claiming 100 bytes +
    //    only 3 payload bytes) directly over the raw peer socket fd so OpenSSL reads the header
    //    into its internal rbio buffer and returns SSL_ERROR_WANT_READ with SSL_has_pending()==1
    //    and SSL_pending()==0.
    const uint8_t partial_record[8] = {
        0x17, 0x03, 0x03, 0x00, 0x64, // TLS application_data record, length = 100
        0x01, 0x02, 0x03,             // incomplete payload (97 bytes still missing)
    };
    ASSERT_EQ(::send((*cli_t)->fd(), partial_record, sizeof(partial_record), MSG_NOSIGNAL),
              static_cast<ssize_t>(sizeof(partial_record)));

    std::byte buf[64]{};
    const auto r = (*srv_t)->read(buf);
    EXPECT_EQ(r.status, net::IoStatus::WantRead);
    // CRITICAL (#205 #1): has_pending_read_bytes() MUST be false so Reactor::reap_deferred()
    // does not livelock at 100% CPU while waiting for the rest of the TLS record!
    EXPECT_FALSE((*srv_t)->has_pending_read_bytes());
    // Meanwhile, is_idle_clean() MUST STILL be false because an incomplete record is buffered!
    EXPECT_FALSE((*srv_t)->is_idle_clean());

    // 2. Separately verify has_pending_read_bytes() IS true when decrypted bytes remain buffered.
    int sv2[2] = {-1, -1};
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sv2), 0);
    auto srv2 = net::TlsTransport::create_server(UniqueFd(sv2[0]), *srv_ctx);
    auto cli2 = net::TlsTransport::create_client(UniqueFd(sv2[1]), *cli_ctx, "localhost");
    ASSERT_OK(srv2);
    ASSERT_OK(cli2);
    while (!(*srv2)->handshake_done() || !(*cli2)->handshake_done()) {
        ASSERT_TRUE(std::chrono::steady_clock::now() < deadline);
        if (!(*cli2)->handshake_done()) (void)(*cli2)->handshake();
        if (!(*srv2)->handshake_done()) (void)(*srv2)->handshake();
        struct pollfd pfds[2]{{(*cli2)->fd(), POLLIN | POLLOUT, 0},
                              {(*srv2)->fd(), POLLIN | POLLOUT, 0}};
        (void)::poll(pfds, 2, 10);
    }

    const std::string msg = "hello world from tls!";
    struct iovec iov{const_cast<char*>(msg.data()), msg.size()};
    const auto wr = (*cli2)->writev(std::span<const struct iovec>{&iov, 1});
    ASSERT_EQ(wr.status, net::IoStatus::Ok);
    ASSERT_EQ(wr.bytes, msg.size());

    std::byte small_buf[5]{};
    const auto rd1 = (*srv2)->read(small_buf);
    ASSERT_EQ(rd1.status, net::IoStatus::Ok);
    ASSERT_EQ(rd1.bytes, 5u);
    EXPECT_TRUE((*srv2)->has_pending_read_bytes());
}

TEST(Tls, V301HealthcheckHttpsAgainstMtlsAdminServer) {
    // v3.0.1 (#206 #6): Native `--healthcheck-https <host:port> <path> [--cert --key] [--ca]`
    // probes an mTLS-protected AdminServer cleanly without curl.
    const fs::path exe_path = fs::read_symlink("/proc/self/exe");
    const fs::path bin_path = exe_path.parent_path() / "httpccache";
    ASSERT_TRUE(fs::exists(bin_path));

    EphemeralPki pki;
    ASSERT_TRUE(pki.init());

    TestOrigin origin;
    origin.use_tls = false;
    ASSERT_TRUE(origin.start());

    auto cfg = make_base_config(origin.port);
    cfg.server.tls.enabled = false;
    cfg.admin.enabled = true;
    cfg.admin.listen = config::EndpointAddr{.host = "127.0.0.1", .port = 0};
    cfg.admin.tls_enabled = true;
    cfg.admin.tls_cert_file = pki.server1.cert_path;
    cfg.admin.tls_key_file = pki.server1.key_path;
    cfg.admin.tls_client_ca_file = pki.ca1.cert_path;

    proxy::Server server(std::make_shared<const config::Config>(cfg));
    ASSERT_OK(server.start());
    const uint16_t admin_port = server.admin_bound_port();
    ASSERT_GT(admin_port, 0u);
    const std::string target = std::format("127.0.0.1:{}", admin_port);

    auto run_probe = [&](const std::vector<std::string>& args) -> int {
        const pid_t pid = ::fork();
        if (pid == 0) {
            std::vector<char*> argv;
            argv.reserve(args.size() + 2);
            std::string bin_s = bin_path.string();
            argv.push_back(bin_s.data());
            std::vector<std::string> copy = args;
            for (auto& a : copy) {
                argv.push_back(a.data());
            }
            argv.push_back(nullptr);
            ::execv(bin_s.c_str(), argv.data());
            ::_exit(127);
        }
        if (pid < 0) return -1;
        int status = 0;
        while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {
        }
        return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
    };

    // 1. Valid mTLS client cert + matching CA on /healthz -> exit 0.
    EXPECT_EQ(run_probe({"--healthcheck-https", target, "/healthz", "--cert",
                         pki.client1.cert_path, "--key", pki.client1.key_path, "--ca",
                         pki.ca1.cert_path}),
              0);

    // 2. Missing client cert against mTLS AdminServer -> exit 1.
    EXPECT_EQ(run_probe({"--healthcheck-https", target, "/healthz", "--ca", pki.ca1.cert_path}), 1);

    // 3. Wrong CA -> exit 1.
    EXPECT_EQ(run_probe({"--healthcheck-https", target, "/healthz", "--cert",
                         pki.client1.cert_path, "--key", pki.client1.key_path, "--ca",
                         pki.ca2.cert_path}),
              1);

    // 4. Non-2xx path (/nonexistent -> 404) -> exit 1.
    EXPECT_EQ(run_probe({"--healthcheck-https", target, "/nonexistent", "--cert",
                         pki.client1.cert_path, "--key", pki.client1.key_path, "--ca",
                         pki.ca1.cert_path}),
              1);

    server.shutdown_gracefully();
}

TEST(Tls, V302HealthcheckHttpsSigpipeFailoverHostHeaderAndStrictStatusLine) {
    // v3.0.2 (#228 #3):
    // 1. `--healthcheck-https` ignores SIGPIPE on peer reset (exits 1 cleanly, never signal 13)
    //    and fails over across multiple resolved addresses when the first address RSTs.
    // 2. Sends Host: <host:port> (or <host> on 443) rather than hardcoded "Host: localhost".
    // 3. Strictly validates HTTP status line (requires CRLF and space/EOL after 3rd digit).
    const fs::path exe_path = fs::read_symlink("/proc/self/exe");
    const fs::path bin_path = exe_path.parent_path() / "httpccache";
    ASSERT_TRUE(fs::exists(bin_path));

    EphemeralPki pki;
    ASSERT_TRUE(pki.init());

    SSL_CTX* raw_sctx = SSL_CTX_new(TLS_server_method());
    ASSERT_NE(raw_sctx, nullptr);
    struct CtxGuard {
        SSL_CTX* p;
        ~CtxGuard() {
            if (p) SSL_CTX_free(p);
        }
    } sctx_guard{raw_sctx};
    ASSERT_EQ(SSL_CTX_use_certificate_file(raw_sctx, pki.server1.cert_path.c_str(), SSL_FILETYPE_PEM),
              1);
    ASSERT_EQ(SSL_CTX_use_PrivateKey_file(raw_sctx, pki.server1.key_path.c_str(), SSL_FILETYPE_PEM),
              1);

    auto run_probe_status = [&](const std::vector<std::string>& args) -> int {
        const pid_t pid = ::fork();
        if (pid == 0) {
            std::vector<char*> argv;
            argv.reserve(args.size() + 2);
            std::string bin_s = bin_path.string();
            argv.push_back(bin_s.data());
            std::vector<std::string> copy = args;
            for (auto& a : copy) {
                argv.push_back(a.data());
            }
            argv.push_back(nullptr);
            ::execv(bin_s.c_str(), argv.data());
            ::_exit(127);
        }
        if (pid < 0) return -1;
        int status = 0;
        while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {
        }
        return status;
    };

    // Custom TLS server verifying Host header, strict status-line parsing, and RST/SIGPIPE.
    auto listen_res = net::create_listen_socket(
        config::EndpointAddr{.host = "127.0.0.1", .port = 0}, /*reuseport=*/false, 64);
    ASSERT_OK(listen_res);
    UniqueFd listen_fd = std::move(*listen_res);
    const uint16_t port = net::get_bound_port(listen_fd.get());
    ASSERT_GT(port, 0u);

    std::mutex mu;
    std::string mode = "ok";
    std::string last_req;
    std::atomic<bool> stop{false};

    std::thread srv_thr([&]() {
        while (!stop.load(std::memory_order_acquire)) {
            struct pollfd pfd{.fd = listen_fd.get(), .events = POLLIN, .revents = 0};
            if (::poll(&pfd, 1, 20) <= 0) continue;
            const int cfd = ::accept4(listen_fd.get(), nullptr, nullptr, SOCK_CLOEXEC);
            if (cfd < 0) continue;
            UniqueFd guard(cfd);
            std::string cur_mode;
            {
                std::scoped_lock lk(mu);
                cur_mode = mode;
            }
            if (cur_mode == "rst_immediate") {
                struct linger lg{.l_onoff = 1, .l_linger = 0};
                (void)::setsockopt(cfd, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg));
                continue;
            }
            SSL* ssl = SSL_new(raw_sctx);
            if (!ssl) continue;
            SSL_set_fd(ssl, cfd);
            if (SSL_accept(ssl) == 1) {
                if (cur_mode == "rst_after_hs") {
                    SSL_free(ssl);
                    struct linger lg{.l_onoff = 1, .l_linger = 0};
                    (void)::setsockopt(cfd, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg));
                    continue;
                }
                char buf[2048];
                const int n = SSL_read(ssl, buf, static_cast<int>(sizeof(buf)));
                if (n > 0) {
                    std::scoped_lock lk(mu);
                    last_req.assign(buf, static_cast<size_t>(n));
                }
                std::string_view resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
                if (cur_mode == "no_crlf") {
                    resp = "HTTP/1.1 200 OK";
                } else if (cur_mode == "bad_digits") {
                    resp = "HTTP/1.1 2000 OK\r\n\r\n";
                } else if (cur_mode == "exact_12") {
                    resp = "HTTP/1.1 204\r\n\r\n";
                }
                (void)SSL_write(ssl, resp.data(), static_cast<int>(resp.size()));
                SSL_shutdown(ssl);
            }
            SSL_free(ssl);
        }
    });

    const std::string target = std::format("127.0.0.1:{}", port);

    // 1. Sends Host: 127.0.0.1:<port> (not hardcoded localhost) and exits 0 on 200 OK.
    {
        const int st = run_probe_status(
            {"--healthcheck-https", target, "/ok", "--ca", pki.ca1.cert_path});
        ASSERT_TRUE(WIFEXITED(st));
        EXPECT_EQ(WEXITSTATUS(st), 0);
        std::scoped_lock lk(mu);
        EXPECT_NE(last_req.find(std::format("Host: {}\r\n", target)), std::string::npos);
    }

    // 2. Truncated status line without CRLF -> exit 1.
    {
        {
            std::scoped_lock lk(mu);
            mode = "no_crlf";
        }
        const int st = run_probe_status(
            {"--healthcheck-https", target, "/ok", "--ca", pki.ca1.cert_path});
        ASSERT_TRUE(WIFEXITED(st));
        EXPECT_EQ(WEXITSTATUS(st), 1);
    }

    // 3. Invalid 4-digit status ("HTTP/1.1 2000 OK") -> exit 1.
    {
        {
            std::scoped_lock lk(mu);
            mode = "bad_digits";
        }
        const int st = run_probe_status(
            {"--healthcheck-https", target, "/ok", "--ca", pki.ca1.cert_path});
        ASSERT_TRUE(WIFEXITED(st));
        EXPECT_EQ(WEXITSTATUS(st), 1);
    }

    // 4. Valid minimal status line without reason phrase ("HTTP/1.1 204\r\n") -> exit 0.
    {
        {
            std::scoped_lock lk(mu);
            mode = "exact_12";
        }
        const int st = run_probe_status(
            {"--healthcheck-https", target, "/ok", "--ca", pki.ca1.cert_path});
        ASSERT_TRUE(WIFEXITED(st));
        EXPECT_EQ(WEXITSTATUS(st), 0);
    }

    // 5. Immediate RST & post-handshake RST must NOT kill probe with SIGPIPE (must exit 1 cleanly).
    for (const char* rst_mode : {"rst_immediate", "rst_after_hs"}) {
        {
            std::scoped_lock lk(mu);
            mode = rst_mode;
        }
        const int st = run_probe_status(
            {"--healthcheck-https", target, "/ok", "--ca", pki.ca1.cert_path});
        ASSERT_FALSE(WIFSIGNALED(st));
        ASSERT_TRUE(WIFEXITED(st));
        EXPECT_EQ(WEXITSTATUS(st), 1);
    }

    // 6. Dual-stack multi-IP failover: if [::1]:port can be bound alongside 127.0.0.1:port,
    //    RST on ::1 must NOT abort via SIGPIPE and MUST fail over cleanly to 127.0.0.1 -> exit 0!
    {
        {
            std::scoped_lock lk(mu);
            mode = "ok";
        }
        UniqueFd v6_fd(::socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0));
        int one = 1;
        bool v6_bound = false;
        if (v6_fd.valid() &&
            ::setsockopt(v6_fd.get(), IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one)) == 0 &&
            ::setsockopt(v6_fd.get(), SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) == 0) {
            sockaddr_in6 sin6{};
            sin6.sin6_family = AF_INET6;
            sin6.sin6_addr = in6addr_loopback;
            sin6.sin6_port = htons(port);
            if (::bind(v6_fd.get(), reinterpret_cast<const sockaddr*>(&sin6), sizeof(sin6)) == 0 &&
                ::listen(v6_fd.get(), 16) == 0) {
                v6_bound = true;
            }
        }
        if (v6_bound) {
            std::atomic<bool> stop_v6{false};
            std::thread v6_thr([&]() {
                while (!stop_v6.load(std::memory_order_acquire)) {
                    struct pollfd pfd{.fd = v6_fd.get(), .events = POLLIN, .revents = 0};
                    if (::poll(&pfd, 1, 20) <= 0) continue;
                    const int cfd = ::accept4(v6_fd.get(), nullptr, nullptr, SOCK_CLOEXEC);
                    if (cfd < 0) continue;
                    struct linger lg{.l_onoff = 1, .l_linger = 0};
                    (void)::setsockopt(cfd, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg));
                    ::close(cfd);
                }
            });
            const std::string lh_target = std::format("localhost:{}", port);
            const int st = run_probe_status(
                {"--healthcheck-https", lh_target, "/ok", "--ca", pki.ca1.cert_path});
            stop_v6.store(true, std::memory_order_release);
            v6_thr.join();
            ASSERT_FALSE(WIFSIGNALED(st));
            ASSERT_TRUE(WIFEXITED(st));
            EXPECT_EQ(WEXITSTATUS(st), 0);
        }
    }

    stop.store(true, std::memory_order_release);
    srv_thr.join();
}
