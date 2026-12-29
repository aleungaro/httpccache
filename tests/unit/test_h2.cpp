#include "test_framework.hpp"

#include "config/config.hpp"
#include "net/socket.hpp"
#include "net/tls_context.hpp"
#include "proxy/server.hpp"

#include <arpa/inet.h>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstring>
#include <filesystem>
#include <format>
#include <map>
#include <memory>
#include <mutex>
#include <netinet/in.h>
#include <poll.h>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <unordered_map>
#include <vector>

#include <nghttp2/nghttp2.h>
#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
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
struct NgSessionDeleter {
    void operator()(nghttp2_session* s) const noexcept { nghttp2_session_del(s); }
};
struct NgCbsDeleter {
    void operator()(nghttp2_session_callbacks* c) const noexcept {
        nghttp2_session_callbacks_del(c);
    }
};
struct NgOptDeleter {
    void operator()(nghttp2_option* o) const noexcept { nghttp2_option_del(o); }
};

using UniqueBio = std::unique_ptr<BIO, BioDeleter>;
using UniquePkey = std::unique_ptr<EVP_PKEY, EvpPkeyDeleter>;
using UniqueX509 = std::unique_ptr<X509, X509Deleter>;
using UniqueSslCtx = std::unique_ptr<SSL_CTX, SslCtxDeleter>;
using UniqueSsl = std::unique_ptr<SSL, SslDeleter>;
using UniqueNgSession = std::unique_ptr<nghttp2_session, NgSessionDeleter>;
using UniqueNgCbs = std::unique_ptr<nghttp2_session_callbacks, NgCbsDeleter>;
using UniqueNgOpt = std::unique_ptr<nghttp2_option, NgOptDeleter>;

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

bool make_cert(const std::string& dir,
               const std::string& stem,
               const char* cn,
               long serial,
               bool is_ca,
               const char* san,
               const char* eku,
               const CertBundle* issuer,
               CertBundle& out) {
    out.key = UniquePkey(EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256"));
    out.cert = UniqueX509(X509_new());
    if (!out.key || !out.cert) return false;

    if (X509_set_version(out.cert.get(), 2) != 1) return false;
    if (ASN1_INTEGER_set(X509_get_serialNumber(out.cert.get()), serial) != 1) return false;
    if (!X509_gmtime_adj(X509_getm_notBefore(out.cert.get()), -60L)) return false;
    if (!X509_gmtime_adj(X509_getm_notAfter(out.cert.get()), 86400L)) return false;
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
    if (X509_set_subject_name(out.cert.get(), subj.get()) != 1) return false;

    X509* issuer_cert = issuer ? issuer->cert.get() : out.cert.get();
    EVP_PKEY* issuer_key = issuer ? issuer->key.get() : out.key.get();
    if (X509_set_issuer_name(out.cert.get(), X509_get_subject_name(issuer_cert)) != 1) return false;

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

    if (X509_sign(out.cert.get(), issuer_key, EVP_sha256()) == 0) return false;

    out.cert_path = (fs::path(dir) / (stem + ".crt")).string();
    out.key_path = (fs::path(dir) / (stem + ".key")).string();
    return write_pem_pair(out);
}

struct EphemeralPki {
    fs::path dir;
    CertBundle ca;
    CertBundle server;

    EphemeralPki() {
        static std::atomic<uint64_t> counter{0};
        const auto id = counter.fetch_add(1, std::memory_order_relaxed);
        dir = fs::temp_directory_path() /
              std::format("httpccache_h2_test_{}_{}", static_cast<long>(::getpid()), id);
        fs::create_directories(dir);
    }

    ~EphemeralPki() {
        std::error_code ec;
        fs::remove_all(dir, ec);
    }

    bool init() {
        const std::string d = dir.string();
        if (!make_cert(d, "ca", "H2-Test-CA", 1, true, nullptr, nullptr, nullptr, ca)) {
            return false;
        }
        if (!make_cert(d, "server", "localhost", 1001, false, "DNS:localhost,IP:127.0.0.1",
                       "serverAuth", &ca, server)) {
            return false;
        }
        return true;
    }
};

// Lightweight multi-request HTTP/1.1 test origin supporting caching, POST mutations, and delays.
class MockOrigin {
public:
    ~MockOrigin() { stop(); }

    bool start() {
        listen_fd_ = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (listen_fd_ < 0) return false;
        int one = 1;
        ::setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

        sockaddr_in sin{};
        sin.sin_family = AF_INET;
        sin.sin_addr.s_addr = ::htonl(INADDR_LOOPBACK);
        sin.sin_port = 0;
        if (::bind(listen_fd_, reinterpret_cast<const sockaddr*>(&sin), sizeof(sin)) != 0) {
            return false;
        }
        if (::listen(listen_fd_, 64) != 0) return false;
        socklen_t slen = sizeof(sin);
        if (::getsockname(listen_fd_, reinterpret_cast<sockaddr*>(&sin), &slen) != 0) {
            return false;
        }
        port_ = ::ntohs(sin.sin_port);
        running_.store(true, std::memory_order_release);
        thread_ = std::thread([this]() { serve_loop(); });
        return true;
    }

    void stop() {
        running_.store(false, std::memory_order_release);
        if (thread_.joinable()) {
            thread_.join();
        }
        if (listen_fd_ >= 0) {
            ::close(listen_fd_);
            listen_fd_ = -1;
        }
    }

    [[nodiscard]] uint16_t port() const noexcept { return port_; }
    [[nodiscard]] uint32_t get_count(const std::string& path) const {
        std::scoped_lock lk(mu_);
        auto it = path_hits_.find(path);
        return it != path_hits_.end() ? it->second : 0u;
    }
    [[nodiscard]] std::string last_post_body() const {
        std::scoped_lock lk(mu_);
        return last_post_body_;
    }

    void set_delay_ms(int ms) noexcept { delay_ms_.store(ms, std::memory_order_relaxed); }

private:
    void serve_loop() {
        std::vector<std::thread> handlers;
        while (running_.load(std::memory_order_acquire)) {
            struct pollfd pfd{};
            pfd.fd = listen_fd_;
            pfd.events = POLLIN;
            const int prc = ::poll(&pfd, 1, 50);
            if (prc <= 0) continue;
            const int cfd = ::accept4(listen_fd_, nullptr, nullptr, SOCK_CLOEXEC);
            if (cfd < 0) continue;
            handlers.emplace_back([this, cfd]() { handle_client(cfd); });
        }
        for (auto& t : handlers) {
            if (t.joinable()) t.join();
        }
    }

    void handle_client(int cfd) {
        std::string buf;
        char tmp[4096];
        while (running_.load(std::memory_order_acquire)) {
            struct pollfd pfd{};
            pfd.fd = cfd;
            pfd.events = POLLIN;
            const int prc = ::poll(&pfd, 1, 200);
            if (prc == 0) continue;
            if (prc < 0) break;

            const ssize_t n = ::recv(cfd, tmp, sizeof(tmp), 0);
            if (n <= 0) break;
            buf.append(tmp, static_cast<size_t>(n));

            while (true) {
                const size_t hend = buf.find("\r\n\r\n");
                if (hend == std::string::npos) break;
                const std::string head = buf.substr(0, hend);

                size_t cl = 0;
                bool is_chunked = false;
                const std::string lower_head = [&]() {
                    std::string s = head;
                    for (char& c : s) {
                        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
                    }
                    return s;
                }();
                if (lower_head.find("transfer-encoding:") != std::string::npos &&
                    lower_head.find("chunked") != std::string::npos) {
                    is_chunked = true;
                } else if (const size_t cl_pos = lower_head.find("content-length:");
                           cl_pos != std::string::npos) {
                    const size_t eol = lower_head.find("\r\n", cl_pos);
                    std::string val = lower_head.substr(
                        cl_pos + 15,
                        eol == std::string::npos ? std::string::npos : (eol - (cl_pos + 15)));
                    while (!val.empty() && (val.front() == ' ' || val.front() == '\t')) {
                        val.erase(val.begin());
                    }
                    cl = static_cast<size_t>(std::stoull(val));
                }

                std::string body_in;
                if (is_chunked) {
                    size_t pos = hend + 4;
                    bool done = false;
                    while (true) {
                        const size_t crlf = buf.find("\r\n", pos);
                        if (crlf == std::string::npos) break;
                        const size_t csz =
                            static_cast<size_t>(std::stoull(buf.substr(pos, crlf - pos), nullptr, 16));
                        pos = crlf + 2;
                        if (csz == 0) {
                            if (buf.size() < pos + 2) break;
                            pos += 2;
                            done = true;
                            break;
                        }
                        if (buf.size() < pos + csz + 2) break;
                        body_in.append(buf.data() + pos, csz);
                        pos += csz + 2;
                    }
                    if (!done) break;
                    buf.erase(0, pos);
                } else {
                    const size_t total = hend + 4 + cl;
                    if (buf.size() < total) break;
                    body_in = buf.substr(hend + 4, cl);
                    buf.erase(0, total);
                }

                const size_t sp1 = head.find(' ');
                const size_t sp2 = (sp1 != std::string::npos) ? head.find(' ', sp1 + 1) : std::string::npos;
                if (sp1 == std::string::npos || sp2 == std::string::npos) {
                    ::close(cfd);
                    return;
                }
                const std::string method = head.substr(0, sp1);
                const std::string path = head.substr(sp1 + 1, sp2 - sp1 - 1);

                const int dms = delay_ms_.load(std::memory_order_relaxed);
                if (dms > 0 && path != "/healthz") {
                    std::this_thread::sleep_for(std::chrono::milliseconds(dms));
                }

                std::string resp_body;
                std::string extra_hdrs = "Cache-Control: public, max-age=60\r\n";
                if (path == "/healthz") {
                    resp_body = "ok\n";
                    extra_hdrs = "Cache-Control: no-store\r\n";
                } else if (path == "/large-192k" || path == "/large-192k-nostore") {
                    std::scoped_lock lk(mu_);
                    ++path_hits_[path];
                    resp_body.resize(192u * 1024u);
                    for (size_t i = 0; i < resp_body.size(); ++i) {
                        resp_body[i] = static_cast<char>('A' + (i % 26));
                    }
                    extra_hdrs = (path == "/large-192k-nostore")
                                     ? "Cache-Control: no-store\r\n"
                                     : "Cache-Control: public, max-age=60\r\n";
                } else if (method == "POST" && path == "/echo-large") {
                    std::scoped_lock lk(mu_);
                    ++path_hits_[path];
                    resp_body = body_in;
                    extra_hdrs = "Cache-Control: no-store\r\n";
                } else if (method == "POST") {
                    std::scoped_lock lk(mu_);
                    last_post_body_ = body_in;
                    ++path_hits_[path];
                    const uint32_t ver = ++item_version_;
                    resp_body = std::format("updated:v{}:{}", ver, body_in);
                    extra_hdrs = "Cache-Control: no-store\r\n";
                } else if (path == "/vary-host-parity" || path == "/vary-host-parity-2") {
                    std::scoped_lock lk(mu_);
                    const uint32_t hit_no = ++path_hits_[path];
                    resp_body = std::format("vary-host path={} hit={}", path, hit_no);
                    extra_hdrs = "Cache-Control: public, max-age=60\r\nVary: Host\r\n";
                } else {
                    std::scoped_lock lk(mu_);
                    const uint32_t hit_no = ++path_hits_[path];
                    const uint32_t ver = item_version_;
                    resp_body = std::format("path={} ver=v{} origin_hit={}", path, ver, hit_no);
                }

                const std::string resp = std::format(
                    "HTTP/1.1 200 OK\r\n"
                    "Content-Type: text/plain\r\n"
                    "{}"
                    "X-Origin: mock-h2\r\n"
                    "Content-Length: {}\r\n"
                    "Connection: keep-alive\r\n"
                    "\r\n{}",
                    extra_hdrs, resp_body.size(), resp_body);
                size_t sent = 0;
                while (sent < resp.size()) {
                    const ssize_t w = ::send(cfd, resp.data() + sent, resp.size() - sent, MSG_NOSIGNAL);
                    if (w <= 0) {
                        ::close(cfd);
                        return;
                    }
                    sent += static_cast<size_t>(w);
                }
            }
        }
        ::close(cfd);
    }

    int listen_fd_{-1};
    uint16_t port_{0};
    std::atomic<bool> running_{false};
    std::atomic<int> delay_ms_{0};
    std::thread thread_;
    mutable std::mutex mu_;
    std::unordered_map<std::string, uint32_t> path_hits_;
    std::string last_post_body_;
    uint32_t item_version_{1};
};

config::Config make_tls_h2_config(uint16_t origin_port,
                                  const EphemeralPki& pki,
                                  bool enable_h2 = true,
                                  uint32_t max_streams = 128) {
    config::Config cfg;
    cfg.server.listen = {.host = "127.0.0.1", .port = 0};
    cfg.server.workers = 1;
    cfg.server.reuseport = false;
    cfg.server.cpu_affinity = false;
    cfg.server.log_level = LogLevel::Warn;
    cfg.server.shutdown_grace = std::chrono::milliseconds(3000);
    cfg.server.tls.enabled = true;
    cfg.server.tls.cert_file = pki.server.cert_path;
    cfg.server.tls.key_file = pki.server.key_path;
    cfg.server.tls.min_version = "1.3";
    cfg.server.tls.http2 = enable_h2;
    cfg.server.tls.max_concurrent_streams = max_streams;

    cfg.cache.enabled = true;
    cfg.cache.l0.enabled = true;
    cfg.cache.l1.max_bytes = 16ULL * 1024 * 1024;
    cfg.cache.l1.shards = 4;
    cfg.cache.max_object_bytes = 512ULL * 1024;

    config::UpstreamConfig u;
    u.name = "origin";
    u.servers.push_back(config::EndpointAddr{.host = "127.0.0.1", .port = origin_port});
    u.health_check_path = "/healthz";
    u.health_check_interval = std::chrono::milliseconds(500);
    u.dns_refresh_interval = std::chrono::milliseconds(0);
    cfg.upstreams.push_back(std::move(u));

    config::RouteConfig r;
    r.host = "*";
    r.prefix = "/";
    r.upstream = "origin";
    r.cache_enabled = true;
    cfg.routes.push_back(std::move(r));
    return cfg;
}

nghttp2_nv make_nv(std::string_view k, std::string_view v) noexcept {
    nghttp2_nv nv{};
    nv.name = const_cast<uint8_t*>(reinterpret_cast<const uint8_t*>(k.data()));
    nv.value = const_cast<uint8_t*>(reinterpret_cast<const uint8_t*>(v.data()));
    nv.namelen = k.size();
    nv.valuelen = v.size();
    nv.flags = NGHTTP2_NV_FLAG_NONE;
    return nv;
}

struct H2Response {
    int status{0};
    std::vector<std::pair<std::string, std::string>> headers;
    std::string body;
    bool closed{false};
    uint32_t rst_error_code{0};
    bool got_rst{false};

    [[nodiscard]] std::string header_value(std::string_view name) const {
        for (const auto& [k, v] : headers) {
            if (k == name) return v;
        }
        return {};
    }

    [[nodiscard]] bool has_header(std::string_view name) const {
        for (const auto& [k, v] : headers) {
            if (k == name) return true;
        }
        return false;
    }
};

// Real OpenSSL TLS 1.3 + libnghttp2 client for black-box HTTP/2 testing.
class H2TestClient {
public:
    ~H2TestClient() { close(); }

    bool connect(uint16_t port,
                 const std::string& ca_file,
                 const std::vector<std::string>& alpn_list,
                 bool disable_client_http_messaging = false,
                 bool disable_auto_ping_ack = false) {
        ::signal(SIGPIPE, SIG_IGN);
        ctx_.reset(SSL_CTX_new(TLS_client_method()));
        if (!ctx_) return false;
        if (SSL_CTX_set_min_proto_version(ctx_.get(), TLS1_3_VERSION) != 1) return false;
        if (SSL_CTX_load_verify_locations(ctx_.get(), ca_file.c_str(), nullptr) != 1) return false;
        SSL_CTX_set_verify(ctx_.get(), SSL_VERIFY_PEER, nullptr);

        std::vector<unsigned char> wire_alpn;
        for (const auto& proto : alpn_list) {
            wire_alpn.push_back(static_cast<unsigned char>(proto.size()));
            wire_alpn.insert(wire_alpn.end(), proto.begin(), proto.end());
        }
        if (!wire_alpn.empty()) {
            if (SSL_CTX_set_alpn_protos(ctx_.get(), wire_alpn.data(),
                                        static_cast<unsigned int>(wire_alpn.size())) != 0) {
                return false;
            }
        }

        fd_ = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd_ < 0) return false;
        sockaddr_in sin{};
        sin.sin_family = AF_INET;
        sin.sin_port = ::htons(port);
        ::inet_pton(AF_INET, "127.0.0.1", &sin.sin_addr);
        if (::connect(fd_, reinterpret_cast<const sockaddr*>(&sin), sizeof(sin)) != 0) {
            return false;
        }

        ssl_.reset(SSL_new(ctx_.get()));
        if (!ssl_) return false;
        (void)SSL_ctrl(ssl_.get(), SSL_CTRL_SET_TLSEXT_HOSTNAME, TLSEXT_NAMETYPE_host_name,
                       const_cast<char*>("localhost"));
        X509_VERIFY_PARAM* vp = SSL_get0_param(ssl_.get());
        X509_VERIFY_PARAM_set1_host(vp, "localhost", 0);
        SSL_set_fd(ssl_.get(), fd_);
        if (SSL_connect(ssl_.get()) != 1) return false;

        const unsigned char* sel = nullptr;
        unsigned int sel_len = 0;
        SSL_get0_alpn_selected(ssl_.get(), &sel, &sel_len);
        if (sel && sel_len > 0) {
            negotiated_alpn_.assign(reinterpret_cast<const char*>(sel), sel_len);
        }

        if (negotiated_alpn_ != "h2") {
            return true;
        }

        nghttp2_session_callbacks* raw_cbs = nullptr;
        if (nghttp2_session_callbacks_new(&raw_cbs) != 0) return false;
        UniqueNgCbs cbs(raw_cbs);
        nghttp2_session_callbacks_set_on_header_callback(cbs.get(), on_header_cb);
        nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cbs.get(), on_data_cb);
        nghttp2_session_callbacks_set_on_frame_recv_callback(cbs.get(), on_frame_recv_cb);
        nghttp2_session_callbacks_set_on_stream_close_callback(cbs.get(), on_stream_close_cb);

        nghttp2_option* raw_opt = nullptr;
        if (nghttp2_option_new(&raw_opt) != 0) return false;
        UniqueNgOpt opt(raw_opt);
        if (disable_client_http_messaging) {
            nghttp2_option_set_no_http_messaging(opt.get(), 1);
        }
        if (disable_auto_ping_ack) {
            nghttp2_option_set_no_auto_ping_ack(opt.get(), 1);
        }

        nghttp2_session* raw_sess = nullptr;
        if (nghttp2_session_client_new2(&raw_sess, cbs.get(), this, opt.get()) != 0) {
            return false;
        }
        sess_.reset(raw_sess);

        if (nghttp2_submit_settings(sess_.get(), NGHTTP2_FLAG_NONE, nullptr, 0) != 0) {
            return false;
        }
        return flush_send();
    }

    [[nodiscard]] const std::string& negotiated_alpn() const noexcept { return negotiated_alpn_; }
    [[nodiscard]] SSL* raw_ssl() const noexcept { return ssl_.get(); }
    [[nodiscard]] int raw_fd() const noexcept { return fd_; }
    bool submit_rst(int32_t sid, uint32_t err) {
        return sess_ && nghttp2_submit_rst_stream(sess_.get(), NGHTTP2_FLAG_NONE, sid, err) == 0;
    }

    int32_t submit_request(std::string_view method,
                           std::string_view path,
                           const std::vector<std::pair<std::string, std::string>>& extra_headers = {},
                           std::string body = {}) {
        std::vector<nghttp2_nv> nva;
        nva.push_back(make_nv(":method", method));
        nva.push_back(make_nv(":scheme", "https"));
        nva.push_back(make_nv(":path", path));
        nva.push_back(make_nv(":authority", "localhost"));
        std::string cl_str;
        if (!body.empty()) {
            cl_str = std::to_string(body.size());
            nva.push_back(make_nv("content-length", cl_str));
        }
        for (const auto& [k, v] : extra_headers) {
            nva.push_back(make_nv(k, v));
        }

        int32_t sid = -1;
        if (body.empty()) {
            sid = nghttp2_submit_request(sess_.get(), nullptr, nva.data(), nva.size(), nullptr,
                                         nullptr);
        } else {
            auto payload = std::make_unique<UploadState>(std::move(body));
            nghttp2_data_provider prd{};
            prd.source.ptr = payload.get();
            prd.read_callback = upload_read_cb;
            sid = nghttp2_submit_request(sess_.get(), nullptr, nva.data(), nva.size(), &prd,
                                         nullptr);
            if (sid > 0) {
                uploads_[sid] = std::move(payload);
            }
        }
        if (sid > 0) {
            responses_[sid] = H2Response{};
        }
        return sid;
    }

    int32_t submit_request_with_trailers(
        std::string_view method,
        std::string_view path,
        std::string body,
        const std::vector<std::pair<std::string, std::string>>& trailers) {
        std::vector<nghttp2_nv> nva;
        nva.push_back(make_nv(":method", method));
        nva.push_back(make_nv(":scheme", "https"));
        nva.push_back(make_nv(":path", path));
        nva.push_back(make_nv(":authority", "localhost"));

        auto payload = std::make_unique<UploadState>(std::move(body));
        payload->trailers = trailers;
        nghttp2_data_provider prd{};
        prd.source.ptr = payload.get();
        prd.read_callback = upload_with_trailers_read_cb;
        const int32_t sid =
            nghttp2_submit_request(sess_.get(), nullptr, nva.data(), nva.size(), &prd, nullptr);
        if (sid > 0) {
            uploads_[sid] = std::move(payload);
            responses_[sid] = H2Response{};
        }
        return sid;
    }

    int32_t submit_custom_request(
        std::string_view method,
        std::string_view path,
        std::string_view authority,
        const std::vector<std::pair<std::string, std::string>>& extra_headers,
        std::string body,
        bool include_content_length,
        bool hold_open) {
        std::vector<nghttp2_nv> nva;
        nva.push_back(make_nv(":method", method));
        nva.push_back(make_nv(":scheme", "https"));
        nva.push_back(make_nv(":path", path));
        nva.push_back(make_nv(":authority", authority));
        std::string cl_str;
        if (include_content_length && !body.empty()) {
            cl_str = std::to_string(body.size());
            nva.push_back(make_nv("content-length", cl_str));
        }
        for (const auto& [k, v] : extra_headers) {
            nva.push_back(make_nv(k, v));
        }

        int32_t sid = -1;
        if (body.empty() && !hold_open) {
            sid = nghttp2_submit_request(sess_.get(), nullptr, nva.data(), nva.size(), nullptr,
                                         nullptr);
        } else {
            auto payload = std::make_unique<UploadState>(std::move(body));
            payload->hold_open = hold_open;
            nghttp2_data_provider prd{};
            prd.source.ptr = payload.get();
            prd.read_callback = upload_read_cb;
            sid = nghttp2_submit_request(sess_.get(), nullptr, nva.data(), nva.size(), &prd,
                                         nullptr);
            if (sid > 0) {
                uploads_[sid] = std::move(payload);
            }
        }
        if (sid > 0) {
            responses_[sid] = H2Response{};
        }
        return sid;
    }

    int32_t submit_deferred_get_without_end_stream(std::string_view path) {
        std::vector<nghttp2_nv> nva;
        nva.push_back(make_nv(":method", "GET"));
        nva.push_back(make_nv(":scheme", "https"));
        nva.push_back(make_nv(":path", path));
        nva.push_back(make_nv(":authority", "localhost"));

        auto payload = std::make_unique<UploadState>("");
        payload->hold_open = true;
        nghttp2_data_provider prd{};
        prd.source.ptr = payload.get();
        prd.read_callback = deferred_hold_read_cb;
        const int32_t sid =
            nghttp2_submit_request(sess_.get(), nullptr, nva.data(), nva.size(), &prd, nullptr);
        if (sid > 0) {
            uploads_[sid] = std::move(payload);
            responses_[sid] = H2Response{};
        }
        return sid;
    }

    bool submit_ping_ack(const std::array<uint8_t, 8>& opaque) {
        return nghttp2_submit_ping(sess_.get(), NGHTTP2_FLAG_ACK, opaque.data()) == 0;
    }

    bool collect_send_bytes(std::vector<uint8_t>& wire) {
        while (sess_) {
            const uint8_t* ptr = nullptr;
            const ssize_t n = nghttp2_session_mem_send(sess_.get(), &ptr);
            if (n < 0) return false;
            if (n == 0) break;
            wire.insert(wire.end(), ptr, ptr + static_cast<size_t>(n));
        }
        return true;
    }

    bool write_raw_wire(const std::vector<uint8_t>& wire) {
        size_t off = 0;
        while (off < wire.size()) {
            const int w = SSL_write(ssl_.get(), wire.data() + off,
                                    static_cast<int>(wire.size() - off));
            if (w <= 0) return false;
            off += static_cast<size_t>(w);
        }
        return true;
    }

    [[nodiscard]] bool got_server_ping() const noexcept { return got_server_ping_; }
    [[nodiscard]] const std::array<uint8_t, 8>& last_server_ping_opaque() const noexcept {
        return last_server_ping_opaque_;
    }

    bool submit_rst_stream(int32_t stream_id, uint32_t error_code = NGHTTP2_CANCEL) {
        return nghttp2_submit_rst_stream(sess_.get(), NGHTTP2_FLAG_NONE, stream_id, error_code) == 0;
    }

    bool flush_send() {
        while (sess_) {
            const uint8_t* ptr = nullptr;
            const ssize_t n = nghttp2_session_mem_send(sess_.get(), &ptr);
            if (n < 0) return false;
            if (n == 0) break;
            size_t off = 0;
            const size_t total = static_cast<size_t>(n);
            while (off < total) {
                const int w = SSL_write(ssl_.get(), ptr + off, static_cast<int>(total - off));
                if (w <= 0) return false;
                off += static_cast<size_t>(w);
            }
        }
        return true;
    }

    // Drive read/write loop until predicate returns true or timeout expires.
    template <typename Pred>
    bool pump_until(Pred&& pred, int timeout_ms = 5000) {
        const auto deadline =
            std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
        bool write_broken = false;
        while (!pred()) {
            if (!write_broken && !flush_send()) {
                write_broken = true;
            }
            const auto now = std::chrono::steady_clock::now();
            if (now >= deadline) return false;
            const int rem_ms = static_cast<int>(
                std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());

            if (SSL_pending(ssl_.get()) == 0) {
                struct pollfd pfd{};
                pfd.fd = fd_;
                pfd.events = POLLIN;
                const int prc = ::poll(&pfd, 1, std::min(rem_ms, 50));
                if (prc == 0) continue;
                if (prc < 0) return false;
            }

            uint8_t buf[16384];
            const int r = SSL_read(ssl_.get(), buf, static_cast<int>(sizeof(buf)));
            if (r <= 0) {
                peer_closed_ = true;
                return pred();
            }
            const ssize_t rv = nghttp2_session_mem_recv(sess_.get(), buf, static_cast<size_t>(r));
            if (rv < 0) return false;
            if (!write_broken && !flush_send()) {
                write_broken = true;
            }
        }
        return true;
    }

    [[nodiscard]] const H2Response& response(int32_t sid) const { return responses_.at(sid); }
    [[nodiscard]] bool got_goaway() const noexcept { return got_goaway_; }
    [[nodiscard]] uint32_t goaway_error_code() const noexcept { return goaway_error_code_; }
    [[nodiscard]] const std::vector<int32_t>& goaway_last_stream_ids() const noexcept {
        return goaway_last_stream_ids_;
    }
    [[nodiscard]] bool peer_closed() const noexcept { return peer_closed_; }

    void close() {
        sess_.reset();
        if (ssl_) {
            if (!peer_closed_) {
                SSL_shutdown(ssl_.get());
            }
            ssl_.reset();
        }
        if (fd_ >= 0) {
            ::close(fd_);
            fd_ = -1;
        }
        ctx_.reset();
        uploads_.clear();
    }

private:
    struct UploadState {
        std::string data;
        size_t off{0};
        bool hold_open{false};
        std::vector<std::pair<std::string, std::string>> trailers;
        explicit UploadState(std::string d) : data(std::move(d)) {}
    };

    static ssize_t deferred_hold_read_cb(nghttp2_session* /*session*/,
                                         int32_t /*stream_id*/,
                                         uint8_t* /*buf*/,
                                         size_t /*length*/,
                                         uint32_t* data_flags,
                                         nghttp2_data_source* source,
                                         void* /*user_data*/) {
        auto* up = static_cast<UploadState*>(source->ptr);
        if (up->hold_open) {
            return NGHTTP2_ERR_DEFERRED;
        }
        *data_flags |= NGHTTP2_DATA_FLAG_EOF;
        return 0;
    }

    static ssize_t upload_with_trailers_read_cb(nghttp2_session* session,
                                                int32_t stream_id,
                                                uint8_t* buf,
                                                size_t length,
                                                uint32_t* data_flags,
                                                nghttp2_data_source* source,
                                                void* /*user_data*/) {
        auto* up = static_cast<UploadState*>(source->ptr);
        const size_t rem = up->data.size() - up->off;
        const size_t take = std::min(rem, length);
        if (take > 0) {
            std::memcpy(buf, up->data.data() + up->off, take);
            up->off += take;
        }
        if (up->off >= up->data.size()) {
            *data_flags |= NGHTTP2_DATA_FLAG_EOF | NGHTTP2_DATA_FLAG_NO_END_STREAM;
            std::vector<nghttp2_nv> tnva;
            tnva.reserve(up->trailers.size());
            for (const auto& [k, v] : up->trailers) {
                tnva.push_back(make_nv(k, v));
            }
            (void)nghttp2_submit_trailer(session, stream_id, tnva.data(), tnva.size());
        }
        return static_cast<ssize_t>(take);
    }

    static ssize_t upload_read_cb(nghttp2_session* /*session*/,
                                  int32_t /*stream_id*/,
                                  uint8_t* buf,
                                  size_t length,
                                  uint32_t* data_flags,
                                  nghttp2_data_source* source,
                                  void* /*user_data*/) {
        auto* up = static_cast<UploadState*>(source->ptr);
        const size_t rem = up->data.size() - up->off;
        const size_t take = std::min(rem, length);
        if (take > 0) {
            std::memcpy(buf, up->data.data() + up->off, take);
            up->off += take;
        }
        if (up->off >= up->data.size()) {
            if (up->hold_open) {
                if (take > 0) {
                    return static_cast<ssize_t>(take);
                }
                return NGHTTP2_ERR_DEFERRED;
            }
            *data_flags |= NGHTTP2_DATA_FLAG_EOF;
        }
        return static_cast<ssize_t>(take);
    }

    static int on_header_cb(nghttp2_session* /*session*/,
                            const nghttp2_frame* frame,
                            const uint8_t* name,
                            size_t namelen,
                            const uint8_t* value,
                            size_t valuelen,
                            uint8_t /*flags*/,
                            void* user_data) {
        auto* self = static_cast<H2TestClient*>(user_data);
        if (frame->hd.type != NGHTTP2_HEADERS || frame->headers.cat != NGHTTP2_HCAT_RESPONSE) {
            return 0;
        }
        auto& resp = self->responses_[frame->hd.stream_id];
        const std::string k(reinterpret_cast<const char*>(name), namelen);
        const std::string v(reinterpret_cast<const char*>(value), valuelen);
        if (k == ":status") {
            resp.status = std::stoi(v);
        } else {
            resp.headers.emplace_back(k, v);
        }
        return 0;
    }

    static int on_data_cb(nghttp2_session* /*session*/,
                          uint8_t /*flags*/,
                          int32_t stream_id,
                          const uint8_t* data,
                          size_t len,
                          void* user_data) {
        auto* self = static_cast<H2TestClient*>(user_data);
        auto& resp = self->responses_[stream_id];
        resp.body.append(reinterpret_cast<const char*>(data), len);
        return 0;
    }

    static int on_frame_recv_cb(nghttp2_session* /*session*/,
                                const nghttp2_frame* frame,
                                void* user_data) {
        auto* self = static_cast<H2TestClient*>(user_data);
        if (frame->hd.type == NGHTTP2_GOAWAY) {
            self->got_goaway_ = true;
            self->goaway_error_code_ = frame->goaway.error_code;
            self->goaway_last_stream_ids_.push_back(frame->goaway.last_stream_id);
        } else if (frame->hd.type == NGHTTP2_RST_STREAM) {
            auto& resp = self->responses_[frame->hd.stream_id];
            resp.got_rst = true;
            resp.rst_error_code = frame->rst_stream.error_code;
        } else if (frame->hd.type == NGHTTP2_PING && (frame->hd.flags & NGHTTP2_FLAG_ACK) == 0u) {
            self->got_server_ping_ = true;
            std::memcpy(self->last_server_ping_opaque_.data(), frame->ping.opaque_data, 8);
        }
        return 0;
    }

    static int on_stream_close_cb(nghttp2_session* /*session*/,
                                  int32_t stream_id,
                                  uint32_t error_code,
                                  void* user_data) {
        auto* self = static_cast<H2TestClient*>(user_data);
        auto& resp = self->responses_[stream_id];
        resp.closed = true;
        if (error_code != NGHTTP2_NO_ERROR) {
            resp.got_rst = true;
            resp.rst_error_code = error_code;
        }
        self->uploads_.erase(stream_id);
        return 0;
    }

    UniqueSslCtx ctx_;
    UniqueSsl ssl_;
    int fd_{-1};
    std::string negotiated_alpn_;
    UniqueNgSession sess_;
    std::unordered_map<int32_t, H2Response> responses_;
    std::unordered_map<int32_t, std::unique_ptr<UploadState>> uploads_;
    bool got_goaway_{false};
    uint32_t goaway_error_code_{0};
    std::vector<int32_t> goaway_last_stream_ids_;
    bool got_server_ping_{false};
    std::array<uint8_t, 8> last_server_ping_opaque_{};
    bool peer_closed_{false};
};

} // namespace

TEST(Http2, MultiplexedCacheMissCoalesceAndHitsOverSingleTls13Conn) {
    EphemeralPki pki;
    ASSERT_TRUE(pki.init());

    MockOrigin origin;
    ASSERT_TRUE(origin.start());
    origin.set_delay_ms(40);

    auto cfg = std::make_shared<const config::Config>(make_tls_h2_config(origin.port(), pki));
    proxy::Server server(cfg);
    ASSERT_OK(server.start());

    H2TestClient client;
    ASSERT_TRUE(client.connect(server.bound_port(), pki.ca.cert_path, {"h2", "http/1.1"}));
    EXPECT_EQ(client.negotiated_alpn(), "h2");

    // 1. Fire 4 concurrent multiplexed GET streams to /shared on ONE H2 connection:
    //    Singleflight collapses them into a single origin fetch!
    std::vector<int32_t> batch1;
    for (int i = 0; i < 4; ++i) {
        const int32_t sid = client.submit_request("GET", "/shared");
        ASSERT_TRUE(sid > 0);
        batch1.push_back(sid);
    }
    ASSERT_TRUE(client.pump_until([&]() {
        for (int32_t sid : batch1) {
            if (!client.response(sid).closed) return false;
        }
        return true;
    }));

    EXPECT_EQ(origin.get_count("/shared"), 1u);
    for (int32_t sid : batch1) {
        const auto& r = client.response(sid);
        EXPECT_EQ(r.status, 200);
        EXPECT_FALSE(r.got_rst);
        EXPECT_EQ(r.body, "path=/shared ver=v1 origin_hit=1");
        EXPECT_EQ(r.header_value("x-origin"), "mock-h2");
        // Verify HTTP/1.1 hop-by-hop headers are strictly stripped in RFC 9113 responses.
        EXPECT_FALSE(r.has_header("connection"));
        EXPECT_FALSE(r.has_header("transfer-encoding"));
        EXPECT_FALSE(r.has_header("keep-alive"));
        EXPECT_FALSE(r.has_header("upgrade"));
    }

    // 2. Fire 4 more concurrent multiplexed GET streams to /shared on the SAME connection:
    //    All served directly from cache (hit), origin STILL called only once!
    std::vector<int32_t> batch2;
    for (int i = 0; i < 4; ++i) {
        const int32_t sid = client.submit_request("GET", "/shared");
        ASSERT_TRUE(sid > 0);
        batch2.push_back(sid);
    }
    ASSERT_TRUE(client.pump_until([&]() {
        for (int32_t sid : batch2) {
            if (!client.response(sid).closed) return false;
        }
        return true;
    }));

    EXPECT_EQ(origin.get_count("/shared"), 1u);
    for (int32_t sid : batch2) {
        const auto& r = client.response(sid);
        EXPECT_EQ(r.status, 200);
        EXPECT_EQ(r.body, "path=/shared ver=v1 origin_hit=1");
        const std::string cs = r.header_value("cache-status");
        EXPECT_TRUE(cs.find("hit") != std::string::npos);
    }

    client.close();
    server.shutdown_gracefully();
}

TEST(Http2, PostInvalidatesCachedGetAndAlpnHttp11FallbackWorks) {
    EphemeralPki pki;
    ASSERT_TRUE(pki.init());

    MockOrigin origin;
    ASSERT_TRUE(origin.start());

    auto cfg = std::make_shared<const config::Config>(make_tls_h2_config(origin.port(), pki));
    proxy::Server server(cfg);
    ASSERT_OK(server.start());

    H2TestClient h2;
    ASSERT_TRUE(h2.connect(server.bound_port(), pki.ca.cert_path, {"h2", "http/1.1"}));
    EXPECT_EQ(h2.negotiated_alpn(), "h2");

    // 1. Prime cache with GET /item -> v1 (miss)
    const int32_t s1 = h2.submit_request("GET", "/item");
    ASSERT_TRUE(h2.pump_until([&]() { return h2.response(s1).closed; }));
    EXPECT_EQ(h2.response(s1).status, 200);
    EXPECT_EQ(h2.response(s1).body, "path=/item ver=v1 origin_hit=1");

    // 2. Verify cache hit on GET /item
    const int32_t s2 = h2.submit_request("GET", "/item");
    ASSERT_TRUE(h2.pump_until([&]() { return h2.response(s2).closed; }));
    EXPECT_EQ(h2.response(s2).status, 200);
    EXPECT_EQ(h2.response(s2).body, "path=/item ver=v1 origin_hit=1");
    EXPECT_TRUE(h2.response(s2).header_value("cache-status").find("hit") != std::string::npos);
    EXPECT_EQ(origin.get_count("/item"), 1u);

    // 3. POST /item on the SAME H2 connection -> returns 200 and invalidates cached GET /item!
    const int32_t s3 = h2.submit_request("POST", "/item", {}, "payload=new-v2");
    ASSERT_TRUE(h2.pump_until([&]() { return h2.response(s3).closed; }));
    EXPECT_EQ(h2.response(s3).status, 200);
    EXPECT_EQ(h2.response(s3).body, "updated:v2:payload=new-v2");
    EXPECT_EQ(origin.last_post_body(), "payload=new-v2");

    // 4. Subsequent GET /item must miss cache and fetch v2 from origin!
    const int32_t s4 = h2.submit_request("GET", "/item");
    ASSERT_TRUE(h2.pump_until([&]() { return h2.response(s4).closed; }));
    EXPECT_EQ(h2.response(s4).status, 200);
    EXPECT_EQ(h2.response(s4).body, "path=/item ver=v2 origin_hit=3");
    EXPECT_TRUE(h2.response(s4).header_value("cache-status").find("fwd=miss") != std::string::npos);

    // 5. ALPN "http/1.1" fallback on the EXACT SAME TLS port gets the cached v2 entry!
    H2TestClient h1;
    ASSERT_TRUE(h1.connect(server.bound_port(), pki.ca.cert_path, {"http/1.1"}));
    EXPECT_EQ(h1.negotiated_alpn(), "http/1.1");
    const std::string h1_req =
        "GET /item HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    ASSERT_EQ(SSL_write(h1.raw_ssl(), h1_req.data(), static_cast<int>(h1_req.size())),
              static_cast<int>(h1_req.size()));
    std::string h1_resp;
    char rbuf[4096];
    while (true) {
        const int r = SSL_read(h1.raw_ssl(), rbuf, static_cast<int>(sizeof(rbuf)));
        if (r <= 0) break;
        h1_resp.append(rbuf, static_cast<size_t>(r));
    }
    EXPECT_TRUE(h1_resp.find("HTTP/1.1 200 OK") != std::string::npos);
    EXPECT_TRUE(h1_resp.find("Cache-Status: httpccache; hit") != std::string::npos);
    EXPECT_TRUE(h1_resp.find("path=/item ver=v2 origin_hit=3") != std::string::npos);
    EXPECT_EQ(origin.get_count("/item"), 3u);

    h1.close();
    h2.close();
    server.shutdown_gracefully();
}

TEST(Http2, Rfc9113ForbiddenHeaderAndRapidResetGoawayHardening) {
    EphemeralPki pki;
    ASSERT_TRUE(pki.init());

    MockOrigin origin;
    ASSERT_TRUE(origin.start());

    auto cfg = std::make_shared<const config::Config>(make_tls_h2_config(origin.port(), pki));
    proxy::Server server(cfg);
    ASSERT_OK(server.start());

    // Disable client-side HTTP messaging checks so we can inject RFC 9113 illegal headers on the wire.
    H2TestClient client;
    ASSERT_TRUE(client.connect(server.bound_port(), pki.ca.cert_path, {"h2"},
                               /*disable_client_http_messaging=*/true));
    EXPECT_EQ(client.negotiated_alpn(), "h2");

    // 1. Forbidden RFC 9113 §8.2.2 connection-specific header ("connection: close") rejected!
    const int32_t bad_sid = client.submit_request("GET", "/bad", {{"connection", "close"}});
    ASSERT_TRUE(bad_sid > 0);
    ASSERT_TRUE(client.pump_until([&]() { return client.response(bad_sid).closed; }));
    EXPECT_TRUE(client.response(bad_sid).got_rst);
    EXPECT_EQ(client.response(bad_sid).rst_error_code,
              static_cast<uint32_t>(NGHTTP2_PROTOCOL_ERROR));

    // 2. Forbidden TRACE method rejected with 405 Method Not Allowed.
    const int32_t trace_sid = client.submit_request("TRACE", "/trace");
    ASSERT_TRUE(trace_sid > 0);
    ASSERT_TRUE(client.pump_until([&]() { return client.response(trace_sid).closed; }));
    EXPECT_EQ(client.response(trace_sid).status, 405);

    // 3. CVE-2023-44487 Rapid Reset burst (>100 RST_STREAM frames within 1s) triggers
    //    GOAWAY(NGHTTP2_ENHANCE_YOUR_CALM) and closes the connection!
    for (int i = 0; i < 110; ++i) {
        const int32_t sid = client.submit_request("GET", std::format("/rst-{}", i));
        ASSERT_TRUE(sid > 0);
        if (!client.flush_send()) break;
        ASSERT_TRUE(client.submit_rst_stream(sid, NGHTTP2_CANCEL));
        if (!client.flush_send()) break;
    }
    ASSERT_TRUE(client.pump_until([&]() { return client.got_goaway() || client.peer_closed(); },
                                  5000));
    EXPECT_TRUE(client.got_goaway());
    EXPECT_EQ(client.goaway_error_code(), static_cast<uint32_t>(NGHTTP2_ENHANCE_YOUR_CALM));

    client.close();
    server.shutdown_gracefully();
}

TEST(Http2, GracefulShutdownDrainSendsGoawayWithZeroLeaks) {
    EphemeralPki pki;
    ASSERT_TRUE(pki.init());

    MockOrigin origin;
    ASSERT_TRUE(origin.start());
    origin.set_delay_ms(60);

    auto cfg = std::make_shared<const config::Config>(make_tls_h2_config(origin.port(), pki));
    proxy::Server server(cfg);
    ASSERT_OK(server.start());

    H2TestClient client;
    ASSERT_TRUE(client.connect(server.bound_port(), pki.ca.cert_path, {"h2"}));
    EXPECT_EQ(client.negotiated_alpn(), "h2");

    // Start an in-flight stream, then initiate graceful shutdown while it is in progress.
    const int32_t sid = client.submit_request("GET", "/drain-me");
    ASSERT_TRUE(sid > 0);
    ASSERT_TRUE(client.flush_send());

    // Give the worker a moment to accept the HEADERS frame and start the upstream fetch.
    std::this_thread::sleep_for(std::chrono::milliseconds(15));
    std::thread stopper([&server]() { server.shutdown_gracefully(); });

    ASSERT_TRUE(client.pump_until(
        [&]() { return client.response(sid).closed && client.got_goaway(); }, 5000));
    EXPECT_EQ(client.response(sid).status, 200);
    EXPECT_EQ(client.response(sid).body, "path=/drain-me ver=v1 origin_hit=1");
    EXPECT_TRUE(client.got_goaway());
    EXPECT_EQ(client.goaway_error_code(), static_cast<uint32_t>(NGHTTP2_NO_ERROR));

    client.close();
    stopper.join();
}

TEST(Http2, ConfigHttp2FalseDisablesH2AlpnAdvertisement) {
    EphemeralPki pki;
    ASSERT_TRUE(pki.init());

    MockOrigin origin;
    ASSERT_TRUE(origin.start());

    auto cfg = std::make_shared<const config::Config>(
        make_tls_h2_config(origin.port(), pki, /*enable_h2=*/false));
    proxy::Server server(cfg);
    ASSERT_OK(server.start());

    H2TestClient client;
    ASSERT_TRUE(client.connect(server.bound_port(), pki.ca.cert_path, {"h2", "http/1.1"}));
    EXPECT_EQ(client.negotiated_alpn(), "http/1.1");

    client.close();
    server.shutdown_gracefully();
}

TEST(Http2, Large192KiBResponseAnd160KiBUploadNoReentrancyOrCorruption) {
    // V200-CRIT-01 + V200-HIGH-03: >= 128 KiB H2 passthrough & cached hit responses must never
    // trigger synchronous H2StreamTransport::writev() re-entrancy / IoBuffer underflow; >128 KiB
    // H2 POST upload must advance manual flow-control windows via nghttp2_session_consume().
    EphemeralPki pki;
    ASSERT_TRUE(pki.init());

    MockOrigin origin;
    ASSERT_TRUE(origin.start());

    auto cfg = std::make_shared<const config::Config>(make_tls_h2_config(origin.port(), pki));
    proxy::Server server(cfg);
    ASSERT_OK(server.start());

    H2TestClient client;
    ASSERT_TRUE(client.connect(server.bound_port(), pki.ca.cert_path, {"h2"}));
    ASSERT_EQ(client.negotiated_alpn(), "h2");

    std::string expected(192u * 1024u, '\0');
    for (size_t i = 0; i < expected.size(); ++i) {
        expected[i] = static_cast<char>('A' + (i % 26));
    }

    // 1. 192 KiB uncached passthrough response (exercises Path B >= 64 KiB high-water backpressure)
    const int32_t s_pass = client.submit_request("GET", "/large-192k-nostore");
    ASSERT_TRUE(s_pass > 0);
    ASSERT_TRUE(client.pump_until([&]() { return client.response(s_pass).closed; }, 8000));
    EXPECT_EQ(client.response(s_pass).status, 200);
    EXPECT_FALSE(client.response(s_pass).got_rst);
    EXPECT_EQ(client.response(s_pass).body.size(), expected.size());
    EXPECT_EQ(client.response(s_pass).body, expected);

    // 2. 192 KiB cached miss -> stored -> cached hit (exercises Path A1 >= 64 KiB high-water cap)
    const int32_t s_miss = client.submit_request("GET", "/large-192k");
    ASSERT_TRUE(s_miss > 0);
    ASSERT_TRUE(client.pump_until([&]() { return client.response(s_miss).closed; }, 8000));
    EXPECT_EQ(client.response(s_miss).status, 200);
    EXPECT_EQ(client.response(s_miss).body, expected);

    const int32_t s_hit = client.submit_request("GET", "/large-192k");
    ASSERT_TRUE(s_hit > 0);
    ASSERT_TRUE(client.pump_until([&]() { return client.response(s_hit).closed; }, 8000));
    EXPECT_EQ(client.response(s_hit).status, 200);
    EXPECT_EQ(client.response(s_hit).body, expected);
    EXPECT_TRUE(client.response(s_hit).header_value("cache-status").find("hit") != std::string::npos);
    EXPECT_EQ(origin.get_count("/large-192k"), 1u);

    // 3. 160 KiB H2 POST upload (> 128 KiB initial stream window -> verifies manual WINDOW_UPDATE)
    std::string upload_payload(160u * 1024u, '\0');
    for (size_t i = 0; i < upload_payload.size(); ++i) {
        upload_payload[i] = static_cast<char>('a' + (i % 26));
    }
    const int32_t s_up = client.submit_request("POST", "/echo-large", {}, upload_payload);
    ASSERT_TRUE(s_up > 0);
    ASSERT_TRUE(client.pump_until([&]() { return client.response(s_up).closed; }, 8000));
    EXPECT_EQ(client.response(s_up).status, 200);
    EXPECT_EQ(client.response(s_up).body.size(), upload_payload.size());
    EXPECT_EQ(client.response(s_up).body, upload_payload);

    client.close();
    server.shutdown_gracefully();
}

TEST(Http2, WithheldSettingsAckEnforcesMaxConcurrentStreams) {
    // V200-HIGH-02: Opening > max_concurrent_streams before ACKing server SETTINGS must still
    // enforce the cap explicitly with RST_STREAM(NGHTTP2_REFUSED_STREAM).
    EphemeralPki pki;
    ASSERT_TRUE(pki.init());

    MockOrigin origin;
    ASSERT_TRUE(origin.start());
    origin.set_delay_ms(120);

    auto cfg = std::make_shared<const config::Config>(
        make_tls_h2_config(origin.port(), pki, /*enable_h2=*/true, /*max_streams=*/2));
    proxy::Server server(cfg);
    ASSERT_OK(server.start());

    H2TestClient client;
    ASSERT_TRUE(client.connect(server.bound_port(), pki.ca.cert_path, {"h2"}));
    ASSERT_EQ(client.negotiated_alpn(), "h2");

    // Submit 5 concurrent streams BEFORE ever reading or ACKing the server's SETTINGS frame!
    std::vector<int32_t> sids;
    for (int i = 0; i < 5; ++i) {
        const int32_t sid = client.submit_request("GET", std::format("/pre-ack-{}", i));
        ASSERT_TRUE(sid > 0);
        sids.push_back(sid);
    }
    ASSERT_TRUE(client.flush_send());

    ASSERT_TRUE(client.pump_until([&]() {
        for (int32_t sid : sids) {
            if (!client.response(sid).closed) return false;
        }
        return true;
    }, 5000));

    int ok_count = 0;
    int refused_count = 0;
    for (int32_t sid : sids) {
        const auto& r = client.response(sid);
        if (r.status == 200 && !r.got_rst) {
            ++ok_count;
        } else if (r.got_rst && r.rst_error_code == static_cast<uint32_t>(NGHTTP2_REFUSED_STREAM)) {
            ++refused_count;
        }
    }
    EXPECT_EQ(ok_count, 2);
    EXPECT_EQ(refused_count, 3);

    client.close();
    server.shutdown_gracefully();
}

TEST(Http2, RequestTrailersEndStreamCompletesPostAndBodylessGet) {
    // #63 MED-01 + LOW-03: Request trailers (NGHTTP2_HCAT_HEADERS + END_STREAM) must cleanly
    // terminate chunked POST requests and allow bodyless GET requests without chunked framing.
    EphemeralPki pki;
    ASSERT_TRUE(pki.init());

    MockOrigin origin;
    ASSERT_TRUE(origin.start());

    auto cfg = std::make_shared<const config::Config>(make_tls_h2_config(origin.port(), pki));
    proxy::Server server(cfg);
    ASSERT_OK(server.start());

    H2TestClient client;
    ASSERT_TRUE(client.connect(server.bound_port(), pki.ca.cert_path, {"h2"}));
    ASSERT_EQ(client.negotiated_alpn(), "h2");

    const int32_t s_post = client.submit_request_with_trailers(
        "POST", "/trailer-post", "hello-trailers", {{"x-checksum", "abc123"}});
    ASSERT_TRUE(s_post > 0);
    ASSERT_TRUE(client.pump_until([&]() { return client.response(s_post).closed; }, 5000));
    EXPECT_EQ(client.response(s_post).status, 200);
    EXPECT_EQ(client.response(s_post).body, "updated:v2:hello-trailers");

    // Bodyless GET terminated by trailing HEADERS(END_STREAM) -> cacheable (no TE: chunked)!
    const int32_t s_get1 = client.submit_request_with_trailers(
        "GET", "/trailer-get", "", {{"x-client-trailer", "ok"}});
    ASSERT_TRUE(s_get1 > 0);
    ASSERT_TRUE(client.pump_until([&]() { return client.response(s_get1).closed; }, 5000));
    EXPECT_EQ(client.response(s_get1).status, 200);
    EXPECT_EQ(origin.get_count("/trailer-get"), 1u);

    const int32_t s_get2 = client.submit_request("GET", "/trailer-get");
    ASSERT_TRUE(s_get2 > 0);
    ASSERT_TRUE(client.pump_until([&]() { return client.response(s_get2).closed; }, 5000));
    EXPECT_EQ(client.response(s_get2).status, 200);
    EXPECT_TRUE(client.response(s_get2).header_value("cache-status").find("hit") !=
                std::string::npos);
    EXPECT_EQ(origin.get_count("/trailer-get"), 1u);

    client.close();
    server.shutdown_gracefully();
}

TEST(Http2, MadeYouResetServerInitiatedErrorsTriggerGoaway) {
    // V200-HIGH-04: Client forcing >100 server-initiated RST_STREAMs within 1s (without sending
    // any client RST_STREAM frames) must trigger GOAWAY(NGHTTP2_ENHANCE_YOUR_CALM).
    EphemeralPki pki;
    ASSERT_TRUE(pki.init());

    MockOrigin origin;
    ASSERT_TRUE(origin.start());

    auto cfg = std::make_shared<const config::Config>(make_tls_h2_config(origin.port(), pki));
    proxy::Server server(cfg);
    ASSERT_OK(server.start());

    H2TestClient client;
    ASSERT_TRUE(client.connect(server.bound_port(), pki.ca.cert_path, {"h2"},
                               /*disable_client_http_messaging=*/true));
    ASSERT_EQ(client.negotiated_alpn(), "h2");

    // Send 110 invalid streams (forbidden connection header) forcing server-initiated RST_STREAM.
    for (int i = 0; i < 110; ++i) {
        const int32_t sid = client.submit_request(
            "GET", std::format("/myr-{}", i), {{"connection", "close"}});
        ASSERT_TRUE(sid > 0);
        if (!client.flush_send()) break;
    }

    ASSERT_TRUE(
        client.pump_until([&]() { return client.got_goaway() || client.peer_closed(); }, 5000));
    EXPECT_TRUE(client.got_goaway());
    EXPECT_EQ(client.goaway_error_code(), static_cast<uint32_t>(NGHTTP2_ENHANCE_YOUR_CALM));
    EXPECT_GE(server.stats_snapshot().h2_rst_streams, 100ULL);
    EXPECT_GE(server.stats_snapshot().h2_goaway_sent, 1ULL);

    client.close();
    server.shutdown_gracefully();
}

TEST(Http2, MaxTotalH2StreamsCapRefusesExcessStreamsAndTracksGauge) {
    // v2.1.0: Per-worker max_total_h2_streams enforces a hard RSS cap across all H2 connections,
    // rejecting excess streams with NGHTTP2_REFUSED_STREAM and incrementing h2_stream_cap_rejects.
    EphemeralPki pki;
    ASSERT_TRUE(pki.init());

    MockOrigin origin;
    ASSERT_TRUE(origin.start());
    origin.set_delay_ms(150);

    auto cfg = make_tls_h2_config(origin.port(), pki, /*enable_h2=*/true, /*max_streams=*/16);
    cfg.server.max_total_h2_streams = 2;
    auto cfg_ptr = std::make_shared<const config::Config>(std::move(cfg));

    proxy::Server server(cfg_ptr);
    ASSERT_OK(server.start());

    H2TestClient c1;
    H2TestClient c2;
    ASSERT_TRUE(c1.connect(server.bound_port(), pki.ca.cert_path, {"h2"}));
    ASSERT_TRUE(c2.connect(server.bound_port(), pki.ca.cert_path, {"h2"}));
    ASSERT_EQ(c1.negotiated_alpn(), "h2");
    ASSERT_EQ(c2.negotiated_alpn(), "h2");

    // Submit 2 concurrent streams on c1 (filling the worker cap of 2) and 3 on c2.
    const int32_t s1 = c1.submit_request("GET", "/cap-a1");
    const int32_t s2 = c1.submit_request("GET", "/cap-a2");
    ASSERT_TRUE(s1 > 0 && s2 > 0);
    ASSERT_TRUE(c1.flush_send());

    // Wait until worker adopts c1's 2 virtual streams before c2 fires.
    for (int i = 0; i < 40 && server.stats_snapshot().active_h2_streams < 2; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    EXPECT_EQ(server.stats_snapshot().active_h2_streams, 2LL);

    std::vector<int32_t> c2_sids;
    for (int i = 0; i < 3; ++i) {
        const int32_t sid = c2.submit_request("GET", std::format("/cap-b{}", i));
        ASSERT_TRUE(sid > 0);
        c2_sids.push_back(sid);
    }
    ASSERT_TRUE(c2.flush_send());

    ASSERT_TRUE(c2.pump_until([&]() {
        for (int32_t sid : c2_sids) {
            if (!c2.response(sid).closed) return false;
        }
        return true;
    }, 5000));
    ASSERT_TRUE(c1.pump_until([&]() {
        return c1.response(s1).closed && c1.response(s2).closed;
    }, 5000));

    EXPECT_EQ(c1.response(s1).status, 200);
    EXPECT_EQ(c1.response(s2).status, 200);

    int refused = 0;
    for (int32_t sid : c2_sids) {
        const auto& r = c2.response(sid);
        if (r.got_rst && r.rst_error_code == static_cast<uint32_t>(NGHTTP2_REFUSED_STREAM)) {
            ++refused;
        }
    }
    EXPECT_EQ(refused, 3);

    const StatsSnapshot snap = server.stats_snapshot();
    EXPECT_GE(snap.h2_stream_cap_rejects, 3ULL);
    EXPECT_EQ(snap.active_h2_streams, 0LL);

    c1.close();
    c2.close();
    server.shutdown_gracefully();
}

TEST(Http2, TwoPhaseGoawayGracefulDrainCompletesInflightAndSendsBothGoaways) {
    // v2.1.0 RFC 9113 §6.8: Graceful shutdown sends Phase 1 GOAWAY(2^31-1) + PING, waits for
    // PING ACK (or 250ms grace), then sends Phase 2 GOAWAY(last_proc_stream_id) while allowing
    // in-flight streams to complete cleanly.
    EphemeralPki pki;
    ASSERT_TRUE(pki.init());

    MockOrigin origin;
    ASSERT_TRUE(origin.start());
    origin.set_delay_ms(150);

    auto cfg = make_tls_h2_config(origin.port(), pki);
    cfg.server.shutdown_grace = std::chrono::milliseconds(3000);
    auto cfg_ptr = std::make_shared<const config::Config>(std::move(cfg));

    proxy::Server server(cfg_ptr);
    ASSERT_OK(server.start());

    H2TestClient client;
    ASSERT_TRUE(client.connect(server.bound_port(), pki.ca.cert_path, {"h2"}));
    ASSERT_EQ(client.negotiated_alpn(), "h2");

    const int32_t sid = client.submit_request("GET", "/drain-inflight");
    ASSERT_TRUE(sid > 0);
    ASSERT_TRUE(client.flush_send());

    // Give the worker a moment to adopt the stream and dial origin, then initiate graceful drain.
    std::this_thread::sleep_for(std::chrono::milliseconds(30));
    std::thread drain_thr([&]() { server.shutdown_gracefully(); });

    ASSERT_TRUE(client.pump_until(
        [&]() { return client.response(sid).closed && client.peer_closed(); }, 5000));
    drain_thr.join();

    EXPECT_EQ(client.response(sid).status, 200);
    EXPECT_FALSE(client.response(sid).got_rst);
    EXPECT_TRUE(client.got_goaway());
    EXPECT_EQ(client.goaway_error_code(), static_cast<uint32_t>(NGHTTP2_NO_ERROR));

    const auto& ids = client.goaway_last_stream_ids();
    ASSERT_GE(ids.size(), 2u);
    EXPECT_EQ(ids.front(), static_cast<int32_t>(0x7fffffff));
    EXPECT_GE(ids.back(), sid);
    EXPECT_LT(ids.back(), static_cast<int32_t>(0x7fffffff));

    EXPECT_GE(server.stats_snapshot().h2_goaway_sent, 2ULL);

    client.close();
}

TEST(Http2, V221DeferredBodylessStreamsEnforceCapAndHeaderTimeout) {
    // v2.2.1 (#128 High #1 & Med #1): Bodyless GET without END_STREAM must count immediately
    // against max_total_h2_streams + active_h2_streams, enforce client_header_timeout on
    // completion, and REFUSED_STREAM rejections must not kill healthy peer connections.
    EphemeralPki pki;
    ASSERT_TRUE(pki.init());

    MockOrigin origin;
    ASSERT_TRUE(origin.start());

    auto cfg = make_tls_h2_config(origin.port(), pki, /*enable_h2=*/true, /*max_streams=*/16);
    cfg.server.max_total_h2_streams = 2;
    cfg.limits.client_header_timeout = std::chrono::milliseconds(400);
    auto cfg_ptr = std::make_shared<const config::Config>(std::move(cfg));

    proxy::Server server(cfg_ptr);
    ASSERT_OK(server.start());

    H2TestClient c1;
    H2TestClient c2;
    ASSERT_TRUE(c1.connect(server.bound_port(), pki.ca.cert_path, {"h2"}));
    ASSERT_TRUE(c2.connect(server.bound_port(), pki.ca.cert_path, {"h2"}));

    // Open 2 deferred bodyless GET streams (no END_STREAM) on c1 -> saturates cap of 2!
    const int32_t d1 = c1.submit_deferred_get_without_end_stream("/defer-1");
    const int32_t d2 = c1.submit_deferred_get_without_end_stream("/defer-2");
    ASSERT_TRUE(d1 > 0 && d2 > 0);
    ASSERT_TRUE(c1.flush_send());

    for (int i = 0; i < 60 && server.stats_snapshot().active_h2_streams < 2; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    EXPECT_EQ(server.stats_snapshot().active_h2_streams, 2LL);

    // c2 opens a stream while cap is full -> REFUSED_STREAM, c2 stays healthy (no GOAWAY)!
    const int32_t s_ref = c2.submit_request("GET", "/refused-while-deferred");
    ASSERT_TRUE(s_ref > 0);
    ASSERT_TRUE(c2.pump_until([&]() { return c2.response(s_ref).closed; }, 3000));
    EXPECT_TRUE(c2.response(s_ref).got_rst);
    EXPECT_EQ(c2.response(s_ref).rst_error_code, static_cast<uint32_t>(NGHTTP2_REFUSED_STREAM));
    EXPECT_FALSE(c2.got_goaway());
    EXPECT_GE(server.stats_snapshot().h2_stream_cap_rejects, 1ULL);

    // Wait for deferred bodyless streams on c1 to hit client_header_timeout (400ms) & reap.
    ASSERT_TRUE(c1.pump_until(
        [&]() { return c1.response(d1).closed && c1.response(d2).closed; }, 4000));
    EXPECT_TRUE(c1.response(d1).got_rst);
    EXPECT_TRUE(c1.response(d2).got_rst);

    for (int i = 0; i < 60 && server.stats_snapshot().active_h2_streams > 0; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    EXPECT_EQ(server.stats_snapshot().active_h2_streams, 0LL);

    // Now c2's subsequent normal GET succeeds cleanly!
    const int32_t s_ok = c2.submit_request("GET", "/after-deferred-reap");
    ASSERT_TRUE(s_ok > 0);
    ASSERT_TRUE(c2.pump_until([&]() { return c2.response(s_ok).closed; }, 4000));
    EXPECT_EQ(c2.response(s_ok).status, 200);
    EXPECT_FALSE(c2.response(s_ok).got_rst);

    c1.close();
    c2.close();
    server.shutdown_gracefully();
}

TEST(Http2, V221TwoPhaseGoawaySameTickHeadersAndPingAckSurvives) {
    // v2.2.1 (#128 High #2): An in-flight HEADERS frame arriving in the same read tick ahead of
    // Phase-1's PING(ACK, kDrainPingOpaque) is admitted into streams_ and promised by Phase-2's
    // GOAWAY(last_proc_stream_id) -> must complete with 200 OK instead of REFUSED_STREAM.
    EphemeralPki pki;
    ASSERT_TRUE(pki.init());

    MockOrigin origin;
    ASSERT_TRUE(origin.start());
    origin.set_delay_ms(120);

    auto cfg = make_tls_h2_config(origin.port(), pki);
    cfg.server.shutdown_grace = std::chrono::milliseconds(3000);
    auto cfg_ptr = std::make_shared<const config::Config>(std::move(cfg));

    proxy::Server server(cfg_ptr);
    ASSERT_OK(server.start());

    // Disable automatic PING ACK so we can coalesce HEADERS(stream 3) + PING(ACK) into one write!
    H2TestClient client;
    ASSERT_TRUE(client.connect(server.bound_port(), pki.ca.cert_path, {"h2"},
                               /*disable_client_http_messaging=*/false,
                               /*disable_auto_ping_ack=*/true));
    ASSERT_EQ(client.negotiated_alpn(), "h2");

    const int32_t s1 = client.submit_request("GET", "/phase1-first");
    ASSERT_TRUE(s1 > 0);
    ASSERT_TRUE(client.flush_send());

    // Pre-serialize an in-flight HEADERS(s3) frame BEFORE the client observes GOAWAY (simulating
    // a real 1-RTT network race where s3 was already on the wire when Phase-1 GOAWAY fired).
    std::vector<uint8_t> wire;
    const int32_t s3 = client.submit_request("GET", "/phase1-same-tick");
    ASSERT_TRUE(s3 > s1);
    ASSERT_TRUE(client.collect_send_bytes(wire));
    ASSERT_FALSE(wire.empty());

    std::this_thread::sleep_for(std::chrono::milliseconds(25));
    std::thread drain_thr([&]() { server.shutdown_gracefully(); });

    // Wait for Phase-1 GOAWAY(0x7fffffff) and drain PING from server.
    ASSERT_TRUE(client.pump_until(
        [&]() { return client.got_goaway() && client.got_server_ping(); }, 4000));
    ASSERT_FALSE(client.goaway_last_stream_ids().empty());
    EXPECT_EQ(client.goaway_last_stream_ids().front(), static_cast<int32_t>(0x7fffffff));

    // Append PING(ACK, drain opaque) right behind the in-flight HEADERS(s3) and deliver BOTH in
    // ONE SSL_write so server processes HEADERS(s3) followed by PING(ACK) in one mem_recv() tick!
    ASSERT_TRUE(client.submit_ping_ack(client.last_server_ping_opaque()));
    ASSERT_TRUE(client.collect_send_bytes(wire));
    ASSERT_TRUE(client.write_raw_wire(wire));

    ASSERT_TRUE(client.pump_until(
        [&]() { return client.response(s1).closed && client.response(s3).closed; }, 5000));
    drain_thr.join();

    EXPECT_EQ(client.response(s1).status, 200);
    EXPECT_FALSE(client.response(s1).got_rst);
    EXPECT_EQ(client.response(s3).status, 200);
    EXPECT_FALSE(client.response(s3).got_rst);
    EXPECT_TRUE(client.response(s3).body.find("/phase1-same-tick") != std::string::npos);

    client.close();
}

TEST(Http2, V221UnsolicitedPingAckFloodTriggersGoawayEnhanceYourCalm) {
    // v2.2.1 (#128 Med #2): Unsolicited PING(ACK) frames must be charged to the control-frame
    // rate limiter (>200/s triggers GOAWAY(NGHTTP2_ENHANCE_YOUR_CALM)).
    EphemeralPki pki;
    ASSERT_TRUE(pki.init());

    MockOrigin origin;
    ASSERT_TRUE(origin.start());

    auto cfg = std::make_shared<const config::Config>(make_tls_h2_config(origin.port(), pki));
    proxy::Server server(cfg);
    ASSERT_OK(server.start());

    H2TestClient client;
    ASSERT_TRUE(client.connect(server.bound_port(), pki.ca.cert_path, {"h2"}));
    ASSERT_EQ(client.negotiated_alpn(), "h2");

    const std::array<uint8_t, 8> bogus{'f', 'l', 'o', 'o', 'd', 'p', 'n', 'g'};
    for (int i = 0; i < 220; ++i) {
        ASSERT_TRUE(client.submit_ping_ack(bogus));
    }
    (void)client.flush_send();

    ASSERT_TRUE(
        client.pump_until([&]() { return client.got_goaway() || client.peer_closed(); }, 5000));
    EXPECT_TRUE(client.got_goaway());
    EXPECT_EQ(client.goaway_error_code(), static_cast<uint32_t>(NGHTTP2_ENHANCE_YOUR_CALM));

    client.close();
    server.shutdown_gracefully();
}

TEST(Http2, V30NativeClientSinkZeroCopyCachedStreamingAnd206Range) {
    EphemeralPki pki;
    ASSERT_TRUE(pki.init());

    MockOrigin origin;
    ASSERT_TRUE(origin.start());

    auto cfg = make_tls_h2_config(origin.port(), pki);
    cfg.cache.serve_range_from_cache = true;
    auto cfg_ptr = std::make_shared<const config::Config>(std::move(cfg));
    proxy::Server server(cfg_ptr);
    ASSERT_OK(server.start());

    H2TestClient client;
    ASSERT_TRUE(client.connect(server.bound_port(), pki.ca.cert_path, {"h2"}));
    ASSERT_EQ(client.negotiated_alpn(), "h2");

    std::string expected_192k(192u * 1024u, '\0');
    for (size_t i = 0; i < expected_192k.size(); ++i) {
        expected_192k[i] = static_cast<char>('A' + (i % 26));
    }

    // 1. Cold cache miss populates 192 KiB object via native H2StreamSink.
    const int32_t s1 = client.submit_request("GET", "/large-192k");
    ASSERT_TRUE(s1 > 0);
    ASSERT_TRUE(client.pump_until([&]() { return client.response(s1).closed; }, 5000));
    EXPECT_EQ(client.response(s1).status, 200);
    EXPECT_EQ(client.response(s1).body, expected_192k);
    EXPECT_EQ(origin.get_count("/large-192k"), 1u);

    // 2. Warm cached hit served zero-copy from pinned StoredResponse in data_source_read_cb.
    const int32_t s2 = client.submit_request("GET", "/large-192k");
    ASSERT_TRUE(s2 > 0);
    ASSERT_TRUE(client.pump_until([&]() { return client.response(s2).closed; }, 5000));
    EXPECT_EQ(client.response(s2).status, 200);
    EXPECT_EQ(client.response(s2).body, expected_192k);
    EXPECT_TRUE(client.response(s2).header_value("cache-status").find("hit") != std::string::npos);
    EXPECT_EQ(origin.get_count("/large-192k"), 1u);

    // 3. Single byte-range 206 Partial Content served zero-copy over HTTP/2!
    const int32_t s3 = client.submit_request("GET", "/large-192k", {{"range", "bytes=100-599"}});
    ASSERT_TRUE(s3 > 0);
    ASSERT_TRUE(client.pump_until([&]() { return client.response(s3).closed; }, 5000));
    EXPECT_EQ(client.response(s3).status, 206);
    EXPECT_EQ(client.response(s3).header_value("content-range"), "bytes 100-599/196608");
    EXPECT_EQ(client.response(s3).header_value("accept-ranges"), "bytes");
    EXPECT_EQ(client.response(s3).header_value("content-length"), "500");
    EXPECT_TRUE(client.response(s3).header_value("cache-status").find("hit") != std::string::npos);
    EXPECT_EQ(client.response(s3).body, expected_192k.substr(100, 500));
    EXPECT_EQ(origin.get_count("/large-192k"), 1u);

    // 4. Suffix byte-range 206 Partial Content over HTTP/2.
    const int32_t s4 = client.submit_request("GET", "/large-192k", {{"range", "bytes=-256"}});
    ASSERT_TRUE(s4 > 0);
    ASSERT_TRUE(client.pump_until([&]() { return client.response(s4).closed; }, 5000));
    EXPECT_EQ(client.response(s4).status, 206);
    EXPECT_EQ(client.response(s4).header_value("content-range"), "bytes 196352-196607/196608");
    EXPECT_EQ(client.response(s4).body, expected_192k.substr(expected_192k.size() - 256));
    EXPECT_EQ(origin.get_count("/large-192k"), 1u);

    // 5. Unsatisfiable byte-range 416 Range Not Satisfiable over HTTP/2.
    const int32_t s5 = client.submit_request("GET", "/large-192k", {{"range", "bytes=999999-"}});
    ASSERT_TRUE(s5 > 0);
    ASSERT_TRUE(client.pump_until([&]() { return client.response(s5).closed; }, 5000));
    EXPECT_EQ(client.response(s5).status, 416);
    EXPECT_EQ(client.response(s5).header_value("content-range"), "bytes */196608");
    EXPECT_EQ(client.response(s5).header_value("content-length"), "0");
    EXPECT_TRUE(client.response(s5).body.empty());
    EXPECT_EQ(origin.get_count("/large-192k"), 1u);

    // 6. Streaming passthrough (no-store 192 KiB) via H2StreamSink backpressured body path.
    const int32_t s6 = client.submit_request("GET", "/large-192k-nostore");
    ASSERT_TRUE(s6 > 0);
    ASSERT_TRUE(client.pump_until([&]() { return client.response(s6).closed; }, 5000));
    EXPECT_EQ(client.response(s6).status, 200);
    EXPECT_EQ(client.response(s6).body, expected_192k);
    EXPECT_TRUE(client.response(s6).header_value("cache-status").find("fwd=miss") !=
                std::string::npos);

    client.close();
    server.shutdown_gracefully();
}

namespace {

// Minimal local TLS origin supporting both HTTP/2 (libnghttp2) and HTTP/1.1 ALPN for
// end-to-end upstream.http2=true multiplexing + cache + ALPN fallback verification.
class MockTlsH2Origin {
public:
    std::vector<std::string> alpn_protocols{"h2", "http/1.1"};
    std::atomic<uint32_t> accepted_conns{0};
    std::atomic<uint32_t> h2_conns{0};
    std::atomic<uint32_t> h2_requests{0};
    std::atomic<uint32_t> h1_requests{0};
    bool drop_after_post_received{false};
    size_t large_stream_bytes{0};

    ~MockTlsH2Origin() { stop(); }

    bool start(const std::string& cert_path, const std::string& key_path) {
        auto wire = net::encode_alpn_wire(alpn_protocols);
        if (!wire) return false;
        alpn_wire_ = std::move(*wire);

        ssl_ctx_ = UniqueSslCtx(SSL_CTX_new(TLS_server_method()));
        if (!ssl_ctx_) return false;
        SSL_CTX_set_min_proto_version(ssl_ctx_.get(), TLS1_2_VERSION);
        if (SSL_CTX_use_certificate_chain_file(ssl_ctx_.get(), cert_path.c_str()) != 1) return false;
        if (SSL_CTX_use_PrivateKey_file(ssl_ctx_.get(), key_path.c_str(), SSL_FILETYPE_PEM) != 1)
            return false;
        SSL_CTX_set_alpn_select_cb(ssl_ctx_.get(), &MockTlsH2Origin::alpn_cb, this);

        listen_fd_ = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (listen_fd_ < 0) return false;
        int one = 1;
        ::setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        sockaddr_in sin{};
        sin.sin_family = AF_INET;
        sin.sin_addr.s_addr = ::htonl(INADDR_LOOPBACK);
        sin.sin_port = 0;
        if (::bind(listen_fd_, reinterpret_cast<const sockaddr*>(&sin), sizeof(sin)) != 0)
            return false;
        if (::listen(listen_fd_, 32) != 0) return false;
        socklen_t slen = sizeof(sin);
        if (::getsockname(listen_fd_, reinterpret_cast<sockaddr*>(&sin), &slen) != 0) return false;
        port_ = ::ntohs(sin.sin_port);
        running_.store(true, std::memory_order_release);
        accept_thread_ = std::thread([this]() { accept_loop(); });
        return true;
    }

    [[nodiscard]] uint16_t port() const noexcept { return port_; }

    void stop() {
        running_.store(false, std::memory_order_release);
        if (accept_thread_.joinable()) accept_thread_.join();
        std::vector<std::thread> workers;
        {
            std::lock_guard<std::mutex> lk(mu_);
            workers.swap(conn_threads_);
        }
        for (auto& t : workers) {
            if (t.joinable()) t.join();
        }
        if (listen_fd_ >= 0) {
            ::close(listen_fd_);
            listen_fd_ = -1;
        }
        ssl_ctx_.reset();
    }

private:
    struct Stream {
        std::string method;
        std::string path;
        std::string body;
        size_t off{0};
    };
    struct ConnCtx {
        MockTlsH2Origin* self{nullptr};
        uint32_t conn_seq{0};
        std::unordered_map<int32_t, std::unique_ptr<Stream>> streams;
    };

    static int alpn_cb(SSL*,
                       const unsigned char** out,
                       unsigned char* outlen,
                       const unsigned char* in,
                       unsigned int inlen,
                       void* arg) noexcept {
        auto* self = static_cast<MockTlsH2Origin*>(arg);
        if (!self || self->alpn_wire_.empty()) return SSL_TLSEXT_ERR_NOACK;
        unsigned char* sel = nullptr;
        if (SSL_select_next_proto(&sel, outlen, self->alpn_wire_.data(),
                                  static_cast<unsigned int>(self->alpn_wire_.size()), in,
                                  inlen) == OPENSSL_NPN_NEGOTIATED &&
            sel != nullptr) {
            *out = sel;
            return SSL_TLSEXT_ERR_OK;
        }
        return SSL_TLSEXT_ERR_NOACK;
    }

    static nghttp2_nv nv(std::string_view k, std::string_view v) noexcept {
        nghttp2_nv n{};
        n.name = const_cast<uint8_t*>(reinterpret_cast<const uint8_t*>(k.data()));
        n.value = const_cast<uint8_t*>(reinterpret_cast<const uint8_t*>(v.data()));
        n.namelen = k.size();
        n.valuelen = v.size();
        return n;
    }

    static int on_begin_hdrs(nghttp2_session*, const nghttp2_frame* f, void* ud) {
        auto* ctx = static_cast<ConnCtx*>(ud);
        if (f->hd.type == NGHTTP2_HEADERS && f->headers.cat == NGHTTP2_HCAT_REQUEST) {
            ctx->streams.emplace(f->hd.stream_id, std::make_unique<Stream>());
        }
        return 0;
    }

    static int on_hdr(nghttp2_session*,
                      const nghttp2_frame* f,
                      const uint8_t* k,
                      size_t kl,
                      const uint8_t* v,
                      size_t vl,
                      uint8_t,
                      void* ud) {
        auto* ctx = static_cast<ConnCtx*>(ud);
        auto it = ctx->streams.find(f->hd.stream_id);
        if (it == ctx->streams.end()) return 0;
        const std::string_view ks(reinterpret_cast<const char*>(k), kl);
        const std::string_view vs(reinterpret_cast<const char*>(v), vl);
        if (ks == ":method") it->second->method = std::string(vs);
        else if (ks == ":path") it->second->path = std::string(vs);
        return 0;
    }

    static ssize_t read_cb(nghttp2_session*,
                           int32_t sid,
                           uint8_t* buf,
                           size_t len,
                           uint32_t* flags,
                           nghttp2_data_source*,
                           void* ud) {
        auto* ctx = static_cast<ConnCtx*>(ud);
        auto it = ctx->streams.find(sid);
        if (it == ctx->streams.end()) return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
        auto& st = *it->second;
        const size_t take = std::min(len, st.body.size() - st.off);
        if (take > 0) {
            std::memcpy(buf, st.body.data() + st.off, take);
            st.off += take;
        }
        if (st.off == st.body.size()) *flags |= NGHTTP2_DATA_FLAG_EOF;
        return static_cast<ssize_t>(take);
    }

    static int on_frame(nghttp2_session* sess, const nghttp2_frame* f, void* ud) {
        auto* ctx = static_cast<ConnCtx*>(ud);
        if ((f->hd.type == NGHTTP2_HEADERS || f->hd.type == NGHTTP2_DATA) &&
            (f->hd.flags & NGHTTP2_FLAG_END_STREAM) != 0u) {
            auto it = ctx->streams.find(f->hd.stream_id);
            if (it == ctx->streams.end()) return 0;
            ctx->self->h2_requests.fetch_add(1, std::memory_order_relaxed);
            auto& st = *it->second;
            if (ctx->self->drop_after_post_received && st.method == "POST") {
                return NGHTTP2_ERR_CALLBACK_FAILURE;
            }
            if (ctx->self->large_stream_bytes > 0 && st.path.starts_with("/stream")) {
                st.body.assign(ctx->self->large_stream_bytes, 'B');
                const std::string cl = std::to_string(st.body.size());
                std::array<nghttp2_nv, 4> hdrs{
                    nv(":status", "200"),
                    nv("content-type", "application/octet-stream"),
                    nv("cache-control", "no-store"),
                    nv("content-length", cl),
                };
                nghttp2_data_provider prd{};
                prd.read_callback = &MockTlsH2Origin::read_cb;
                (void)nghttp2_submit_response(sess, f->hd.stream_id, hdrs.data(), hdrs.size(), &prd);
                return 0;
            }
            st.body = std::format("h2-origin conn={} path={}", ctx->conn_seq, st.path);
            const std::string cl = std::to_string(st.body.size());
            std::array<nghttp2_nv, 4> hdrs{
                nv(":status", "200"),
                nv("content-type", "text/plain"),
                nv("cache-control", "public, max-age=60"),
                nv("content-length", cl),
            };
            nghttp2_data_provider prd{};
            prd.read_callback = &MockTlsH2Origin::read_cb;
            (void)nghttp2_submit_response(sess, f->hd.stream_id, hdrs.data(), hdrs.size(), &prd);
        }
        return 0;
    }

    static int on_close(nghttp2_session*, int32_t sid, uint32_t, void* ud) {
        static_cast<ConnCtx*>(ud)->streams.erase(sid);
        return 0;
    }

    void accept_loop() {
        while (running_.load(std::memory_order_acquire)) {
            struct pollfd pfd{.fd = listen_fd_, .events = POLLIN, .revents = 0};
            if (::poll(&pfd, 1, 20) <= 0) continue;
            while (running_.load(std::memory_order_acquire)) {
                int cfd = ::accept4(listen_fd_, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
                if (cfd < 0) break;
                const uint32_t seq = accepted_conns.fetch_add(1, std::memory_order_acq_rel) + 1;
                std::lock_guard<std::mutex> lk(mu_);
                conn_threads_.emplace_back([this, cfd, seq]() { serve_conn(cfd, seq); });
            }
        }
    }

    void serve_conn(int fd, uint32_t conn_seq) {
        UniqueFd ufd(fd);
        UniqueSsl ssl(SSL_new(ssl_ctx_.get()));
        if (!ssl) return;
        SSL_set_fd(ssl.get(), ufd.get());

        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while (running_.load(std::memory_order_acquire)) {
            const int rc = SSL_accept(ssl.get());
            if (rc == 1) break;
            const int err = SSL_get_error(ssl.get(), rc);
            if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) return;
            if (std::chrono::steady_clock::now() > deadline) return;
            struct pollfd pfd{
                .fd = ufd.get(),
                .events = static_cast<short>(err == SSL_ERROR_WANT_WRITE ? POLLOUT : POLLIN),
                .revents = 0,
            };
            (void)::poll(&pfd, 1, 20);
        }
        if (!running_.load(std::memory_order_acquire)) return;

        const unsigned char* alpn = nullptr;
        unsigned int alpn_len = 0;
        SSL_get0_alpn_selected(ssl.get(), &alpn, &alpn_len);
        const std::string_view proto =
            alpn ? std::string_view(reinterpret_cast<const char*>(alpn), alpn_len)
                 : std::string_view{};

        if (proto != "h2") {
            serve_h1(ssl.get(), ufd.get(), conn_seq);
            return;
        }
        h2_conns.fetch_add(1, std::memory_order_acq_rel);
        serve_h2(ssl.get(), ufd.get(), conn_seq);
    }

    void serve_h1(SSL* ssl, int fd, uint32_t conn_seq) {
        std::string buf;
        char tmp[4096];
        while (running_.load(std::memory_order_acquire)) {
            const int n = SSL_read(ssl, tmp, sizeof(tmp));
            if (n > 0) {
                buf.append(tmp, static_cast<size_t>(n));
                const size_t pos = buf.find("\r\n\r\n");
                if (pos != std::string::npos) {
                    const size_t sp1 = buf.find(' ');
                    const size_t sp2 = (sp1 != std::string::npos) ? buf.find(' ', sp1 + 1)
                                                                  : std::string::npos;
                    const std::string path =
                        (sp1 != std::string::npos && sp2 != std::string::npos)
                            ? buf.substr(sp1 + 1, sp2 - sp1 - 1)
                            : "/";
                    buf.erase(0, pos + 4);
                    if (path != "/healthz") {
                        h1_requests.fetch_add(1, std::memory_order_relaxed);
                    }
                    const std::string body =
                        std::format("h1-fallback conn={} path={}", conn_seq, path);
                    const std::string resp = std::format(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                        "Cache-Control: public, max-age=60\r\nContent-Length: {}\r\n"
                        "Connection: close\r\n\r\n{}",
                        body.size(), body);
                    size_t off = 0;
                    while (off < resp.size() && running_.load(std::memory_order_acquire)) {
                        const int w =
                            SSL_write(ssl, resp.data() + off, static_cast<int>(resp.size() - off));
                        if (w > 0) {
                            off += static_cast<size_t>(w);
                        } else {
                            const int err = SSL_get_error(ssl, w);
                            if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) break;
                            struct pollfd pfd{.fd = fd, .events = POLLOUT, .revents = 0};
                            (void)::poll(&pfd, 1, 20);
                        }
                    }
                    return;
                }
            } else {
                const int err = SSL_get_error(ssl, n);
                if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) return;
                struct pollfd pfd{.fd = fd, .events = POLLIN, .revents = 0};
                (void)::poll(&pfd, 1, 20);
            }
        }
    }

    void serve_h2(SSL* ssl, int fd, uint32_t conn_seq) {
        ConnCtx ctx{.self = this, .conn_seq = conn_seq, .streams = {}};
        nghttp2_session_callbacks* raw_cbs = nullptr;
        if (nghttp2_session_callbacks_new(&raw_cbs) != 0) return;
        std::unique_ptr<nghttp2_session_callbacks, decltype(&nghttp2_session_callbacks_del)> cbs(
            raw_cbs, &nghttp2_session_callbacks_del);
        nghttp2_session_callbacks_set_on_begin_headers_callback(cbs.get(), on_begin_hdrs);
        nghttp2_session_callbacks_set_on_header_callback(cbs.get(), on_hdr);
        nghttp2_session_callbacks_set_on_frame_recv_callback(cbs.get(), on_frame);
        nghttp2_session_callbacks_set_on_stream_close_callback(cbs.get(), on_close);

        nghttp2_session* raw_sess = nullptr;
        if (nghttp2_session_server_new(&raw_sess, cbs.get(), &ctx) != 0) return;
        std::unique_ptr<nghttp2_session, decltype(&nghttp2_session_del)> sess(
            raw_sess, &nghttp2_session_del);

        nghttp2_settings_entry iv[1] = {{NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS, 100}};
        (void)nghttp2_submit_settings(sess.get(), NGHTTP2_FLAG_NONE, iv, 1);

        std::vector<uint8_t> out;
        size_t out_off = 0;
        uint8_t rbuf[16384];

        while (running_.load(std::memory_order_acquire)) {
            if (out_off == out.size()) {
                out.clear();
                out_off = 0;
                const uint8_t* ptr = nullptr;
                const ssize_t n = nghttp2_session_mem_send(sess.get(), &ptr);
                if (n < 0) break;
                if (n > 0) out.assign(ptr, ptr + n);
            }
            while (out_off < out.size()) {
                const int w = SSL_write(
                    ssl, out.data() + out_off, static_cast<int>(out.size() - out_off));
                if (w > 0) {
                    out_off += static_cast<size_t>(w);
                } else {
                    const int err = SSL_get_error(ssl, w);
                    if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) break;
                    return;
                }
            }
            const int r = SSL_read(ssl, rbuf, sizeof(rbuf));
            if (r > 0) {
                if (nghttp2_session_mem_recv(sess.get(), rbuf, static_cast<size_t>(r)) < 0) break;
                continue;
            }
            const int err = SSL_get_error(ssl, r);
            if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) break;
            short ev = POLLIN;
            if (out_off < out.size() || nghttp2_session_want_write(sess.get()) != 0) ev |= POLLOUT;
            struct pollfd pfd{.fd = fd, .events = ev, .revents = 0};
            (void)::poll(&pfd, 1, 15);
        }
    }

    std::vector<uint8_t> alpn_wire_;
    UniqueSslCtx ssl_ctx_;
    int listen_fd_{-1};
    uint16_t port_{0};
    std::atomic<bool> running_{false};
    std::thread accept_thread_;
    std::mutex mu_;
    std::vector<std::thread> conn_threads_;
};

} // namespace

TEST(Http2, V30UpstreamH2MultiplexingCachingAndAlpnFallback) {
    // Wave 3.3: End-to-end verification of opt-in upstream.http2=true:
    //  1. Concurrent client requests multiplex over a SINGLE TLS+H2 upstream connection.
    //  2. Responses from the H2 upstream are cached and served as hits without re-hitting origin.
    //  3. When an upstream with http2=true only negotiates http/1.1 ALPN, fallback to HTTP/1.1
    //     TLS succeeds transparently and caches cleanly.
    EphemeralPki pki;
    ASSERT_TRUE(pki.init());

    MockTlsH2Origin h2_origin;
    h2_origin.alpn_protocols = {"h2", "http/1.1"};
    ASSERT_TRUE(h2_origin.start(pki.server.cert_path, pki.server.key_path));

    MockTlsH2Origin h1_origin;
    h1_origin.alpn_protocols = {"http/1.1"};
    ASSERT_TRUE(h1_origin.start(pki.server.cert_path, pki.server.key_path));

    auto cfg = make_tls_h2_config(h2_origin.port(), pki);
    cfg.upstreams[0].tls = true;
    cfg.upstreams[0].http2 = true;
    cfg.upstreams[0].tls_verify = true;
    cfg.upstreams[0].tls_ca_file = pki.ca.cert_path;
    cfg.upstreams[0].tls_sni = "localhost";
    cfg.upstreams[0].health_check_interval = std::chrono::milliseconds(60000);

    config::UpstreamConfig u_fb = cfg.upstreams[0];
    u_fb.name = "fallback_h1";
    u_fb.servers = {config::EndpointAddr{.host = "127.0.0.1", .port = h1_origin.port()}};
    cfg.upstreams.push_back(std::move(u_fb));

    config::RouteConfig r_fb;
    r_fb.host = "*";
    r_fb.prefix = "/fallback";
    r_fb.upstream = "fallback_h1";
    r_fb.cache_enabled = true;
    cfg.routes.insert(cfg.routes.begin(), std::move(r_fb));

    auto cfg_ptr = std::make_shared<const config::Config>(std::move(cfg));
    proxy::Server server(cfg_ptr);
    ASSERT_OK(server.start());

    H2TestClient client;
    ASSERT_TRUE(client.connect(server.bound_port(), pki.ca.cert_path, {"h2"}));
    ASSERT_EQ(client.negotiated_alpn(), "h2");

    // 1. Fire 4 concurrent distinct requests to the H2 origin -> must multiplex over 1 TLS+H2 conn!
    std::vector<int32_t> sids;
    for (int i = 0; i < 4; ++i) {
        const int32_t sid = client.submit_request("GET", std::format("/mux-{}", i));
        ASSERT_TRUE(sid > 0);
        sids.push_back(sid);
    }
    ASSERT_TRUE(client.flush_send());
    ASSERT_TRUE(client.pump_until([&]() {
        for (int32_t sid : sids) {
            if (!client.response(sid).closed) return false;
        }
        return true;
    }, 5000));

    const std::string conn_prefix =
        client.response(sids[0]).body.substr(0, client.response(sids[0]).body.find(" path="));
    for (int i = 0; i < 4; ++i) {
        const auto& r = client.response(sids[static_cast<size_t>(i)]);
        EXPECT_EQ(r.status, 200);
        EXPECT_FALSE(r.got_rst);
        EXPECT_EQ(r.body, std::format("{} path=/mux-{}", conn_prefix, i));
    }
    EXPECT_EQ(h2_origin.h2_conns.load(), 1u);
    EXPECT_EQ(h2_origin.h2_requests.load(), 4u);

    // 2. Re-request /mux-0 -> must be served from cache (origin count stays at 4)!
    const int32_t s_hit = client.submit_request("GET", "/mux-0");
    ASSERT_TRUE(s_hit > 0);
    ASSERT_TRUE(client.pump_until([&]() { return client.response(s_hit).closed; }, 5000));
    EXPECT_EQ(client.response(s_hit).status, 200);
    EXPECT_EQ(client.response(s_hit).body, std::format("{} path=/mux-0", conn_prefix));
    EXPECT_TRUE(client.response(s_hit).header_value("cache-status").find("hit") !=
                std::string::npos);
    EXPECT_EQ(h2_origin.h2_requests.load(), 4u);

    // 3. Request /fallback/item -> origin only advertises http/1.1 ALPN -> clean fallback & cache!
    const uint32_t h1_before = h1_origin.h1_requests.load();
    const int32_t s_fb1 = client.submit_request("GET", "/fallback/item");
    ASSERT_TRUE(s_fb1 > 0);
    ASSERT_TRUE(client.pump_until([&]() { return client.response(s_fb1).closed; }, 5000));
    EXPECT_EQ(client.response(s_fb1).status, 200);
    EXPECT_TRUE(client.response(s_fb1).body.find("h1-fallback") != std::string::npos);
    EXPECT_TRUE(client.response(s_fb1).body.find("/fallback/item") != std::string::npos);
    EXPECT_EQ(h1_origin.h1_requests.load(), h1_before + 1u);

    const int32_t s_fb2 = client.submit_request("GET", "/fallback/item");
    ASSERT_TRUE(s_fb2 > 0);
    ASSERT_TRUE(client.pump_until([&]() { return client.response(s_fb2).closed; }, 5000));
    EXPECT_EQ(client.response(s_fb2).status, 200);
    EXPECT_TRUE(client.response(s_fb2).header_value("cache-status").find("hit") !=
                std::string::npos);
    EXPECT_EQ(h1_origin.h1_requests.load(), h1_before + 1u);

    client.close();
    server.shutdown_gracefully();
}

TEST(Http2, V301PartialTlsRecordNoLivelockAndForceAbortPendingClosedStreams) {
    // v3.0.1 (#205 #1, #2):
    // 1. A TLS+H2 client sending a partial TLS application record MUST NOT livelock the single
    //    worker thread at 100% CPU; a second client on the same worker still receives 200 OK.
    // 2. Sending HEADERS + RST_STREAM followed immediately by TCP RST (exercising
    //    pending_closed_streams_ inside force_abort_now()) MUST NOT trigger UAF under ASan.
    EphemeralPki pki;
    ASSERT_TRUE(pki.init());

    MockTlsH2Origin origin;
    origin.alpn_protocols = {"h2", "http/1.1"};
    ASSERT_TRUE(origin.start(pki.server.cert_path, pki.server.key_path));

    auto cfg = make_tls_h2_config(origin.port(), pki);
    cfg.server.workers = 1;
    cfg.upstreams[0].tls = true;
    cfg.upstreams[0].http2 = true;
    cfg.upstreams[0].tls_verify = true;
    cfg.upstreams[0].tls_ca_file = pki.ca.cert_path;
    cfg.upstreams[0].tls_sni = "localhost";
    cfg.upstreams[0].health_check_interval = std::chrono::milliseconds(60000);

    proxy::Server server(std::make_shared<const config::Config>(std::move(cfg)));
    ASSERT_OK(server.start());
    const uint16_t port = server.bound_port();

    // 1. Partial TLS record client on single-worker server.
    {
        H2TestClient bad_client;
        ASSERT_TRUE(bad_client.connect(port, pki.ca.cert_path, {"h2"}));
        ASSERT_EQ(bad_client.negotiated_alpn(), "h2");
        // Inject raw incomplete TLS application_data record header claiming 200 bytes.
        const uint8_t partial_rec[8] = {0x17, 0x03, 0x03, 0x00, 0xC8, 0xAA, 0xBB, 0xCC};
        ASSERT_EQ(::send(bad_client.raw_fd(), partial_rec, sizeof(partial_rec), MSG_NOSIGNAL),
                  static_cast<ssize_t>(sizeof(partial_rec)));

        // Healthy second H2 client on the SAME single worker must succeed promptly!
        H2TestClient good_client;
        ASSERT_TRUE(good_client.connect(port, pki.ca.cert_path, {"h2"}));
        const int32_t sid = good_client.submit_request("GET", "/no-livelock");
        ASSERT_TRUE(sid > 0);
        ASSERT_TRUE(good_client.pump_until([&]() { return good_client.response(sid).closed; }, 3000));
        EXPECT_EQ(good_client.response(sid).status, 200);
        good_client.close();
        bad_client.close();
    }

    // 2. Rapid HEADERS + RST_STREAM + hard TCP RST (SO_LINGER=0) to exercise pending_closed_streams_
    //    inside Http2ClientSession::force_abort_now() across multiple rounds under ASan.
    for (int round = 0; round < 5; ++round) {
        H2TestClient rst_client;
        ASSERT_TRUE(rst_client.connect(port, pki.ca.cert_path, {"h2"}));
        const int32_t sid = rst_client.submit_request("GET", std::format("/rst-abort-{}", round));
        ASSERT_TRUE(sid > 0);
        ASSERT_TRUE(rst_client.submit_rst(sid, NGHTTP2_CANCEL));
        ASSERT_TRUE(rst_client.flush_send());
        struct linger lg{.l_onoff = 1, .l_linger = 0};
        (void)::setsockopt(rst_client.raw_fd(), SOL_SOCKET, SO_LINGER, &lg, sizeof(lg));
        rst_client.close();
    }

    // Verify server stays completely healthy after hard RST storms.
    {
        H2TestClient check;
        ASSERT_TRUE(check.connect(port, pki.ca.cert_path, {"h2"}));
        const int32_t sid = check.submit_request("GET", "/post-rst-ok");
        ASSERT_TRUE(sid > 0);
        ASSERT_TRUE(check.pump_until([&]() { return check.response(sid).closed; }, 3000));
        EXPECT_EQ(check.response(sid).status, 200);
        check.close();
    }

    server.shutdown_gracefully();
}

TEST(Http2, V301H2UpstreamBackpressureAndPostNonRetry) {
    // v3.0.1 (#205 #4, #6; #204 #1):
    // 1. Non-idempotent POST sent to an H2 origin that drops the connection after receiving the
    //    request MUST NOT be retried on a second backend (even when max_retries = 2).
    // 2. Large (512 KiB) uncacheable H2 upstream stream completes cleanly with manual flow control
    //    backpressure when the downstream H2 client pauses reading.
    EphemeralPki pki;
    ASSERT_TRUE(pki.init());

    MockTlsH2Origin origin_drop;
    origin_drop.alpn_protocols = {"h2"};
    origin_drop.drop_after_post_received = true;
    ASSERT_TRUE(origin_drop.start(pki.server.cert_path, pki.server.key_path));

    MockTlsH2Origin origin_backup;
    origin_backup.alpn_protocols = {"h2"};
    ASSERT_TRUE(origin_backup.start(pki.server.cert_path, pki.server.key_path));

    MockTlsH2Origin origin_stream;
    origin_stream.alpn_protocols = {"h2"};
    origin_stream.large_stream_bytes = 512u * 1024u;
    ASSERT_TRUE(origin_stream.start(pki.server.cert_path, pki.server.key_path));

    auto cfg = make_tls_h2_config(origin_drop.port(), pki);
    cfg.server.workers = 1;
    cfg.upstreams[0].name = "post_cluster";
    cfg.upstreams[0].balancer = config::BalancerPolicy::RoundRobin;
    cfg.upstreams[0].max_retries = 2;
    cfg.upstreams[0].tls = true;
    cfg.upstreams[0].http2 = true;
    cfg.upstreams[0].tls_verify = true;
    cfg.upstreams[0].tls_ca_file = pki.ca.cert_path;
    cfg.upstreams[0].tls_sni = "localhost";
    cfg.upstreams[0].health_check_interval = std::chrono::milliseconds(60000);
    cfg.upstreams[0].servers = {
        config::EndpointAddr{.host = "127.0.0.1", .port = origin_drop.port()},
        config::EndpointAddr{.host = "127.0.0.1", .port = origin_backup.port()},
    };

    config::UpstreamConfig u_stream = cfg.upstreams[0];
    u_stream.name = "stream_cluster";
    u_stream.max_retries = 0;
    u_stream.servers = {config::EndpointAddr{.host = "127.0.0.1", .port = origin_stream.port()}};
    cfg.upstreams.push_back(std::move(u_stream));

    cfg.routes[0].upstream = "post_cluster";
    cfg.routes.insert(cfg.routes.begin(), config::RouteConfig{
        .host = "*",
        .prefix = "/stream",
        .upstream = "stream_cluster",
        .cache_enabled = false,
    });

    proxy::Server server(std::make_shared<const config::Config>(std::move(cfg)));
    ASSERT_OK(server.start());
    const uint16_t port = server.bound_port();

    H2TestClient client;
    ASSERT_TRUE(client.connect(port, pki.ca.cert_path, {"h2"}));

    // 1. Send POST to /mutate (first RR backend is origin_drop). Origin receives POST and drops;
    //    proxy MUST return 502 and MUST NOT replay POST to origin_backup!
    {
        const int32_t sid = client.submit_request("POST", "/mutate");
        ASSERT_TRUE(sid > 0);
        ASSERT_TRUE(client.pump_until([&]() { return client.response(sid).closed; }, 5000));
        EXPECT_EQ(client.response(sid).status, 502);
        EXPECT_EQ(origin_drop.h2_requests.load(), 1u);
        EXPECT_EQ(origin_backup.h2_requests.load(), 0u);
    }

    // 2. Stream 512 KiB uncacheable response from H2 origin with brief client read pause.
    {
        const int32_t sid = client.submit_request("GET", "/stream/big");
        ASSERT_TRUE(sid > 0);
        ASSERT_TRUE(client.flush_send());
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
        ASSERT_TRUE(client.pump_until([&]() { return client.response(sid).closed; }, 5000));
        EXPECT_EQ(client.response(sid).status, 200);
        EXPECT_EQ(client.response(sid).body.size(), 512u * 1024u);
    }

    client.close();
    server.shutdown_gracefully();
}

TEST(Http2, V302HalfClosedLocalStreamReclaimsSlotsAndConnWindow) {
    // v3.0.2 (#228 #2):
    // 1. Early local responses (405 on TRACE, 413 on oversized lengthless POST) while client has
    //    NOT sent END_STREAM (!req_eof) MUST emit RST_STREAM(NO_ERROR) via on_frame_send_cb so
    //    streams_ and active_h2_streams_ are reclaimed immediately (never wedging worker cap).
    // 2. Oversized lengthless POST uploads exceeding max_request_body_bytes across >512 KiB total
    //    MUST reclaim st.req_unconsumed_h2_data + len on the connection flow-control window.
    EphemeralPki pki;
    ASSERT_TRUE(pki.init());

    MockOrigin origin;
    ASSERT_TRUE(origin.start());

    auto cfg = make_tls_h2_config(origin.port(), pki, /*enable_h2=*/true, /*max_streams=*/16);
    cfg.server.workers = 1;
    cfg.server.max_total_h2_streams = 2;
    cfg.limits.max_request_body_bytes = 64u * 1024u;
    auto cfg_ptr = std::make_shared<const config::Config>(std::move(cfg));

    proxy::Server server(cfg_ptr);
    ASSERT_OK(server.start());

    H2TestClient client;
    ASSERT_TRUE(client.connect(server.bound_port(), pki.ca.cert_path, {"h2"}));
    ASSERT_EQ(client.negotiated_alpn(), "h2");

    // 1. Send 6 TRACE requests with hold_open=true (no client END_STREAM) under worker cap = 2.
    //    Each receives 405 + RST_STREAM(NO_ERROR) and frees its active_h2_streams slot immediately.
    for (int i = 0; i < 6; ++i) {
        const int32_t sid = client.submit_custom_request(
            "TRACE", std::format("/trace-{}", i), "localhost", {}, "", false, /*hold_open=*/true);
        ASSERT_TRUE(sid > 0);
        ASSERT_TRUE(client.pump_until([&]() { return client.response(sid).closed; }, 4000));
        EXPECT_EQ(client.response(sid).status, 405);
    }

    // 2. Send 10 oversized lengthless POST uploads (80 KiB each = 800 KiB > 512 KiB kConnLocalWindow)
    //    with hold_open=true (no client END_STREAM). Every stream returns 413 and reclaims both
    //    active_h2_streams and connection flow-control window so none wedge.
    const std::string big_chunk(80u * 1024u, 'X');
    for (int i = 0; i < 10; ++i) {
        const int32_t sid = client.submit_custom_request(
            "POST", std::format("/big-413-{}", i), "localhost", {}, big_chunk,
            /*include_content_length=*/false, /*hold_open=*/true);
        ASSERT_TRUE(sid > 0);
        ASSERT_TRUE(client.pump_until([&]() { return client.response(sid).closed; }, 4000));
        EXPECT_EQ(client.response(sid).status, 413);
    }

    for (int i = 0; i < 40 && server.stats_snapshot().active_h2_streams > 0; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    EXPECT_EQ(server.stats_snapshot().active_h2_streams, 0LL);

    // Subsequent normal request succeeds cleanly on the same connection.
    const int32_t s_ok = client.submit_request("GET", "/after-reclaim-ok");
    ASSERT_TRUE(s_ok > 0);
    ASSERT_TRUE(client.pump_until([&]() { return client.response(s_ok).closed; }, 4000));
    EXPECT_EQ(client.response(s_ok).status, 200);
    EXPECT_FALSE(client.response(s_ok).got_rst);

    client.close();
    server.shutdown_gracefully();
}

TEST(Http2, V302ShieldMaxContentLengthOnLengthlessDataAndHostVaryParity) {
    // v3.0.2 (#226 #5, #229 #2):
    // 1. On lengthless H2 DATA jumping directly past global max_request_body_bytes, a tighter
    //    Shield max_content_length rule enforces its status/counter (403 + shield_rule_blocked)
    //    before global 413.
    // 2. Shield header_name="Host" rules match H2 :authority identically to HTTP/1.1 Host.
    // 3. Vary: Host shares identical cache keys between HTTP/1.1 and HTTP/2 clients.
    EphemeralPki pki;
    ASSERT_TRUE(pki.init());

    MockOrigin origin;
    ASSERT_TRUE(origin.start());

    auto cfg = make_tls_h2_config(origin.port(), pki);
    cfg.server.workers = 1;
    cfg.limits.max_request_body_bytes = 1024;
    cfg.shield.enabled = true;
    cfg.shield.mode = config::ShieldMode::Enforce;

    config::ShieldRuleConfig body_rule;
    body_rule.name = "h2_tight_body";
    body_rule.route_prefix = "/shield-upload";
    body_rule.max_content_length = 64;
    body_rule.status = 403;
    cfg.shield.rules.push_back(std::move(body_rule));

    config::ShieldRuleConfig host_rule;
    host_rule.name = "h2_block_host";
    host_rule.header_name = "Host";
    host_rule.header_contains = {"blocked.example"};
    host_rule.status = 403;
    cfg.shield.rules.push_back(std::move(host_rule));

    proxy::Server server(std::make_shared<const config::Config>(std::move(cfg)));
    ASSERT_OK(server.start());
    const uint16_t port = server.bound_port();

    H2TestClient h2;
    ASSERT_TRUE(h2.connect(port, pki.ca.cert_path, {"h2"}));
    ASSERT_EQ(h2.negotiated_alpn(), "h2");

    // 1. Lengthless H2 POST with 2048B DATA (> global 1024B AND > tighter Shield 64B) -> 403!
    {
        const uint64_t before = server.stats_snapshot().shield_rule_blocked;
        const int32_t sid = h2.submit_custom_request(
            "POST", "/shield-upload", "localhost", {}, std::string(2048, 'B'),
            /*include_content_length=*/false, /*hold_open=*/false);
        ASSERT_TRUE(sid > 0);
        ASSERT_TRUE(h2.pump_until([&]() { return h2.response(sid).closed; }, 4000));
        EXPECT_EQ(h2.response(sid).status, 403);
        EXPECT_GE(server.stats_snapshot().shield_rule_blocked, before + 1u);
    }

    // 2. Shield header_name="Host" rule blocks H2 request with :authority=blocked.example -> 403!
    {
        const uint64_t before = server.stats_snapshot().shield_rule_blocked;
        const int32_t sid = h2.submit_custom_request(
            "GET", "/host-check", "blocked.example", {}, "", false, false);
        ASSERT_TRUE(sid > 0);
        ASSERT_TRUE(h2.pump_until([&]() { return h2.response(sid).closed; }, 4000));
        EXPECT_EQ(h2.response(sid).status, 403);
        EXPECT_GE(server.stats_snapshot().shield_rule_blocked, before + 1u);
    }

    // 3. Vary: Host parity between TLS HTTP/1.1 and HTTP/2.
    auto send_tls_h1 = [&](std::string_view req_bytes) -> std::string {
        H2TestClient h1;
        if (!h1.connect(port, pki.ca.cert_path, {"http/1.1"})) return {};
        if (h1.negotiated_alpn() != "http/1.1") return {};
        size_t sent = 0;
        while (sent < req_bytes.size()) {
            const int w = SSL_write(h1.raw_ssl(), req_bytes.data() + sent,
                                    static_cast<int>(req_bytes.size() - sent));
            if (w <= 0) return {};
            sent += static_cast<size_t>(w);
        }
        std::string resp;
        char buf[4096];
        while (true) {
            const int r = SSL_read(h1.raw_ssl(), buf, static_cast<int>(sizeof(buf)));
            if (r <= 0) break;
            resp.append(buf, static_cast<size_t>(r));
        }
        h1.close();
        return resp;
    };

    // 3a. Prime via HTTP/1.1 -> HIT via HTTP/2!
    const std::string h1_prime = send_tls_h1(
        "GET /vary-host-parity HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    ASSERT_NE(h1_prime.find("HTTP/1.1 200 OK"), std::string::npos);
    EXPECT_EQ(origin.get_count("/vary-host-parity"), 1u);

    const int32_t s_h2_hit = h2.submit_request("GET", "/vary-host-parity");
    ASSERT_TRUE(s_h2_hit > 0);
    ASSERT_TRUE(h2.pump_until([&]() { return h2.response(s_h2_hit).closed; }, 4000));
    EXPECT_EQ(h2.response(s_h2_hit).status, 200);
    EXPECT_NE(h2.response(s_h2_hit).header_value("cache-status").find("hit"), std::string::npos);
    EXPECT_EQ(origin.get_count("/vary-host-parity"), 1u);

    // 3b. Prime via HTTP/2 -> HIT via HTTP/1.1!
    const int32_t s_h2_prime = h2.submit_request("GET", "/vary-host-parity-2");
    ASSERT_TRUE(s_h2_prime > 0);
    ASSERT_TRUE(h2.pump_until([&]() { return h2.response(s_h2_prime).closed; }, 4000));
    EXPECT_EQ(h2.response(s_h2_prime).status, 200);
    EXPECT_EQ(origin.get_count("/vary-host-parity-2"), 1u);

    const std::string h1_hit = send_tls_h1(
        "GET /vary-host-parity-2 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    ASSERT_NE(h1_hit.find("HTTP/1.1 200 OK"), std::string::npos);
    EXPECT_NE(h1_hit.find("hit"), std::string::npos);
    EXPECT_EQ(origin.get_count("/vary-host-parity-2"), 1u);

    h2.close();
    server.shutdown_gracefully();
}
