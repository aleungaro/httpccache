#include "test_framework.hpp"

#include "config/config.hpp"
#include "net/reactor.hpp"
#include "net/socket.hpp"
#include "net/tls_context.hpp"
#include "net/tls_transport.hpp"
#include "upstream/h2_upstream.hpp"
#include "util/clock.hpp"

#include <arpa/inet.h>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <format>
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
    if (!ext) {
        return false;
    }
    const int rc = X509_add_ext(subject, ext, -1);
    X509_EXTENSION_free(ext);
    return rc == 1;
}

bool write_pem_pair(const CertBundle& b) {
    {
        UniqueBio bio(BIO_new_file(b.cert_path.c_str(), "wb"));
        if (!bio || PEM_write_bio_X509(bio.get(), b.cert.get()) != 1) {
            return false;
        }
    }
    {
        UniqueBio bio(BIO_new_file(b.key_path.c_str(), "wb"));
        if (!bio ||
            PEM_write_bio_PrivateKey(bio.get(), b.key.get(), nullptr, nullptr, 0, nullptr, nullptr) !=
                1) {
            return false;
        }
    }
    return ::chmod(b.key_path.c_str(), 0600) == 0;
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
    if (!out.key || !out.cert) {
        return false;
    }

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

    if (X509_sign(out.cert.get(), issuer_key, EVP_sha256()) == 0) {
        return false;
    }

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
              std::format("httpccache_h2_up_test_{}_{}", static_cast<long>(::getpid()), id);
        fs::create_directories(dir);
    }

    ~EphemeralPki() {
        std::error_code ec;
        fs::remove_all(dir, ec);
    }

    bool init() {
        const std::string d = dir.string();
        if (!make_cert(d, "ca", "H2Up-Test-CA", 1, true, nullptr, nullptr, nullptr, ca)) {
            return false;
        }
        if (!make_cert(d, "server", "localhost", 2001, false, "DNS:localhost,IP:127.0.0.1",
                       "serverAuth", &ca, server)) {
            return false;
        }
        return true;
    }
};

nghttp2_nv make_nv(std::string_view k, std::string_view v) noexcept {
    nghttp2_nv nv{};
    nv.name = const_cast<uint8_t*>(reinterpret_cast<const uint8_t*>(k.data()));
    nv.value = const_cast<uint8_t*>(reinterpret_cast<const uint8_t*>(v.data()));
    nv.namelen = k.size();
    nv.valuelen = v.size();
    nv.flags = NGHTTP2_NV_FLAG_NONE;
    return nv;
}

// Real local TLS + libnghttp2 origin server supporting concurrent connections, multiplexing,
// POST body echo, delayed streams, GOAWAY injection, custom MAX_CONCURRENT_STREAMS, and
// ALPN override (e.g. HTTP/1.1-only fallback testing).
class MockH2Origin {
public:
    std::vector<std::string> alpn_protocols{"h2", "http/1.1"};
    uint32_t max_concurrent_streams{100};
    // If > 0, send GOAWAY on conn #1 right after receiving the first request (while delaying
    // its response by goaway_response_delay_ms so graceful drain is tested).
    bool send_goaway_on_first_conn{false};
    int goaway_response_delay_ms{80};
    int slow_path_delay_ms{150};
    size_t large_get_body_bytes{0};
    bool drop_after_request_received{false};
    bool rst_no_error_before_end_stream{false};
    std::atomic<bool> rst_conn1_now{false};
    std::atomic<bool> conn1_rst_closed{false};
    uint32_t send_interim_1xx_count{0};
    uint32_t send_trailer_count{0};

    std::atomic<uint32_t> accepted_conns{0};
    std::atomic<uint32_t> requests_received{0};
    std::atomic<uint32_t> rst_streams_received{0};
    std::atomic<bool> goaway_sent_flag{false};

    ~MockH2Origin() { stop(); }

    bool start(const std::string& cert_path, const std::string& key_path) {
        auto wire = net::encode_alpn_wire(alpn_protocols);
        if (!wire) {
            return false;
        }
        alpn_wire_ = std::move(*wire);

        ssl_ctx_ = UniqueSslCtx(SSL_CTX_new(TLS_server_method()));
        if (!ssl_ctx_) {
            return false;
        }
        SSL_CTX_set_min_proto_version(ssl_ctx_.get(), TLS1_2_VERSION);
        if (SSL_CTX_use_certificate_chain_file(ssl_ctx_.get(), cert_path.c_str()) != 1) {
            return false;
        }
        if (SSL_CTX_use_PrivateKey_file(ssl_ctx_.get(), key_path.c_str(), SSL_FILETYPE_PEM) != 1) {
            return false;
        }
        SSL_CTX_set_alpn_select_cb(ssl_ctx_.get(), &MockH2Origin::alpn_cb, this);

        listen_fd_ = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (listen_fd_ < 0) {
            return false;
        }
        int one = 1;
        ::setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

        sockaddr_in sin{};
        sin.sin_family = AF_INET;
        sin.sin_addr.s_addr = ::htonl(INADDR_LOOPBACK);
        sin.sin_port = 0;
        if (::bind(listen_fd_, reinterpret_cast<const sockaddr*>(&sin), sizeof(sin)) != 0) {
            return false;
        }
        if (::listen(listen_fd_, 64) != 0) {
            return false;
        }
        socklen_t slen = sizeof(sin);
        if (::getsockname(listen_fd_, reinterpret_cast<sockaddr*>(&sin), &slen) != 0) {
            return false;
        }
        port_ = ::ntohs(sin.sin_port);
        running_.store(true, std::memory_order_release);
        accept_thread_ = std::thread([this]() { accept_loop(); });
        return true;
    }

    [[nodiscard]] uint16_t port() const noexcept { return port_; }

    void stop() {
        running_.store(false, std::memory_order_release);
        if (accept_thread_.joinable()) {
            accept_thread_.join();
        }
        std::vector<std::thread> workers;
        {
            std::lock_guard<std::mutex> lk(threads_mu_);
            workers.swap(conn_threads_);
        }
        for (auto& t : workers) {
            if (t.joinable()) {
                t.join();
            }
        }
        if (listen_fd_ >= 0) {
            ::close(listen_fd_);
            listen_fd_ = -1;
        }
        ssl_ctx_.reset();
    }

private:
    struct ServerStream {
        int32_t stream_id{0};
        std::string method;
        std::string path;
        std::string req_body;
        std::string resp_body;
        size_t resp_off{0};
        bool ready_to_send{false};
        bool submitted{false};
        std::chrono::steady_clock::time_point send_at{};
    };

    struct ConnCtx {
        MockH2Origin* origin{nullptr};
        uint32_t conn_seq{0};
        nghttp2_session* session{nullptr};
        std::unordered_map<int32_t, std::unique_ptr<ServerStream>> streams;
        bool goaway_submitted{false};
        bool force_drop{false};
    };

    static int alpn_cb(SSL* /*ssl*/,
                       const unsigned char** out,
                       unsigned char* outlen,
                       const unsigned char* in,
                       unsigned int inlen,
                       void* arg) noexcept {
        auto* self = static_cast<MockH2Origin*>(arg);
        if (!self || self->alpn_wire_.empty()) {
            return SSL_TLSEXT_ERR_NOACK;
        }
        unsigned char* sel = nullptr;
        const int rc = SSL_select_next_proto(
            &sel, outlen, self->alpn_wire_.data(),
            static_cast<unsigned int>(self->alpn_wire_.size()), in, inlen);
        if (rc == OPENSSL_NPN_NEGOTIATED && sel != nullptr) {
            *out = sel;
            return SSL_TLSEXT_ERR_OK;
        }
        return SSL_TLSEXT_ERR_NOACK;
    }

    static int on_begin_headers_cb(nghttp2_session* /*session*/,
                                   const nghttp2_frame* frame,
                                   void* user_data) {
        auto* ctx = static_cast<ConnCtx*>(user_data);
        if (frame->hd.type == NGHTTP2_HEADERS && frame->headers.cat == NGHTTP2_HCAT_REQUEST) {
            auto st = std::make_unique<ServerStream>();
            st->stream_id = frame->hd.stream_id;
            ctx->streams.emplace(frame->hd.stream_id, std::move(st));
        }
        return 0;
    }

    static int on_header_cb(nghttp2_session* /*session*/,
                            const nghttp2_frame* frame,
                            const uint8_t* name,
                            size_t namelen,
                            const uint8_t* value,
                            size_t valuelen,
                            uint8_t /*flags*/,
                            void* user_data) {
        auto* ctx = static_cast<ConnCtx*>(user_data);
        auto it = ctx->streams.find(frame->hd.stream_id);
        if (it == ctx->streams.end()) {
            return 0;
        }
        const std::string_view k(reinterpret_cast<const char*>(name), namelen);
        const std::string_view v(reinterpret_cast<const char*>(value), valuelen);
        if (k == ":method") {
            it->second->method = std::string(v);
        } else if (k == ":path") {
            it->second->path = std::string(v);
        }
        return 0;
    }

    static int on_data_chunk_recv_cb(nghttp2_session* /*session*/,
                                     uint8_t /*flags*/,
                                     int32_t stream_id,
                                     const uint8_t* data,
                                     size_t len,
                                     void* user_data) {
        auto* ctx = static_cast<ConnCtx*>(user_data);
        auto it = ctx->streams.find(stream_id);
        if (it != ctx->streams.end() && len > 0) {
            it->second->req_body.append(reinterpret_cast<const char*>(data), len);
        }
        return 0;
    }

    static int on_frame_recv_cb(nghttp2_session* session,
                                const nghttp2_frame* frame,
                                void* user_data) {
        auto* ctx = static_cast<ConnCtx*>(user_data);
        if (frame->hd.type == NGHTTP2_RST_STREAM) {
            ctx->origin->rst_streams_received.fetch_add(1, std::memory_order_relaxed);
            return 0;
        }
        if ((frame->hd.type == NGHTTP2_HEADERS || frame->hd.type == NGHTTP2_DATA) &&
            (frame->hd.flags & NGHTTP2_FLAG_END_STREAM) != 0u) {
            auto it = ctx->streams.find(frame->hd.stream_id);
            if (it == ctx->streams.end()) {
                return 0;
            }
            ctx->origin->requests_received.fetch_add(1, std::memory_order_relaxed);
            ServerStream& st = *it->second;
            if (ctx->origin->drop_after_request_received) {
                ctx->force_drop = true;
                return 0;
            }
            if (st.method == "POST" || st.method == "PUT") {
                st.resp_body = st.req_body;
            } else if (ctx->origin->large_get_body_bytes > 0 && st.path.starts_with("/big")) {
                st.resp_body.assign(ctx->origin->large_get_body_bytes, 'B');
            } else {
                st.resp_body = std::format("conn={} path={}", ctx->conn_seq, st.path);
            }

            int delay_ms = 0;
            if (st.path.starts_with("/slow")) {
                delay_ms = ctx->origin->slow_path_delay_ms;
            }
            if (ctx->origin->send_goaway_on_first_conn && ctx->conn_seq == 1 &&
                !ctx->goaway_submitted) {
                ctx->goaway_submitted = true;
                delay_ms = std::max(delay_ms, ctx->origin->goaway_response_delay_ms);
                (void)nghttp2_submit_goaway(session, NGHTTP2_FLAG_NONE, frame->hd.stream_id,
                                            NGHTTP2_NO_ERROR, nullptr, 0);
                ctx->origin->goaway_sent_flag.store(true, std::memory_order_release);
            }

            st.ready_to_send = true;
            st.send_at =
                std::chrono::steady_clock::now() + std::chrono::milliseconds(delay_ms);
        }
        return 0;
    }

    static int on_stream_close_cb(nghttp2_session* /*session*/,
                                  int32_t stream_id,
                                  uint32_t /*error_code*/,
                                  void* user_data) {
        auto* ctx = static_cast<ConnCtx*>(user_data);
        ctx->streams.erase(stream_id);
        return 0;
    }

    static ssize_t resp_read_cb(nghttp2_session* /*session*/,
                                int32_t stream_id,
                                uint8_t* buf,
                                size_t length,
                                uint32_t* data_flags,
                                nghttp2_data_source* /*source*/,
                                void* user_data) {
        auto* ctx = static_cast<ConnCtx*>(user_data);
        auto it = ctx->streams.find(stream_id);
        if (it == ctx->streams.end()) {
            return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
        }
        ServerStream& st = *it->second;
        const size_t rem = st.resp_body.size() - st.resp_off;
        const size_t take = std::min(rem, length);
        if (take > 0) {
            std::memcpy(buf, st.resp_body.data() + st.resp_off, take);
            st.resp_off += take;
        }
        if (ctx->origin->rst_no_error_before_end_stream) {
            if (take > 0) {
                return static_cast<ssize_t>(take);
            }
            // All partial bytes already sent without END_STREAM; now send RST_STREAM(NO_ERROR).
            (void)nghttp2_submit_rst_stream(ctx->session, NGHTTP2_FLAG_NONE, stream_id,
                                            NGHTTP2_NO_ERROR);
            return NGHTTP2_ERR_DEFERRED;
        }
        if (st.resp_off == st.resp_body.size()) {
            *data_flags |= NGHTTP2_DATA_FLAG_EOF;
            if (ctx->origin->send_trailer_count > 0) {
                *data_flags |= NGHTTP2_DATA_FLAG_NO_END_STREAM;
                std::vector<std::string> tnames;
                tnames.reserve(ctx->origin->send_trailer_count);
                std::vector<nghttp2_nv> tnvs;
                tnvs.reserve(ctx->origin->send_trailer_count);
                for (uint32_t i = 0; i < ctx->origin->send_trailer_count; ++i) {
                    tnames.push_back(std::format("x-tr-{}", i));
                    tnvs.push_back(make_nv(tnames.back(), "val"));
                }
                (void)nghttp2_submit_trailer(ctx->session, stream_id, tnvs.data(), tnvs.size());
            }
        }
        return static_cast<ssize_t>(take);
    }

    void accept_loop() {
        while (running_.load(std::memory_order_acquire)) {
            struct pollfd pfd{};
            pfd.fd = listen_fd_;
            pfd.events = POLLIN;
            const int rc = ::poll(&pfd, 1, 20);
            if (rc <= 0) {
                continue;
            }
            while (running_.load(std::memory_order_acquire)) {
                int cfd = ::accept4(listen_fd_, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
                if (cfd < 0) {
                    break;
                }
                const uint32_t seq = accepted_conns.fetch_add(1, std::memory_order_acq_rel) + 1;
                std::lock_guard<std::mutex> lk(threads_mu_);
                conn_threads_.emplace_back([this, cfd, seq]() { serve_conn(cfd, seq); });
            }
        }
    }

    void serve_conn(int fd, uint32_t conn_seq) {
        UniqueFd ufd(fd);
        UniqueSsl ssl(SSL_new(ssl_ctx_.get()));
        if (!ssl) {
            return;
        }
        SSL_set_fd(ssl.get(), ufd.get());

        // TLS handshake
        const auto hs_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while (running_.load(std::memory_order_acquire)) {
            const int rc = SSL_accept(ssl.get());
            if (rc == 1) {
                break;
            }
            const int err = SSL_get_error(ssl.get(), rc);
            if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
                return;
            }
            if (std::chrono::steady_clock::now() >= hs_deadline) {
                return;
            }
            struct pollfd pfd{};
            pfd.fd = ufd.get();
            pfd.events = (err == SSL_ERROR_WANT_WRITE) ? POLLOUT : POLLIN;
            (void)::poll(&pfd, 1, 20);
        }

        const unsigned char* sel = nullptr;
        unsigned int sel_len = 0;
        SSL_get0_alpn_selected(ssl.get(), &sel, &sel_len);
        const std::string_view alpn(
            sel ? reinterpret_cast<const char*>(sel) : "", sel ? sel_len : 0u);
        if (alpn != "h2") {
            // Non-H2 connection (e.g. HTTP/1.1 fallback test): keep open briefly until peer closes.
            const auto wait_end = std::chrono::steady_clock::now() + std::chrono::milliseconds(500);
            while (running_.load(std::memory_order_acquire) &&
                   std::chrono::steady_clock::now() < wait_end) {
                char tmp[64];
                const int n = SSL_read(ssl.get(), tmp, sizeof(tmp));
                if (n == 0) {
                    break;
                }
                if (n < 0) {
                    const int err = SSL_get_error(ssl.get(), n);
                    if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
                        break;
                    }
                    struct pollfd pfd{};
                    pfd.fd = ufd.get();
                    pfd.events = POLLIN;
                    (void)::poll(&pfd, 1, 20);
                }
            }
            return;
        }

        nghttp2_session_callbacks* raw_cbs = nullptr;
        if (nghttp2_session_callbacks_new(&raw_cbs) != 0) {
            return;
        }
        UniqueNgCbs cbs(raw_cbs);
        nghttp2_session_callbacks_set_on_begin_headers_callback(cbs.get(), on_begin_headers_cb);
        nghttp2_session_callbacks_set_on_header_callback(cbs.get(), on_header_cb);
        nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cbs.get(), on_data_chunk_recv_cb);
        nghttp2_session_callbacks_set_on_frame_recv_callback(cbs.get(), on_frame_recv_cb);
        nghttp2_session_callbacks_set_on_stream_close_callback(cbs.get(), on_stream_close_cb);

        ConnCtx ctx;
        ctx.origin = this;
        ctx.conn_seq = conn_seq;

        nghttp2_session* raw_sess = nullptr;
        if (nghttp2_session_server_new(&raw_sess, cbs.get(), &ctx) != 0) {
            return;
        }
        UniqueNgSession sess(raw_sess);
        ctx.session = sess.get();

        const std::array<nghttp2_settings_entry, 2> settings{{
            {NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS, max_concurrent_streams},
            {NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, 256 * 1024},
        }};
        (void)nghttp2_submit_settings(sess.get(), NGHTTP2_FLAG_NONE, settings.data(),
                                      settings.size());
        (void)nghttp2_session_set_local_window_size(sess.get(), NGHTTP2_FLAG_NONE, 0, 1024 * 1024);

        std::vector<uint8_t> out_buf;
        size_t out_off = 0;

        auto flush_writes = [&]() -> bool {
            while (true) {
                while (out_off < out_buf.size()) {
                    const int w = SSL_write(ssl.get(), out_buf.data() + out_off,
                                            static_cast<int>(out_buf.size() - out_off));
                    if (w > 0) {
                        out_off += static_cast<size_t>(w);
                        if (out_off == out_buf.size()) {
                            out_buf.clear();
                            out_off = 0;
                        }
                        continue;
                    }
                    const int err = SSL_get_error(ssl.get(), w);
                    if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
                        return true;
                    }
                    return false;
                }
                const uint8_t* ptr = nullptr;
                const ssize_t n = nghttp2_session_mem_send(sess.get(), &ptr);
                if (n < 0) {
                    return false;
                }
                if (n == 0) {
                    return true;
                }
                out_buf.assign(ptr, ptr + n);
                out_off = 0;
            }
        };

        if (!flush_writes()) {
            return;
        }

        uint8_t rbuf[16384];
        while (running_.load(std::memory_order_acquire)) {
            // Submit any streams whose simulated delay has elapsed.
            const auto now = std::chrono::steady_clock::now();
            for (auto& [sid, st] : ctx.streams) {
                if (st && st->ready_to_send && !st->submitted && now >= st->send_at) {
                    st->submitted = true;
                    if (send_interim_1xx_count > 0) {
                        const std::array<nghttp2_nv, 1> ihdrs{{make_nv(":status", "103")}};
                        for (uint32_t k = 0; k < send_interim_1xx_count; ++k) {
                            (void)nghttp2_submit_headers(sess.get(), NGHTTP2_FLAG_NONE, sid,
                                                         nullptr, ihdrs.data(), ihdrs.size(),
                                                         nullptr);
                        }
                    }
                    if (rst_no_error_before_end_stream) {
                        st->resp_body = "partial-";
                        const std::array<nghttp2_nv, 2> hdrs{{
                            make_nv(":status", "200"),
                            make_nv("content-type", "text/plain"),
                        }};
                        nghttp2_data_provider prd{};
                        prd.source.ptr = nullptr;
                        prd.read_callback = &MockH2Origin::resp_read_cb;
                        (void)nghttp2_submit_response(sess.get(), sid, hdrs.data(), hdrs.size(),
                                                      &prd);
                        continue;
                    }
                    const std::string conn_hdr = std::to_string(conn_seq);
                    const std::string cl_hdr = std::to_string(st->resp_body.size());
                    const std::array<nghttp2_nv, 4> hdrs{{
                        make_nv(":status", "200"),
                        make_nv("content-type", "text/plain"),
                        make_nv("content-length", cl_hdr),
                        make_nv("x-origin-conn", conn_hdr),
                    }};
                    nghttp2_data_provider prd{};
                    prd.source.ptr = nullptr;
                    prd.read_callback = &MockH2Origin::resp_read_cb;
                    (void)nghttp2_submit_response(sess.get(), sid, hdrs.data(), hdrs.size(), &prd);
                }
            }

            if (conn_seq == 1 && rst_conn1_now.load(std::memory_order_acquire)) {
                struct linger lg{};
                lg.l_onoff = 1;
                lg.l_linger = 0;
                (void)::setsockopt(ufd.get(), SOL_SOCKET, SO_LINGER, &lg, sizeof(lg));
                ssl.reset();
                ufd.reset();
                conn1_rst_closed.store(true, std::memory_order_release);
                return;
            }
            if (ctx.force_drop) {
                break;
            }
            if (!flush_writes()) {
                break;
            }

            // Read available TLS bytes.
            bool peer_closed = false;
            while (true) {
                const int r = SSL_read(ssl.get(), rbuf, sizeof(rbuf));
                if (r > 0) {
                    const ssize_t rv =
                        nghttp2_session_mem_recv(sess.get(), rbuf, static_cast<size_t>(r));
                    if (rv < 0) {
                        peer_closed = true;
                        break;
                    }
                    continue;
                }
                const int err = SSL_get_error(ssl.get(), r);
                if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
                    break;
                }
                peer_closed = true;
                break;
            }
            if (peer_closed || ctx.force_drop) {
                break;
            }
            if (!flush_writes()) {
                break;
            }

            struct pollfd pfd{};
            pfd.fd = ufd.get();
            pfd.events = POLLIN;
            if (out_off < out_buf.size() || nghttp2_session_want_write(sess.get()) != 0) {
                pfd.events |= POLLOUT;
            }
            (void)::poll(&pfd, 1, 10);
        }
    }

    std::vector<unsigned char> alpn_wire_;
    UniqueSslCtx ssl_ctx_;
    int listen_fd_{-1};
    uint16_t port_{0};
    std::atomic<bool> running_{false};
    std::thread accept_thread_;
    std::mutex threads_mu_;
    std::vector<std::thread> conn_threads_;
};

std::shared_ptr<const net::TlsClientContext> make_h2_client_ctx(const EphemeralPki& pki,
                                                                bool http2 = true) {
    config::UpstreamConfig ucfg;
    ucfg.name = "h2_origin";
    ucfg.tls = true;
    ucfg.http2 = http2;
    ucfg.tls_verify = true;
    ucfg.tls_sni = "localhost";
    ucfg.tls_ca_file = pki.ca.cert_path;
    auto res = net::TlsClientContext::create(ucfg);
    if (!res) {
        return nullptr;
    }
    return *res;
}

} // namespace

TEST(H2Upstream, SixteenConcurrentMultiplexedGetsSingleConn) {
    EphemeralPki pki;
    ASSERT_TRUE(pki.init());

    MockH2Origin origin;
    ASSERT_TRUE(origin.start(pki.server.cert_path, pki.server.key_path));

    auto tls_ctx = make_h2_client_ctx(pki, /*http2=*/true);
    ASSERT_TRUE(tls_ctx != nullptr);

    net::Reactor reactor;
    ASSERT_OK(reactor.init());
    upstream::H2UpstreamPool pool(reactor, SystemClock::instance());

    const config::EndpointAddr ep{.host = "127.0.0.1", .port = origin.port()};
    const std::string pool_key = std::format("127.0.0.1:{}|prof=main", origin.port());

    constexpr int kNumRequests = 16;
    struct RespState {
        uint16_t status{0};
        std::string body;
        std::string origin_conn;
        bool done{false};
        bool failed{false};
    };
    std::vector<RespState> results(kNumRequests);
    int completed = 0;

    auto stop_timer = reactor.schedule_after(std::chrono::milliseconds(5000), [&]() {
        reactor.stop();
    });

    for (int i = 0; i < kNumRequests; ++i) {
        const std::string path = std::format("/item/{}", i);
        const std::array<std::pair<std::string_view, std::string_view>, 2> hdrs{{
            {"x-test-id", "mux"},
            {"Connection", "keep-alive"}, // must be stripped defensively
        }};
        upstream::H2UpstreamRequest req{
            .method = "GET",
            .scheme = "https",
            .authority = "localhost",
            .path = path,
            .headers = hdrs,
        };
        upstream::H2UpstreamCallbacks cbs;
        cbs.on_headers = [&results, &completed, &reactor, i](
                             uint16_t status,
                             std::vector<std::pair<std::string, std::string>> resp_hdrs,
                             bool end_stream) {
            results[static_cast<size_t>(i)].status = status;
            for (const auto& [k, v] : resp_hdrs) {
                if (k == "x-origin-conn") {
                    results[static_cast<size_t>(i)].origin_conn = v;
                }
            }
            if (end_stream) {
                results[static_cast<size_t>(i)].done = true;
                if (++completed == kNumRequests) {
                    reactor.stop();
                }
            }
        };
        cbs.on_data = [&results, &completed, &reactor, i](std::span<const std::byte> chunk,
                                                          bool end_stream) {
            results[static_cast<size_t>(i)].body.append(
                reinterpret_cast<const char*>(chunk.data()), chunk.size());
            if (end_stream) {
                results[static_cast<size_t>(i)].done = true;
                if (++completed == kNumRequests) {
                    reactor.stop();
                }
            }
        };
        cbs.on_error = [&results, &completed, &reactor, i](Error) {
            results[static_cast<size_t>(i)].failed = true;
            if (++completed == kNumRequests) {
                reactor.stop();
            }
        };
        cbs.on_reset = [&results, &completed, &reactor, i](uint32_t) {
            results[static_cast<size_t>(i)].failed = true;
            if (++completed == kNumRequests) {
                reactor.stop();
            }
        };

        const uint64_t h = pool.start_stream(pool_key, ep, "localhost", tls_ctx, req,
                                             std::move(cbs), 3000);
        ASSERT_NE(h, 0u);
    }

    reactor.run();
    reactor.cancel_timer(stop_timer);

    EXPECT_EQ(completed, kNumRequests);
    EXPECT_EQ(origin.accepted_conns.load(), 1u);
    EXPECT_EQ(pool.active_connection_count(), 1u);
    EXPECT_EQ(pool.active_stream_count(), 0u);

    for (int i = 0; i < kNumRequests; ++i) {
        const auto& r = results[static_cast<size_t>(i)];
        EXPECT_FALSE(r.failed);
        EXPECT_TRUE(r.done);
        EXPECT_EQ(r.status, 200u);
        EXPECT_EQ(r.origin_conn, "1");
        EXPECT_EQ(r.body, std::format("conn=1 path=/item/{}", i));
    }

    pool.close_all();
    origin.stop();
}

TEST(H2Upstream, PostBodyStreamingAndEcho) {
    EphemeralPki pki;
    ASSERT_TRUE(pki.init());

    MockH2Origin origin;
    ASSERT_TRUE(origin.start(pki.server.cert_path, pki.server.key_path));

    auto tls_ctx = make_h2_client_ctx(pki, /*http2=*/true);
    ASSERT_TRUE(tls_ctx != nullptr);

    net::Reactor reactor;
    ASSERT_OK(reactor.init());
    upstream::H2UpstreamPool pool(reactor, SystemClock::instance());

    const config::EndpointAddr ep{.host = "127.0.0.1", .port = origin.port()};
    const std::string pool_key = std::format("127.0.0.1:{}|prof=post", origin.port());

    // 1. Large buffered POST (200 KiB > 64 KiB initial window, exercises manual WINDOW_UPDATE).
    std::string large_payload(200 * 1024, '\0');
    for (size_t i = 0; i < large_payload.size(); ++i) {
        large_payload[i] = static_cast<char>('a' + (i % 26));
    }

    // 2. Push-chunked streaming POST via send_body_chunk().
    const std::string chunk_part1 = "hello-h2-stream-part-1-";
    const std::string chunk_part2 = "and-part-2-final!";
    const std::string expected_chunked = chunk_part1 + chunk_part2;

    uint16_t status1 = 0;
    std::string echo1;
    bool done1 = false;

    uint16_t status2 = 0;
    std::string echo2;
    bool done2 = false;

    auto stop_timer = reactor.schedule_after(std::chrono::milliseconds(5000), [&]() {
        reactor.stop();
    });

    {
        const auto body_bytes = std::as_bytes(
            std::span<const char>(large_payload.data(), large_payload.size()));
        upstream::H2UpstreamRequest req{
            .method = "POST",
            .scheme = "https",
            .authority = "localhost",
            .path = "/echo-large",
            .body = body_bytes,
            .has_body = true,
        };
        upstream::H2UpstreamCallbacks cbs;
        cbs.on_headers = [&](uint16_t sc, std::vector<std::pair<std::string, std::string>>,
                             bool es) {
            status1 = sc;
            if (es) {
                done1 = true;
                if (done1 && done2) reactor.stop();
            }
        };
        cbs.on_data = [&](std::span<const std::byte> c, bool es) {
            echo1.append(reinterpret_cast<const char*>(c.data()), c.size());
            if (es) {
                done1 = true;
                if (done1 && done2) reactor.stop();
            }
        };
        cbs.on_error = [&](Error) { reactor.stop(); };

        const uint64_t h1 = pool.start_stream(pool_key, ep, "localhost", tls_ctx, req,
                                              std::move(cbs), 3000);
        ASSERT_NE(h1, 0u);
    }

    uint64_t h2 = 0;
    {
        upstream::H2UpstreamRequest req{
            .method = "POST",
            .scheme = "https",
            .authority = "localhost",
            .path = "/echo-chunked",
            .has_body = true,
        };
        upstream::H2UpstreamCallbacks cbs;
        cbs.on_headers = [&](uint16_t sc, std::vector<std::pair<std::string, std::string>>,
                             bool es) {
            status2 = sc;
            if (es) {
                done2 = true;
                if (done1 && done2) reactor.stop();
            }
        };
        cbs.on_data = [&](std::span<const std::byte> c, bool es) {
            echo2.append(reinterpret_cast<const char*>(c.data()), c.size());
            if (es) {
                done2 = true;
                if (done1 && done2) reactor.stop();
            }
        };
        cbs.on_error = [&](Error) { reactor.stop(); };

        h2 = pool.start_stream(pool_key, ep, "localhost", tls_ctx, req, std::move(cbs), 3000);
        ASSERT_NE(h2, 0u);
    }

    // Push body chunks asynchronously across reactor ticks.
    auto t1 = reactor.schedule_after(std::chrono::milliseconds(20), [&]() {
        EXPECT_TRUE(pool.send_body_chunk(
            h2, std::as_bytes(std::span<const char>(chunk_part1.data(), chunk_part1.size())),
            /*end_stream=*/false));
    });
    auto t2 = reactor.schedule_after(std::chrono::milliseconds(40), [&]() {
        EXPECT_TRUE(pool.send_body_chunk(
            h2, std::as_bytes(std::span<const char>(chunk_part2.data(), chunk_part2.size())),
            /*end_stream=*/true));
    });

    reactor.run();
    reactor.cancel_timer(t1);
    reactor.cancel_timer(t2);
    reactor.cancel_timer(stop_timer);

    EXPECT_TRUE(done1);
    EXPECT_EQ(status1, 200u);
    EXPECT_EQ(echo1.size(), large_payload.size());
    EXPECT_EQ(echo1, large_payload);

    EXPECT_TRUE(done2);
    EXPECT_EQ(status2, 200u);
    EXPECT_EQ(echo2, expected_chunked);

    EXPECT_EQ(origin.accepted_conns.load(), 1u);

    pool.close_all();
    origin.stop();
}

TEST(H2Upstream, CancelStreamPreservesSiblings) {
    EphemeralPki pki;
    ASSERT_TRUE(pki.init());

    MockH2Origin origin;
    origin.slow_path_delay_ms = 400;
    ASSERT_TRUE(origin.start(pki.server.cert_path, pki.server.key_path));

    auto tls_ctx = make_h2_client_ctx(pki, /*http2=*/true);
    ASSERT_TRUE(tls_ctx != nullptr);

    net::Reactor reactor;
    ASSERT_OK(reactor.init());
    upstream::H2UpstreamPool pool(reactor, SystemClock::instance());

    const config::EndpointAddr ep{.host = "127.0.0.1", .port = origin.port()};
    const std::string pool_key = std::format("127.0.0.1:{}|prof=cancel", origin.port());

    auto stop_timer = reactor.schedule_after(std::chrono::milliseconds(5000), [&]() {
        reactor.stop();
    });

    bool warm_done = false;
    bool cancelled_cb_fired = false;
    int siblings_done = 0;
    std::array<std::string, 3> sibling_bodies;

    auto launch_cancel_and_siblings = [&]() {
        uint64_t slow_handle = 0;
        {
            upstream::H2UpstreamRequest req{
                .method = "GET",
                .scheme = "https",
                .authority = "localhost",
                .path = "/slow/cancelme",
            };
            upstream::H2UpstreamCallbacks cbs;
            cbs.on_headers = [&](uint16_t, std::vector<std::pair<std::string, std::string>>, bool) {
                cancelled_cb_fired = true;
            };
            cbs.on_data = [&](std::span<const std::byte>, bool) { cancelled_cb_fired = true; };
            cbs.on_reset = [&](uint32_t) { cancelled_cb_fired = true; };
            cbs.on_error = [&](Error) { cancelled_cb_fired = true; };
            slow_handle =
                pool.start_stream(pool_key, ep, "localhost", tls_ctx, req, std::move(cbs), 3000);
            EXPECT_NE(slow_handle, 0u);
        }

        for (size_t i = 0; i < 3; ++i) {
            const std::string path = std::format("/fast/{}", i);
            upstream::H2UpstreamRequest req{
                .method = "GET", .scheme = "https", .authority = "localhost", .path = path};
            upstream::H2UpstreamCallbacks cbs;
            cbs.on_data = [&, i](std::span<const std::byte> c, bool es) {
                sibling_bodies[i].append(reinterpret_cast<const char*>(c.data()), c.size());
                if (es && ++siblings_done == 3) {
                    reactor.stop();
                }
            };
            cbs.on_error = [&](Error) { reactor.stop(); };
            EXPECT_NE(
                pool.start_stream(pool_key, ep, "localhost", tls_ctx, req, std::move(cbs), 3000),
                0u);
        }

        // Cancel the slow stream immediately; RST_STREAM(NGHTTP2_CANCEL) is sent while siblings run.
        pool.cancel_stream(slow_handle);
    };

    // Warm up the connection first so all streams are active on the live H2 session when we cancel.
    {
        upstream::H2UpstreamRequest req{
            .method = "GET", .scheme = "https", .authority = "localhost", .path = "/warm"};
        upstream::H2UpstreamCallbacks cbs;
        cbs.on_data = [&](std::span<const std::byte>, bool es) {
            if (es) {
                warm_done = true;
                launch_cancel_and_siblings();
            }
        };
        cbs.on_error = [&](Error) { reactor.stop(); };
        ASSERT_NE(pool.start_stream(pool_key, ep, "localhost", tls_ctx, req, std::move(cbs), 3000),
                  0u);
    }

    reactor.run();
    reactor.cancel_timer(stop_timer);

    EXPECT_TRUE(warm_done);
    EXPECT_FALSE(cancelled_cb_fired);
    EXPECT_EQ(siblings_done, 3);
    for (size_t i = 0; i < 3; ++i) {
        EXPECT_EQ(sibling_bodies[i], std::format("conn=1 path=/fast/{}", i));
    }
    EXPECT_EQ(origin.accepted_conns.load(), 1u);
    EXPECT_EQ(pool.active_stream_count(), 0u);

    // Give the origin thread a tiny window to observe the RST_STREAM frame.
    const auto wait_rst = std::chrono::steady_clock::now() + std::chrono::milliseconds(300);
    while (origin.rst_streams_received.load() == 0 && std::chrono::steady_clock::now() < wait_rst) {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    EXPECT_GE(origin.rst_streams_received.load(), 1u);

    pool.close_all();
    origin.stop();
}

TEST(H2Upstream, GoawayGracefulDrainAndFreshConn) {
    EphemeralPki pki;
    ASSERT_TRUE(pki.init());

    MockH2Origin origin;
    origin.send_goaway_on_first_conn = true;
    origin.goaway_response_delay_ms = 120;
    ASSERT_TRUE(origin.start(pki.server.cert_path, pki.server.key_path));

    auto tls_ctx = make_h2_client_ctx(pki, /*http2=*/true);
    ASSERT_TRUE(tls_ctx != nullptr);

    net::Reactor reactor;
    ASSERT_OK(reactor.init());
    upstream::H2UpstreamPool pool(reactor, SystemClock::instance());

    const config::EndpointAddr ep{.host = "127.0.0.1", .port = origin.port()};
    const std::string pool_key = std::format("127.0.0.1:{}|prof=goaway", origin.port());

    auto stop_timer = reactor.schedule_after(std::chrono::milliseconds(5000), [&]() {
        reactor.stop();
    });

    std::string body1;
    bool done1 = false;
    std::string body2;
    bool done2 = false;
    bool second_started = false;

    // Request #1 on conn #1 triggers server GOAWAY(last_stream_id=1) while delaying its response.
    {
        upstream::H2UpstreamRequest req{
            .method = "GET", .scheme = "https", .authority = "localhost", .path = "/first"};
        upstream::H2UpstreamCallbacks cbs;
        cbs.on_data = [&](std::span<const std::byte> c, bool es) {
            body1.append(reinterpret_cast<const char*>(c.data()), c.size());
            if (es) {
                done1 = true;
                if (done1 && done2) {
                    reactor.stop();
                }
            }
        };
        cbs.on_error = [&](Error) { reactor.stop(); };
        ASSERT_NE(pool.start_stream(pool_key, ep, "localhost", tls_ctx, req, std::move(cbs), 3000),
                  0u);
    }

    // Poll until GOAWAY has been received (pool moved conn #1 to draining), then issue request #2!
    net::TimerHandle poll_timer;
    std::function<void()> check_and_launch_second;
    check_and_launch_second = [&]() {
        if (!second_started && pool.draining_connection_count() >= 1) {
            second_started = true;
            upstream::H2UpstreamRequest req{
                .method = "GET", .scheme = "https", .authority = "localhost", .path = "/second"};
            upstream::H2UpstreamCallbacks cbs;
            cbs.on_data = [&](std::span<const std::byte> c, bool es) {
                body2.append(reinterpret_cast<const char*>(c.data()), c.size());
                if (es) {
                    done2 = true;
                    if (done1 && done2) {
                        reactor.stop();
                    }
                }
            };
            cbs.on_error = [&](Error) { reactor.stop(); };
            const uint64_t h2 =
                pool.start_stream(pool_key, ep, "localhost", tls_ctx, req, std::move(cbs), 3000);
            EXPECT_NE(h2, 0u);
            return;
        }
        if (!second_started) {
            poll_timer = reactor.schedule_after(std::chrono::milliseconds(10),
                                                check_and_launch_second);
        }
    };
    poll_timer = reactor.schedule_after(std::chrono::milliseconds(10), check_and_launch_second);

    reactor.run();
    reactor.cancel_timer(poll_timer);
    reactor.cancel_timer(stop_timer);

    EXPECT_TRUE(second_started);
    EXPECT_TRUE(done1);
    EXPECT_TRUE(done2);
    EXPECT_EQ(body1, "conn=1 path=/first");
    EXPECT_EQ(body2, "conn=2 path=/second");
    EXPECT_EQ(origin.accepted_conns.load(), 2u);
    EXPECT_EQ(pool.draining_connection_count(), 0u);
    EXPECT_EQ(pool.active_connection_count(), 1u);

    pool.close_all();
    origin.stop();
}

TEST(H2Upstream, AlpnHttp1Fallback) {
    EphemeralPki pki;
    ASSERT_TRUE(pki.init());

    // Origin only supports HTTP/1.1 via ALPN.
    MockH2Origin origin;
    origin.alpn_protocols = {"http/1.1"};
    ASSERT_TRUE(origin.start(pki.server.cert_path, pki.server.key_path));

    auto tls_ctx = make_h2_client_ctx(pki, /*http2=*/true);
    ASSERT_TRUE(tls_ctx != nullptr);

    net::Reactor reactor;
    ASSERT_OK(reactor.init());
    upstream::H2UpstreamPool pool(reactor, SystemClock::instance());

    const config::EndpointAddr ep{.host = "127.0.0.1", .port = origin.port()};
    const std::string pool_key = std::format("127.0.0.1:{}|prof=h1only", origin.port());

    auto stop_timer = reactor.schedule_after(std::chrono::milliseconds(5000), [&]() {
        reactor.stop();
    });

    int fallbacks = 0;
    int errors = 0;
    for (int i = 0; i < 2; ++i) {
        upstream::H2UpstreamRequest req{
            .method = "GET", .scheme = "https", .authority = "localhost", .path = "/fallback"};
        upstream::H2UpstreamCallbacks cbs;
        cbs.on_fallback_http1 = [&]() {
            if (++fallbacks == 2) {
                reactor.stop();
            }
        };
        cbs.on_error = [&](Error) {
            ++errors;
            reactor.stop();
        };
        const uint64_t h = pool.start_stream(pool_key, ep, "localhost", tls_ctx, req,
                                             std::move(cbs), 3000);
        ASSERT_NE(h, 0u);
    }

    reactor.run();
    reactor.cancel_timer(stop_timer);

    EXPECT_EQ(fallbacks, 2);
    EXPECT_EQ(errors, 0);
    EXPECT_EQ(pool.active_connection_count(), 0u);
    EXPECT_EQ(pool.active_stream_count(), 0u);

    pool.close_all();
    origin.stop();
}

TEST(H2Upstream, MaxConcurrentStreamsSpilloverPurgeAndIdleSweep) {
    EphemeralPki pki;
    ASSERT_TRUE(pki.init());

    MockH2Origin origin;
    origin.max_concurrent_streams = 2;
    origin.slow_path_delay_ms = 60;
    ASSERT_TRUE(origin.start(pki.server.cert_path, pki.server.key_path));

    auto tls_ctx = make_h2_client_ctx(pki, /*http2=*/true);
    ASSERT_TRUE(tls_ctx != nullptr);

    net::Reactor reactor;
    ASSERT_OK(reactor.init());
    upstream::H2UpstreamPool pool(reactor, SystemClock::instance());

    const config::EndpointAddr ep{.host = "127.0.0.1", .port = origin.port()};
    const std::string key_a = std::format("127.0.0.1:{}|profA", origin.port());
    const std::string key_b = std::format("127.0.0.1:{}|profB", origin.port());

    auto stop_timer = reactor.schedule_after(std::chrono::milliseconds(5000), [&]() {
        reactor.stop();
    });

    bool warm_done = false;
    int done_cnt = 0;
    bool b_done = false;

    auto launch_profile_b = [&]() {
        upstream::H2UpstreamRequest req{
            .method = "GET", .scheme = "https", .authority = "localhost", .path = "/prof-b"};
        upstream::H2UpstreamCallbacks cbs;
        cbs.on_data = [&](std::span<const std::byte>, bool es) {
            if (es) {
                b_done = true;
                reactor.stop();
            }
        };
        cbs.on_error = [&](Error) { reactor.stop(); };
        EXPECT_NE(pool.start_stream(key_b, ep, "localhost", tls_ctx, req, std::move(cbs), 3000),
                  0u);
    };

    auto launch_spillover_burst = [&]() {
        // Launch 5 concurrent slow requests on key_a -> must spawn additional connections since
        // MAX_CONCURRENT_STREAMS = 2!
        for (int i = 0; i < 5; ++i) {
            const std::string path = std::format("/slow/{}", i);
            upstream::H2UpstreamRequest req{
                .method = "GET", .scheme = "https", .authority = "localhost", .path = path};
            upstream::H2UpstreamCallbacks cbs;
            cbs.on_data = [&](std::span<const std::byte>, bool es) {
                if (es && ++done_cnt == 5) {
                    launch_profile_b();
                }
            };
            cbs.on_error = [&](Error) { reactor.stop(); };
            EXPECT_NE(pool.start_stream(key_a, ep, "localhost", tls_ctx, req, std::move(cbs), 3000),
                      0u);
        }
    };

    // 1. Warm conn #1 on key_a so client receives server SETTINGS(MAX_CONCURRENT_STREAMS=2).
    {
        upstream::H2UpstreamRequest req{
            .method = "GET", .scheme = "https", .authority = "localhost", .path = "/warm"};
        upstream::H2UpstreamCallbacks cbs;
        cbs.on_data = [&](std::span<const std::byte>, bool es) {
            if (es) {
                warm_done = true;
                launch_spillover_burst();
            }
        };
        cbs.on_error = [&](Error) { reactor.stop(); };
        ASSERT_NE(pool.start_stream(key_a, ep, "localhost", tls_ctx, req, std::move(cbs), 3000),
                  0u);
    }

    reactor.run();
    reactor.cancel_timer(stop_timer);

    EXPECT_TRUE(warm_done);
    EXPECT_EQ(done_cnt, 5);
    EXPECT_TRUE(b_done);
    EXPECT_GE(origin.accepted_conns.load(), 3u);

    // 3. Verify purge_profile("profA") retires key_a while leaving key_b intact.
    const size_t before_purge = pool.active_connection_count();
    EXPECT_GE(before_purge, 2u);
    pool.purge_profile("profA");
    EXPECT_EQ(pool.active_connection_count(), 1u);

    // 4. Advance timestamp past idle timeout and verify sweep_idle closes remaining idle conn.
    const int64_t future_ns = SystemClock::instance().now_mono_ns() + 10'000'000'000LL;
    pool.sweep_idle(future_ns, 5'000'000'000LL);
    EXPECT_EQ(pool.active_connection_count(), 0u);

    pool.close_all();
    origin.stop();
}

TEST(H2Upstream, ClientAlpnNegotiationAndFingerprint) {
    EphemeralPki pki;
    ASSERT_TRUE(pki.init());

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
    stls.cert_file = pki.server.cert_path;
    stls.key_file = pki.server.key_path;
    stls.min_version = "1.3";

    auto srv_h2 = net::TlsServerContext::create(stls, {"h2", "http/1.1"});
    ASSERT_OK(srv_h2);
    auto srv_h1 = net::TlsServerContext::create(stls, {"http/1.1"});
    ASSERT_OK(srv_h1);

    auto cli_h2 = make_h2_client_ctx(pki, /*http2=*/true);
    auto cli_h1 = make_h2_client_ctx(pki, /*http2=*/false);
    ASSERT_TRUE(cli_h2 != nullptr);
    ASSERT_TRUE(cli_h1 != nullptr);

    EXPECT_TRUE(cli_h2->http2_enabled());
    EXPECT_FALSE(cli_h1->http2_enabled());
    EXPECT_NE(cli_h2->content_fingerprint(), cli_h1->content_fingerprint());

    std::string c_alpn;
    std::string s_alpn;
    ASSERT_TRUE(run_alpn_handshake(*srv_h2, cli_h2, c_alpn, s_alpn));
    EXPECT_EQ(c_alpn, "h2");
    EXPECT_EQ(s_alpn, "h2");

    ASSERT_TRUE(run_alpn_handshake(*srv_h1, cli_h2, c_alpn, s_alpn));
    EXPECT_EQ(c_alpn, "http/1.1");
    EXPECT_EQ(s_alpn, "http/1.1");

    ASSERT_TRUE(run_alpn_handshake(*srv_h2, cli_h1, c_alpn, s_alpn));
    EXPECT_EQ(c_alpn, "http/1.1");
    EXPECT_EQ(s_alpn, "http/1.1");
}

TEST(H2Upstream, V301ManualFlowControlBackpressure) {
    EphemeralPki pki;
    ASSERT_TRUE(pki.init());

    constexpr size_t kBodyBytes = 400 * 1024; // > kStreamInitialWindowBytes (256 KiB)
    MockH2Origin origin;
    origin.large_get_body_bytes = kBodyBytes;
    ASSERT_TRUE(origin.start(pki.server.cert_path, pki.server.key_path));

    auto tls_ctx = make_h2_client_ctx(pki, /*http2=*/true);
    ASSERT_TRUE(tls_ctx != nullptr);

    net::Reactor reactor;
    ASSERT_OK(reactor.init());
    upstream::H2UpstreamPool pool(reactor, SystemClock::instance());

    const config::EndpointAddr ep{.host = "127.0.0.1", .port = origin.port()};
    const std::string pool_key = std::format("127.0.0.1:{}|prof=bp", origin.port());

    auto stop_timer = reactor.schedule_after(std::chrono::milliseconds(5000), [&]() {
        reactor.stop();
    });

    size_t received = 0;
    size_t paused_bytes = 0;
    bool paused_done = true;
    bool releasing = false;
    bool done = false;
    bool failed = false;
    uint64_t hid = 0;

    upstream::H2UpstreamRequest req{
        .method = "GET",
        .scheme = "https",
        .authority = "localhost",
        .path = "/big",
        .manual_flow_control = true,
    };
    upstream::H2UpstreamCallbacks cbs;
    cbs.on_data = [&](std::span<const std::byte> chunk, bool es) {
        received += chunk.size();
        if (releasing && !es && chunk.size() > 0) {
            pool.consume_data(hid, chunk.size());
        }
        if (es) {
            done = true;
            reactor.stop();
        }
    };
    cbs.on_error_detail = [&](Error, bool) {
        failed = true;
        reactor.stop();
    };

    hid = pool.start_stream(pool_key, ep, "localhost", tls_ctx, req, std::move(cbs), 3000);
    ASSERT_NE(hid, 0u);

    // Wait 120ms without calling consume_data() -> stream MUST stall at <= 256 KiB window!
    auto release_timer = reactor.schedule_after(std::chrono::milliseconds(120), [&]() {
        paused_bytes = received;
        paused_done = done;
        releasing = true;
        pool.consume_data(hid, received);
    });

    reactor.run();
    reactor.cancel_timer(release_timer);
    reactor.cancel_timer(stop_timer);

    EXPECT_FALSE(failed);
    EXPECT_FALSE(paused_done);
    EXPECT_GT(paused_bytes, 0u);
    EXPECT_LE(paused_bytes, static_cast<size_t>(upstream::H2UpstreamPool::kStreamInitialWindowBytes));
    EXPECT_TRUE(done);
    EXPECT_EQ(received, kBodyBytes);
    EXPECT_EQ(pool.active_stream_count(), 0u);

    pool.close_all();
    origin.stop();
}

TEST(H2Upstream, V301DeferredErrorCancelSuppressesCallback) {
    EphemeralPki pki;
    ASSERT_TRUE(pki.init());

    MockH2Origin origin;
    ASSERT_TRUE(origin.start(pki.server.cert_path, pki.server.key_path));

    auto tls_ctx = make_h2_client_ctx(pki, /*http2=*/true);
    ASSERT_TRUE(tls_ctx != nullptr);

    net::Reactor reactor;
    ASSERT_OK(reactor.init());
    upstream::H2UpstreamPool pool(reactor, SystemClock::instance());

    const config::EndpointAddr ep{.host = "127.0.0.1", .port = origin.port()};
    const std::string pool_key = std::format("127.0.0.1:{}|canceldefer", origin.port());

    bool error_fired = false;
    upstream::H2UpstreamRequest req{
        .method = "GET", .scheme = "https", .authority = "localhost", .path = "/q"};
    upstream::H2UpstreamCallbacks cbs;
    cbs.on_error_detail = [&](Error, bool) { error_fired = true; };
    cbs.on_error = [&](Error) { error_fired = true; };

    const uint64_t hid =
        pool.start_stream(pool_key, ep, "localhost", tls_ctx, req, std::move(cbs), 3000);
    ASSERT_NE(hid, 0u);

    // Purge queues a deferred error for the unsent stream; cancelling BEFORE reactor ticks MUST
    // suppress the deferred callback (preventing UAF on a destroyed caller).
    pool.purge_profile("canceldefer");
    EXPECT_EQ(pool.active_stream_count(), 1u);
    pool.cancel_stream(hid);
    EXPECT_EQ(pool.active_stream_count(), 0u);

    auto stop_timer = reactor.schedule_after(std::chrono::milliseconds(40), [&]() {
        reactor.stop();
    });
    reactor.run();
    reactor.cancel_timer(stop_timer);

    EXPECT_FALSE(error_fired);
    EXPECT_EQ(pool.active_stream_count(), 0u);

    pool.close_all();
    origin.stop();
}

TEST(H2Upstream, V301OnErrorDetailBeforeAndAfterRequestSent) {
    EphemeralPki pki;
    ASSERT_TRUE(pki.init());

    auto tls_ctx = make_h2_client_ctx(pki, /*http2=*/true);
    ASSERT_TRUE(tls_ctx != nullptr);

    // 1. Pre-send error (queued stream retired by purge_profile) -> before_request_sent == true.
    {
        MockH2Origin origin;
        ASSERT_TRUE(origin.start(pki.server.cert_path, pki.server.key_path));

        net::Reactor reactor;
        ASSERT_OK(reactor.init());
        upstream::H2UpstreamPool pool(reactor, SystemClock::instance());

        const config::EndpointAddr ep{.host = "127.0.0.1", .port = origin.port()};
        const std::string pool_key = std::format("127.0.0.1:{}|presend", origin.port());

        bool fired = false;
        bool before_sent = false;
        upstream::H2UpstreamRequest req{
            .method = "POST", .scheme = "https", .authority = "localhost", .path = "/mutate"};
        upstream::H2UpstreamCallbacks cbs;
        cbs.on_error_detail = [&](Error, bool b) {
            fired = true;
            before_sent = b;
            reactor.stop();
        };
        const uint64_t hid =
            pool.start_stream(pool_key, ep, "localhost", tls_ctx, req, std::move(cbs), 3000);
        ASSERT_NE(hid, 0u);
        pool.purge_profile("presend");

        auto stop_timer = reactor.schedule_after(std::chrono::milliseconds(2000), [&]() {
            reactor.stop();
        });
        reactor.run();
        reactor.cancel_timer(stop_timer);

        EXPECT_TRUE(fired);
        EXPECT_TRUE(before_sent);
        pool.close_all();
        origin.stop();
    }

    // 2. Post-send error (origin drops TCP after receiving POST) -> before_request_sent == false.
    {
        MockH2Origin origin;
        origin.drop_after_request_received = true;
        ASSERT_TRUE(origin.start(pki.server.cert_path, pki.server.key_path));

        net::Reactor reactor;
        ASSERT_OK(reactor.init());
        upstream::H2UpstreamPool pool(reactor, SystemClock::instance());

        const config::EndpointAddr ep{.host = "127.0.0.1", .port = origin.port()};
        const std::string pool_key = std::format("127.0.0.1:{}|postsend", origin.port());

        const std::string payload = "non-idempotent-mutation";
        bool fired = false;
        bool before_sent = true;
        upstream::H2UpstreamRequest req{
            .method = "POST",
            .scheme = "https",
            .authority = "localhost",
            .path = "/mutate",
            .body = std::as_bytes(std::span<const char>(payload.data(), payload.size())),
            .has_body = true,
        };
        upstream::H2UpstreamCallbacks cbs;
        cbs.on_error_detail = [&](Error, bool b) {
            fired = true;
            before_sent = b;
            reactor.stop();
        };
        const uint64_t hid =
            pool.start_stream(pool_key, ep, "localhost", tls_ctx, req, std::move(cbs), 3000);
        ASSERT_NE(hid, 0u);

        auto stop_timer = reactor.schedule_after(std::chrono::milliseconds(3000), [&]() {
            reactor.stop();
        });
        reactor.run();
        reactor.cancel_timer(stop_timer);

        EXPECT_TRUE(fired);
        EXPECT_FALSE(before_sent);
        EXPECT_EQ(origin.requests_received.load(), 1u);
        pool.close_all();
        origin.stop();
    }
}

TEST(H2Upstream, V301CapInterim1xxAndExcessiveTrailers) {
    EphemeralPki pki;
    ASSERT_TRUE(pki.init());

    auto tls_ctx = make_h2_client_ctx(pki, /*http2=*/true);
    ASSERT_TRUE(tls_ctx != nullptr);

    // 1. > kMaxInterim1xxResponses (8) interim 103 frames must reset/fail the stream.
    {
        MockH2Origin origin;
        origin.send_interim_1xx_count = 10;
        ASSERT_TRUE(origin.start(pki.server.cert_path, pki.server.key_path));

        net::Reactor reactor;
        ASSERT_OK(reactor.init());
        upstream::H2UpstreamPool pool(reactor, SystemClock::instance());

        const config::EndpointAddr ep{.host = "127.0.0.1", .port = origin.port()};
        bool rejected = false;
        bool got_200 = false;
        upstream::H2UpstreamRequest req{
            .method = "GET", .scheme = "https", .authority = "localhost", .path = "/many1xx"};
        upstream::H2UpstreamCallbacks cbs;
        cbs.on_headers = [&](uint16_t, std::vector<std::pair<std::string, std::string>>, bool) {
            got_200 = true;
            reactor.stop();
        };
        cbs.on_reset = [&](uint32_t) {
            rejected = true;
            reactor.stop();
        };
        cbs.on_error = [&](Error) {
            rejected = true;
            reactor.stop();
        };
        ASSERT_NE(pool.start_stream("1xx_test", ep, "localhost", tls_ctx, req, std::move(cbs), 3000),
                  0u);

        auto stop_timer = reactor.schedule_after(std::chrono::milliseconds(3000), [&]() {
            reactor.stop();
        });
        reactor.run();
        reactor.cancel_timer(stop_timer);

        EXPECT_TRUE(rejected);
        EXPECT_FALSE(got_200);
        pool.close_all();
        origin.stop();
    }

    // 2. > kMaxResponseHeaders (256) trailing headers must reset/fail the stream.
    {
        MockH2Origin origin;
        origin.send_trailer_count = 300;
        ASSERT_TRUE(origin.start(pki.server.cert_path, pki.server.key_path));

        net::Reactor reactor;
        ASSERT_OK(reactor.init());
        upstream::H2UpstreamPool pool(reactor, SystemClock::instance());

        const config::EndpointAddr ep{.host = "127.0.0.1", .port = origin.port()};
        bool rejected = false;
        bool clean_end = false;
        upstream::H2UpstreamRequest req{
            .method = "GET", .scheme = "https", .authority = "localhost", .path = "/trailers"};
        upstream::H2UpstreamCallbacks cbs;
        cbs.on_data = [&](std::span<const std::byte>, bool es) {
            if (es) {
                clean_end = true;
                reactor.stop();
            }
        };
        cbs.on_reset = [&](uint32_t) {
            rejected = true;
            reactor.stop();
        };
        cbs.on_error = [&](Error) {
            rejected = true;
            reactor.stop();
        };
        ASSERT_NE(
            pool.start_stream("trailer_test", ep, "localhost", tls_ctx, req, std::move(cbs), 3000),
            0u);

        auto stop_timer = reactor.schedule_after(std::chrono::milliseconds(3000), [&]() {
            reactor.stop();
        });
        reactor.run();
        reactor.cancel_timer(stop_timer);

        EXPECT_TRUE(rejected);
        EXPECT_FALSE(clean_end);
        pool.close_all();
        origin.stop();
    }
}

TEST(H2Upstream, V301SniBucketIsolationAndPurgeBoundary) {
    EphemeralPki pki;
    ASSERT_TRUE(pki.init());

    MockH2Origin origin;
    ASSERT_TRUE(origin.start(pki.server.cert_path, pki.server.key_path));

    // Create a client TLS context with empty configured tls_sni so per-request SNI is used.
    config::UpstreamConfig ucfg;
    ucfg.name = "h2_sni";
    ucfg.tls = true;
    ucfg.http2 = true;
    ucfg.tls_verify = true;
    ucfg.tls_ca_file = pki.ca.cert_path;
    auto ctx_res = net::TlsClientContext::create(ucfg);
    ASSERT_OK(ctx_res);
    auto tls_ctx = *ctx_res;

    net::Reactor reactor;
    ASSERT_OK(reactor.init());
    upstream::H2UpstreamPool pool(reactor, SystemClock::instance());

    const config::EndpointAddr ep{.host = "127.0.0.1", .port = origin.port()};
    int done_cnt = 0;

    auto start_get = [&](std::string_view key, std::string_view sni, std::string_view path) {
        upstream::H2UpstreamRequest req{
            .method = "GET", .scheme = "https", .authority = "localhost", .path = path};
        upstream::H2UpstreamCallbacks cbs;
        cbs.on_data = [&](std::span<const std::byte>, bool es) {
            if (es && ++done_cnt == 3) {
                reactor.stop();
            }
        };
        cbs.on_error = [&](Error) { reactor.stop(); };
        EXPECT_NE(pool.start_stream(key, ep, sni, tls_ctx, req, std::move(cbs), 3000), 0u);
    };

    // Same pool_key "10.0.0.1:443" with 2 different SNIs -> 2 distinct connections!
    start_get("10.0.0.1:443", "localhost", "/sni1");
    start_get("10.0.0.1:443", "127.0.0.1", "/sni2");
    // Unrelated prefix-sharing pool_key "10.0.0.1:4430" -> must NOT be purged by "10.0.0.1:443"!
    start_get("10.0.0.1:4430", "localhost", "/port4430");

    auto stop_timer = reactor.schedule_after(std::chrono::milliseconds(5000), [&]() {
        reactor.stop();
    });
    reactor.run();
    reactor.cancel_timer(stop_timer);

    EXPECT_EQ(done_cnt, 3);
    EXPECT_EQ(origin.accepted_conns.load(), 3u);
    EXPECT_EQ(pool.active_connection_count(), 3u);

    pool.purge_profile("10.0.0.1:443");
    EXPECT_EQ(pool.active_connection_count(), 1u);

    pool.close_all();
    origin.stop();
}

TEST(H2Upstream, V301NegativeAlpnCacheAvoidsSecondHandshake) {
    EphemeralPki pki;
    ASSERT_TRUE(pki.init());

    MockH2Origin origin;
    origin.alpn_protocols = {"http/1.1"};
    ASSERT_TRUE(origin.start(pki.server.cert_path, pki.server.key_path));

    auto tls_ctx = make_h2_client_ctx(pki, /*http2=*/true);
    ASSERT_TRUE(tls_ctx != nullptr);

    net::Reactor reactor;
    ASSERT_OK(reactor.init());
    upstream::H2UpstreamPool pool(reactor, SystemClock::instance());

    const config::EndpointAddr ep{.host = "127.0.0.1", .port = origin.port()};
    const std::string pool_key = std::format("127.0.0.1:{}|negcache", origin.port());

    EXPECT_FALSE(pool.is_alpn_negatively_cached(pool_key, tls_ctx, "localhost"));

    // 1st request performs TCP+TLS handshake, negotiates http/1.1, populates 60s negative cache.
    int fb_count = 0;
    bool cancelled_fb_fired = false;
    {
        upstream::H2UpstreamRequest req{
            .method = "GET", .scheme = "https", .authority = "localhost", .path = "/first"};
        upstream::H2UpstreamCallbacks cbs;
        cbs.on_fallback_http1 = [&]() {
            ++fb_count;
            reactor.stop();
        };
        ASSERT_NE(pool.start_stream(pool_key, ep, "localhost", tls_ctx, req, std::move(cbs), 3000),
                  0u);
        auto stop_timer = reactor.schedule_after(std::chrono::milliseconds(3000), [&]() {
            reactor.stop();
        });
        reactor.run();
        reactor.cancel_timer(stop_timer);
    }

    EXPECT_EQ(fb_count, 1);
    EXPECT_EQ(origin.accepted_conns.load(), 1u);
    EXPECT_TRUE(pool.is_alpn_negatively_cached(pool_key, tls_ctx, "localhost"));

    // 2nd request hits negative cache -> deferred fallback with ZERO second TLS handshake!
    // 3rd request hits negative cache and is cancelled immediately -> callback MUST NOT fire!
    {
        upstream::H2UpstreamRequest req{
            .method = "GET", .scheme = "https", .authority = "localhost", .path = "/second"};
        upstream::H2UpstreamCallbacks cbs2;
        cbs2.on_fallback_http1 = [&]() {
            ++fb_count;
            reactor.stop();
        };
        ASSERT_NE(
            pool.start_stream(pool_key, ep, "localhost", tls_ctx, req, std::move(cbs2), 3000), 0u);

        upstream::H2UpstreamCallbacks cbs3;
        cbs3.on_fallback_http1 = [&]() { cancelled_fb_fired = true; };
        const uint64_t h3 =
            pool.start_stream(pool_key, ep, "localhost", tls_ctx, req, std::move(cbs3), 3000);
        ASSERT_NE(h3, 0u);
        pool.cancel_stream(h3);

        auto stop_timer = reactor.schedule_after(std::chrono::milliseconds(2000), [&]() {
            reactor.stop();
        });
        reactor.run();
        reactor.cancel_timer(stop_timer);
    }

    EXPECT_EQ(fb_count, 2);
    EXPECT_FALSE(cancelled_fb_fired);
    EXPECT_EQ(origin.accepted_conns.load(), 1u); // Still 1: no wasted 2nd handshake!
    EXPECT_EQ(pool.active_stream_count(), 0u);

    // purge_profile clears matching negative ALPN cache entries.
    pool.purge_profile("negcache");
    EXPECT_FALSE(pool.is_alpn_negatively_cached(pool_key, tls_ctx, "localhost"));

    pool.close_all();
    origin.stop();
}

TEST(H2Upstream, V302RstStreamNoErrorBeforeEndStreamTriggersError) {
    EphemeralPki pki;
    ASSERT_TRUE(pki.init());

    MockH2Origin origin;
    origin.rst_no_error_before_end_stream = true;
    ASSERT_TRUE(origin.start(pki.server.cert_path, pki.server.key_path));

    auto tls_ctx = make_h2_client_ctx(pki, /*http2=*/true);
    ASSERT_TRUE(tls_ctx != nullptr);

    net::Reactor reactor;
    ASSERT_OK(reactor.init());
    upstream::H2UpstreamPool pool(reactor, SystemClock::instance());

    const config::EndpointAddr ep{.host = "127.0.0.1", .port = origin.port()};
    const std::string pool_key = std::format("127.0.0.1:{}|rstnoerr", origin.port());

    bool got_headers = false;
    uint16_t status_code = 0;
    bool clean_eof = false;
    bool reset_fired = false;
    bool error_fired = false;
    bool before_sent = true;
    ErrorCode err_code = ErrorCode::None;
    std::string err_msg;
    std::string received_body;

    upstream::H2UpstreamRequest req{
        .method = "GET",
        .scheme = "https",
        .authority = "localhost",
        .path = "/truncated-rst-no-error",
    };
    upstream::H2UpstreamCallbacks cbs;
    cbs.on_headers = [&](uint16_t sc, std::vector<std::pair<std::string, std::string>>, bool es) {
        got_headers = true;
        status_code = sc;
        if (es) {
            clean_eof = true;
            reactor.stop();
        }
    };
    cbs.on_data = [&](std::span<const std::byte> chunk, bool es) {
        received_body.append(reinterpret_cast<const char*>(chunk.data()), chunk.size());
        if (es) {
            clean_eof = true;
            reactor.stop();
        }
    };
    cbs.on_reset = [&](uint32_t) {
        reset_fired = true;
        reactor.stop();
    };
    cbs.on_error_detail = [&](Error err, bool before) {
        error_fired = true;
        before_sent = before;
        err_code = err.code;
        err_msg = err.message;
        reactor.stop();
    };

    ASSERT_NE(pool.start_stream(pool_key, ep, "localhost", tls_ctx, req, std::move(cbs), 3000),
              0u);

    auto stop_timer = reactor.schedule_after(std::chrono::milliseconds(3000), [&]() {
        reactor.stop();
    });
    reactor.run();
    reactor.cancel_timer(stop_timer);

    EXPECT_TRUE(got_headers);
    EXPECT_EQ(status_code, 200u);
    EXPECT_EQ(received_body, "partial-");
    EXPECT_FALSE(clean_eof);
    EXPECT_FALSE(reset_fired);
    EXPECT_TRUE(error_fired);
    EXPECT_FALSE(before_sent);
    EXPECT_EQ(err_code, ErrorCode::ProtocolError);
    EXPECT_TRUE(err_msg.find("END_STREAM") != std::string::npos);
    EXPECT_EQ(pool.active_stream_count(), 0u);

    pool.close_all();
    origin.stop();
}

TEST(H2Upstream, V302DeferredFailureDetachesConnImmediately) {
    EphemeralPki pki;
    ASSERT_TRUE(pki.init());

    MockH2Origin origin;
    ASSERT_TRUE(origin.start(pki.server.cert_path, pki.server.key_path));

    auto tls_ctx = make_h2_client_ctx(pki, /*http2=*/true);
    ASSERT_TRUE(tls_ctx != nullptr);

    net::Reactor reactor;
    ASSERT_OK(reactor.init());
    upstream::H2UpstreamPool pool(reactor, SystemClock::instance());

    const config::EndpointAddr ep{.host = "127.0.0.1", .port = origin.port()};
    const std::string pool_key = std::format("127.0.0.1:{}|deferdetach", origin.port());

    // 1. Warm conn #1 so it sits idle & Active in bucket.conns, then inside the same reactor
    //    run have origin RST conn #1 before returning to epoll_wait so conn #1 is still Active
    //    in bucket.conns when stream #1 and stream #2 are submitted back-to-back in the same tick.
    bool warm_done = false;
    bool s1_failed = false;
    bool s2_done = false;
    bool s2_failed = false;
    std::string s2_body;
    size_t active_after_s1 = 99;
    size_t draining_after_s1 = 99;
    size_t active_after_s2 = 99;
    size_t draining_after_s2 = 99;

    {
        upstream::H2UpstreamRequest req{
            .method = "GET", .scheme = "https", .authority = "localhost", .path = "/warm"};
        upstream::H2UpstreamCallbacks cbs;
        cbs.on_data = [&](std::span<const std::byte>, bool es) {
            if (!es) {
                return;
            }
            warm_done = true;

            // Have origin RST conn #1 without TLS close_notify while we are still inside this
            // reactor tick (before epoll_wait can observe EPOLLIN/EPOLLERR on conn #1).
            origin.rst_conn1_now.store(true, std::memory_order_release);
            const auto rst_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
            while (!origin.conn1_rst_closed.load(std::memory_order_acquire) &&
                   std::chrono::steady_clock::now() < rst_deadline) {
                std::this_thread::sleep_for(std::chrono::milliseconds(2));
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(15));

            // Stream #1 picks stale Active conn #1 -> pump_writes(/*defer_errors=*/true) hits
            // ECONNRESET/EPIPE -> schedule_deferred_failure() MUST detach conn #1 immediately!
            {
                upstream::H2UpstreamRequest req1{.method = "GET",
                                                 .scheme = "https",
                                                 .authority = "localhost",
                                                 .path = "/stale-s1"};
                upstream::H2UpstreamCallbacks cbs1;
                cbs1.on_error_detail = [&](Error, bool) {
                    s1_failed = true;
                    if (s1_failed && (s2_done || s2_failed)) {
                        reactor.stop();
                    }
                };
                const uint64_t h1 = pool.start_stream(pool_key, ep, "localhost", tls_ctx, req1,
                                                      std::move(cbs1), 3000);
                EXPECT_NE(h1, 0u);
            }

            active_after_s1 = pool.active_connection_count();
            draining_after_s1 = pool.draining_connection_count();

            // Stream #2 in the SAME tick MUST spawn fresh conn #2 instead of reusing dying conn #1.
            {
                upstream::H2UpstreamRequest req2{.method = "GET",
                                                 .scheme = "https",
                                                 .authority = "localhost",
                                                 .path = "/fresh-s2"};
                upstream::H2UpstreamCallbacks cbs2;
                cbs2.on_data = [&](std::span<const std::byte> chunk, bool es2) {
                    s2_body.append(reinterpret_cast<const char*>(chunk.data()), chunk.size());
                    if (es2) {
                        s2_done = true;
                        if (s1_failed && s2_done) {
                            reactor.stop();
                        }
                    }
                };
                cbs2.on_error_detail = [&](Error, bool) {
                    s2_failed = true;
                    reactor.stop();
                };
                const uint64_t h2 = pool.start_stream(pool_key, ep, "localhost", tls_ctx, req2,
                                                      std::move(cbs2), 3000);
                EXPECT_NE(h2, 0u);
            }

            active_after_s2 = pool.active_connection_count();
            draining_after_s2 = pool.draining_connection_count();
        };
        cbs.on_error = [&](Error) { reactor.stop(); };
        ASSERT_NE(pool.start_stream(pool_key, ep, "localhost", tls_ctx, req, std::move(cbs), 3000),
                  0u);
    }

    auto stop_timer = reactor.schedule_after(std::chrono::milliseconds(4000), [&]() {
        reactor.stop();
    });
    reactor.run();
    reactor.cancel_timer(stop_timer);

    EXPECT_TRUE(warm_done);
    EXPECT_TRUE(origin.conn1_rst_closed.load(std::memory_order_acquire));
    EXPECT_EQ(active_after_s1, 0u);
    EXPECT_EQ(draining_after_s1, 1u);
    EXPECT_EQ(active_after_s2, 1u);
    EXPECT_EQ(draining_after_s2, 1u);
    EXPECT_TRUE(s1_failed);
    EXPECT_FALSE(s2_failed);
    EXPECT_TRUE(s2_done);
    EXPECT_EQ(s2_body, "conn=2 path=/fresh-s2");
    EXPECT_EQ(origin.accepted_conns.load(), 2u);
    EXPECT_EQ(pool.draining_connection_count(), 0u);
    EXPECT_EQ(pool.active_connection_count(), 1u);
    EXPECT_EQ(pool.active_stream_count(), 0u);

    pool.close_all();
    origin.stop();
}
