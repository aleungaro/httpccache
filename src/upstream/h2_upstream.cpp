#include "upstream/h2_upstream.hpp"

#ifdef HTTPCCACHE_ENABLE_H2

#include "net/tls_transport.hpp"

#include <nghttp2/nghttp2.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <deque>
#include <format>
#include <limits>
#include <sys/epoll.h>
#include <sys/uio.h>
#include <utility>

namespace httpccache::upstream {

namespace {

struct Nghttp2SessionDeleter {
    void operator()(nghttp2_session* s) const noexcept {
        if (s != nullptr) {
            nghttp2_session_del(s);
        }
    }
};

struct Nghttp2CallbacksDeleter {
    void operator()(nghttp2_session_callbacks* cb) const noexcept {
        if (cb != nullptr) {
            nghttp2_session_callbacks_del(cb);
        }
    }
};

struct Nghttp2OptionDeleter {
    void operator()(nghttp2_option* opt) const noexcept {
        if (opt != nullptr) {
            nghttp2_option_del(opt);
        }
    }
};

using UniqueNgSession = std::unique_ptr<nghttp2_session, Nghttp2SessionDeleter>;
using UniqueNgCallbacks = std::unique_ptr<nghttp2_session_callbacks, Nghttp2CallbacksDeleter>;
using UniqueNgOption = std::unique_ptr<nghttp2_option, Nghttp2OptionDeleter>;

constexpr size_t kMaxReadBytesPerTick = 256 * 1024;
constexpr size_t kMaxWriteBytesPerTick = 256 * 1024;
constexpr uint32_t kMaxRemoteConcurrentStreamsCap = 10'000;

[[nodiscard]] bool has_ctl_or_crlf(std::string_view sv) noexcept {
    for (char c : sv) {
        const auto uc = static_cast<unsigned char>(c);
        if (uc == '\r' || uc == '\n' || uc == 0x00 || uc == 0x7F || (uc < 0x20 && uc != '\t')) {
            return true;
        }
    }
    return false;
}

[[nodiscard]] std::string ascii_lower(std::string_view sv) {
    std::string out(sv);
    for (char& c : out) {
        if (c >= 'A' && c <= 'Z') {
            c = static_cast<char>(c - 'A' + 'a');
        }
    }
    return out;
}

[[nodiscard]] bool iequals_ascii(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    for (size_t i = 0; i < a.size(); ++i) {
        char ca = a[i];
        char cb = b[i];
        if (ca >= 'A' && ca <= 'Z') {
            ca = static_cast<char>(ca - 'A' + 'a');
        }
        if (cb >= 'A' && cb <= 'Z') {
            cb = static_cast<char>(cb - 'A' + 'a');
        }
        if (ca != cb) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] bool is_forbidden_h2_request_header(std::string_view lower_name,
                                                  std::string_view value) noexcept {
    if (lower_name.empty() || lower_name.front() == ':') {
        return true;
    }
    if (lower_name == "connection" || lower_name == "keep-alive" ||
        lower_name == "proxy-connection" || lower_name == "transfer-encoding" ||
        lower_name == "upgrade" || lower_name == "http2-settings" || lower_name == "host") {
        return true;
    }
    if (lower_name == "te" && !iequals_ascii(value, "trailers")) {
        return true;
    }
    return false;
}

[[nodiscard]] bool parse_status_code(std::string_view sv, uint16_t& out) noexcept {
    if (sv.size() != 3) {
        return false;
    }
    uint16_t code = 0;
    for (char c : sv) {
        if (c < '0' || c > '9') {
            return false;
        }
        code = static_cast<uint16_t>(code * 10u + static_cast<uint16_t>(c - '0'));
    }
    if (code < 100u || code > 599u) {
        return false;
    }
    out = code;
    return true;
}

[[nodiscard]] nghttp2_nv make_nv(std::string_view name, std::string_view value) noexcept {
    nghttp2_nv nv{};
    nv.name = const_cast<uint8_t*>(reinterpret_cast<const uint8_t*>(name.data()));
    nv.value = const_cast<uint8_t*>(reinterpret_cast<const uint8_t*>(value.data()));
    nv.namelen = name.size();
    nv.valuelen = value.size();
    nv.flags = NGHTTP2_NV_FLAG_NO_COPY_NAME | NGHTTP2_NV_FLAG_NO_COPY_VALUE;
    return nv;
}

[[nodiscard]] bool matches_profile_key(std::string_view pool_key,
                                       std::string_view profile_key) noexcept {
    if (profile_key.empty()) {
        return false;
    }
    if (pool_key == profile_key) {
        return true;
    }
    auto is_delim = [](char c) noexcept { return c == '|' || c == '@'; };
    size_t pos = 0;
    while ((pos = pool_key.find(profile_key, pos)) != std::string_view::npos) {
        const bool left_ok = (pos == 0) || is_delim(pool_key[pos - 1]);
        const size_t end = pos + profile_key.size();
        const bool right_ok = (end == pool_key.size()) || is_delim(pool_key[end]);
        if (left_ok && right_ok) {
            return true;
        }
        ++pos;
    }
    return false;
}

} // namespace

struct H2UpstreamPool::StreamEntry {
    uint64_t handle_id{0};
    int32_t stream_id{-1};

    // Owned request data (survives while queued during connect/TLS handshake).
    std::string method;
    std::string scheme;
    std::string authority;
    std::string path;
    std::vector<std::pair<std::string, std::string>> headers;
    std::vector<std::byte> req_body;
    size_t req_body_off{0};
    bool has_body{false};
    bool req_body_eof{true};
    bool body_deferred{false};
    bool manual_flow_control{false};
    bool request_submitted{false};
    std::function<ssize_t(std::span<std::byte> dst, bool& eof)> body_reader;

    H2UpstreamCallbacks cbs;

    // Response accumulation state
    uint16_t pending_status{0};
    bool has_pending_status{false};
    bool resp_header_invalid{false};
    uint32_t interim_1xx_count{0};
    size_t resp_header_count{0};
    size_t resp_header_bytes{0};
    size_t trailer_header_count{0};
    size_t trailer_header_bytes{0};
    std::vector<std::pair<std::string, std::string>> pending_resp_headers;
    bool headers_delivered{false};
    bool end_stream_queued{false};
    bool terminal_notified{false};
    bool cancelled{false};
    size_t unconsumed_bytes{0};

    void clear_callbacks() noexcept {
        cbs.on_headers = nullptr;
        cbs.on_data = nullptr;
        cbs.on_reset = nullptr;
        cbs.on_error = nullptr;
        cbs.on_error_detail = nullptr;
        cbs.on_fallback_http1 = nullptr;
        body_reader = nullptr;
    }

    void invoke_error(Error err, bool before_request_sent) {
        auto on_err_detail = std::move(cbs.on_error_detail);
        auto on_err = std::move(cbs.on_error);
        clear_callbacks();
        if (on_err_detail) {
            on_err_detail(std::move(err), before_request_sent);
        } else if (on_err) {
            on_err(std::move(err));
        }
    }
};

class H2UpstreamPool::H2UpstreamConn final
    : public std::enable_shared_from_this<H2UpstreamPool::H2UpstreamConn> {
public:
    enum class State : uint8_t {
        Connecting = 0,
        TlsHandshaking,
        Active,
        Draining,
        Closed,
    };

    H2UpstreamConn(H2UpstreamPool* pool,
                   BucketKey bucket_key,
                   net::ResolvedAddr resolved_addr,
                   std::string sni,
                   std::shared_ptr<const net::TlsClientContext> tls_ctx,
                   int64_t connect_timeout_ms,
                   uint32_t initial_max_concurrent_streams) noexcept
        : pool_(pool),
          bucket_key_(std::move(bucket_key)),
          resolved_addr_(resolved_addr),
          sni_(std::move(sni)),
          tls_ctx_(std::move(tls_ctx)),
          connect_timeout_ms_(connect_timeout_ms),
          remote_max_concurrent_streams_(initial_max_concurrent_streams),
          last_activity_ns_(pool ? pool->now_mono_ns() : 0) {}

    ~H2UpstreamConn() {
        force_close_silent();
    }

    H2UpstreamConn(const H2UpstreamConn&) = delete;
    H2UpstreamConn& operator=(const H2UpstreamConn&) = delete;

    [[nodiscard]] bool start_connect() {
        if (!pool_ || state_ != State::Connecting) {
            return false;
        }
        bool connected_immediately = false;
        auto fd_res = net::connect_nonblocking(resolved_addr_, connected_immediately);
        if (!fd_res || !fd_res->valid()) {
            state_ = State::Closed;
            return false;
        }
        connecting_fd_ = std::move(*fd_res);
        touch_activity();

        arm_connect_timer();

        if (connected_immediately) {
            if (!begin_tls_handshake(/*defer_errors=*/true)) {
                force_close_silent();
                return false;
            }
            return true;
        }

        std::weak_ptr<H2UpstreamConn> weak = shared_from_this();
        auto tok = pool_->reactor_.add_fd(
            connecting_fd_.get(), EPOLLOUT | EPOLLRDHUP | EPOLLERR,
            [weak](uint32_t ev) {
                if (auto self = weak.lock()) {
                    self->on_io_event(ev);
                }
            });
        if (!tok) {
            force_close_silent();
            return false;
        }
        fd_tok_ = *tok;
        return true;
    }

    [[nodiscard]] State state() const noexcept { return state_; }
    [[nodiscard]] const BucketKey& bucket_key() const noexcept { return bucket_key_; }
    [[nodiscard]] MonotonicNs last_activity_ns() const noexcept { return last_activity_ns_; }

    [[nodiscard]] bool can_accept_new_streams() const noexcept {
        if (goaway_received_ || retiring_) {
            return false;
        }
        if (state_ == State::Active) {
            return session_ != nullptr &&
                   nghttp2_session_get_next_stream_id(session_.get()) < (1u << 31);
        }
        return state_ == State::Connecting || state_ == State::TlsHandshaking;
    }

    [[nodiscard]] size_t in_flight_count() const noexcept {
        return streams_.size() + queued_streams_.size();
    }

    [[nodiscard]] size_t active_stream_count() const noexcept { return streams_.size(); }
    [[nodiscard]] size_t queued_stream_count() const noexcept { return queued_streams_.size(); }

    [[nodiscard]] size_t available_slots() const noexcept {
        if (!can_accept_new_streams()) {
            return 0;
        }
        const size_t used = in_flight_count();
        const size_t limit = static_cast<size_t>(remote_max_concurrent_streams_);
        return used < limit ? (limit - used) : 0;
    }

    [[nodiscard]] bool is_retiring() const noexcept { return retiring_; }

    [[nodiscard]] bool is_idle() const noexcept {
        return state_ == State::Active && streams_.empty() && queued_streams_.empty();
    }

    void enqueue_stream(std::shared_ptr<StreamEntry> st, bool from_start_stream) {
        if (!st || st->cancelled || state_ == State::Closed) {
            return;
        }
        touch_activity();
        if (state_ == State::Active && !goaway_received_ && !retiring_ &&
            streams_.size() < static_cast<size_t>(remote_max_concurrent_streams_)) {
            if (submit_stream_to_nghttp2(std::move(st), /*defer_errors=*/from_start_stream)) {
                pump_writes(/*defer_errors=*/from_start_stream);
                update_interest();
            }
            return;
        }
        queued_streams_.push_back(std::move(st));
    }

    void consume_data(const std::shared_ptr<StreamEntry>& st, size_t bytes) {
        if (!st || bytes == 0 || st->cancelled || state_ == State::Closed || !session_) {
            return;
        }
        const size_t n = std::min(bytes, st->unconsumed_bytes);
        if (n == 0) {
            return;
        }
        st->unconsumed_bytes -= n;
        if (st->stream_id > 0 && streams_.contains(st->stream_id)) {
            (void)nghttp2_session_consume(session_.get(), st->stream_id, n);
        } else {
            (void)nghttp2_session_consume_connection(session_.get(), n);
        }
        touch_activity();
        if (in_nghttp2_cb_ || in_pump_writes_ || in_dispatch_) {
            schedule_deferred_work();
        } else {
            pump_writes(/*defer_errors=*/false);
            update_interest();
        }
    }

    [[nodiscard]] bool send_body_chunk(const std::shared_ptr<StreamEntry>& st,
                                       std::span<const std::byte> data,
                                       bool end_stream) {
        if (!st || st->cancelled || st->terminal_notified || state_ == State::Closed) {
            return false;
        }
        if (st->req_body_eof) {
            return false;
        }
        if (!data.empty()) {
            const size_t old_sz = st->req_body.size();
            st->req_body.resize(old_sz + data.size());
            std::memcpy(st->req_body.data() + old_sz, data.data(), data.size());
        }
        if (end_stream) {
            st->req_body_eof = true;
        }
        touch_activity();
        if (session_ && st->stream_id > 0 && st->body_deferred) {
            st->body_deferred = false;
            (void)nghttp2_session_resume_data(session_.get(), st->stream_id);
            if (in_nghttp2_cb_ || in_pump_writes_) {
                schedule_deferred_work();
            } else {
                pump_writes(/*defer_errors=*/false);
                update_interest();
            }
        }
        return true;
    }

    void cancel_stream(const std::shared_ptr<StreamEntry>& st) {
        if (!st || st->cancelled) {
            return;
        }
        st->cancelled = true;
        st->terminal_notified = true;
        st->clear_callbacks();

        // Remove from queued_streams_ if not yet submitted.
        if (st->stream_id < 0) {
            std::erase_if(queued_streams_, [&](const std::shared_ptr<StreamEntry>& q) {
                return q.get() == st.get();
            });
            return;
        }

        // Reclaim any unconsumed connection-level flow control window immediately so sibling
        // streams sharing this connection are never starved.
        if (st->unconsumed_bytes > 0 && session_) {
            (void)nghttp2_session_consume_connection(session_.get(), st->unconsumed_bytes);
            st->unconsumed_bytes = 0;
        }

        if (session_ && state_ != State::Closed) {
            (void)nghttp2_submit_rst_stream(
                session_.get(), NGHTTP2_FLAG_NONE, st->stream_id, NGHTTP2_CANCEL);
            if (in_nghttp2_cb_ || in_pump_writes_) {
                schedule_deferred_work();
            } else {
                pump_writes(/*defer_errors=*/false);
                update_interest();
            }
        }
    }

    // Begin graceful retirement (used on purge_profile() or received GOAWAY).
    // Returns any unsent queued streams so the pool can re-dispatch or fail them.
    std::vector<std::shared_ptr<StreamEntry>> begin_retire(bool send_client_goaway,
                                                           bool defer_errors = false) {
        retiring_ = true;
        std::vector<std::shared_ptr<StreamEntry>> unsent;
        if (!queued_streams_.empty()) {
            unsent.reserve(queued_streams_.size());
            for (auto& q : queued_streams_) {
                if (q && !q->cancelled) {
                    unsent.push_back(std::move(q));
                }
            }
            queued_streams_.clear();
        }

        if (state_ == State::Closed) {
            return unsent;
        }

        if (state_ == State::Connecting || state_ == State::TlsHandshaking) {
            // No active streams yet; close immediately.
            close_and_notify_pool();
            return unsent;
        }

        state_ = State::Draining;
        if (send_client_goaway && session_ && !goaway_sent_) {
            goaway_sent_ = true;
            (void)nghttp2_submit_goaway(
                session_.get(), NGHTTP2_FLAG_NONE, 0, NGHTTP2_NO_ERROR, nullptr, 0);
        }

        if (streams_.empty() && pending_events_.empty()) {
            if (!in_nghttp2_cb_ && !in_pump_writes_) {
                pump_writes(defer_errors);
            }
            if (state_ != State::Closed && streams_.empty() && pending_events_.empty() &&
                out_off_ == out_buf_.size() &&
                (!session_ || nghttp2_session_want_write(session_.get()) == 0)) {
                close_and_notify_pool();
            } else if (state_ != State::Closed) {
                update_interest();
            }
        } else if (!in_nghttp2_cb_ && !in_pump_writes_) {
            pump_writes(defer_errors);
            update_interest();
        }
        return unsent;
    }

    // Best-effort idle shutdown: send GOAWAY(NO_ERROR), try synchronous flush, and close.
    void close_idle_gracefully() {
        if (state_ == State::Closed) {
            return;
        }
        if (session_ && !goaway_sent_) {
            goaway_sent_ = true;
            (void)nghttp2_submit_goaway(
                session_.get(), NGHTTP2_FLAG_NONE, 0, NGHTTP2_NO_ERROR, nullptr, 0);
            pump_writes(/*defer_errors=*/false);
        }
        close_and_notify_pool();
    }

    // Detach from pool and tear down OS resources silently (used by close_all / ~H2UpstreamPool).
    void force_close_silent() noexcept {
        if (state_ == State::Closed && !fd_tok_.valid() && !connect_timer_.valid() &&
            !transport_ && !connecting_fd_.valid() && !session_) {
            pool_ = nullptr;
            return;
        }
        state_ = State::Closed;
        if (pool_ != nullptr) {
            pool_->reactor_.cancel_timer(connect_timer_);
            pool_->reactor_.remove_fd(fd_tok_);
        }
        pool_ = nullptr;

        for (auto& q : queued_streams_) {
            if (q) {
                q->cancelled = true;
                q->clear_callbacks();
            }
        }
        queued_streams_.clear();
        for (auto& [sid, st] : streams_) {
            (void)sid;
            if (st) {
                st->cancelled = true;
                st->clear_callbacks();
            }
        }
        streams_.clear();
        pending_events_.clear();

        if (transport_) {
            transport_->close();
            transport_.reset();
        }
        connecting_fd_.reset();
        session_.reset();
        out_buf_.clear();
        out_off_ = 0;
    }

private:
    struct PendingEvent {
        enum class Kind : uint8_t {
            Headers = 0,
            Data,
            Reset,
            Error,
        };

        Kind kind{Kind::Data};
        std::shared_ptr<StreamEntry> stream;
        int32_t stream_id{-1};
        uint16_t status{0};
        std::vector<std::pair<std::string, std::string>> headers;
        std::vector<std::byte> data;
        bool end_stream{false};
        bool before_request_sent{false};
        uint32_t reset_error_code{0};
        Error err{};
    };

    void touch_activity() noexcept {
        if (pool_ != nullptr) {
            last_activity_ns_ = pool_->now_mono_ns();
        }
    }

    void arm_connect_timer() {
        if (!pool_ || connect_timeout_ms_ <= 0) {
            return;
        }
        std::weak_ptr<H2UpstreamConn> weak = shared_from_this();
        connect_timer_ = pool_->reactor_.schedule_after(
            std::chrono::milliseconds(connect_timeout_ms_), [weak]() {
                if (auto self = weak.lock()) {
                    self->on_connect_timeout();
                }
            });
    }

    void cancel_connect_timer() noexcept {
        if (pool_ != nullptr && connect_timer_.valid()) {
            pool_->reactor_.cancel_timer(connect_timer_);
        }
    }

    void on_connect_timeout() {
        auto self_guard = shared_from_this();
        if (state_ != State::Connecting && state_ != State::TlsHandshaking) {
            return;
        }
        fail_connection(Error::make(
            ErrorCode::Timeout, "upstream HTTP/2 connect/TLS handshake timed out"));
    }

    [[nodiscard]] bool begin_tls_handshake(bool defer_errors) {
        if (!pool_ || !connecting_fd_.valid()) {
            return false;
        }
        // Unregister raw connecting fd before transferring UniqueFd to TlsTransport so the fd
        // is never closed while still registered in Reactor on create_client() error.
        if (fd_tok_.valid()) {
            pool_->reactor_.remove_fd(fd_tok_);
        }

        auto t_res = net::TlsTransport::create_client(std::move(connecting_fd_), tls_ctx_, sni_);
        if (!t_res) {
            if (!defer_errors) {
                fail_connection(std::move(t_res.error()));
            }
            return false;
        }
        transport_ = std::move(*t_res);
        state_ = State::TlsHandshaking;

        std::weak_ptr<H2UpstreamConn> weak = shared_from_this();
        auto tok = pool_->reactor_.add_fd(
            transport_->fd(), EPOLLIN | EPOLLOUT | EPOLLRDHUP,
            [weak](uint32_t ev) {
                if (auto self = weak.lock()) {
                    self->on_io_event(ev);
                }
            });
        if (!tok) {
            if (!defer_errors) {
                fail_connection(std::move(tok.error()));
            }
            return false;
        }
        fd_tok_ = *tok;

        drive_tls_handshake(defer_errors);
        return true;
    }

    void drive_tls_handshake(bool defer_errors) {
        if (state_ != State::TlsHandshaking || !transport_ || !pool_) {
            return;
        }
        const auto io = transport_->handshake();
        if (io.status == net::IoStatus::Ok) {
            cancel_connect_timer();
            touch_activity();
            const std::string_view alpn = transport_->negotiated_alpn();
            if (alpn != "h2") {
                if (defer_errors) {
                    schedule_deferred_alpn_fallback();
                } else {
                    handle_alpn_fallback();
                }
                return;
            }
            if (!init_h2_session()) {
                Error err = Error::make(
                    ErrorCode::InternalError, "failed to initialize nghttp2 client session");
                if (defer_errors) {
                    schedule_deferred_failure(std::move(err));
                } else {
                    fail_connection(std::move(err));
                }
                return;
            }
            state_ = State::Active;
            submit_queued_streams(defer_errors);
            pump_writes(defer_errors);
            if (state_ == State::Closed) {
                return;
            }
            update_interest();
            if (transport_ && transport_->has_pending_read_bytes()) {
                schedule_deferred_work();
            }
            return;
        }
        if (io.status == net::IoStatus::WantRead || io.status == net::IoStatus::WouldBlock) {
            pool_->reactor_.mod_fd(fd_tok_, EPOLLIN | EPOLLRDHUP);
            return;
        }
        if (io.status == net::IoStatus::WantWrite) {
            pool_->reactor_.mod_fd(fd_tok_, EPOLLOUT | EPOLLRDHUP);
            return;
        }

        Error err = io.status == net::IoStatus::Eof
                        ? Error::make(ErrorCode::Closed, "upstream closed during TLS handshake")
                        : Error::from_errno(io.err != 0 ? io.err : EPROTO,
                                            "upstream TLS handshake failed");
        if (defer_errors) {
            schedule_deferred_failure(std::move(err));
        } else {
            fail_connection(std::move(err));
        }
    }

    [[nodiscard]] bool init_h2_session() {
        nghttp2_session_callbacks* raw_cbs = nullptr;
        if (nghttp2_session_callbacks_new(&raw_cbs) != 0 || raw_cbs == nullptr) {
            return false;
        }
        UniqueNgCallbacks cbs(raw_cbs);

        nghttp2_session_callbacks_set_on_begin_headers_callback(cbs.get(), on_begin_headers_cb);
        nghttp2_session_callbacks_set_on_header_callback(cbs.get(), on_header_cb);
        nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cbs.get(),
                                                                  on_data_chunk_recv_cb);
        nghttp2_session_callbacks_set_on_frame_recv_callback(cbs.get(), on_frame_recv_cb);
        nghttp2_session_callbacks_set_on_stream_close_callback(cbs.get(), on_stream_close_cb);

        nghttp2_option* raw_opt = nullptr;
        if (nghttp2_option_new(&raw_opt) != 0 || raw_opt == nullptr) {
            return false;
        }
        UniqueNgOption opt(raw_opt);
        // Manual flow control: WINDOW_UPDATE frames are driven explicitly via
        // nghttp2_session_consume() / nghttp2_session_consume_connection().
        nghttp2_option_set_no_auto_window_update(opt.get(), 1);
        nghttp2_option_set_max_outbound_ack(opt.get(), 1000);
        nghttp2_option_set_max_settings(opt.get(), 32);
#if defined(NGHTTP2_VERSION_NUM) && NGHTTP2_VERSION_NUM >= 0x013d00
        nghttp2_option_set_max_continuations(opt.get(), 8);
#endif

        nghttp2_session* raw_sess = nullptr;
        if (nghttp2_session_client_new2(&raw_sess, cbs.get(), this, opt.get()) != 0 ||
            raw_sess == nullptr) {
            return false;
        }
        session_.reset(raw_sess);

        const std::array<nghttp2_settings_entry, 4> settings{{
            {NGHTTP2_SETTINGS_ENABLE_PUSH, 0u},
            {NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, kStreamInitialWindowBytes},
            {NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS, 0u},
            {NGHTTP2_SETTINGS_MAX_HEADER_LIST_SIZE,
             static_cast<uint32_t>(kMaxResponseHeaderBytes)},
        }};
        if (nghttp2_submit_settings(session_.get(), NGHTTP2_FLAG_NONE, settings.data(),
                                    settings.size()) != 0) {
            session_.reset();
            return false;
        }
        (void)nghttp2_session_set_local_window_size(
            session_.get(), NGHTTP2_FLAG_NONE, 0, kConnLocalWindowBytes);
        return true;
    }

    [[nodiscard]] bool submit_stream_to_nghttp2(std::shared_ptr<StreamEntry> st,
                                                bool defer_errors = false) {
        if (!st || st->cancelled || !session_) {
            return false;
        }

        std::vector<nghttp2_nv> nvs;
        nvs.reserve(4 + st->headers.size());
        nvs.push_back(make_nv(":method", st->method));
        nvs.push_back(make_nv(":scheme", st->scheme));
        nvs.push_back(make_nv(":authority", st->authority));
        nvs.push_back(make_nv(":path", st->path));
        for (const auto& [k, v] : st->headers) {
            nvs.push_back(make_nv(k, v));
        }

        nghttp2_data_provider data_prd{};
        nghttp2_data_provider* prd_ptr = nullptr;
        if (st->has_body) {
            data_prd.source.ptr = nullptr;
            data_prd.read_callback = &H2UpstreamConn::data_source_read_cb;
            prd_ptr = &data_prd;
        }

        const int32_t sid = nghttp2_submit_request(
            session_.get(), nullptr, nvs.data(), nvs.size(), prd_ptr, nullptr);
        if (sid < 0) {
            if (sid == NGHTTP2_ERR_STREAM_ID_NOT_AVAILABLE) {
                // Exhausted 2^31-1 stream IDs; detach & redispatch onto a fresh connection BEFORE
                // retiring/closing so pool_ remains valid and the bucket survives spillover.
                H2UpstreamPool* pool = pool_;
                const BucketKey bkey = bucket_key_;
                auto self = shared_from_this();
                retiring_ = true;
                std::vector<std::shared_ptr<StreamEntry>> unsent;
                unsent.reserve(queued_streams_.size() + 1);
                unsent.push_back(std::move(st));
                for (auto& q : queued_streams_) {
                    if (q && !q->cancelled) {
                        unsent.push_back(std::move(q));
                    }
                }
                queued_streams_.clear();
                if (pool != nullptr) {
                    pool->on_conn_retiring(bkey, self);
                    pool->redispatch_queued_streams(bkey, std::move(unsent), defer_errors);
                }
                (void)begin_retire(/*send_client_goaway=*/true, defer_errors);
                return false;
            }
            PendingEvent ev;
            ev.kind = PendingEvent::Kind::Error;
            ev.stream = std::move(st);
            ev.before_request_sent = true;
            ev.err = Error::make(
                ErrorCode::ProtocolError,
                std::format("nghttp2_submit_request failed: {}", nghttp2_strerror(sid)));
            pending_events_.push_back(std::move(ev));
            schedule_deferred_work();
            return false;
        }

        st->stream_id = sid;
        st->request_submitted = true;
        streams_.emplace(sid, std::move(st));
        touch_activity();
        if (nghttp2_session_get_next_stream_id(session_.get()) >= (1u << 31)) {
            retiring_ = true;
            state_ = State::Draining;
            std::vector<std::shared_ptr<StreamEntry>> unsent;
            if (!queued_streams_.empty()) {
                unsent.reserve(queued_streams_.size());
                for (auto& q : queued_streams_) {
                    if (q && !q->cancelled) {
                        unsent.push_back(std::move(q));
                    }
                }
                queued_streams_.clear();
            }
            if (pool_ != nullptr) {
                H2UpstreamPool* pool = pool_;
                const BucketKey bkey = bucket_key_;
                pool->on_conn_retiring(bkey, shared_from_this());
                if (!unsent.empty()) {
                    pool->redispatch_queued_streams(bkey, std::move(unsent), defer_errors);
                }
            }
        }
        return true;
    }

    void submit_queued_streams(bool defer_errors = false) {
        if (state_ != State::Active || goaway_received_ || retiring_) {
            return;
        }
        while (!queued_streams_.empty() &&
               streams_.size() < static_cast<size_t>(remote_max_concurrent_streams_)) {
            auto st = std::move(queued_streams_.front());
            queued_streams_.pop_front();
            if (!st || st->cancelled) {
                continue;
            }
            (void)submit_stream_to_nghttp2(std::move(st), defer_errors);
            if (state_ != State::Active || goaway_received_ || retiring_) {
                break;
            }
        }

        // If remote SETTINGS lowered MAX_CONCURRENT_STREAMS below our queued count, spill excess
        // queued streams to the pool so an additional H2 connection can be spawned.
        if (!queued_streams_.empty() &&
            streams_.size() >= static_cast<size_t>(remote_max_concurrent_streams_) &&
            pool_ != nullptr) {
            std::vector<std::shared_ptr<StreamEntry>> spillover;
            spillover.reserve(queued_streams_.size());
            while (!queued_streams_.empty()) {
                auto st = std::move(queued_streams_.front());
                queued_streams_.pop_front();
                if (st && !st->cancelled) {
                    spillover.push_back(std::move(st));
                }
            }
            if (!spillover.empty()) {
                pool_->redispatch_queued_streams(bucket_key_, std::move(spillover), defer_errors);
            }
        }
    }

    void on_io_event(uint32_t events) noexcept {
        auto self_guard = shared_from_this();
        try {
            on_io_event_impl(events);
        } catch (const std::exception& ex) {
            fail_connection(Error::make(ErrorCode::InternalError, ex.what()));
        } catch (...) {
            fail_connection(Error::make(ErrorCode::InternalError, "unknown h2 upstream exception"));
        }
    }

    void on_io_event_impl(uint32_t events) {
        if (state_ == State::Closed || !pool_) {
            return;
        }

        if (state_ == State::Connecting) {
            const int err = net::check_connect_error(connecting_fd_.get());
            if (err != 0) {
                fail_connection(Error::from_errno(err, "upstream h2 connect failed"));
                return;
            }
            (void)begin_tls_handshake(/*defer_errors=*/false);
            return;
        }

        if (state_ == State::TlsHandshaking) {
            if ((events & EPOLLERR) != 0u) {
                const int err = transport_ ? net::check_connect_error(transport_->fd()) : ECONNRESET;
                fail_connection(Error::from_errno(err != 0 ? err : ECONNRESET,
                                                  "upstream TLS socket error"));
                return;
            }
            drive_tls_handshake(/*defer_errors=*/false);
            return;
        }

        // Active or Draining state
        // Satisfy TLS cross-interest first (SSL_write WantRead or SSL_read WantWrite).
        if (want_read_for_write_ && (events & (EPOLLIN | EPOLLRDHUP | EPOLLHUP)) != 0u) {
            want_read_for_write_ = false;
            pump_writes(/*defer_errors=*/false);
            if (state_ == State::Closed) {
                return;
            }
        }
        if (want_write_for_read_ && (events & EPOLLOUT) != 0u) {
            want_write_for_read_ = false;
            read_from_origin();
            if (state_ == State::Closed) {
                return;
            }
        }

        // Read before treating EPOLLHUP as fatal so trailing GOAWAY/DATA frames are never lost.
        if ((events & (EPOLLIN | EPOLLRDHUP | EPOLLHUP)) != 0u && !want_read_for_write_ &&
            !want_write_for_read_) {
            read_from_origin();
            if (state_ == State::Closed) {
                return;
            }
        }

        if ((events & EPOLLOUT) != 0u && !want_write_for_read_) {
            pump_writes(/*defer_errors=*/false);
            if (state_ == State::Closed) {
                return;
            }
        }

        if ((events & EPOLLERR) != 0u && state_ != State::Closed) {
            const int err = transport_ ? net::check_connect_error(transport_->fd()) : ECONNRESET;
            fail_connection(Error::from_errno(err != 0 ? err : ECONNRESET,
                                              "upstream h2 socket error"));
            return;
        }

        if ((events & EPOLLHUP) != 0u && state_ != State::Closed) {
            handle_origin_eof();
            return;
        }

        if (state_ != State::Closed) {
            update_interest();
        }
    }

    void read_from_origin() {
        if (state_ == State::Closed || !transport_ || !session_) {
            return;
        }

        [[gnu::uninitialized]] std::array<std::byte, 16384> buf;
        size_t read_this_tick = 0;
        bool hit_eof = false;
        bool hit_want_read = false;

        while (state_ != State::Closed && read_this_tick < kMaxReadBytesPerTick) {
            const auto io = transport_->read(buf);
            if (io.status == net::IoStatus::Ok) {
                want_write_for_read_ = false;
                if (io.bytes == 0) {
                    break;
                }
                read_this_tick += io.bytes;
                touch_activity();

                in_nghttp2_cb_ = true;
                const ssize_t rv = nghttp2_session_mem_recv(
                    session_.get(), reinterpret_cast<const uint8_t*>(buf.data()), io.bytes);
                in_nghttp2_cb_ = false;

                if (rv < 0) {
                    fail_connection(Error::make(
                        ErrorCode::ProtocolError,
                        std::format("nghttp2_session_mem_recv failed: {}",
                                    nghttp2_strerror(static_cast<int>(rv)))));
                    return;
                }
                // Drain until WantRead/WouldBlock/WantWrite/Eof or kMaxReadBytesPerTick:
                // OpenSSL SSL_read() returns at most one TLS record per call even when
                // additional TLS records are already readable in the kernel socket buffer.
            } else if (io.status == net::IoStatus::WouldBlock ||
                       io.status == net::IoStatus::WantRead) {
                want_write_for_read_ = false;
                hit_want_read = true;
                break;
            } else if (io.status == net::IoStatus::WantWrite) {
                want_write_for_read_ = true;
                break;
            } else if (io.status == net::IoStatus::Eof) {
                want_write_for_read_ = false;
                hit_eof = true;
                break;
            } else {
                fail_connection(Error::from_errno(io.err != 0 ? io.err : EIO,
                                                  "upstream h2 TLS read failed"));
                return;
            }
        }

        post_recv_process();
        if (state_ == State::Closed) {
            return;
        }

        if (hit_eof) {
            handle_origin_eof();
            return;
        }

        // Only schedule a deferred read drain if we exited on tick cap (NOT after WantRead /
        // WouldBlock, where SSL_has_pending() may still report a partial TLS record!).
        if (state_ != State::Closed && !hit_want_read && !want_write_for_read_ && transport_ &&
            transport_->has_pending_read_bytes()) {
            schedule_deferred_work();
        }
    }

    void post_recv_process() {
        // 1. If GOAWAY was received during mem_recv, retire this connection from the bucket and
        //    re-dispatch any unsent queued streams to a fresh connection (keep draining until
        //    pending_events_ and active streams complete).
        if (need_goaway_retire_) {
            need_goaway_retire_ = false;
            retiring_ = true;
            state_ = State::Draining;
            std::vector<std::shared_ptr<StreamEntry>> unsent;
            if (!queued_streams_.empty()) {
                unsent.reserve(queued_streams_.size());
                for (auto& q : queued_streams_) {
                    if (q && !q->cancelled) {
                        unsent.push_back(std::move(q));
                    }
                }
                queued_streams_.clear();
            }
            if (pool_ != nullptr) {
                pool_->on_conn_retiring(bucket_key_, shared_from_this());
                if (!unsent.empty()) {
                    pool_->redispatch_queued_streams(bucket_key_, std::move(unsent));
                }
            }
            if (state_ == State::Closed) {
                return;
            }
        }

        // 2. If server SETTINGS changed MAX_CONCURRENT_STREAMS, record on bucket and submit/spill.
        if (need_settings_redispatch_) {
            need_settings_redispatch_ = false;
            if (pool_ != nullptr) {
                pool_->update_bucket_max_streams(bucket_key_, remote_max_concurrent_streams_);
            }
            submit_queued_streams();
        }

        // 3. Deliver user callbacks safely outside nghttp2 (must happen before closing a
        //    draining connection that completed its last stream in the same recv batch as GOAWAY).
        dispatch_pending_events();
        if (state_ == State::Closed) {
            return;
        }

        // 4. Flush generated SETTINGS ACK / PING ACK / RST_STREAM / WINDOW_UPDATE frames.
        pump_writes(/*defer_errors=*/false);
        if (state_ == State::Closed) {
            return;
        }

        // 5. If draining and all active streams have completed, close once outbound buffer drains.
        if (state_ == State::Draining && streams_.empty() && queued_streams_.empty() &&
            pending_events_.empty() && out_off_ == out_buf_.size() &&
            (!session_ || nghttp2_session_want_write(session_.get()) == 0)) {
            close_and_notify_pool();
            return;
        }

        // 6. If a slot opened up on an Active connection, submit any waiting queued streams.
        if (state_ == State::Active && !queued_streams_.empty()) {
            submit_queued_streams();
            pump_writes(/*defer_errors=*/false);
        }
    }

    void dispatch_pending_events() {
        if (in_dispatch_) {
            return;
        }
        in_dispatch_ = true;
        bool consumed_any = false;

        while (!pending_events_.empty() && state_ != State::Closed) {
            PendingEvent ev = std::move(pending_events_.front());
            pending_events_.pop_front();

            auto st = std::move(ev.stream);
            if (!st) {
                continue;
            }

            if (ev.kind == PendingEvent::Kind::Data) {
                const size_t chunk_len = ev.data.size();
                if (st->cancelled || st->terminal_notified) {
                    if (chunk_len > 0 && st->unconsumed_bytes > 0) {
                        const size_t reclaim = std::min(chunk_len, st->unconsumed_bytes);
                        st->unconsumed_bytes -= reclaim;
                        if (session_) {
                            (void)nghttp2_session_consume_connection(session_.get(), reclaim);
                            consumed_any = true;
                        }
                    }
                    continue;
                }

                auto on_data_cb = st->cbs.on_data;
                if (ev.end_stream) {
                    st->terminal_notified = true;
                    if (pool_ != nullptr) {
                        pool_->unregister_handle(st->handle_id);
                    }
                    st->clear_callbacks();
                }

                if (on_data_cb) {
                    on_data_cb(std::span<const std::byte>(ev.data.data(), ev.data.size()),
                               ev.end_stream);
                }

                if (!st->manual_flow_control) {
                    if (chunk_len > 0 && st->unconsumed_bytes > 0 && state_ != State::Closed) {
                        const size_t consume_n = std::min(chunk_len, st->unconsumed_bytes);
                        st->unconsumed_bytes -= consume_n;
                        if (session_) {
                            if (streams_.contains(ev.stream_id)) {
                                (void)nghttp2_session_consume(session_.get(), ev.stream_id,
                                                              consume_n);
                            } else {
                                (void)nghttp2_session_consume_connection(session_.get(), consume_n);
                            }
                            consumed_any = true;
                        }
                    }
                } else if ((ev.end_stream || st->cancelled) && st->unconsumed_bytes > 0 &&
                           state_ != State::Closed) {
                    // Stream is finished/cancelled and unregistered; reclaim any remaining
                    // connection window so sibling streams are never starved.
                    if (session_) {
                        (void)nghttp2_session_consume_connection(session_.get(),
                                                                 st->unconsumed_bytes);
                        consumed_any = true;
                    }
                    st->unconsumed_bytes = 0;
                }
                continue;
            }

            if (st->cancelled || st->terminal_notified) {
                continue;
            }

            switch (ev.kind) {
                case PendingEvent::Kind::Headers: {
                    auto on_headers_cb = st->cbs.on_headers;
                    if (ev.end_stream) {
                        st->terminal_notified = true;
                        if (pool_ != nullptr) {
                            pool_->unregister_handle(st->handle_id);
                        }
                        st->clear_callbacks();
                    }
                    if (on_headers_cb) {
                        on_headers_cb(ev.status, std::move(ev.headers), ev.end_stream);
                    }
                    break;
                }
                case PendingEvent::Kind::Reset: {
                    st->terminal_notified = true;
                    if (st->unconsumed_bytes > 0 && session_) {
                        (void)nghttp2_session_consume_connection(session_.get(),
                                                                 st->unconsumed_bytes);
                        st->unconsumed_bytes = 0;
                        consumed_any = true;
                    }
                    auto on_reset_cb = std::move(st->cbs.on_reset);
                    if (pool_ != nullptr) {
                        pool_->unregister_handle(st->handle_id);
                    }
                    if (on_reset_cb) {
                        st->clear_callbacks();
                        on_reset_cb(ev.reset_error_code);
                    } else {
                        const bool before_sent = (ev.reset_error_code == NGHTTP2_REFUSED_STREAM);
                        st->invoke_error(
                            Error::make(ErrorCode::ProtocolError,
                                        std::format("upstream HTTP/2 stream reset (code={})",
                                                    ev.reset_error_code)),
                            before_sent);
                    }
                    break;
                }
                case PendingEvent::Kind::Error: {
                    st->terminal_notified = true;
                    if (st->unconsumed_bytes > 0 && session_) {
                        (void)nghttp2_session_consume_connection(session_.get(),
                                                                 st->unconsumed_bytes);
                        st->unconsumed_bytes = 0;
                        consumed_any = true;
                    }
                    if (pool_ != nullptr) {
                        pool_->unregister_handle(st->handle_id);
                    }
                    st->invoke_error(std::move(ev.err), ev.before_request_sent);
                    break;
                }
                case PendingEvent::Kind::Data:
                    break;
            }
        }

        in_dispatch_ = false;
        if (consumed_any && state_ != State::Closed) {
            touch_activity();
        }
    }

    [[nodiscard]] bool flush_outbound_buffer(size_t& written_this_tick, bool defer_errors) {
        while (state_ != State::Closed && out_off_ < out_buf_.size() &&
               written_this_tick < kMaxWriteBytesPerTick && transport_) {
            struct iovec iov{};
            iov.iov_base = out_buf_.data() + out_off_;
            iov.iov_len = out_buf_.size() - out_off_;
            const auto io = transport_->writev(std::span<const struct iovec>{&iov, 1});
            if (io.status == net::IoStatus::Ok) {
                want_read_for_write_ = false;
                if (io.bytes == 0) {
                    break;
                }
                out_off_ += io.bytes;
                written_this_tick += io.bytes;
                touch_activity();
                if (out_off_ == out_buf_.size()) {
                    out_buf_.clear();
                    out_off_ = 0;
                }
            } else if (io.status == net::IoStatus::WouldBlock ||
                       io.status == net::IoStatus::WantWrite) {
                want_read_for_write_ = false;
                break;
            } else if (io.status == net::IoStatus::WantRead) {
                want_read_for_write_ = true;
                break;
            } else {
                Error err = io.status == net::IoStatus::Eof
                                ? Error::make(ErrorCode::Closed, "upstream h2 write EOF")
                                : Error::from_errno(io.err != 0 ? io.err : EPIPE,
                                                    "upstream h2 TLS write failed");
                if (defer_errors) {
                    schedule_deferred_failure(std::move(err));
                } else {
                    fail_connection(std::move(err));
                }
                return false;
            }
        }
        return state_ != State::Closed;
    }

    void pump_writes(bool defer_errors) {
        if (state_ == State::Closed || !transport_ || !session_) {
            return;
        }
        if (in_pump_writes_ || in_nghttp2_cb_) {
            schedule_deferred_work();
            return;
        }

        in_pump_writes_ = true;
        size_t written_this_tick = 0;

        if (!flush_outbound_buffer(written_this_tick, defer_errors)) {
            in_pump_writes_ = false;
            return;
        }

        // Coalesce consecutive small nghttp2_session_mem_send() slices (SETTINGS ACK,
        // WINDOW_UPDATE, HEADERS, small DATA) into a 16 KiB staging buffer before calling
        // SSL_write() so we avoid one TLS record + syscall per control frame.
        [[gnu::uninitialized]] std::array<std::byte, 16384> stage;
        size_t stage_len = 0;
        bool write_failed = false;

        auto fail_write = [&](const net::IoResult& io) {
            stage_len = 0;
            write_failed = true;
            in_pump_writes_ = false;
            Error err = io.status == net::IoStatus::Eof
                            ? Error::make(ErrorCode::Closed, "upstream h2 write EOF")
                            : Error::from_errno(io.err != 0 ? io.err : EPIPE,
                                                "upstream h2 TLS write failed");
            if (defer_errors) {
                schedule_deferred_failure(std::move(err));
            } else {
                fail_connection(std::move(err));
            }
        };

        auto flush_stage = [&]() -> bool {
            if (stage_len == 0) {
                return true;
            }
            struct iovec iov{};
            iov.iov_base = stage.data();
            iov.iov_len = stage_len;
            const auto io = transport_->writev(std::span<const struct iovec>{&iov, 1});
            if (io.status == net::IoStatus::Ok) {
                want_read_for_write_ = false;
                written_this_tick += io.bytes;
                if (io.bytes > 0) {
                    touch_activity();
                }
                if (io.bytes < stage_len) {
                    const size_t rem = stage_len - io.bytes;
                    out_buf_.resize(rem);
                    std::memcpy(out_buf_.data(), stage.data() + io.bytes, rem);
                    out_off_ = 0;
                    stage_len = 0;
                    return false;
                }
                stage_len = 0;
                return true;
            }
            if (io.status == net::IoStatus::WouldBlock || io.status == net::IoStatus::WantWrite) {
                want_read_for_write_ = false;
                out_buf_.resize(stage_len);
                std::memcpy(out_buf_.data(), stage.data(), stage_len);
                out_off_ = 0;
                stage_len = 0;
                return false;
            }
            if (io.status == net::IoStatus::WantRead) {
                want_read_for_write_ = true;
                out_buf_.resize(stage_len);
                std::memcpy(out_buf_.data(), stage.data(), stage_len);
                out_off_ = 0;
                stage_len = 0;
                return false;
            }
            fail_write(io);
            return false;
        };

        while (state_ != State::Closed && out_off_ == out_buf_.size() && !want_read_for_write_ &&
               written_this_tick < kMaxWriteBytesPerTick && session_) {
            const uint8_t* data_ptr = nullptr;
            in_nghttp2_cb_ = true;
            const ssize_t n = nghttp2_session_mem_send(session_.get(), &data_ptr);
            in_nghttp2_cb_ = false;

            if (n < 0) {
                stage_len = 0;
                in_pump_writes_ = false;
                Error err = Error::make(
                    ErrorCode::ProtocolError,
                    std::format("nghttp2_session_mem_send failed: {}",
                                nghttp2_strerror(static_cast<int>(n))));
                if (defer_errors) {
                    schedule_deferred_failure(std::move(err));
                } else {
                    fail_connection(std::move(err));
                }
                return;
            }
            if (n == 0) {
                (void)flush_stage();
                if (write_failed) {
                    return;
                }
                break;
            }

            const size_t len = static_cast<size_t>(n);
            if (stage_len + len <= stage.size()) {
                std::memcpy(stage.data() + stage_len, data_ptr, len);
                stage_len += len;
                if (stage_len == stage.size()) {
                    if (!flush_stage()) {
                        if (write_failed) {
                            return;
                        }
                        break;
                    }
                }
                continue;
            }

            if (stage_len > 0) {
                if (!flush_stage()) {
                    if (write_failed) {
                        return;
                    }
                    if (state_ != State::Closed) {
                        const size_t old_sz = out_buf_.size();
                        out_buf_.resize(old_sz + len);
                        std::memcpy(out_buf_.data() + old_sz, data_ptr, len);
                    }
                    break;
                }
            }

            if (len < stage.size()) {
                std::memcpy(stage.data(), data_ptr, len);
                stage_len = len;
                continue;
            }

            struct iovec iov{};
            iov.iov_base = const_cast<uint8_t*>(data_ptr);
            iov.iov_len = len;
            const auto io = transport_->writev(std::span<const struct iovec>{&iov, 1});
            if (io.status == net::IoStatus::Ok) {
                want_read_for_write_ = false;
                written_this_tick += io.bytes;
                if (io.bytes > 0) {
                    touch_activity();
                }
                if (io.bytes < len) {
                    const size_t rem = len - io.bytes;
                    out_buf_.resize(rem);
                    std::memcpy(out_buf_.data(), data_ptr + io.bytes, rem);
                    out_off_ = 0;
                    break;
                }
            } else if (io.status == net::IoStatus::WouldBlock ||
                       io.status == net::IoStatus::WantWrite) {
                want_read_for_write_ = false;
                out_buf_.resize(len);
                std::memcpy(out_buf_.data(), data_ptr, len);
                out_off_ = 0;
                break;
            } else if (io.status == net::IoStatus::WantRead) {
                want_read_for_write_ = true;
                out_buf_.resize(len);
                std::memcpy(out_buf_.data(), data_ptr, len);
                out_off_ = 0;
                break;
            } else {
                fail_write(io);
                return;
            }
        }

        if (state_ != State::Closed && stage_len > 0) {
            (void)flush_stage();
            if (write_failed) {
                return;
            }
        }

        in_pump_writes_ = false;

        // Drain any stream-close / reset events queued by nghttp2_session_mem_send() (e.g.
        // when sending RST_STREAM after a callback returned NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE).
        if (!pending_events_.empty() && state_ != State::Closed) {
            if (defer_errors || in_dispatch_) {
                schedule_deferred_work();
            } else {
                dispatch_pending_events();
                if (state_ == State::Closed) {
                    return;
                }
            }
        }

        if (state_ == State::Draining && streams_.empty() && queued_streams_.empty() &&
            pending_events_.empty() && out_off_ == out_buf_.size() &&
            (!session_ || nghttp2_session_want_write(session_.get()) == 0)) {
            close_and_notify_pool();
        }
    }

    void update_interest() noexcept {
        if (state_ == State::Closed || !pool_ || !fd_tok_.valid()) {
            return;
        }
        if (state_ == State::Connecting) {
            pool_->reactor_.mod_fd(fd_tok_, EPOLLOUT | EPOLLRDHUP | EPOLLERR);
            return;
        }
        if (state_ == State::TlsHandshaking) {
            return;
        }

        uint32_t ev = EPOLLIN | EPOLLRDHUP;
        const bool want_write =
            (out_off_ < out_buf_.size()) ||
            (session_ && nghttp2_session_want_write(session_.get()) != 0) || want_write_for_read_;
        if (want_write && !want_read_for_write_) {
            ev |= EPOLLOUT;
        }
        pool_->reactor_.mod_fd(fd_tok_, ev);
    }

    void schedule_deferred_work() {
        if (deferred_work_scheduled_ || !pool_ || state_ == State::Closed) {
            return;
        }
        deferred_work_scheduled_ = true;
        std::weak_ptr<H2UpstreamConn> weak = shared_from_this();
        pool_->reactor_.defer([weak]() {
            if (auto self = weak.lock()) {
                self->on_deferred_work();
            }
        });
    }

    void on_deferred_work() {
        deferred_work_scheduled_ = false;
        auto self_guard = shared_from_this();
        if (state_ == State::Closed || !pool_ || deferred_fail_scheduled_) {
            return;
        }
        if (!pending_events_.empty()) {
            dispatch_pending_events();
            if (state_ == State::Closed) {
                return;
            }
        }
        if (transport_ && !want_write_for_read_ && transport_->has_pending_read_bytes()) {
            read_from_origin();
            if (state_ == State::Closed) {
                return;
            }
        }
        pump_writes(/*defer_errors=*/false);
        if (state_ != State::Closed) {
            update_interest();
        }
    }

    void schedule_deferred_failure(Error err) {
        if (!pool_ || state_ == State::Closed || deferred_fail_scheduled_) {
            return;
        }
        deferred_fail_scheduled_ = true;
        retiring_ = true;
        pool_->on_conn_retiring(bucket_key_, shared_from_this());
        std::weak_ptr<H2UpstreamConn> weak = shared_from_this();
        pool_->reactor_.defer([weak, err = std::move(err)]() mutable {
            if (auto self = weak.lock()) {
                self->fail_connection(std::move(err));
            }
        });
    }

    void schedule_deferred_alpn_fallback() {
        if (!pool_ || state_ == State::Closed || deferred_fail_scheduled_) {
            return;
        }
        deferred_fail_scheduled_ = true;
        retiring_ = true;
        pool_->on_conn_retiring(bucket_key_, shared_from_this());
        std::weak_ptr<H2UpstreamConn> weak = shared_from_this();
        pool_->reactor_.defer([weak]() {
            if (auto self = weak.lock()) {
                self->handle_alpn_fallback();
            }
        });
    }

    void handle_alpn_fallback() {
        auto self_guard = shared_from_this();
        if (state_ == State::Closed) {
            return;
        }
        H2UpstreamPool* pool = pool_;
        const BucketKey bkey = bucket_key_;
        if (pool != nullptr) {
            pool->record_negative_alpn(bkey);
        }
        std::vector<std::shared_ptr<StreamEntry>> pending;
        pending.reserve(queued_streams_.size());
        for (auto& st : queued_streams_) {
            if (st && !st->cancelled && !st->terminal_notified) {
                st->terminal_notified = true;
                if (pool != nullptr) {
                    pool->unregister_handle(st->handle_id);
                }
                pending.push_back(std::move(st));
            }
        }
        queued_streams_.clear();

        close_and_notify_pool();

        for (auto& st : pending) {
            auto fb = std::move(st->cbs.on_fallback_http1);
            if (fb) {
                st->clear_callbacks();
                fb();
            } else {
                st->invoke_error(
                    Error::make(ErrorCode::ProtocolError,
                                "upstream TLS ALPN negotiated non-h2 protocol"),
                    /*before_request_sent=*/true);
            }
        }
    }

    void handle_origin_eof() {
        if (streams_.empty() && queued_streams_.empty()) {
            close_and_notify_pool();
            return;
        }
        fail_connection(Error::make(ErrorCode::Closed, "upstream HTTP/2 connection closed"));
    }

    void fail_connection(Error err) {
        auto self_guard = shared_from_this();
        if (state_ == State::Closed) {
            return;
        }
        // First deliver any already-queued clean events (e.g., completed response right before FIN).
        if (!pending_events_.empty()) {
            dispatch_pending_events();
            if (state_ == State::Closed) {
                return;
            }
        }

        H2UpstreamPool* pool = pool_;
        std::vector<std::shared_ptr<StreamEntry>> failed;
        failed.reserve(queued_streams_.size() + streams_.size());
        for (auto& st : queued_streams_) {
            if (st && !st->cancelled && !st->terminal_notified) {
                st->terminal_notified = true;
                if (pool != nullptr) {
                    pool->unregister_handle(st->handle_id);
                }
                failed.push_back(std::move(st));
            }
        }
        queued_streams_.clear();

        for (auto& [sid, st] : streams_) {
            (void)sid;
            if (st && !st->cancelled && !st->terminal_notified) {
                st->terminal_notified = true;
                if (pool != nullptr) {
                    pool->unregister_handle(st->handle_id);
                }
                failed.push_back(std::move(st));
            }
        }
        streams_.clear();
        pending_events_.clear();

        const bool had_goaway = goaway_received_;
        const int32_t goaway_last_sid = last_goaway_stream_id_;

        close_and_notify_pool();

        for (auto& st : failed) {
            const bool before_sent =
                !st->request_submitted || (had_goaway && st->stream_id > goaway_last_sid);
            st->invoke_error(err, before_sent);
        }
    }

    void close_and_notify_pool() noexcept {
        H2UpstreamPool* pool = pool_;
        const BucketKey key_copy = bucket_key_;
        force_close_silent();
        if (pool != nullptr) {
            pool->on_conn_closed(key_copy, this);
        }
    }

    // ---- libnghttp2 C callbacks ----

    static int on_begin_headers_cb(nghttp2_session* /*session*/,
                                   const nghttp2_frame* frame,
                                   void* user_data) {
        auto* self = static_cast<H2UpstreamConn*>(user_data);
        if (!self || frame->hd.type != NGHTTP2_HEADERS) {
            return 0;
        }
        auto it = self->streams_.find(frame->hd.stream_id);
        if (it == self->streams_.end() || !it->second) {
            return 0;
        }
        StreamEntry& st = *it->second;
        if (!st.headers_delivered) {
            st.pending_status = 0;
            st.has_pending_status = false;
            st.resp_header_invalid = false;
            st.resp_header_count = 0;
            st.resp_header_bytes = 0;
            st.pending_resp_headers.clear();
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
        auto* self = static_cast<H2UpstreamConn*>(user_data);
        if (!self || frame->hd.type != NGHTTP2_HEADERS) {
            return 0;
        }
        auto it = self->streams_.find(frame->hd.stream_id);
        if (it == self->streams_.end() || !it->second) {
            return 0;
        }
        StreamEntry& st = *it->second;
        if (st.cancelled) {
            return 0;
        }
        if (st.headers_delivered) {
            // Trailers after response headers are ignored, but still enforce count & byte caps
            // to prevent unbounded HPACK/CONTINUATION CPU work from a malicious origin.
            st.trailer_header_count += 1;
            st.trailer_header_bytes += namelen + valuelen;
            if (st.trailer_header_count > kMaxResponseHeaders ||
                st.trailer_header_bytes > kMaxResponseHeaderBytes) {
                return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
            }
            return 0;
        }

        const std::string_view k(reinterpret_cast<const char*>(name), namelen);
        const std::string_view v(reinterpret_cast<const char*>(value), valuelen);

        st.resp_header_count += 1;
        st.resp_header_bytes += namelen + valuelen;
        if (st.resp_header_count > kMaxResponseHeaders ||
            st.resp_header_bytes > kMaxResponseHeaderBytes) {
            st.resp_header_invalid = true;
            return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
        }

        if (k == ":status") {
            uint16_t sc = 0;
            if (st.has_pending_status || !parse_status_code(v, sc)) {
                st.resp_header_invalid = true;
                return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
            }
            st.pending_status = sc;
            st.has_pending_status = true;
            return 0;
        }
        if (!k.empty() && k.front() == ':') {
            st.resp_header_invalid = true;
            return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
        }

        st.pending_resp_headers.emplace_back(std::string(k), std::string(v));
        return 0;
    }

    static int on_data_chunk_recv_cb(nghttp2_session* session,
                                     uint8_t /*flags*/,
                                     int32_t stream_id,
                                     const uint8_t* data,
                                     size_t len,
                                     void* user_data) {
        auto* self = static_cast<H2UpstreamConn*>(user_data);
        if (!self || len == 0) {
            return 0;
        }
        auto it = self->streams_.find(stream_id);
        if (it == self->streams_.end() || !it->second || it->second->cancelled) {
            (void)nghttp2_session_consume_connection(session, len);
            return 0;
        }

        auto st = it->second;
        st->unconsumed_bytes += len;

        PendingEvent ev;
        ev.kind = PendingEvent::Kind::Data;
        ev.stream = std::move(st);
        ev.stream_id = stream_id;
        ev.data.resize(len);
        std::memcpy(ev.data.data(), data, len);
        ev.end_stream = false;
        self->pending_events_.push_back(std::move(ev));
        return 0;
    }

    static int on_frame_recv_cb(nghttp2_session* session,
                                const nghttp2_frame* frame,
                                void* user_data) {
        auto* self = static_cast<H2UpstreamConn*>(user_data);
        if (!self) {
            return 0;
        }

        switch (frame->hd.type) {
            case NGHTTP2_SETTINGS: {
                if ((frame->hd.flags & NGHTTP2_FLAG_ACK) == 0u) {
                    const uint32_t remote_max = nghttp2_session_get_remote_settings(
                        session, NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS);
                    self->remote_max_concurrent_streams_ =
                        std::min<uint32_t>(remote_max, kMaxRemoteConcurrentStreamsCap);
                    self->need_settings_redispatch_ = true;
                }
                break;
            }
            case NGHTTP2_GOAWAY: {
                self->goaway_received_ = true;
                self->last_goaway_stream_id_ = frame->goaway.last_stream_id;
                self->need_goaway_retire_ = true;
                break;
            }
            case NGHTTP2_HEADERS: {
                auto it = self->streams_.find(frame->hd.stream_id);
                if (it == self->streams_.end() || !it->second || it->second->cancelled) {
                    break;
                }
                auto st = it->second;
                const bool end_stream = (frame->hd.flags & NGHTTP2_FLAG_END_STREAM) != 0u;
                if (!st->headers_delivered) {
                    if (!st->has_pending_status || st->resp_header_invalid) {
                        return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
                    }
                    if (st->pending_status >= 100u && st->pending_status <= 199u) {
                        // Interim 1xx response: cap consecutive 1xx frames per stream to prevent
                        // infinite 1xx loops from a malicious or misbehaving origin.
                        st->interim_1xx_count += 1;
                        if (st->interim_1xx_count > kMaxInterim1xxResponses) {
                            return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
                        }
                        st->pending_status = 0;
                        st->has_pending_status = false;
                        st->pending_resp_headers.clear();
                        break;
                    }
                    st->headers_delivered = true;
                    if (end_stream) {
                        st->end_stream_queued = true;
                    }
                    PendingEvent ev;
                    ev.kind = PendingEvent::Kind::Headers;
                    ev.stream = st;
                    ev.stream_id = frame->hd.stream_id;
                    ev.status = st->pending_status;
                    ev.headers = std::move(st->pending_resp_headers);
                    ev.end_stream = end_stream;
                    st->pending_resp_headers.clear();
                    self->pending_events_.push_back(std::move(ev));
                } else if (end_stream && !st->end_stream_queued) {
                    // Trailers closed the stream cleanly.
                    st->end_stream_queued = true;
                    PendingEvent ev;
                    ev.kind = PendingEvent::Kind::Data;
                    ev.stream = st;
                    ev.stream_id = frame->hd.stream_id;
                    ev.end_stream = true;
                    self->pending_events_.push_back(std::move(ev));
                }
                break;
            }
            case NGHTTP2_DATA: {
                if ((frame->hd.flags & NGHTTP2_FLAG_END_STREAM) == 0u) {
                    break;
                }
                auto it = self->streams_.find(frame->hd.stream_id);
                if (it == self->streams_.end() || !it->second || it->second->cancelled) {
                    break;
                }
                auto st = it->second;
                if (st->end_stream_queued) {
                    break;
                }
                st->end_stream_queued = true;
                // Coalesce END_STREAM onto the last queued DATA chunk for this stream if present.
                if (!self->pending_events_.empty()) {
                    auto& back = self->pending_events_.back();
                    if (back.kind == PendingEvent::Kind::Data &&
                        back.stream.get() == st.get() && !back.end_stream) {
                        back.end_stream = true;
                        break;
                    }
                }
                PendingEvent ev;
                ev.kind = PendingEvent::Kind::Data;
                ev.stream = st;
                ev.stream_id = frame->hd.stream_id;
                ev.end_stream = true;
                self->pending_events_.push_back(std::move(ev));
                break;
            }
            default:
                break;
        }
        return 0;
    }

    static int on_stream_close_cb(nghttp2_session* /*session*/,
                                  int32_t stream_id,
                                  uint32_t error_code,
                                  void* user_data) {
        auto* self = static_cast<H2UpstreamConn*>(user_data);
        if (!self) {
            return 0;
        }
        auto it = self->streams_.find(stream_id);
        if (it == self->streams_.end()) {
            return 0;
        }
        auto st = std::move(it->second);
        self->streams_.erase(it);
        self->touch_activity();

        if (!st || st->cancelled) {
            return 0;
        }

        if (error_code == NGHTTP2_NO_ERROR) {
            if (!st->end_stream_queued) {
                // Per RFC 9113 §8.1, RST_STREAM(NO_ERROR) is only valid after response END_STREAM
                // (when end_stream_queued is already true). Closing before END_STREAM is a
                // truncation/protocol error and must never be fabricated as clean EOF.
                PendingEvent ev;
                ev.kind = PendingEvent::Kind::Error;
                ev.stream = std::move(st);
                ev.stream_id = stream_id;
                ev.err = Error::make(ErrorCode::ProtocolError,
                                     "upstream HTTP/2 stream closed before END_STREAM");
                self->pending_events_.push_back(std::move(ev));
            }
        } else {
            PendingEvent ev;
            ev.kind = PendingEvent::Kind::Reset;
            ev.stream = std::move(st);
            ev.stream_id = stream_id;
            ev.reset_error_code = error_code;
            self->pending_events_.push_back(std::move(ev));
        }
        return 0;
    }

    static ssize_t data_source_read_cb(nghttp2_session* /*session*/,
                                       int32_t stream_id,
                                       uint8_t* buf,
                                       size_t length,
                                       uint32_t* data_flags,
                                       nghttp2_data_source* /*source*/,
                                       void* user_data) {
        auto* self = static_cast<H2UpstreamConn*>(user_data);
        if (!self) {
            return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
        }
        auto it = self->streams_.find(stream_id);
        if (it == self->streams_.end() || !it->second || it->second->cancelled) {
            return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
        }
        StreamEntry& st = *it->second;

        if (st.body_reader) {
            bool eof = false;
            const ssize_t n = st.body_reader(
                std::span<std::byte>(reinterpret_cast<std::byte*>(buf), length), eof);
            if (n < 0) {
                return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
            }
            if (n == 0 && !eof) {
                st.body_deferred = true;
                return NGHTTP2_ERR_DEFERRED;
            }
            if (eof) {
                *data_flags |= NGHTTP2_DATA_FLAG_EOF;
                st.req_body_eof = true;
            }
            return n;
        }

        const size_t avail = st.req_body.size() - st.req_body_off;
        if (avail > 0) {
            const size_t take = std::min(avail, length);
            std::memcpy(buf, st.req_body.data() + st.req_body_off, take);
            st.req_body_off += take;
            if (st.req_body_off == st.req_body.size()) {
                st.req_body.clear();
                st.req_body_off = 0;
                if (st.req_body_eof) {
                    *data_flags |= NGHTTP2_DATA_FLAG_EOF;
                }
            }
            return static_cast<ssize_t>(take);
        }

        if (st.req_body_eof) {
            *data_flags |= NGHTTP2_DATA_FLAG_EOF;
            return 0;
        }
        st.body_deferred = true;
        return NGHTTP2_ERR_DEFERRED;
    }

    H2UpstreamPool* pool_{nullptr};
    BucketKey bucket_key_;
    net::ResolvedAddr resolved_addr_{};
    std::string sni_;
    std::shared_ptr<const net::TlsClientContext> tls_ctx_;
    int64_t connect_timeout_ms_{3000};

    State state_{State::Connecting};
    UniqueFd connecting_fd_;
    std::unique_ptr<net::TlsTransport> transport_;
    net::FdToken fd_tok_{};
    net::TimerHandle connect_timer_{};
    UniqueNgSession session_;

    uint32_t remote_max_concurrent_streams_{kDefaultMaxConcurrentStreams};
    int32_t last_goaway_stream_id_{std::numeric_limits<int32_t>::max()};
    MonotonicNs last_activity_ns_{0};

    std::deque<std::shared_ptr<StreamEntry>> queued_streams_;
    std::unordered_map<int32_t, std::shared_ptr<StreamEntry>> streams_;
    std::deque<PendingEvent> pending_events_;

    std::vector<std::byte> out_buf_;
    size_t out_off_{0};

    bool goaway_received_{false};
    bool goaway_sent_{false};
    bool retiring_{false};
    bool need_goaway_retire_{false};
    bool need_settings_redispatch_{false};
    bool want_read_for_write_{false};
    bool want_write_for_read_{false};
    bool in_nghttp2_cb_{false};
    bool in_pump_writes_{false};
    bool in_dispatch_{false};
    bool deferred_work_scheduled_{false};
    bool deferred_fail_scheduled_{false};
};

// ---- H2UpstreamPool ----

H2UpstreamPool::H2UpstreamPool(net::Reactor& reactor, const IClock& clock) noexcept
    : reactor_(reactor), clock_(clock) {}

H2UpstreamPool::~H2UpstreamPool() {
    close_all();
}

MonotonicNs H2UpstreamPool::now_mono_ns() const noexcept {
    return clock_.now_mono_ns();
}

uint64_t H2UpstreamPool::start_stream(std::string_view pool_key,
                                      const config::EndpointAddr& addr,
                                      std::string_view sni,
                                      std::shared_ptr<const net::TlsClientContext> tls_ctx,
                                      const H2UpstreamRequest& req,
                                      H2UpstreamCallbacks cbs,
                                      int64_t connect_timeout_ms) {
    auto resolved = net::resolve_endpoint(addr);
    if (!resolved) {
        return 0;
    }
    const std::string_view effective_sni = sni.empty() ? std::string_view(addr.host) : sni;
    return start_stream(pool_key, *resolved, effective_sni, std::move(tls_ctx), req,
                        std::move(cbs), connect_timeout_ms);
}

uint64_t H2UpstreamPool::start_stream(std::string_view pool_key,
                                      const net::ResolvedAddr& resolved_addr,
                                      std::string_view sni,
                                      std::shared_ptr<const net::TlsClientContext> tls_ctx,
                                      const H2UpstreamRequest& req,
                                      H2UpstreamCallbacks cbs,
                                      int64_t connect_timeout_ms) {
    if (closing_all_ || pool_key.empty() || !tls_ctx || resolved_addr.len == 0 ||
        req.method.empty() || req.authority.empty()) {
        return 0;
    }

    const std::string_view scheme = req.scheme.empty() ? std::string_view("https") : req.scheme;
    const std::string_view path = req.path.empty() ? std::string_view("/") : req.path;
    if (has_ctl_or_crlf(req.method) || has_ctl_or_crlf(scheme) ||
        has_ctl_or_crlf(req.authority) || has_ctl_or_crlf(path)) {
        return 0;
    }

    auto st = std::make_shared<StreamEntry>();
    st->method = std::string(req.method);
    st->scheme = std::string(scheme);
    st->authority = std::string(req.authority);
    st->path = std::string(path);
    st->headers.reserve(req.headers.size());
    for (const auto& [k, v] : req.headers) {
        if (has_ctl_or_crlf(k) || has_ctl_or_crlf(v)) {
            return 0;
        }
        std::string lower_k = ascii_lower(k);
        if (is_forbidden_h2_request_header(lower_k, v)) {
            continue;
        }
        st->headers.emplace_back(std::move(lower_k), std::string(v));
    }

    if (!req.body.empty()) {
        st->has_body = true;
        st->req_body_eof = true;
        st->req_body.assign(req.body.begin(), req.body.end());
    } else if (req.body_reader) {
        st->has_body = true;
        st->req_body_eof = false;
        st->body_reader = req.body_reader;
    } else if (req.has_body) {
        st->has_body = true;
        st->req_body_eof = false;
    } else {
        st->has_body = false;
        st->req_body_eof = true;
    }

    st->manual_flow_control = req.manual_flow_control;
    st->cbs = std::move(cbs);

    BucketKey bkey{
        .pool_key = std::string(pool_key),
        .tls_fingerprint = tls_ctx->content_fingerprint(),
        .sni = std::string(sni),
    };

    // Negative H2 ALPN cache: if this (pool_key, tls_fingerprint, sni) recently negotiated a
    // non-h2 protocol (e.g. http/1.1), skip the redundant TCP+TLS handshake and defer fallback.
    if (auto nit = negative_alpn_until_.find(bkey); nit != negative_alpn_until_.end()) {
        if (now_mono_ns() < nit->second) {
            uint64_t hid = next_handle_id_++;
            if (hid == 0) {
                hid = next_handle_id_++;
            }
            st->handle_id = hid;
            handle_index_.emplace(hid, HandleLocation{.conn = {}, .stream = st});
            defer_alpn_fallback(std::move(st));
            return hid;
        }
        negative_alpn_until_.erase(nit);
    }

    auto [it, inserted] = buckets_.try_emplace(bkey);
    Bucket& bucket = it->second;
    if (inserted) {
        bucket.key = bkey;
    }
    bucket.resolved_addr = resolved_addr;
    bucket.sni = std::string(sni);
    bucket.tls_ctx = std::move(tls_ctx);
    bucket.connect_timeout_ms = connect_timeout_ms;

    auto conn = pick_or_spawn_conn(bucket);
    if (!conn) {
        if (bucket.conns.empty()) {
            buckets_.erase(it);
        }
        return 0;
    }

    uint64_t hid = next_handle_id_++;
    if (hid == 0) {
        hid = next_handle_id_++;
    }
    st->handle_id = hid;
    handle_index_.emplace(hid, HandleLocation{.conn = conn, .stream = st});

    conn->enqueue_stream(std::move(st), /*from_start_stream=*/true);
    return hid;
}

bool H2UpstreamPool::send_body_chunk(uint64_t handle_id,
                                     std::span<const std::byte> data,
                                     bool end_stream) {
    if (handle_id == 0 || closing_all_) {
        return false;
    }
    auto it = handle_index_.find(handle_id);
    if (it == handle_index_.end()) {
        return false;
    }
    auto conn = it->second.conn.lock();
    auto st = it->second.stream;
    if (!conn || !st) {
        return false;
    }
    return conn->send_body_chunk(st, data, end_stream);
}

void H2UpstreamPool::consume_data(uint64_t handle_id, size_t bytes) {
    if (handle_id == 0 || bytes == 0 || closing_all_) {
        return;
    }
    auto it = handle_index_.find(handle_id);
    if (it == handle_index_.end()) {
        return;
    }
    auto conn = it->second.conn.lock();
    auto st = it->second.stream;
    if (!conn || !st) {
        return;
    }
    conn->consume_data(st, bytes);
}

bool H2UpstreamPool::is_alpn_negatively_cached(
    std::string_view pool_key,
    const std::shared_ptr<const net::TlsClientContext>& tls_ctx,
    std::string_view sni) const noexcept {
    if (closing_all_ || pool_key.empty() || !tls_ctx) {
        return false;
    }
    const BucketKey bkey{
        .pool_key = std::string(pool_key),
        .tls_fingerprint = tls_ctx->content_fingerprint(),
        .sni = std::string(sni),
    };
    const auto it = negative_alpn_until_.find(bkey);
    return it != negative_alpn_until_.end() && now_mono_ns() < it->second;
}

void H2UpstreamPool::cancel_stream(uint64_t handle_id) {
    if (handle_id == 0) {
        return;
    }
    auto it = handle_index_.find(handle_id);
    if (it == handle_index_.end()) {
        return;
    }
    auto conn = it->second.conn.lock();
    auto st = std::move(it->second.stream);
    handle_index_.erase(it);

    if (conn) {
        conn->cancel_stream(st);
    } else if (st) {
        st->cancelled = true;
        st->terminal_notified = true;
        st->clear_callbacks();
    }
}

void H2UpstreamPool::purge_profile(std::string_view tls_profile_key) {
    if (tls_profile_key.empty() || closing_all_) {
        return;
    }

    std::erase_if(negative_alpn_until_, [&](const auto& kv) {
        return matches_profile_key(kv.first.pool_key, tls_profile_key);
    });

    std::vector<BucketKey> matching_keys;
    for (const auto& [k, b] : buckets_) {
        (void)b;
        if (matches_profile_key(k.pool_key, tls_profile_key)) {
            matching_keys.push_back(k);
        }
    }

    for (const auto& k : matching_keys) {
        auto it = buckets_.find(k);
        if (it == buckets_.end()) {
            continue;
        }
        auto conns = std::move(it->second.conns);
        buckets_.erase(it);

        for (auto& conn : conns) {
            if (!conn) {
                continue;
            }
            auto unsent = conn->begin_retire(/*send_client_goaway=*/true);
            for (auto& st : unsent) {
                defer_stream_error(
                    std::move(st),
                    Error::make(ErrorCode::Closed, "upstream TLS profile purged"),
                    /*before_request_sent=*/true);
            }
            if (conn->state() != H2UpstreamConn::State::Closed) {
                draining_conns_.push_back(std::move(conn));
            }
        }
    }
}

void H2UpstreamPool::close_all() {
    if (closing_all_) {
        return;
    }
    closing_all_ = true;

    std::vector<std::shared_ptr<H2UpstreamConn>> all_conns;
    for (auto& [k, b] : buckets_) {
        (void)k;
        for (auto& c : b.conns) {
            if (c) {
                all_conns.push_back(std::move(c));
            }
        }
    }
    buckets_.clear();

    for (auto& c : draining_conns_) {
        if (c) {
            all_conns.push_back(std::move(c));
        }
    }
    draining_conns_.clear();

    for (auto& [hid, loc] : handle_index_) {
        (void)hid;
        if (loc.stream) {
            loc.stream->cancelled = true;
            loc.stream->clear_callbacks();
        }
    }
    handle_index_.clear();
    negative_alpn_until_.clear();

    for (auto& c : all_conns) {
        c->force_close_silent();
    }
    all_conns.clear();
    closing_all_ = false;
}

void H2UpstreamPool::sweep_idle(int64_t now_ns, int64_t idle_timeout_ns) {
    if (closing_all_ || idle_timeout_ns < 0) {
        return;
    }

    std::erase_if(negative_alpn_until_,
                  [now_ns](const auto& kv) { return kv.second <= now_ns; });

    std::vector<std::shared_ptr<H2UpstreamConn>> to_close;
    for (auto& [k, b] : buckets_) {
        (void)k;
        for (const auto& c : b.conns) {
            if (c && c->is_idle() && (now_ns - c->last_activity_ns()) >= idle_timeout_ns) {
                to_close.push_back(c);
            }
        }
    }

    for (auto& c : to_close) {
        c->close_idle_gracefully();
    }
}

size_t H2UpstreamPool::active_connection_count() const noexcept {
    size_t count = 0;
    for (const auto& [k, b] : buckets_) {
        (void)k;
        count += b.conns.size();
    }
    return count;
}

size_t H2UpstreamPool::draining_connection_count() const noexcept {
    return draining_conns_.size();
}

size_t H2UpstreamPool::active_stream_count() const noexcept {
    return handle_index_.size();
}

std::shared_ptr<H2UpstreamPool::H2UpstreamConn> H2UpstreamPool::pick_or_spawn_conn(Bucket& bucket) {
    // 1. Prefer an Active connection with available stream slots.
    for (const auto& c : bucket.conns) {
        if (c && c->state() == H2UpstreamConn::State::Active && c->available_slots() > 0) {
            return c;
        }
    }

    // 2. Next prefer an already-Connecting / TlsHandshaking connection with available slots so
    //    concurrent startup bursts multiplex over a single TCP+TLS connection.
    for (const auto& c : bucket.conns) {
        if (c &&
            (c->state() == H2UpstreamConn::State::Connecting ||
             c->state() == H2UpstreamConn::State::TlsHandshaking) &&
            c->available_slots() > 0) {
            return c;
        }
    }

    // 3. Otherwise spawn a new connection up to max_conns_per_key_.
    if (bucket.conns.size() < max_conns_per_key_) {
        return spawn_conn(bucket);
    }

    // 4. At connection cap: queue onto the least-loaded accepting connection.
    std::shared_ptr<H2UpstreamConn> best;
    size_t best_load = std::numeric_limits<size_t>::max();
    for (const auto& c : bucket.conns) {
        if (c && c->can_accept_new_streams()) {
            const size_t load = c->in_flight_count();
            if (load < best_load) {
                best_load = load;
                best = c;
            }
        }
    }
    return best;
}

std::shared_ptr<H2UpstreamPool::H2UpstreamConn> H2UpstreamPool::spawn_conn(Bucket& bucket) {
    auto conn = std::make_shared<H2UpstreamConn>(
        this, bucket.key, bucket.resolved_addr, bucket.sni, bucket.tls_ctx,
        bucket.connect_timeout_ms, bucket.known_max_concurrent_streams);
    if (!conn->start_connect()) {
        return nullptr;
    }
    if (!conn->is_retiring()) {
        bucket.conns.push_back(conn);
    }
    return conn;
}

void H2UpstreamPool::update_bucket_max_streams(const BucketKey& key,
                                               uint32_t max_streams) noexcept {
    if (closing_all_ || max_streams == 0) {
        return;
    }
    if (auto it = buckets_.find(key); it != buckets_.end()) {
        it->second.known_max_concurrent_streams = max_streams;
    }
}

void H2UpstreamPool::on_conn_closed(const BucketKey& key, const H2UpstreamConn* conn) noexcept {
    if (closing_all_ || conn == nullptr) {
        return;
    }
    if (auto it = buckets_.find(key); it != buckets_.end()) {
        auto& conns = it->second.conns;
        std::erase_if(conns, [conn](const std::shared_ptr<H2UpstreamConn>& c) {
            return c.get() == conn;
        });
        if (conns.empty()) {
            buckets_.erase(it);
        }
    }
    std::erase_if(draining_conns_, [conn](const std::shared_ptr<H2UpstreamConn>& c) {
        return c.get() == conn;
    });
}

void H2UpstreamPool::on_conn_retiring(const BucketKey& key,
                                      std::shared_ptr<H2UpstreamConn> conn) {
    if (closing_all_ || !conn) {
        return;
    }
    if (auto it = buckets_.find(key); it != buckets_.end()) {
        auto& conns = it->second.conns;
        std::erase_if(conns, [&](const std::shared_ptr<H2UpstreamConn>& c) {
            return c.get() == conn.get();
        });
    }
    if (conn->state() != H2UpstreamConn::State::Closed) {
        const bool already_draining = std::any_of(
            draining_conns_.begin(), draining_conns_.end(),
            [&](const std::shared_ptr<H2UpstreamConn>& c) { return c.get() == conn.get(); });
        if (!already_draining) {
            draining_conns_.push_back(std::move(conn));
        }
    }
}

void H2UpstreamPool::redispatch_queued_streams(const BucketKey& key,
                                               std::vector<std::shared_ptr<StreamEntry>> streams,
                                               bool defer_errors) {
    if (closing_all_ || streams.empty()) {
        return;
    }
    auto it = buckets_.find(key);
    for (auto& st : streams) {
        if (!st || st->cancelled || st->terminal_notified) {
            continue;
        }
        std::shared_ptr<H2UpstreamConn> target;
        if (it != buckets_.end()) {
            target = pick_or_spawn_conn(it->second);
        }
        if (target) {
            if (auto hit = handle_index_.find(st->handle_id); hit != handle_index_.end()) {
                hit->second.conn = target;
            }
            target->enqueue_stream(std::move(st), /*from_start_stream=*/defer_errors);
        } else {
            defer_stream_error(
                std::move(st),
                Error::make(ErrorCode::IoError,
                            "failed to open replacement HTTP/2 upstream connection"),
                /*before_request_sent=*/true);
        }
    }
    if (it != buckets_.end() && it->second.conns.empty()) {
        buckets_.erase(it);
    }
}

void H2UpstreamPool::defer_stream_error(std::shared_ptr<StreamEntry> st,
                                        Error err,
                                        bool before_request_sent) {
    if (!st || st->cancelled || st->terminal_notified) {
        return;
    }
    // Keep handle_id registered (with cleared conn weak_ptr) until the deferred callback runs so
    // cancel_stream(handle_id) or close_all() cleanly suppresses the callback without UAF.
    if (auto hit = handle_index_.find(st->handle_id); hit != handle_index_.end()) {
        hit->second.conn.reset();
    }
    std::weak_ptr<bool> alive = alive_guard_;
    reactor_.defer([this, alive = std::move(alive), st = std::move(st), err = std::move(err),
                    before_request_sent]() mutable {
        if (st->cancelled || st->terminal_notified) {
            return;
        }
        st->terminal_notified = true;
        if (!alive.expired()) {
            unregister_handle(st->handle_id);
        }
        st->invoke_error(std::move(err), before_request_sent);
    });
}

void H2UpstreamPool::defer_alpn_fallback(std::shared_ptr<StreamEntry> st) {
    if (!st || st->cancelled || st->terminal_notified) {
        return;
    }
    std::weak_ptr<bool> alive = alive_guard_;
    reactor_.defer([this, alive = std::move(alive), st = std::move(st)]() mutable {
        if (st->cancelled || st->terminal_notified) {
            return;
        }
        st->terminal_notified = true;
        if (!alive.expired()) {
            unregister_handle(st->handle_id);
        }
        auto fb = std::move(st->cbs.on_fallback_http1);
        if (fb) {
            st->clear_callbacks();
            fb();
        } else {
            st->invoke_error(
                Error::make(ErrorCode::ProtocolError,
                            "upstream TLS ALPN negotiated non-h2 protocol"),
                /*before_request_sent=*/true);
        }
    });
}

void H2UpstreamPool::record_negative_alpn(const BucketKey& key) {
    if (closing_all_) {
        return;
    }
    const MonotonicNs now = now_mono_ns();
    const MonotonicNs until = now + kNegativeAlpnTtlNs;
    if (negative_alpn_until_.size() >= kMaxNegativeAlpnEntries &&
        !negative_alpn_until_.contains(key)) {
        std::erase_if(negative_alpn_until_,
                      [now](const auto& kv) { return kv.second <= now; });
        if (negative_alpn_until_.size() >= kMaxNegativeAlpnEntries) {
            negative_alpn_until_.erase(negative_alpn_until_.begin());
        }
    }
    negative_alpn_until_[key] = until;
}

void H2UpstreamPool::unregister_handle(uint64_t handle_id) noexcept {
    handle_index_.erase(handle_id);
}

} // namespace httpccache::upstream

#endif // HTTPCCACHE_ENABLE_H2
