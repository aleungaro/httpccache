#include "proxy/h2_session.hpp"

#include "http/parser.hpp"
#include "http/types.hpp"
#include "proxy/client_conn.hpp"
#include "proxy/client_conn_internal.hpp"
#include "proxy/worker.hpp"
#include "util/buffer.hpp"
#include "util/logger.hpp"
#include "util/string_util.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <cstring>
#include <limits>
#include <sys/epoll.h>
#include <sys/uio.h>
#include <utility>

namespace httpccache::proxy {

namespace {

struct Nghttp2CallbacksDeleter {
    void operator()(nghttp2_session_callbacks* cb) const noexcept {
        if (cb) {
            nghttp2_session_callbacks_del(cb);
        }
    }
};

struct Nghttp2OptionDeleter {
    void operator()(nghttp2_option* opt) const noexcept {
        if (opt) {
            nghttp2_option_del(opt);
        }
    }
};

using UniqueCallbacks = std::unique_ptr<nghttp2_session_callbacks, Nghttp2CallbacksDeleter>;
using UniqueOption = std::unique_ptr<nghttp2_option, Nghttp2OptionDeleter>;

bool has_ctl_or_crlf(std::string_view sv) noexcept {
    for (char c : sv) {
        const auto uc = static_cast<unsigned char>(c);
        if (uc == '\r' || uc == '\n' || uc == 0x00 || uc == 0x7F || (uc < 0x20 && uc != '\t')) {
            return true;
        }
    }
    return false;
}

bool has_uppercase_ascii(std::string_view sv) noexcept {
    for (char c : sv) {
        if (c >= 'A' && c <= 'Z') {
            return true;
        }
    }
    return false;
}

bool is_valid_token_str(std::string_view sv) noexcept {
    if (sv.empty()) {
        return false;
    }
    for (char c : sv) {
        if (!is_tchar(c)) {
            return false;
        }
    }
    return true;
}

bool is_forbidden_h2_header(std::string_view lower_name) noexcept {
    return lower_name == "connection" || lower_name == "keep-alive" ||
           lower_name == "proxy-connection" || lower_name == "transfer-encoding" ||
           lower_name == "upgrade" || lower_name == "http2-settings";
}

bool is_forbidden_h2_response_header(std::string_view lower_name) noexcept {
    return is_forbidden_h2_header(lower_name) || lower_name == "te";
}

bool is_forbidden_h2_trailer(std::string_view lower_name) noexcept {
    return is_forbidden_h2_response_header(lower_name) || lower_name == "host" ||
           lower_name == "content-length" || lower_name == "authorization" ||
           lower_name == "cache-control";
}

bool parse_strict_u64(std::string_view sv, uint64_t& out) noexcept {
    if (sv.empty()) {
        return false;
    }
    uint64_t v = 0;
    for (char c : sv) {
        if (c < '0' || c > '9') {
            return false;
        }
        const uint64_t d = static_cast<uint64_t>(c - '0');
        if (v > (std::numeric_limits<uint64_t>::max() - d) / 10ULL) {
            return false;
        }
        v = v * 10ULL + d;
    }
    out = v;
    return true;
}

// Append HTTP/1.1 chunked framing around H2 DATA payload into bounded IoBuffer.
// Returns overhead bytes written via `out_overhead` on success, or false if capacity exceeded.
bool append_chunked_bytes(IoBuffer& dst,
                          const uint8_t* data,
                          size_t len,
                          size_t& out_overhead) {
    if (len == 0) {
        out_overhead = 0;
        return true;
    }
    char hdr[32];
    auto [p, ec] = std::to_chars(hdr, hdr + sizeof(hdr) - 2, len, 16);
    if (ec != std::errc{}) {
        return false;
    }
    *p++ = '\r';
    *p++ = '\n';
    const size_t hdr_len = static_cast<size_t>(p - hdr);
    const size_t total = hdr_len + len + 2u;
    if (dst.remaining_capacity() < total) {
        return false;
    }
    auto sp = dst.prepare_write(total);
    if (sp.size() < total) {
        return false;
    }
    std::memcpy(sp.data(), hdr, hdr_len);
    std::memcpy(sp.data() + hdr_len, data, len);
    sp[hdr_len + len] = static_cast<std::byte>('\r');
    sp[hdr_len + len + 1] = static_cast<std::byte>('\n');
    dst.commit(total);
    out_overhead = hdr_len + 2u;
    return true;
}

nghttp2_nv make_nv(std::string_view name, std::string_view value) noexcept {
    nghttp2_nv nv{};
    nv.name = const_cast<uint8_t*>(reinterpret_cast<const uint8_t*>(name.data()));
    nv.value = const_cast<uint8_t*>(reinterpret_cast<const uint8_t*>(value.data()));
    nv.namelen = name.size();
    nv.valuelen = value.size();
    nv.flags = NGHTTP2_NV_FLAG_NONE;
    return nv;
}

} // namespace

struct Http2ClientSession::StreamState {
    int32_t stream_id{0};
    Http2ClientSession* session{nullptr};
    ClientConn* virtual_conn{nullptr};
    uint64_t virtual_conn_id{0};

    // Parsed H2 request headers
    std::string method;
    std::string scheme;
    std::string path;
    std::string authority;
    std::string host_header;
    std::string cookie_joined;
    std::vector<std::pair<std::string, std::string>> regular_headers;
    bool has_method{false};
    bool has_scheme{false};
    bool has_path{false};
    bool has_authority{false};
    bool has_host{false};
    bool has_content_length{false};
    uint64_t content_length{0};
    uint64_t req_body_bytes{0};
    bool seen_regular_header{false};
    bool protocol_error{false};
    bool header_too_large{false};
    bool rejected_local{false};
    bool request_was_head{false};
    bool headers_dispatched{false};
    bool reset_counted{false};
    bool h2_slot_acquired{false};
    MonotonicNs deferred_deadline_ns{0};
    size_t header_count{0};
    size_t header_bytes{0};

    // Bounded synthesized HTTP/1.1 request input queue -> ClientConn
    // Invariant: req_buf.size() == req_hdr_bytes_remaining + req_overhead_bytes_queued + req_unconsumed_h2_data
    IoBuffer req_buf{Http2ClientSession::kStreamReqBufCap};
    size_t req_hdr_bytes_remaining{0};
    size_t req_overhead_bytes_queued{0};
    size_t req_unconsumed_h2_data{0};
    bool req_chunked{false};
    bool req_final_chunk_pending{false};
    bool req_eof{false};

    // HTTP/1.1 response parser + bounded decoded H2 response body queue <- ClientConn
    http::HttpParser resp_parser{http::HttpParser::Mode::Response};
    IoBuffer resp_body{Http2ClientSession::kStreamRespBodyCap};
    bool resp_headers_submitted{false};
    bool resp_eof{false};
    bool data_deferred{false};
    bool write_backpressured{false};
    bool backend_closed{false};
    bool is_local_error{false};
    bool queued_data{false};
    bool queued_writable{false};
};

// In-memory net::Transport bridge connecting a stream-scoped virtual ClientConn to an
// Http2ClientSession stream without allocating extra file descriptors or sockets.
class H2StreamTransport final : public net::Transport {
public:
    explicit H2StreamTransport(std::shared_ptr<Http2ClientSession::StreamState> state) noexcept
        : state_(std::move(state)) {}

    ~H2StreamTransport() override { close(); }

    [[nodiscard]] int fd() const noexcept override { return -1; }
    [[nodiscard]] bool handshake_done() const noexcept override { return true; }
    [[nodiscard]] std::string_view alpn_protocol() const noexcept override { return "h2"; }
    [[nodiscard]] bool is_tls() const noexcept override { return true; }
    [[nodiscard]] bool is_idle_clean() const noexcept override { return false; }

    [[nodiscard]] bool has_pending_read_bytes() const noexcept override {
        return state_ && (!state_->req_buf.empty() || state_->req_final_chunk_pending);
    }

    [[nodiscard]] net::IoResult read(std::span<std::byte> dst) noexcept override {
        if (!state_ || closed_) {
            return net::IoResult::eof();
        }
        // Flush any deferred final chunk terminator if buffer space opened up.
        if (state_->req_final_chunk_pending && state_->req_buf.remaining_capacity() >= 5u) {
            try {
                if (state_->req_buf.append(std::string_view{"0\r\n\r\n", 5})) {
                    state_->req_overhead_bytes_queued += 5u;
                    state_->req_final_chunk_pending = false;
                }
            } catch (...) {
                return net::IoResult::error(ENOMEM);
            }
        }

        const size_t avail = state_->req_buf.size();
        if (avail > 0) {
            const size_t take = std::min(avail, dst.size());
            const auto readable = state_->req_buf.readable();
            std::memcpy(dst.data(), readable.data(), take);
            state_->req_buf.consume(take);

            // V200-HIGH-03: Advance manual flow control window strictly for H2 DATA payload bytes
            // drained by ClientConn (never headers or HTTP/1.1 chunk-framing overhead).
            size_t rem = take;
            const size_t h_take = std::min(rem, state_->req_hdr_bytes_remaining);
            state_->req_hdr_bytes_remaining -= h_take;
            rem -= h_take;

            const size_t o_take = std::min(rem, state_->req_overhead_bytes_queued);
            state_->req_overhead_bytes_queued -= o_take;
            rem -= o_take;

            const size_t d_take = std::min(rem, state_->req_unconsumed_h2_data);
            state_->req_unconsumed_h2_data -= d_take;

            if (state_->req_final_chunk_pending && state_->req_buf.remaining_capacity() >= 5u) {
                try {
                    if (state_->req_buf.append(std::string_view{"0\r\n\r\n", 5})) {
                        state_->req_overhead_bytes_queued += 5u;
                        state_->req_final_chunk_pending = false;
                    }
                } catch (...) {
                }
            }

            if (d_take > 0 && state_->session && state_->session->session_) {
                (void)nghttp2_session_consume(
                    state_->session->session_.get(), state_->stream_id, d_take);
                state_->session->schedule_flush();
            }
            return net::IoResult::ok(take);
        }
        if (state_->req_eof && !state_->req_final_chunk_pending) {
            return net::IoResult::eof();
        }
        if (!state_->session) {
            return net::IoResult::error(EPIPE);
        }
        return net::IoResult::would_block();
    }

    [[nodiscard]] net::IoResult writev(std::span<const struct iovec> iovs) noexcept override {
        if (!state_ || closed_ || !state_->session) {
            return net::IoResult::error(EPIPE);
        }
        if (state_->resp_headers_submitted &&
            state_->resp_body.size() >= Http2ClientSession::kStreamBodyHighWater) {
            state_->write_backpressured = true;
            return net::IoResult::would_block();
        }

        size_t total_consumed = 0;
        bool hit_high_water = false;
        try {
            for (const auto& iov : iovs) {
                if (iov.iov_len == 0) {
                    continue;
                }
                std::span<const std::byte> cur{
                    static_cast<const std::byte*>(iov.iov_base), iov.iov_len};

                while (!cur.empty()) {
                    if (!state_->resp_headers_submitted) {
                        const auto hr = state_->resp_parser.consume_head(cur);
                        cur = cur.subspan(hr.consumed);
                        total_consumed += hr.consumed;
                        if (hr.status == http::HttpParser::StepStatus::Error) {
                            return net::IoResult::error(EIO);
                        }
                        if (hr.status == http::HttpParser::StepStatus::HeadComplete) {
                            const uint16_t sc = state_->resp_parser.head().status_code;
                            if (sc >= 100 && sc <= 199) {
                                // #63 LOW-03: Forward interim 100 Continue via nghttp2_submit_headers.
                                if (sc == 100 && state_->session) {
                                    state_->session->submit_interim_100(*state_);
                                }
                                state_->resp_parser.reset(http::HttpParser::Mode::Response,
                                                          state_->request_was_head);
                                continue;
                            }
                            if (state_->resp_parser.state() == http::HttpParser::State::Complete) {
                                state_->resp_eof = true;
                            }
                            state_->session->submit_parsed_response_headers(*state_);
                            if (!state_->session) {
                                return net::IoResult::error(EPIPE);
                            }
                            if (state_->resp_eof) {
                                break;
                            }
                        } else {
                            break;
                        }
                    } else {
                        if (state_->resp_eof) {
                            break;
                        }
                        // V200-CRIT-01: Strictly cap per-writev body copy to remaining high-water
                        // budget so large cached hits never copy multi-MiB payloads in one shot.
                        const size_t buffered = state_->resp_body.size();
                        if (buffered >= Http2ClientSession::kStreamBodyHighWater) {
                            state_->write_backpressured = true;
                            hit_high_water = true;
                            break;
                        }
                        const size_t budget =
                            Http2ClientSession::kStreamBodyHighWater - buffered;
                        const auto slice = cur.subspan(0, std::min(cur.size(), budget));
                        bool append_failed = false;
                        const auto br = state_->resp_parser.consume_body(
                            slice, [this, &append_failed](std::span<const std::byte> chunk) -> bool {
                                if (!chunk.empty()) {
                                    if (!state_->resp_body.append(chunk)) {
                                        append_failed = true;
                                        return false;
                                    }
                                }
                                return true;
                            });
                        if (append_failed) {
                            return net::IoResult::error(ENOMEM);
                        }
                        cur = cur.subspan(br.consumed);
                        total_consumed += br.consumed;
                        if (br.status == http::HttpParser::StepStatus::Error) {
                            return net::IoResult::error(EIO);
                        }
                        if (br.status == http::HttpParser::StepStatus::BodyComplete) {
                            state_->resp_eof = true;
                            break;
                        }
                        if (state_->resp_body.size() >= Http2ClientSession::kStreamBodyHighWater) {
                            state_->write_backpressured = true;
                            hit_high_water = true;
                            break;
                        }
                        if (br.consumed == 0) {
                            break;
                        }
                    }
                }

                if (hit_high_water ||
                    (state_->resp_headers_submitted &&
                     state_->resp_body.size() >= Http2ClientSession::kStreamBodyHighWater)) {
                    state_->write_backpressured = true;
                    break;
                }
            }

            if (state_->resp_headers_submitted && state_->session) {
                state_->session->notify_stream_body_ready(*state_);
            }
        } catch (...) {
            return net::IoResult::error(ENOMEM);
        }

        if (total_consumed == 0 && state_->write_backpressured) {
            return net::IoResult::would_block();
        }
        return net::IoResult::ok(total_consumed);
    }

    void shutdown_write() noexcept override {}

    void close() noexcept override {
        if (closed_) {
            return;
        }
        closed_ = true;
        if (!state_) {
            return;
        }
        state_->virtual_conn = nullptr;
        state_->backend_closed = true;
        if (state_->session) {
            // Reclaim connection-level H2 window for any unread request DATA bytes.
            if (state_->req_unconsumed_h2_data > 0 && state_->session->session_) {
                (void)nghttp2_session_consume_connection(
                    state_->session->session_.get(), state_->req_unconsumed_h2_data);
                state_->req_unconsumed_h2_data = 0;
            }
            bool clean_eof = state_->resp_eof;
            if (!clean_eof && state_->resp_headers_submitted &&
                state_->resp_parser.head().framing == http::BodyFraming::CloseDelimited) {
                (void)state_->resp_parser.finish_close_delimited();
                clean_eof = true;
            }
            state_->session->notify_stream_backend_closed(*state_, clean_eof);
        }
    }

private:
    std::shared_ptr<Http2ClientSession::StreamState> state_;
    bool closed_{false};
};

Http2ClientSession::Http2ClientSession(Worker& worker,
                                       uint64_t conn_id,
                                       std::unique_ptr<net::Transport> transport,
                                       std::string peer_ip,
                                       shield::ClientNetKey client_net_key)
    : worker_(worker),
      conn_id_(conn_id),
      transport_(std::move(transport)),
      peer_ip_(std::move(peer_ip)),
      client_net_key_(client_net_key.valid()
                          ? client_net_key
                          : shield::make_client_net_key(
                                peer_ip_, worker.snapshot()->shield.ipv6_prefix_len())) {}

Http2ClientSession::~Http2ClientSession() {
    force_abort_now();
}

bool Http2ClientSession::is_peer_trusted() noexcept {
    const auto& snap = *worker_.snapshot();
    if (trusted_snap_gen_ == snap.generation) [[likely]] {
        return peer_is_trusted_;
    }
    trusted_snap_gen_ = snap.generation;
    peer_is_trusted_ = false;
    for (const auto& c : snap.cfg->server.trusted_proxies) {
        if (c.matches_ip(peer_ip_)) {
            peer_is_trusted_ = true;
            break;
        }
    }
    return peer_is_trusted_;
}

void Http2ClientSession::submit_calm_goaway(nghttp2_session* session, std::string_view reason) {
    if (!goaway_sent_ && session) {
        goaway_sent_ = true;
        closing_after_flush_ = true;
        const int32_t last_id = nghttp2_session_get_last_proc_stream_id(session);
        (void)nghttp2_submit_goaway(
            session, NGHTTP2_FLAG_NONE, last_id, NGHTTP2_ENHANCE_YOUR_CALM,
            reinterpret_cast<const uint8_t*>(reason.data()), reason.size());
        WorkerStats::inc(worker_.stats().h2_goaway_sent);
        WorkerStats::inc(worker_.stats().client_errors);
        try {
            log_warn("h2", "worker={} conn={} peer={} goaway_enhance_your_calm reason={}",
                     worker_.id(), conn_id_, peer_ip_, reason);
        } catch (...) {
        }
    }
}

void Http2ClientSession::enter_drain_phase2() noexcept {
    if (closed_ || drain_phase_ != DrainPhase::ShutdownNotice) {
        return;
    }
    drain_phase_ = DrainPhase::FinalGoaway;
    goaway_phase1_deadline_ns_ = 0;
    if (!goaway_sent_ && session_) {
        goaway_sent_ = true;
        const int32_t last_id = nghttp2_session_get_last_proc_stream_id(session_.get());
        (void)nghttp2_submit_goaway(session_.get(), NGHTTP2_FLAG_NONE, last_id, NGHTTP2_NO_ERROR,
                                    nullptr, 0);
        WorkerStats::inc(worker_.stats().h2_goaway_sent);
    }
    if (streams_.empty()) {
        closing_after_flush_ = true;
    }
}

bool Http2ClientSession::record_abnormal_reset(nghttp2_session* session) {
    WorkerStats::inc(worker_.stats().h2_rst_streams);
    const MonotonicNs now_ns = worker_.reactor().cached_mono_ns();
    while (!rst_timestamps_.empty() &&
           (now_ns - rst_timestamps_.front()) >= 1'000'000'000LL) {
        rst_timestamps_.pop_front();
    }
    rst_timestamps_.push_back(now_ns);
    if (rst_timestamps_.size() > kMaxRstStreamsPerSec) {
        submit_calm_goaway(session, "rapid reset");
        return true;
    }
    return false;
}

bool Http2ClientSession::record_control_frame(nghttp2_session* session, std::string_view reason) {
    const MonotonicNs now_ns = worker_.reactor().cached_mono_ns();
    while (!ctrl_timestamps_.empty() &&
           (now_ns - ctrl_timestamps_.front()) >= 1'000'000'000LL) {
        ctrl_timestamps_.pop_front();
    }
    ctrl_timestamps_.push_back(now_ns);
    if (ctrl_timestamps_.size() > kMaxCtrlFramesPerSec) {
        submit_calm_goaway(session, reason);
        return true;
    }
    return false;
}

void Http2ClientSession::enqueue_data_stream(StreamState& st) {
    if (!st.queued_data) {
        st.queued_data = true;
        pending_data_streams_.push_back(st.stream_id);
    }
}

void Http2ClientSession::enqueue_writable_stream(StreamState& st) {
    if (!st.queued_writable) {
        st.queued_writable = true;
        pending_writable_streams_.push_back(st.stream_id);
    }
}

bool Http2ClientSession::synthesize_request_head(StreamState& st, bool end_stream) {
    const std::string_view effective_host =
        st.has_authority ? std::string_view(st.authority) : std::string_view(st.host_header);

    std::string h1;
    h1.reserve(256 + st.header_bytes);
    h1.append(st.method);
    h1.push_back(' ');
    h1.append(st.path);
    h1.append(" HTTP/1.1\r\nHost: ");
    h1.append(effective_host);
    h1.append("\r\n");

    for (const auto& [k, v] : st.regular_headers) {
        h1.append(k);
        h1.append(": ");
        h1.append(v);
        h1.append("\r\n");
    }
    if (!st.cookie_joined.empty()) {
        h1.append("cookie: ");
        h1.append(st.cookie_joined);
        h1.append("\r\n");
    }
    if (st.req_chunked) {
        h1.append("transfer-encoding: chunked\r\n");
    } else if (!st.has_content_length && end_stream &&
               (st.method == "POST" || st.method == "PUT" || st.method == "PATCH")) {
        h1.append("content-length: 0\r\n");
    }
    h1.append("connection: close\r\n\r\n");

    if (!st.req_buf.append(h1)) {
        return false;
    }
    st.req_hdr_bytes_remaining += h1.size();
    return true;
}

VoidResult Http2ClientSession::start() {
    if (!transport_ || transport_->fd() < 0) {
        return std::unexpected(Error::make(ErrorCode::InvalidArgument, "invalid h2 transport"));
    }

    (void)is_peer_trusted();

    nghttp2_session_callbacks* raw_cbs = nullptr;
    if (nghttp2_session_callbacks_new(&raw_cbs) != 0 || !raw_cbs) {
        return std::unexpected(Error::make(ErrorCode::InternalError, "nghttp2 callbacks alloc failed"));
    }
    UniqueCallbacks cbs(raw_cbs);

    nghttp2_session_callbacks_set_on_begin_frame_callback(cbs.get(), on_begin_frame_cb);
    nghttp2_session_callbacks_set_on_begin_headers_callback(cbs.get(), on_begin_headers_cb);
    nghttp2_session_callbacks_set_on_header_callback(cbs.get(), on_header_cb);
    nghttp2_session_callbacks_set_on_invalid_header_callback(cbs.get(), on_invalid_header_cb);
    nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cbs.get(), on_data_chunk_recv_cb);
    nghttp2_session_callbacks_set_on_frame_recv_callback(cbs.get(), on_frame_recv_cb);
    nghttp2_session_callbacks_set_on_invalid_frame_recv_callback(
        cbs.get(), on_invalid_frame_recv_cb);
    nghttp2_session_callbacks_set_on_stream_close_callback(cbs.get(), on_stream_close_cb);

    nghttp2_option* raw_opt = nullptr;
    if (nghttp2_option_new(&raw_opt) != 0 || !raw_opt) {
        return std::unexpected(Error::make(ErrorCode::InternalError, "nghttp2 option alloc failed"));
    }
    UniqueOption opt(raw_opt);
    // V200-HIGH-03: Manual flow control so request bodies only open window as ClientConn drains.
    nghttp2_option_set_no_auto_window_update(opt.get(), 1);
    nghttp2_option_set_max_outbound_ack(opt.get(), 1000);
    nghttp2_option_set_max_settings(opt.get(), 32);
#if defined(NGHTTP2_VERSION_NUM) && NGHTTP2_VERSION_NUM >= 0x013900
    nghttp2_option_set_stream_reset_rate_limit(opt.get(), 100, 33);
#endif
#if defined(NGHTTP2_VERSION_NUM) && NGHTTP2_VERSION_NUM >= 0x013d00
    nghttp2_option_set_max_continuations(opt.get(), kMaxConsecutiveContinuations);
#endif
#if defined(NGHTTP2_VERSION_NUM) && NGHTTP2_VERSION_NUM >= 0x014200
    nghttp2_option_set_glitch_rate_limit(opt.get(), 1000, 100);
#endif

    nghttp2_session* raw_sess = nullptr;
    if (nghttp2_session_server_new2(&raw_sess, cbs.get(), this, opt.get()) != 0 || !raw_sess) {
        return std::unexpected(Error::make(ErrorCode::InternalError, "nghttp2 server session init failed"));
    }
    session_.reset(raw_sess);

    const auto& cfg = *worker_.snapshot()->cfg;
    const uint32_t max_streams = cfg.server.tls.max_concurrent_streams;
    const uint32_t max_hdr_list = static_cast<uint32_t>(
        std::min<uint64_t>(cfg.limits.max_header_bytes, std::numeric_limits<uint32_t>::max()));
    const std::array<nghttp2_settings_entry, 4> settings{{
        {NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS, max_streams},
        {NGHTTP2_SETTINGS_MAX_HEADER_LIST_SIZE, max_hdr_list},
        {NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, kStreamInitialWindow},
        {NGHTTP2_SETTINGS_ENABLE_PUSH, 0u},
    }};
    if (nghttp2_submit_settings(session_.get(), NGHTTP2_FLAG_NONE, settings.data(),
                                settings.size()) != 0) {
        return std::unexpected(Error::make(ErrorCode::InternalError, "nghttp2 submit_settings failed"));
    }
    (void)nghttp2_session_set_local_window_size(
        session_.get(), NGHTTP2_FLAG_NONE, 0, kConnLocalWindow);

    auto tok = worker_.reactor().add_fd(
        transport_->fd(), EPOLLIN | EPOLLOUT | EPOLLRDHUP,
        [this](uint32_t ev) { on_io_event(ev); });
    if (!tok) {
        return std::unexpected(tok.error());
    }
    fd_tok_ = *tok;
    settings_acked_ = false;
    settings_ack_deadline_ns_ = worker_.reactor().cached_mono_ns() + kSettingsAckTimeoutNs;
    refresh_deadline();

    // Flush initial server SETTINGS preface immediately.
    pump_writes();
    if (closed_) {
        return std::unexpected(Error::make(ErrorCode::IoError, "h2 initial preface write failed"));
    }

    // Drain any buffered TLS application bytes already received during handshake.
    if (transport_->has_pending_read_bytes()) {
        schedule_flush();
    }
    return {};
}

bool Http2ClientSession::is_idle() const noexcept {
    if (closed_) {
        return true;
    }
    // RFC 9113 §6.8: Never immediately drop an H2 connection during Phase 1 GOAWAY grace!
    if (drain_phase_ == DrainPhase::ShutdownNotice) {
        return false;
    }
    const bool has_out = (out_off_ < out_buf_.size()) ||
                         (session_ && nghttp2_session_want_write(session_.get()) != 0);
    return streams_.empty() && !has_out;
}

void Http2ClientSession::mark_force_close() noexcept {
    if (closed_) {
        return;
    }
    draining_ = true;
    if (drain_phase_ == DrainPhase::None && !goaway_sent_ && session_) {
        // RFC 9113 §6.8 Phase 1: submit GOAWAY(2^31-1, NO_ERROR) + PING and allow 1-RTT / 250ms
        // grace window before submitting Phase 2 final GOAWAY(last_proc_stream_id, NO_ERROR).
        drain_phase_ = DrainPhase::ShutdownNotice;
        goaway_phase1_deadline_ns_ = worker_.reactor().cached_mono_ns() + kGoawayPhase1GraceNs;
        (void)nghttp2_submit_shutdown_notice(session_.get());
        (void)nghttp2_submit_ping(session_.get(), NGHTTP2_FLAG_NONE, kDrainPingOpaque.data());
        WorkerStats::inc(worker_.stats().h2_goaway_sent);
    } else if (drain_phase_ != DrainPhase::ShutdownNotice && streams_.empty()) {
        closing_after_flush_ = true;
    }
    try {
        // Flush GOAWAY/PING synchronously if possible without mutating Worker::conns_ directly.
        size_t written = 0;
        if (!in_pump_writes_) {
            in_pump_writes_ = true;
            flush_outbound_buffer(written);
            while (!closed_ && out_off_ == out_buf_.size() && session_) {
                const uint8_t* ptr = nullptr;
                in_nghttp2_cb_ = true;
                const ssize_t n = nghttp2_session_mem_send(session_.get(), &ptr);
                in_nghttp2_cb_ = false;
                if (n <= 0) {
                    break;
                }
                const size_t len = static_cast<size_t>(n);
                out_buf_.resize(len);
                std::memcpy(out_buf_.data(), ptr, len);
                out_off_ = 0;
                flush_outbound_buffer(written);
                if (out_off_ < out_buf_.size()) {
                    break;
                }
            }
            in_pump_writes_ = false;
        }
        refresh_deadline();
        update_interest();
        if (!pending_writable_streams_.empty() || !pending_closed_streams_.empty()) {
            schedule_flush();
        }
    } catch (...) {
        in_nghttp2_cb_ = false;
        in_pump_writes_ = false;
    }
}

void Http2ClientSession::force_abort_now() noexcept {
    if (closed_) {
        return;
    }
    closed_ = true;
    deadline_ns_ = 0;
    settings_ack_deadline_ns_ = 0;
    goaway_phase1_deadline_ns_ = 0;
    drain_phase_ = DrainPhase::None;

    std::vector<ClientConn*> to_abort;
    to_abort.reserve(streams_.size());
    for (auto& [sid, st] : streams_) {
        (void)sid;
        if (st) {
            if (std::exchange(st->h2_slot_acquired, false)) {
                worker_.release_h2_stream();
            }
            st->session = nullptr;
            if (st->virtual_conn) {
                to_abort.push_back(st->virtual_conn);
            }
        }
    }
    streams_.clear();
    pending_ready_streams_.clear();
    pending_data_streams_.clear();
    pending_writable_streams_.clear();
    pending_closed_streams_.clear();

    for (ClientConn* vc : to_abort) {
        vc->abort_virtual_client();
    }

    worker_.reactor().remove_fd(fd_tok_);
    if (transport_) {
        transport_->close();
    }
    session_.reset();
    out_buf_.clear();
    out_off_ = 0;
}

void Http2ClientSession::on_coalesce_done(cache::CoalesceNotification notif) noexcept {
    // Coalescing notifications are routed directly to each stream's virtual ClientConn via conn_id.
    if (notif.outcome == cache::CoalesceOutcome::PromotedToLeader && !notif.flight_key.empty()) {
        try {
            worker_.cache_mgr().coalesce().leader_abort(
                notif.flight_key, notif.flight_id, notif.leader_gen, notif.flight_hash);
        } catch (...) {
        }
    }
}

void Http2ClientSession::on_disk_read_done(uint64_t, cache::L2ReadResult) noexcept {
    // L2 disk reads are routed directly to each stream's virtual ClientConn via conn_id.
}

void Http2ClientSession::on_pipelined_resume() noexcept {
    flush_deferred_ = false;
    if (closed_) {
        return;
    }
    try {
        if (transport_ && !client_eof_ && !closing_after_flush_ && !want_write_for_read_ &&
            transport_->has_pending_read_bytes()) {
            read_from_client();
            if (closed_) {
                return;
            }
        }
        pump_writes();
    } catch (const std::exception& ex) {
        try {
            log_error("h2", "worker={} conn={} resume_exception={}", worker_.id(), conn_id_,
                      ex.what());
        } catch (...) {
        }
        destroy_self();
    } catch (...) {
        destroy_self();
    }
}

void Http2ClientSession::on_timeout() noexcept {
    if (closed_) {
        return;
    }
    const MonotonicNs now_ns = worker_.reactor().cached_mono_ns();
    if (drain_phase_ == DrainPhase::ShutdownNotice && goaway_phase1_deadline_ns_ > 0 &&
        now_ns >= goaway_phase1_deadline_ns_) {
        enter_drain_phase2();
        try {
            pump_writes();
        } catch (...) {
            destroy_self();
        }
        return;
    }
    if (!settings_acked_ && settings_ack_deadline_ns_ > 0 && now_ns >= settings_ack_deadline_ns_) {
        settings_ack_deadline_ns_ = 0;
        if (!goaway_sent_ && session_) {
            goaway_sent_ = true;
            closing_after_flush_ = true;
            const int32_t last_id = nghttp2_session_get_last_proc_stream_id(session_.get());
            (void)nghttp2_submit_goaway(session_.get(), NGHTTP2_FLAG_NONE, last_id,
                                        NGHTTP2_SETTINGS_TIMEOUT, nullptr, 0);
            WorkerStats::inc(worker_.stats().h2_goaway_sent);
            WorkerStats::inc(worker_.stats().client_errors);
            try {
                pump_writes();
            } catch (...) {
                destroy_self();
            }
            if (!closed_ && out_off_ == out_buf_.size()) {
                destroy_self();
            }
            return;
        }
        destroy_self();
        return;
    }
    // v2.2.1 (#128 High #1): Enforce client_header_timeout on deferred bodyless GET/HEAD
    // streams (and incomplete HEADERS/CONTINUATION streams) that never entered virtual_conns_.
    if (session_ && !streams_.empty()) {
        std::vector<int32_t> expired_deferred;
        for (const auto& [sid, st] : streams_) {
            if (st && !st->headers_dispatched && !st->rejected_local &&
                st->deferred_deadline_ns > 0 && now_ns >= st->deferred_deadline_ns) {
                expired_deferred.push_back(sid);
            }
        }
        if (!expired_deferred.empty()) {
            for (int32_t sid : expired_deferred) {
                if (auto it = streams_.find(sid); it != streams_.end() && it->second) {
                    it->second->rejected_local = true;
                    it->second->deferred_deadline_ns = 0;
                }
                WorkerStats::inc(worker_.stats().client_errors);
                (void)nghttp2_submit_rst_stream(
                    session_.get(), NGHTTP2_FLAG_NONE, sid, NGHTTP2_CANCEL);
            }
            try {
                pump_writes();
            } catch (...) {
                destroy_self();
            }
            return;
        }
    }
    if (!goaway_sent_ && session_ && streams_.empty()) {
        goaway_sent_ = true;
        closing_after_flush_ = true;
        const int32_t last_id = nghttp2_session_get_last_proc_stream_id(session_.get());
        (void)nghttp2_submit_goaway(session_.get(), NGHTTP2_FLAG_NONE, last_id, NGHTTP2_NO_ERROR,
                                    nullptr, 0);
        WorkerStats::inc(worker_.stats().h2_goaway_sent);
        try {
            pump_writes();
        } catch (...) {
            destroy_self();
        }
        if (!closed_ && out_off_ == out_buf_.size()) {
            destroy_self();
        }
        return;
    }
    destroy_self();
}

void Http2ClientSession::on_io_event(uint32_t events) noexcept {
    try {
        on_io_event_impl(events);
    } catch (const std::exception& ex) {
        try {
            log_error("h2", "worker={} conn={} io_exception={}", worker_.id(), conn_id_, ex.what());
        } catch (...) {
        }
        destroy_self();
    } catch (...) {
        destroy_self();
    }
}

void Http2ClientSession::on_io_event_impl(uint32_t events) {
    if (closed_) {
        return;
    }

    if ((events & (EPOLLERR | EPOLLHUP)) != 0u) {
        destroy_self();
        return;
    }

    // Satisfy TLS cross-interest first (SSL_write WantRead or SSL_read WantWrite).
    if (want_read_for_write_ && (events & (EPOLLIN | EPOLLRDHUP)) != 0u) {
        want_read_for_write_ = false;
        pump_writes();
        if (closed_) {
            return;
        }
    }
    if (want_write_for_read_ && (events & EPOLLOUT) != 0u) {
        want_write_for_read_ = false;
        read_from_client();
        if (closed_) {
            return;
        }
    }

    if ((events & (EPOLLIN | EPOLLRDHUP)) != 0u && !want_read_for_write_ && !want_write_for_read_) {
        read_from_client();
        if (closed_) {
            return;
        }
    }

    if ((events & EPOLLOUT) != 0u && !want_write_for_read_) {
        pump_writes();
        if (closed_) {
            return;
        }
    }

    update_interest();
}

void Http2ClientSession::read_from_client() {
    if (closed_ || !transport_ || !session_) {
        return;
    }

    [[gnu::uninitialized]] std::array<std::byte, 16384> buf;
    constexpr size_t kMaxReadTick = 256 * 1024;
    size_t read_this_tick = 0;

    while (!client_eof_ && !closing_after_flush_ && read_this_tick < kMaxReadTick) {
        const auto io = transport_->read(buf);
        if (io.status == net::IoStatus::Ok) {
            want_write_for_read_ = false;
            if (io.bytes == 0) {
                break;
            }
            read_this_tick += io.bytes;

            in_nghttp2_cb_ = true;
            const ssize_t rv = nghttp2_session_mem_recv(
                session_.get(), reinterpret_cast<const uint8_t*>(buf.data()), io.bytes);
            in_nghttp2_cb_ = false;

            if (rv < 0) {
                // If a callback intentionally aborted mem_recv() after submitting GOAWAY (e.g.
                // rapid reset / CONTINUATION / control flood), let pump_writes() flush GOAWAY!
                if (goaway_sent_ && closing_after_flush_) {
                    break;
                }
                WorkerStats::inc(worker_.stats().client_errors);
                if (!goaway_sent_) {
                    goaway_sent_ = true;
                    closing_after_flush_ = true;
                    const int32_t last_id =
                        nghttp2_session_get_last_proc_stream_id(session_.get());
                    (void)nghttp2_submit_goaway(session_.get(), NGHTTP2_FLAG_NONE, last_id,
                                                NGHTTP2_PROTOCOL_ERROR, nullptr, 0);
                    WorkerStats::inc(worker_.stats().h2_goaway_sent);
                    break;
                }
                destroy_self();
                return;
            }
            if (closing_after_flush_) {
                break;
            }
            if (io.bytes < buf.size() && !transport_->has_pending_read_bytes()) {
                break;
            }
        } else if (io.status == net::IoStatus::WouldBlock ||
                   io.status == net::IoStatus::WantRead) {
            want_write_for_read_ = false;
            break;
        } else if (io.status == net::IoStatus::WantWrite) {
            want_write_for_read_ = true;
            break;
        } else if (io.status == net::IoStatus::Eof) {
            want_write_for_read_ = false;
            client_eof_ = true;
            break;
        } else {
            destroy_self();
            return;
        }
    }

    dispatch_pending_streams();
    if (closed_) {
        return;
    }

    pump_writes();
    if (closed_) {
        return;
    }

    if (client_eof_ && streams_.empty() && out_off_ == out_buf_.size()) {
        destroy_self();
        return;
    }

    // V200-HIGH-01: If read_from_client() stopped at kMaxReadTick while OpenSSL still holds
    // decrypted TLS record bytes in SSL_pending(), schedule a deferred resume so epoll never stalls.
    if (!client_eof_ && !closing_after_flush_ && !want_write_for_read_ && transport_ &&
        transport_->has_pending_read_bytes()) {
        schedule_flush();
    }
    refresh_deadline();
}

void Http2ClientSession::dispatch_pending_streams() {
    // 1. Handle streams closed/reset by client during nghttp2 callbacks.
    if (!pending_closed_streams_.empty()) {
        auto closed_list = std::move(pending_closed_streams_);
        pending_closed_streams_.clear();
        for (auto& st : closed_list) {
            if (st && st->virtual_conn) {
                st->virtual_conn->abort_virtual_client();
            }
        }
    }

    // 2. Spawn stream-scoped virtual ClientConns for newly completed HEADERS frames.
    if (!pending_ready_streams_.empty()) {
        auto ready = std::move(pending_ready_streams_);
        pending_ready_streams_.clear();
        for (int32_t sid : ready) {
            if (closed_ || closing_after_flush_) {
                break;
            }
            auto it = streams_.find(sid);
            if (it == streams_.end() || !it->second) {
                continue;
            }
            auto st = it->second;
            if (st->rejected_local || st->virtual_conn != nullptr) {
                continue;
            }

            // #63 MED-04: Grant +16 KiB / +32 headers headroom to internal H2 response parser so
            // proxy-injected Via/Cache-Status/Connection headers never falsely trip EIO.
            auto resp_lim = detail::make_parser_limits(*worker_.snapshot()->cfg);
            resp_lim.max_header_bytes += 16 * 1024;
            resp_lim.max_headers_count += 32;
            st->resp_parser.set_limits(resp_lim);
            st->resp_parser.reset(http::HttpParser::Mode::Response, st->request_was_head);

            auto vtransport = std::make_unique<H2StreamTransport>(st);
            const uint64_t vcid = worker_.next_conn_id();
            auto vconn = std::make_unique<ClientConn>(
                worker_, vcid, std::move(vtransport), peer_ip_, client_net_key_);
            ClientConn* vraw = vconn.get();
            st->virtual_conn_id = vcid;
            st->virtual_conn = vraw;

            // V200-HIGH-02 + v2.2.1 (#128 High #1 & #2): Admission gating and worker-wide
            // max_total_h2_streams slot reservation already ran in on_begin_headers_cb().
            // Streams already admitted into streams_ (promised by GOAWAY last_proc_stream_id)
            // MUST be adopted even if PING(ACK) entered Phase 2 FinalGoaway in the same tick.
            if (!worker_.adopt_virtual_session(vcid, std::move(vconn),
                                               /*allow_during_drain=*/true,
                                               /*slot_preacquired=*/true)) {
                st->virtual_conn = nullptr;
                st->rejected_local = true;
                st->deferred_deadline_ns = 0;
                st->reset_counted = true;
                if (session_) {
                    (void)nghttp2_submit_rst_stream(
                        session_.get(), NGHTTP2_FLAG_NONE, sid, NGHTTP2_REFUSED_STREAM);
                    schedule_flush();
                }
                continue;
            }
            vraw->drive_virtual_read();
        }
    }

    // 3. Deliver newly received DATA chunks / END_STREAM to active virtual ClientConns.
    if (!pending_data_streams_.empty()) {
        auto data_sids = std::move(pending_data_streams_);
        pending_data_streams_.clear();
        for (int32_t sid : data_sids) {
            if (closed_) {
                break;
            }
            auto it = streams_.find(sid);
            if (it == streams_.end() || !it->second) {
                continue;
            }
            it->second->queued_data = false;
            if (!it->second->virtual_conn) {
                continue;
            }
            it->second->virtual_conn->drive_virtual_read();
        }
    }

    // 4. Resume virtual ClientConns whose outbound H2 body buffer drained below low-water.
    if (!pending_writable_streams_.empty()) {
        auto write_sids = std::move(pending_writable_streams_);
        pending_writable_streams_.clear();
        for (int32_t sid : write_sids) {
            if (closed_) {
                break;
            }
            auto it = streams_.find(sid);
            if (it == streams_.end() || !it->second) {
                continue;
            }
            it->second->queued_writable = false;
            if (!it->second->virtual_conn) {
                continue;
            }
            it->second->virtual_conn->drive_virtual_write();
        }
    }
}

void Http2ClientSession::flush_outbound_buffer(size_t& written_this_tick) {
    constexpr size_t kMaxTickWrite = 512 * 1024;
    while (out_off_ < out_buf_.size() && written_this_tick < kMaxTickWrite) {
        const size_t rem = out_buf_.size() - out_off_;
        struct iovec iov{};
        iov.iov_base = out_buf_.data() + out_off_;
        iov.iov_len = rem;
        const auto io = transport_->writev(std::span<const struct iovec>{&iov, 1});
        if (io.status == net::IoStatus::Ok) {
            want_read_for_write_ = false;
            out_off_ += io.bytes;
            written_this_tick += io.bytes;
            if (io.bytes < rem) {
                break;
            }
        } else if (io.status == net::IoStatus::WouldBlock ||
                   io.status == net::IoStatus::WantWrite) {
            want_read_for_write_ = false;
            break;
        } else if (io.status == net::IoStatus::WantRead) {
            want_read_for_write_ = true;
            break;
        } else {
            destroy_self();
            return;
        }
    }
    if (out_off_ == out_buf_.size()) {
        out_buf_.clear();
        out_off_ = 0;
    }
}

void Http2ClientSession::pump_writes() {
    if (closed_ || !transport_ || !session_ || in_pump_writes_) {
        return;
    }
    in_pump_writes_ = true;

    constexpr size_t kMaxTickWrite = 512 * 1024;
    size_t written_this_tick = 0;

    // #63 PERF-02: Coalesce consecutive small nghttp2_session_mem_send() slices (SETTINGS ACK,
    // WINDOW_UPDATE, HEADERS, small DATA) into a 16 KiB staging buffer before calling SSL_write().
    [[gnu::uninitialized]] std::array<std::byte, 16384> stage;
    size_t stage_len = 0;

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
        stage_len = 0;
        in_pump_writes_ = false;
        destroy_self();
        return false;
    };

    while (!closed_ && written_this_tick < kMaxTickWrite) {
        if (out_off_ < out_buf_.size()) {
            flush_outbound_buffer(written_this_tick);
            if (closed_ || out_off_ < out_buf_.size()) {
                break;
            }
        }

        const uint8_t* ptr = nullptr;
        in_nghttp2_cb_ = true;
        const ssize_t n = nghttp2_session_mem_send(session_.get(), &ptr);
        in_nghttp2_cb_ = false;

        if (n < 0) {
            in_pump_writes_ = false;
            destroy_self();
            return;
        }
        if (n == 0) {
            (void)flush_stage();
            break;
        }

        const size_t len = static_cast<size_t>(n);
        if (stage_len + len <= stage.size()) {
            std::memcpy(stage.data() + stage_len, ptr, len);
            stage_len += len;
            if (stage_len == stage.size()) {
                if (!flush_stage()) {
                    break;
                }
            }
            continue;
        }

        if (stage_len > 0) {
            if (!flush_stage()) {
                if (!closed_) {
                    // Preserve ptr bytes behind unsent stage tail in out_buf_.
                    const size_t old_sz = out_buf_.size();
                    out_buf_.resize(old_sz + len);
                    std::memcpy(out_buf_.data() + old_sz, ptr, len);
                }
                break;
            }
        }

        if (len < stage.size()) {
            std::memcpy(stage.data(), ptr, len);
            stage_len = len;
            continue;
        }

        struct iovec iov{};
        iov.iov_base = const_cast<uint8_t*>(ptr);
        iov.iov_len = len;
        const auto io = transport_->writev(std::span<const struct iovec>{&iov, 1});
        if (io.status == net::IoStatus::Ok) {
            want_read_for_write_ = false;
            written_this_tick += io.bytes;
            if (io.bytes < len) {
                const size_t rem = len - io.bytes;
                out_buf_.resize(rem);
                std::memcpy(out_buf_.data(), ptr + io.bytes, rem);
                out_off_ = 0;
                break;
            }
        } else if (io.status == net::IoStatus::WouldBlock ||
                   io.status == net::IoStatus::WantWrite) {
            want_read_for_write_ = false;
            out_buf_.resize(len);
            std::memcpy(out_buf_.data(), ptr, len);
            out_off_ = 0;
            break;
        } else if (io.status == net::IoStatus::WantRead) {
            want_read_for_write_ = true;
            out_buf_.resize(len);
            std::memcpy(out_buf_.data(), ptr, len);
            out_off_ = 0;
            break;
        } else {
            in_pump_writes_ = false;
            destroy_self();
            return;
        }
    }

    if (!closed_ && stage_len > 0) {
        (void)flush_stage();
    }

    in_pump_writes_ = false;
    if (closed_) {
        return;
    }

    // Drain any streams that became writable or closed during nghttp2_session_mem_send().
    dispatch_pending_streams();
    if (closed_) {
        return;
    }

    const bool has_pending_write =
        (out_off_ < out_buf_.size()) || (session_ && nghttp2_session_want_write(session_.get()) != 0);
    if (!has_pending_write) {
        if (closing_after_flush_ ||
            (draining_ && drain_phase_ != DrainPhase::ShutdownNotice && streams_.empty()) ||
            (client_eof_ && streams_.empty()) ||
            (session_ && nghttp2_session_want_read(session_.get()) == 0)) {
            destroy_self();
            return;
        }
    }

    refresh_deadline();
    update_interest();
}

void Http2ClientSession::schedule_flush() noexcept {
    // V200-CRIT-01: NEVER invoke pump_writes() synchronously from H2StreamTransport::writev() /
    // close() (which runs inside ClientConn::flush_to_client()). Always defer via reactor().defer()
    // so the outer ClientConn finishes updating client_write_buf_/storage_off_ before any
    // drive_virtual_write() callback can re-enter it!
    if (closed_ || flush_deferred_) {
        return;
    }
    flush_deferred_ = true;
    const uint64_t cid = conn_id_;
    Worker* wptr = &worker_;
    try {
        worker_.reactor().defer([wptr, cid]() { wptr->resume_pipelined(cid); });
    } catch (...) {
        flush_deferred_ = false;
    }
}

void Http2ClientSession::update_interest() noexcept {
    if (closed_ || !fd_tok_.valid()) {
        return;
    }
    uint32_t mask = 0;
    const bool has_pending_write =
        (out_off_ < out_buf_.size()) ||
        (session_ && nghttp2_session_want_write(session_.get()) != 0);
    if (has_pending_write) {
        mask |= want_read_for_write_ ? EPOLLIN : EPOLLOUT;
    }
    if (!client_eof_ && !closing_after_flush_ &&
        (!session_ || nghttp2_session_want_read(session_.get()) != 0)) {
        mask |= want_write_for_read_ ? EPOLLOUT : (EPOLLIN | EPOLLRDHUP);
    }
    worker_.reactor().mod_fd(fd_tok_, mask);
}

void Http2ClientSession::refresh_deadline() noexcept {
    if (closed_) {
        deadline_ns_ = 0;
        return;
    }
    const auto& limits = worker_.snapshot()->cfg->limits;
    const MonotonicNs now_ns = worker_.reactor().cached_mono_ns();
    const bool has_pending_write = (out_off_ < out_buf_.size());
    if (has_pending_write) {
        deadline_ns_ = now_ns + limits.client_write_timeout.count() * 1'000'000LL;
    } else if (streams_.empty()) {
        deadline_ns_ = now_ns + limits.client_idle_timeout.count() * 1'000'000LL;
    } else {
        // Active streams enforce their own per-stream ClientConn timeouts; keep a generous
        // connection-level safety deadline so idle-stalled multiplexed sessions still reap.
        const auto dur = std::max(limits.client_idle_timeout, limits.client_write_timeout);
        deadline_ns_ = now_ns + dur.count() * 1'000'000LL;
        for (const auto& [sid, st] : streams_) {
            (void)sid;
            if (st && !st->headers_dispatched && !st->rejected_local &&
                st->deferred_deadline_ns > 0) {
                deadline_ns_ = std::min(deadline_ns_, st->deferred_deadline_ns);
            }
        }
    }
    if (!settings_acked_ && settings_ack_deadline_ns_ > 0) {
        deadline_ns_ = (deadline_ns_ > 0) ? std::min(deadline_ns_, settings_ack_deadline_ns_)
                                          : settings_ack_deadline_ns_;
    }
    if (drain_phase_ == DrainPhase::ShutdownNotice && goaway_phase1_deadline_ns_ > 0) {
        deadline_ns_ = (deadline_ns_ > 0) ? std::min(deadline_ns_, goaway_phase1_deadline_ns_)
                                          : goaway_phase1_deadline_ns_;
    }
}

void Http2ClientSession::submit_interim_100(StreamState& st) {
    if (closed_ || !session_ || st.resp_headers_submitted) {
        return;
    }
    const nghttp2_nv nv = make_nv(":status", "100");
    (void)nghttp2_submit_headers(session_.get(), NGHTTP2_FLAG_NONE, st.stream_id, nullptr, &nv, 1,
                                 nullptr);
    schedule_flush();
}

void Http2ClientSession::submit_local_error_response(int32_t stream_id,
                                                     uint16_t status,
                                                     std::string_view body) {
    if (closed_ || !session_) {
        return;
    }
    auto it = streams_.find(stream_id);
    if (it == streams_.end() || !it->second || it->second->resp_headers_submitted) {
        return;
    }
    auto& st = *it->second;
    st.resp_headers_submitted = true;
    st.is_local_error = true;
    st.resp_body.clear();

    char status_buf[16];
    auto [sp, sec] = std::to_chars(status_buf, status_buf + sizeof(status_buf), status);
    const std::string_view status_sv(status_buf, sec == std::errc{} ? static_cast<size_t>(sp - status_buf) : 0u);

    const bool head_only = st.request_was_head;
    char cl_buf[24];
    auto [cp, cec] = std::to_chars(cl_buf, cl_buf + sizeof(cl_buf), body.size());
    const std::string_view cl_sv(cl_buf, cec == std::errc{} ? static_cast<size_t>(cp - cl_buf) : 0u);

    std::array<nghttp2_nv, 3> nva{{
        make_nv(":status", status_sv),
        make_nv("content-type", "text/plain; charset=utf-8"),
        make_nv("content-length", cl_sv),
    }};

    if (head_only || body.empty()) {
        st.resp_eof = true;
        (void)nghttp2_submit_response(session_.get(), stream_id, nva.data(), nva.size(), nullptr);
    } else {
        (void)st.resp_body.append(body);
        st.resp_eof = true;
        nghttp2_data_provider prd{};
        prd.source.ptr = nullptr;
        prd.read_callback = data_source_read_cb;
        (void)nghttp2_submit_response(session_.get(), stream_id, nva.data(), nva.size(), &prd);
    }
    schedule_flush();
}

void Http2ClientSession::submit_parsed_response_headers(StreamState& st) {
    if (closed_ || !session_ || st.resp_headers_submitted) {
        return;
    }
    st.resp_headers_submitted = true;

    const auto& resp = st.resp_parser.head();
    const std::string_view resp_base = st.resp_parser.head_buf();

    char status_buf[16];
    auto [sp, sec] = std::to_chars(status_buf, status_buf + sizeof(status_buf), resp.status_code);
    const std::string status_str(
        status_buf, sec == std::errc{} ? static_cast<size_t>(sp - status_buf) : 0u);

    std::vector<std::pair<std::string, std::string>> lowered;
    lowered.reserve(resp.headers.size() + 1);
    lowered.emplace_back(":status", status_str);

    for (const auto& h : resp.headers) {
        std::string lname = ascii_to_lower(h.name.view(resp_base));
        if (lname.empty() || lname[0] == ':' || is_forbidden_h2_response_header(lname)) {
            continue;
        }
        lowered.emplace_back(std::move(lname), std::string(h.value.view(resp_base)));
    }

    std::vector<nghttp2_nv> nva;
    nva.reserve(lowered.size());
    for (const auto& [k, v] : lowered) {
        nva.push_back(make_nv(k, v));
    }

    const bool no_body = st.request_was_head || resp.status_code == 204 ||
                         resp.status_code == 304 ||
                         (st.resp_eof && st.resp_body.empty());
    int rv = 0;
    if (no_body) {
        st.resp_eof = true;
        rv = nghttp2_submit_response(session_.get(), st.stream_id, nva.data(), nva.size(), nullptr);
    } else {
        nghttp2_data_provider prd{};
        prd.source.ptr = nullptr;
        prd.read_callback = data_source_read_cb;
        rv = nghttp2_submit_response(session_.get(), st.stream_id, nva.data(), nva.size(), &prd);
    }
    if (rv != 0) {
        st.reset_counted = true;
        WorkerStats::inc(worker_.stats().h2_rst_streams);
        (void)nghttp2_submit_rst_stream(session_.get(), NGHTTP2_FLAG_NONE, st.stream_id,
                                        NGHTTP2_INTERNAL_ERROR);
    }
}

void Http2ClientSession::notify_stream_body_ready(StreamState& st) {
    if (closed_ || !session_) {
        return;
    }
    if (st.data_deferred && (!st.resp_body.empty() || st.resp_eof)) {
        st.data_deferred = false;
        (void)nghttp2_session_resume_data(session_.get(), st.stream_id);
    }
    schedule_flush();
}

void Http2ClientSession::notify_stream_backend_closed(StreamState& st, bool clean_eof) {
    if (closed_ || !session_) {
        return;
    }
    if (!st.resp_headers_submitted) {
        st.reset_counted = true;
        WorkerStats::inc(worker_.stats().h2_rst_streams);
        (void)nghttp2_submit_rst_stream(session_.get(), NGHTTP2_FLAG_NONE, st.stream_id,
                                        NGHTTP2_INTERNAL_ERROR);
        schedule_flush();
        return;
    }
    if (!clean_eof) {
        st.reset_counted = true;
        WorkerStats::inc(worker_.stats().h2_rst_streams);
        (void)nghttp2_submit_rst_stream(session_.get(), NGHTTP2_FLAG_NONE, st.stream_id,
                                        NGHTTP2_INTERNAL_ERROR);
        schedule_flush();
        return;
    }
    st.resp_eof = true;
    notify_stream_body_ready(st);
}

void Http2ClientSession::destroy_self() noexcept {
    if (closed_) {
        return;
    }
    force_abort_now();
    worker_.close_connection(conn_id_);
}

// ============================================================================
// libnghttp2 Callbacks
// ============================================================================

int Http2ClientSession::on_begin_frame_cb(nghttp2_session* session,
                                          const nghttp2_frame_hd* hd,
                                          void* user_data) {
    auto* self = static_cast<Http2ClientSession*>(user_data);
    // #63 MED-05: Fallback CVE-2024-27316 CONTINUATION flood guard active on ALL nghttp2 versions.
    if (hd->type == NGHTTP2_CONTINUATION) {
        if (++self->consecutive_continuations_ > kMaxConsecutiveContinuations) {
            self->submit_calm_goaway(session, "continuation flood");
            return NGHTTP2_ERR_CALLBACK_FAILURE;
        }
    } else {
        self->consecutive_continuations_ = 0;
    }
    return 0;
}

int Http2ClientSession::on_begin_headers_cb(nghttp2_session* session,
                                            const nghttp2_frame* frame,
                                            void* user_data) {
    auto* self = static_cast<Http2ClientSession*>(user_data);
    if (frame->hd.type != NGHTTP2_HEADERS || frame->headers.cat != NGHTTP2_HCAT_REQUEST) {
        return 0;
    }
    if (self->closing_after_flush_ || self->goaway_sent_ ||
        (self->draining_ && self->drain_phase_ != DrainPhase::ShutdownNotice)) {
        (void)nghttp2_submit_rst_stream(session, NGHTTP2_FLAG_NONE, frame->hd.stream_id,
                                        NGHTTP2_REFUSED_STREAM);
        return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
    }

    // V200-HIGH-02: Enforce max_concurrent_streams explicitly BEFORE client sends SETTINGS ACK.
    const uint32_t max_streams = self->worker_.snapshot()->cfg->server.tls.max_concurrent_streams;
    if (self->streams_.size() >= max_streams) {
        WorkerStats::inc(self->worker_.stats().client_errors);
        (void)nghttp2_submit_rst_stream(session, NGHTTP2_FLAG_NONE, frame->hd.stream_id,
                                        NGHTTP2_REFUSED_STREAM);
        if (self->record_abnormal_reset(session)) {
            return NGHTTP2_ERR_CALLBACK_FAILURE;
        }
        return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
    }

    // v2.2.1 (#128 High #1): Acquire worker-wide H2 stream slot immediately at HEADERS admission
    // so deferred bodyless GET/HEAD streams cannot bypass max_total_h2_streams or hide from gauges.
    const bool allow_drain = (self->drain_phase_ == DrainPhase::ShutdownNotice);
    if (!self->worker_.try_acquire_h2_stream(allow_drain)) {
        (void)nghttp2_submit_rst_stream(session, NGHTTP2_FLAG_NONE, frame->hd.stream_id,
                                        NGHTTP2_REFUSED_STREAM);
        return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
    }

    try {
        auto st = std::make_shared<StreamState>();
        st->stream_id = frame->hd.stream_id;
        st->session = self;
        st->h2_slot_acquired = true;
        const MonotonicNs now_ns = self->worker_.reactor().cached_mono_ns();
        const auto hdr_to = self->worker_.snapshot()->cfg->limits.client_header_timeout;
        st->deferred_deadline_ns = now_ns + hdr_to.count() * 1'000'000LL;
        self->streams_.emplace(frame->hd.stream_id, std::move(st));
    } catch (...) {
        self->worker_.release_h2_stream();
        (void)nghttp2_submit_rst_stream(session, NGHTTP2_FLAG_NONE, frame->hd.stream_id,
                                        NGHTTP2_INTERNAL_ERROR);
        return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
    }
    return 0;
}

int Http2ClientSession::on_header_cb(nghttp2_session* session,
                                     const nghttp2_frame* frame,
                                     const uint8_t* name,
                                     size_t namelen,
                                     const uint8_t* value,
                                     size_t valuelen,
                                     uint8_t /*flags*/,
                                     void* user_data) {
    auto* self = static_cast<Http2ClientSession*>(user_data);
    if (frame->hd.type != NGHTTP2_HEADERS) {
        return 0;
    }
    const bool is_request = (frame->headers.cat == NGHTTP2_HCAT_REQUEST);
    const bool is_trailer = (frame->headers.cat == NGHTTP2_HCAT_HEADERS);
    if (!is_request && !is_trailer) {
        return 0;
    }
    auto it = self->streams_.find(frame->hd.stream_id);
    if (it == self->streams_.end() || !it->second) {
        return 0;
    }
    auto& st = *it->second;
    if (st.protocol_error || st.header_too_large || (is_trailer && (st.rejected_local || st.req_eof))) {
        return 0;
    }

    const std::string_view k(reinterpret_cast<const char*>(name), namelen);
    const std::string_view v(reinterpret_cast<const char*>(value), valuelen);

    auto reject_proto = [&]() -> int {
        st.protocol_error = true;
        st.rejected_local = true;
        WorkerStats::inc(self->worker_.stats().client_errors);
        (void)nghttp2_submit_rst_stream(session, NGHTTP2_FLAG_NONE, frame->hd.stream_id,
                                        NGHTTP2_PROTOCOL_ERROR);
        if (!st.reset_counted) {
            st.reset_counted = true;
            if (self->record_abnormal_reset(session)) {
                return NGHTTP2_ERR_CALLBACK_FAILURE;
            }
        }
        return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
    };

    const auto& limits = self->worker_.snapshot()->cfg->limits;
    ++st.header_count;
    st.header_bytes += k.size() + v.size() + 32u;
    if (st.header_count > limits.max_headers_count || st.header_bytes > limits.max_header_bytes) {
        if (is_trailer) {
            return reject_proto();
        }
        st.header_too_large = true;
        return 0;
    }

    if (k.empty() || has_uppercase_ascii(k) || has_ctl_or_crlf(k) || has_ctl_or_crlf(v)) {
        return reject_proto();
    }

    // #63 MED-01: Validate HTTP/2 trailing HEADERS fields strictly (no pseudo-headers or forbidden fields).
    if (is_trailer) {
        if (k[0] == ':' || !is_valid_token_str(k) || is_forbidden_h2_trailer(k)) {
            return reject_proto();
        }
        return 0;
    }

    if (k[0] == ':') {
        if (st.seen_regular_header) {
            return reject_proto();
        }
        if (k == ":method") {
            if (st.has_method || !is_valid_token_str(v)) {
                return reject_proto();
            }
            st.has_method = true;
            st.method.assign(v);
            // #63 LOW-01: Set request_was_head immediately so HEAD 431 never sends a body.
            st.request_was_head = (v == "HEAD");
        } else if (k == ":scheme") {
            if (st.has_scheme || (v != "https" && v != "http")) {
                return reject_proto();
            }
            // #63 LOW-02: Reject :scheme: http on untrusted TLS H2 connections (matches SEC-07).
            if (v != "https" && !self->is_peer_trusted()) {
                return reject_proto();
            }
            st.has_scheme = true;
            st.scheme.assign(v);
        } else if (k == ":path") {
            if (st.has_path || v.empty() || v.find(' ') != std::string_view::npos) {
                return reject_proto();
            }
            st.has_path = true;
            st.path.assign(v);
        } else if (k == ":authority") {
            if (st.has_authority || v.empty() || v.find(' ') != std::string_view::npos) {
                return reject_proto();
            }
            st.has_authority = true;
            st.authority.assign(v);
        } else {
            return reject_proto();
        }
        return 0;
    }

    st.seen_regular_header = true;
    if (!is_valid_token_str(k)) {
        return reject_proto();
    }

    // RFC 9113 §8.2.2: Connection-specific headers are strictly forbidden in HTTP/2.
    if (is_forbidden_h2_header(k)) {
        return reject_proto();
    }
    if (k == "te" && !ascii_iequals(v, "trailers")) {
        return reject_proto();
    }

    try {
        if (k == "host") {
            if (st.has_host) {
                return reject_proto();
            }
            st.has_host = true;
            st.host_header.assign(v);
        } else if (k == "cookie") {
            if (!st.cookie_joined.empty()) {
                st.cookie_joined.append("; ");
            }
            st.cookie_joined.append(v);
        } else if (k == "content-length") {
            uint64_t parsed_cl = 0;
            if (!parse_strict_u64(v, parsed_cl)) {
                return reject_proto();
            }
            // #63 MED-04: Reject conflicting Content-Length; deduplicate identical copies so
            // internal HTTP/1.1 re-parsing does not reject valid identical H2 duplicates.
            if (st.has_content_length) {
                if (st.content_length != parsed_cl) {
                    return reject_proto();
                }
            } else {
                st.has_content_length = true;
                st.content_length = parsed_cl;
                st.regular_headers.emplace_back(std::string(k), std::string(v));
            }
        } else {
            st.regular_headers.emplace_back(std::string(k), std::string(v));
        }
    } catch (...) {
        (void)nghttp2_submit_rst_stream(session, NGHTTP2_FLAG_NONE, frame->hd.stream_id,
                                        NGHTTP2_INTERNAL_ERROR);
        return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
    }

    return 0;
}

int Http2ClientSession::on_invalid_header_cb(nghttp2_session* session,
                                             const nghttp2_frame* frame,
                                             const uint8_t* /*name*/,
                                             size_t /*namelen*/,
                                             const uint8_t* /*value*/,
                                             size_t /*valuelen*/,
                                             uint8_t /*flags*/,
                                             void* user_data) {
    auto* self = static_cast<Http2ClientSession*>(user_data);
    WorkerStats::inc(self->worker_.stats().client_errors);
    bool counted = false;
    if (auto it = self->streams_.find(frame->hd.stream_id); it != self->streams_.end() && it->second) {
        it->second->protocol_error = true;
        it->second->rejected_local = true;
        counted = std::exchange(it->second->reset_counted, true);
    }
    (void)nghttp2_submit_rst_stream(session, NGHTTP2_FLAG_NONE, frame->hd.stream_id,
                                    NGHTTP2_PROTOCOL_ERROR);
    if (!counted && self->record_abnormal_reset(session)) {
        return NGHTTP2_ERR_CALLBACK_FAILURE;
    }
    return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
}

int Http2ClientSession::on_data_chunk_recv_cb(nghttp2_session* session,
                                              uint8_t /*flags*/,
                                              int32_t stream_id,
                                              const uint8_t* data,
                                              size_t len,
                                              void* user_data) {
    auto* self = static_cast<Http2ClientSession*>(user_data);
    auto it = self->streams_.find(stream_id);
    if (it == self->streams_.end() || !it->second) {
        if (len > 0) {
            (void)nghttp2_session_consume_connection(session, len);
        }
        return 0;
    }
    auto& st = *it->second;
    if (st.protocol_error || st.rejected_local || st.req_eof) {
        if (len > 0) {
            (void)nghttp2_session_consume_connection(session, len);
        }
        return 0;
    }
    if (len == 0) {
        return 0;
    }

    const uint64_t max_body = self->worker_.snapshot()->cfg->limits.max_request_body_bytes;
    st.req_body_bytes += len;
    if (st.req_body_bytes > max_body) {
        (void)nghttp2_session_consume_connection(session, len);
        st.rejected_local = true;
        st.deferred_deadline_ns = 0;
        WorkerStats::inc(self->worker_.stats().client_errors);
        self->submit_local_error_response(stream_id, 413, "Content Too Large\n");
        if (st.virtual_conn) {
            self->pending_closed_streams_.push_back(it->second);
        }
        return 0;
    }

    try {
        if (!st.headers_dispatched) {
            // Deferred GET/HEAD without END_STREAM actually sent a non-empty body: switch to chunked.
            st.req_chunked = true;
            if (!self->synthesize_request_head(st, /*end_stream=*/false)) {
                (void)nghttp2_session_consume_connection(session, len);
                st.reset_counted = true;
                (void)nghttp2_submit_rst_stream(session, NGHTTP2_FLAG_NONE, stream_id,
                                                NGHTTP2_INTERNAL_ERROR);
                return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
            }
            st.headers_dispatched = true;
            st.deferred_deadline_ns = 0;
            self->pending_ready_streams_.push_back(stream_id);
        }

        if (st.req_chunked) {
            size_t overhead = 0;
            if (!append_chunked_bytes(st.req_buf, data, len, overhead)) {
                (void)nghttp2_session_consume_connection(session, len);
                (void)nghttp2_submit_rst_stream(session, NGHTTP2_FLAG_NONE, stream_id,
                                                NGHTTP2_FLOW_CONTROL_ERROR);
                return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
            }
            st.req_overhead_bytes_queued += overhead;
            st.req_unconsumed_h2_data += len;
        } else {
            const std::span<const std::byte> slice{reinterpret_cast<const std::byte*>(data), len};
            if (!st.req_buf.append(slice)) {
                (void)nghttp2_session_consume_connection(session, len);
                (void)nghttp2_submit_rst_stream(session, NGHTTP2_FLAG_NONE, stream_id,
                                                NGHTTP2_FLOW_CONTROL_ERROR);
                return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
            }
            st.req_unconsumed_h2_data += len;
        }
        self->enqueue_data_stream(st);
    } catch (...) {
        (void)nghttp2_session_consume_connection(session, len);
        (void)nghttp2_submit_rst_stream(session, NGHTTP2_FLAG_NONE, stream_id,
                                        NGHTTP2_INTERNAL_ERROR);
        return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
    }
    return 0;
}

int Http2ClientSession::on_frame_recv_cb(nghttp2_session* session,
                                         const nghttp2_frame* frame,
                                         void* user_data) {
    auto* self = static_cast<Http2ClientSession*>(user_data);

    if (frame->hd.type == NGHTTP2_SETTINGS) {
        if ((frame->hd.flags & NGHTTP2_FLAG_ACK) != 0u) {
            self->settings_acked_ = true;
            self->settings_ack_deadline_ns_ = 0;
        } else if (self->record_control_frame(session, "settings flood")) {
            return NGHTTP2_ERR_CALLBACK_FAILURE;
        }
        return 0;
    }

    if (frame->hd.type == NGHTTP2_PING) {
        if ((frame->hd.flags & NGHTTP2_FLAG_ACK) != 0u) {
            // v2.2.1 (#128 Med #2): Only exempt expected Phase-1 drain PING(ACK); charge all
            // unsolicited PING(ACK) frames to the control-frame flood limiter.
            if (self->drain_phase_ == DrainPhase::ShutdownNotice &&
                std::memcmp(frame->ping.opaque_data, kDrainPingOpaque.data(),
                            kDrainPingOpaque.size()) == 0) {
                self->enter_drain_phase2();
                return 0;
            }
            if (self->record_control_frame(session, "unsolicited ping ack flood")) {
                return NGHTTP2_ERR_CALLBACK_FAILURE;
            }
            return 0;
        }
        if (self->record_control_frame(session, "ping flood")) {
            return NGHTTP2_ERR_CALLBACK_FAILURE;
        }
        return 0;
    }

    if (frame->hd.type == NGHTTP2_DATA && frame->hd.length == 0 &&
        (frame->hd.flags & NGHTTP2_FLAG_END_STREAM) == 0u) {
        if (self->record_control_frame(session, "empty data flood")) {
            return NGHTTP2_ERR_CALLBACK_FAILURE;
        }
    }

    if (frame->hd.type == NGHTTP2_RST_STREAM) {
        // CVE-2023-44487 Rapid Reset defense: rolling 1s window of abnormal stream resets.
        bool counted = false;
        if (auto it = self->streams_.find(frame->hd.stream_id);
            it != self->streams_.end() && it->second) {
            counted = std::exchange(it->second->reset_counted, true);
        }
        if (!counted && self->record_abnormal_reset(session)) {
            return NGHTTP2_ERR_CALLBACK_FAILURE;
        }
        return 0;
    }

    if (frame->hd.type == NGHTTP2_GOAWAY) {
        self->draining_ = true;
        if (self->streams_.empty()) {
            self->closing_after_flush_ = true;
        }
        return 0;
    }

    if (frame->hd.type == NGHTTP2_HEADERS && frame->headers.cat == NGHTTP2_HCAT_REQUEST) {
        auto it = self->streams_.find(frame->hd.stream_id);
        if (it == self->streams_.end() || !it->second) {
            return 0;
        }
        auto& st = *it->second;
        if (st.protocol_error || st.rejected_local) {
            return 0;
        }
        if (st.header_too_large) {
            st.rejected_local = true;
            st.deferred_deadline_ns = 0;
            WorkerStats::inc(self->worker_.stats().client_errors);
            self->submit_local_error_response(frame->hd.stream_id, 431,
                                              "Request Header Fields Too Large\n");
            return 0;
        }

        // Reject CONNECT and TRACE with 405 Method Not Allowed.
        if (st.method == "CONNECT" || st.method == "TRACE") {
            st.rejected_local = true;
            st.deferred_deadline_ns = 0;
            WorkerStats::inc(self->worker_.stats().client_errors);
            self->submit_local_error_response(frame->hd.stream_id, 405, "Method Not Allowed\n");
            return 0;
        }

        auto reject_proto = [&]() -> int {
            st.protocol_error = true;
            st.rejected_local = true;
            st.deferred_deadline_ns = 0;
            WorkerStats::inc(self->worker_.stats().client_errors);
            (void)nghttp2_submit_rst_stream(session, NGHTTP2_FLAG_NONE, frame->hd.stream_id,
                                            NGHTTP2_PROTOCOL_ERROR);
            if (!st.reset_counted) {
                st.reset_counted = true;
                if (self->record_abnormal_reset(session)) {
                    return NGHTTP2_ERR_CALLBACK_FAILURE;
                }
            }
            return 0;
        };

        // RFC 9113 §8.3.1: Non-CONNECT requests MUST include :method, :scheme, :path.
        if (!st.has_method || !st.has_scheme || !st.has_path) {
            return reject_proto();
        }
        if (st.path.front() != '/' && !(st.method == "OPTIONS" && st.path == "*")) {
            return reject_proto();
        }
        if (st.has_authority && st.has_host && !ascii_iequals(st.authority, st.host_header)) {
            return reject_proto();
        }
        const std::string_view effective_host =
            st.has_authority ? std::string_view(st.authority) : std::string_view(st.host_header);
        if (effective_host.empty()) {
            return reject_proto();
        }

        const bool end_stream = (frame->hd.flags & NGHTTP2_FLAG_END_STREAM) != 0u;
        st.request_was_head = (st.method == "HEAD");

        // #63 LOW-03 + v2.2.1 (#128 High #1): Avoid adding Transfer-Encoding: chunked on bodyless
        // GET/HEAD sent without END_STREAM on HEADERS, while enforcing client_header_timeout on
        // completion so stalled deferred streams cannot live indefinitely.
        if (!end_stream && !st.has_content_length &&
            (st.method == "GET" || st.method == "HEAD")) {
            st.req_chunked = false;
            st.req_eof = false;
            st.headers_dispatched = false;
            const MonotonicNs now_ns = self->worker_.reactor().cached_mono_ns();
            const auto hdr_to = self->worker_.snapshot()->cfg->limits.client_header_timeout;
            st.deferred_deadline_ns = now_ns + hdr_to.count() * 1'000'000LL;
            return 0;
        }

        st.req_chunked = (!st.has_content_length && !end_stream);
        st.req_eof = end_stream;
        if (!self->synthesize_request_head(st, end_stream)) {
            st.rejected_local = true;
            st.deferred_deadline_ns = 0;
            self->submit_local_error_response(frame->hd.stream_id, 431,
                                              "Request Header Fields Too Large\n");
            return 0;
        }
        st.headers_dispatched = true;
        st.deferred_deadline_ns = 0;
        self->pending_ready_streams_.push_back(frame->hd.stream_id);
        return 0;
    }

    // #63 MED-01: Terminate request body on END_STREAM for BOTH DATA and trailing HEADERS frames.
    const bool is_end_stream_data =
        (frame->hd.type == NGHTTP2_DATA && (frame->hd.flags & NGHTTP2_FLAG_END_STREAM) != 0u);
    const bool is_end_stream_trailers =
        (frame->hd.type == NGHTTP2_HEADERS && frame->headers.cat == NGHTTP2_HCAT_HEADERS &&
         (frame->hd.flags & NGHTTP2_FLAG_END_STREAM) != 0u);

    if (is_end_stream_data || is_end_stream_trailers) {
        auto it = self->streams_.find(frame->hd.stream_id);
        if (it != self->streams_.end() && it->second && !it->second->rejected_local &&
            !it->second->req_eof) {
            auto& st = *it->second;
            if (!st.headers_dispatched) {
                st.req_chunked = false;
                st.req_eof = true;
                if (!self->synthesize_request_head(st, /*end_stream=*/true)) {
                    st.rejected_local = true;
                    st.deferred_deadline_ns = 0;
                    self->submit_local_error_response(frame->hd.stream_id, 431,
                                                      "Request Header Fields Too Large\n");
                    return 0;
                }
                st.headers_dispatched = true;
                st.deferred_deadline_ns = 0;
                self->pending_ready_streams_.push_back(frame->hd.stream_id);
                return 0;
            }
            if (st.req_chunked) {
                if (st.req_buf.append(std::string_view{"0\r\n\r\n", 5})) {
                    st.req_overhead_bytes_queued += 5u;
                } else {
                    st.req_final_chunk_pending = true;
                }
            }
            st.req_eof = true;
            self->enqueue_data_stream(st);
        }
        return 0;
    }

    return 0;
}

int Http2ClientSession::on_invalid_frame_recv_cb(nghttp2_session* session,
                                                 const nghttp2_frame* frame,
                                                 int /*lib_error_code*/,
                                                 void* user_data) {
    auto* self = static_cast<Http2ClientSession*>(user_data);
    WorkerStats::inc(self->worker_.stats().client_errors);
    bool counted = false;
    if (frame->hd.stream_id > 0) {
        if (auto it = self->streams_.find(frame->hd.stream_id);
            it != self->streams_.end() && it->second) {
            it->second->protocol_error = true;
            it->second->rejected_local = true;
            counted = std::exchange(it->second->reset_counted, true);
        }
    }
    if (!counted && self->record_abnormal_reset(session)) {
        return NGHTTP2_ERR_CALLBACK_FAILURE;
    }
    return 0;
}

int Http2ClientSession::on_stream_close_cb(nghttp2_session* session,
                                           int32_t stream_id,
                                           uint32_t error_code,
                                           void* user_data) {
    auto* self = static_cast<Http2ClientSession*>(user_data);
    bool counted = false;
    if (auto it = self->streams_.find(stream_id); it != self->streams_.end()) {
        auto st = std::move(it->second);
        self->streams_.erase(it);
        if (st) {
            if (std::exchange(st->h2_slot_acquired, false)) {
                self->worker_.release_h2_stream();
            }
            counted = st->reset_counted;
            if (st->req_unconsumed_h2_data > 0) {
                (void)nghttp2_session_consume_connection(session, st->req_unconsumed_h2_data);
                st->req_unconsumed_h2_data = 0;
            }
            st->session = nullptr;
            if (st->virtual_conn) {
                self->pending_closed_streams_.push_back(std::move(st));
            }
        }
    }
    if (self->draining_ && self->drain_phase_ != DrainPhase::ShutdownNotice &&
        self->streams_.empty()) {
        self->closing_after_flush_ = true;
    }
    // V200-HIGH-04 + v2.2.1 (#128 Med #1): Count abnormal stream closes (MadeYouReset defense),
    // but skip NGHTTP2_REFUSED_STREAM so server-side stream-cap rejections do not kill healthy
    // connections or double-count max_concurrent_streams rejections.
    if (error_code != NGHTTP2_NO_ERROR && error_code != NGHTTP2_REFUSED_STREAM && !counted) {
        if (self->record_abnormal_reset(session)) {
            return NGHTTP2_ERR_CALLBACK_FAILURE;
        }
    }
    return 0;
}

ssize_t Http2ClientSession::data_source_read_cb(nghttp2_session* /*session*/,
                                                int32_t stream_id,
                                                uint8_t* buf,
                                                size_t length,
                                                uint32_t* data_flags,
                                                nghttp2_data_source* /*source*/,
                                                void* user_data) {
    auto* self = static_cast<Http2ClientSession*>(user_data);
    auto it = self->streams_.find(stream_id);
    if (it == self->streams_.end() || !it->second) {
        return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
    }
    auto& st = *it->second;

    const size_t avail = st.resp_body.size();
    if (avail > 0) {
        const size_t take = std::min(avail, length);
        const auto readable = st.resp_body.readable();
        std::memcpy(buf, readable.data(), take);
        st.resp_body.consume(take);

        if (st.resp_body.empty() && st.resp_eof) {
            *data_flags |= NGHTTP2_DATA_FLAG_EOF;
        }
        if (st.write_backpressured && st.resp_body.size() <= kStreamBodyLowWater) {
            st.write_backpressured = false;
            self->enqueue_writable_stream(st);
        }
        return static_cast<ssize_t>(take);
    }

    if (st.resp_eof) {
        *data_flags |= NGHTTP2_DATA_FLAG_EOF;
        return 0;
    }

    st.data_deferred = true;
    return NGHTTP2_ERR_DEFERRED;
}

} // namespace httpccache::proxy
