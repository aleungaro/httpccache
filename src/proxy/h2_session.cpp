#include "proxy/h2_session.hpp"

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

nghttp2_nv make_nv(std::string_view name, std::string_view value) noexcept {
    nghttp2_nv nv{};
    nv.name = const_cast<uint8_t*>(reinterpret_cast<const uint8_t*>(name.data()));
    nv.value = const_cast<uint8_t*>(reinterpret_cast<const uint8_t*>(value.data()));
    nv.namelen = name.size();
    nv.valuelen = value.size();
    nv.flags = NGHTTP2_NV_FLAG_NONE;
    return nv;
}

std::string u64_to_string(uint64_t v) {
    char buf[24];
    auto [p, ec] = std::to_chars(buf, buf + sizeof(buf), v);
    return ec == std::errc{} ? std::string(buf, static_cast<size_t>(p - buf)) : std::string("0");
}

} // namespace

// Native HTTP/2 ClientSink adapter directly driving nghttp2 frames from ClientConn
// with zero HTTP/1.1 translation and zero-copy cached payload delivery.
class Http2ClientSession::H2StreamSink final : public ClientSink {
public:
    explicit H2StreamSink(Http2ClientSession::StreamState& st) noexcept : st_(st) {}

    [[nodiscard]] std::string_view protocol_name() const noexcept override { return "h2"; }
    [[nodiscard]] bool is_stream_backpressured() const noexcept override;
    [[nodiscard]] bool is_stream_closed() const noexcept override;

    void send_cached_response(CachedPayloadHandle handle,
                              const CachedDeliveryMeta& meta) override;
    bool send_interim_1xx(uint16_t status_code) override;
    bool send_response_headers(const StreamResponseHeaders& headers) override;
    bool send_response_body_chunk(std::span<const std::byte> data) override;
    void finish_response() override;
    void send_local_error(uint16_t status,
                          std::string_view body,
                          bool keep_alive = false,
                          std::string_view cache_status = {},
                          std::span<const ResponseHeaderField> extra_headers = {}) override;
    void request_more_body() noexcept override;
    void detach_backend() noexcept override;
    void abort_stream() noexcept override;

private:
    Http2ClientSession::StreamState& st_;
};

struct Http2ClientSession::StreamState {
    StreamState() noexcept : sink(*this) {}
    StreamState(const StreamState&) = delete;
    StreamState& operator=(const StreamState&) = delete;

    int32_t stream_id{0};
    Http2ClientSession* session{nullptr};
    ClientConn* virtual_conn{nullptr};
    uint64_t virtual_conn_id{0};
    H2StreamSink sink;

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

    // Raw H2 request body buffer -> ClientConn::feed_h2_request_body (manual flow control)
    IoBuffer req_body_buf{Http2ClientSession::kStreamReqBufCap};
    size_t req_unconsumed_h2_data{0};
    bool has_req_body{false};
    bool req_eof{false};
    bool req_body_limit_exceeded{false};

    // Zero-copy pinned cached payload (L0 LocalResponsePtr or L1/L2 StoredResponse)
    CachedPayloadHandle pinned_cached_payload;
    const std::byte* pinned_body_ptr{nullptr};
    size_t pinned_body_off{0};
    size_t pinned_body_len{0};

    // Bounded streaming/local-error response body queue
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

bool Http2ClientSession::H2StreamSink::is_stream_backpressured() const noexcept {
    return st_.write_backpressured || st_.resp_body.size() >= Http2ClientSession::kStreamBodyHighWater;
}

bool Http2ClientSession::H2StreamSink::is_stream_closed() const noexcept {
    return !st_.session || st_.session->closed_ || st_.rejected_local;
}

void Http2ClientSession::H2StreamSink::send_cached_response(CachedPayloadHandle handle,
                                                            const CachedDeliveryMeta& meta) {
    if (!st_.session || st_.session->closed_ || !st_.session->session_ || st_.resp_headers_submitted) {
        return;
    }
    st_.resp_headers_submitted = true;

    std::span<const std::byte> static_hdrs;
    const std::byte* body_base = nullptr;
    size_t total_body_len = 0;
    std::visit(
        [&](const auto& ptr) {
            using T = std::decay_t<decltype(ptr)>;
            if constexpr (std::is_same_v<T, cache::LocalResponsePtr>) {
                if (ptr) {
                    static_hdrs = ptr->static_headers_only();
                    body_base = ptr->static_headers_and_body().data() + ptr->static_hdr_len;
                    total_body_len = ptr->body_len;
                }
            } else if constexpr (std::is_same_v<T, std::shared_ptr<const cache::StoredResponse>>) {
                if (ptr) {
                    static_hdrs = ptr->static_headers_only();
                    body_base = ptr->body_bytes().data();
                    total_body_len = ptr->body_len;
                }
            }
        },
        handle);

    // Stack-backed zero-allocation header assembly for H2 cache hits (spillover for >64 hdrs / >2KiB names).
    char status_buf[16];
    std::string_view status_sv = "200";
    if (const auto [p, ec] = std::to_chars(status_buf, status_buf + sizeof(status_buf), meta.status_code);
        ec == std::errc{}) {
        status_sv = std::string_view(status_buf, static_cast<size_t>(p - status_buf));
    }
    char age_buf[24];
    std::string_view age_sv = "0";
    if (const auto [p, ec] = std::to_chars(age_buf, age_buf + sizeof(age_buf), meta.age_s);
        ec == std::errc{}) {
        age_sv = std::string_view(age_buf, static_cast<size_t>(p - age_buf));
    }
    char cl_buf[24];
    std::string_view cl_sv;

    std::array<char, 2048> name_arena{};
    size_t arena_used = 0;
    std::deque<std::string> spill_names;
    auto lower_name = [&](std::string_view raw) -> std::string_view {
        if (arena_used + raw.size() <= name_arena.size()) {
            char* dst = name_arena.data() + arena_used;
            for (size_t i = 0; i < raw.size(); ++i) {
                const unsigned char c = static_cast<unsigned char>(raw[i]);
                dst[i] = (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a')
                                                : static_cast<char>(c);
            }
            arena_used += raw.size();
            return std::string_view(dst, raw.size());
        }
        spill_names.push_back(ascii_to_lower(raw));
        return spill_names.back();
    };

    std::array<nghttp2_nv, 64> nva_stack{};
    size_t nva_count = 0;
    std::vector<nghttp2_nv> nva_spill;
    auto push_nv = [&](std::string_view k, std::string_view v) {
        const nghttp2_nv nv = make_nv(k, v);
        if (nva_spill.empty()) {
            if (nva_count < nva_stack.size()) {
                nva_stack[nva_count++] = nv;
                return;
            }
            nva_spill.reserve(nva_stack.size() * 2);
            nva_spill.insert(nva_spill.end(), nva_stack.begin(), nva_stack.end());
        }
        nva_spill.push_back(nv);
    };

    push_nv(":status", status_sv);
    push_nv("age", age_sv);
    if (!meta.via_value.empty()) {
        push_nv("via", meta.via_value);
    }
    if (!meta.cache_status_value.empty()) {
        push_nv("cache-status", meta.cache_status_value);
    }
    if (!meta.server_timing_value.empty()) {
        push_nv("server-timing", meta.server_timing_value);
    }
    if (!meta.request_id_value.empty()) {
        push_nv("x-request-id", meta.request_id_value);
    }

    const bool is_range_206 = !meta.content_range_value.empty();
    const std::string_view wire_sv(reinterpret_cast<const char*>(static_hdrs.data()),
                                   static_hdrs.size());
    size_t pos = 0;
    while (pos < wire_sv.size()) {
        const size_t eol = wire_sv.find("\r\n", pos);
        if (eol == std::string_view::npos || eol == pos) break;
        const std::string_view line = wire_sv.substr(pos, eol - pos);
        pos = eol + 2;
        const size_t colon = line.find(':');
        if (colon == std::string_view::npos || colon == 0) continue;
        const std::string_view raw_name = line.substr(0, colon);
        if (raw_name.empty() || raw_name[0] == ':') continue;
        const std::string_view lname = lower_name(raw_name);
        if (is_forbidden_h2_response_header(lname) || lname == "age" || lname == "via" ||
            lname == "cache-status" || lname == "server-timing" ||
            (!meta.request_id_value.empty() && lname == "x-request-id")) {
            continue;
        }
        if (meta.is_304 && !cache::LocalResponse::is_304_relevant_header(lname)) {
            continue;
        }
        if (is_range_206 &&
            (lname == "content-length" || lname == "content-range" || lname == "accept-ranges")) {
            continue;
        }
        const std::string_view val = trim_ows(line.substr(colon + 1));
        push_nv(lname, val);
    }

    if (is_range_206) {
        if (meta.emit_accept_ranges_bytes) {
            push_nv("accept-ranges", "bytes");
        }
        push_nv("content-range", meta.content_range_value);
        if (const auto [p, ec] =
                std::to_chars(cl_buf, cl_buf + sizeof(cl_buf), meta.body_length);
            ec == std::errc{}) {
            cl_sv = std::string_view(cl_buf, static_cast<size_t>(p - cl_buf));
        } else {
            cl_sv = "0";
        }
        push_nv("content-length", cl_sv);
    }

    const nghttp2_nv* nva_ptr = nva_spill.empty() ? nva_stack.data() : nva_spill.data();
    const size_t nva_len = nva_spill.empty() ? nva_count : nva_spill.size();

    const bool no_body = meta.is_head || meta.is_304 || st_.request_was_head ||
                         meta.status_code == 204 || meta.status_code == 304 ||
                         meta.body_length == 0 || body_base == nullptr ||
                         meta.body_offset > total_body_len ||
                         meta.body_length > (total_body_len - meta.body_offset);
    int rv = 0;
    if (no_body) {
        st_.resp_eof = true;
        rv = nghttp2_submit_response(st_.session->session_.get(), st_.stream_id, nva_ptr,
                                     nva_len, nullptr);
    } else {
        st_.pinned_cached_payload = std::move(handle);
        st_.pinned_body_ptr = body_base + meta.body_offset;
        st_.pinned_body_off = 0;
        st_.pinned_body_len = meta.body_length;
        st_.resp_eof = true;
        nghttp2_data_provider prd{};
        prd.source.ptr = nullptr;
        prd.read_callback = Http2ClientSession::data_source_read_cb;
        rv = nghttp2_submit_response(st_.session->session_.get(), st_.stream_id, nva_ptr,
                                     nva_len, &prd);
    }
    if (rv != 0) {
        st_.pinned_body_ptr = nullptr;
        st_.pinned_body_len = 0;
        st_.pinned_cached_payload = std::monostate{};
        st_.reset_counted = true;
        WorkerStats::inc(st_.session->worker_.stats().h2_rst_streams);
        (void)nghttp2_submit_rst_stream(st_.session->session_.get(), NGHTTP2_FLAG_NONE,
                                        st_.stream_id, NGHTTP2_INTERNAL_ERROR);
    }
    st_.session->schedule_flush();
}

bool Http2ClientSession::H2StreamSink::send_interim_1xx(uint16_t status_code) {
    if (!st_.session || st_.session->closed_ || !st_.session->session_ ||
        st_.resp_headers_submitted) {
        return false;
    }
    if (status_code == 100) {
        st_.session->submit_interim_100(st_);
    }
    return true;
}

bool Http2ClientSession::H2StreamSink::send_response_headers(const StreamResponseHeaders& hdrs) {
    if (!st_.session || st_.session->closed_ || !st_.session->session_ ||
        st_.resp_headers_submitted) {
        return false;
    }
    st_.resp_headers_submitted = true;

    std::vector<std::pair<std::string, std::string>> lowered;
    lowered.reserve(hdrs.headers.size() + 6);
    lowered.emplace_back(":status", u64_to_string(hdrs.status_code));

    for (const auto& h : hdrs.headers) {
        std::string lname = ascii_to_lower(h.name);
        if (lname.empty() || lname[0] == ':' || is_forbidden_h2_response_header(lname)) {
            continue;
        }
        lowered.emplace_back(std::move(lname), std::string(h.value));
    }
    if (!hdrs.via_value.empty()) {
        lowered.emplace_back("via", std::string(hdrs.via_value));
    }
    if (!hdrs.cache_status_value.empty()) {
        lowered.emplace_back("cache-status", std::string(hdrs.cache_status_value));
    }
    if (!hdrs.server_timing_value.empty()) {
        lowered.emplace_back("server-timing", std::string(hdrs.server_timing_value));
    }
    if (!hdrs.request_id_value.empty()) {
        lowered.emplace_back("x-request-id", std::string(hdrs.request_id_value));
    }
    const bool suppress_cl =
        (hdrs.status_code == 204 || (hdrs.status_code >= 100 && hdrs.status_code <= 199));
    if (hdrs.content_length && !suppress_cl) {
        lowered.emplace_back("content-length", u64_to_string(*hdrs.content_length));
    }

    std::vector<nghttp2_nv> nva;
    nva.reserve(lowered.size());
    for (const auto& [k, v] : lowered) {
        nva.push_back(make_nv(k, v));
    }

    const bool no_body = hdrs.end_stream || st_.request_was_head || hdrs.status_code == 204 ||
                         hdrs.status_code == 304 ||
                         (hdrs.content_length && *hdrs.content_length == 0);
    int rv = 0;
    if (no_body) {
        st_.resp_eof = true;
        rv = nghttp2_submit_response(st_.session->session_.get(), st_.stream_id, nva.data(),
                                     nva.size(), nullptr);
    } else {
        nghttp2_data_provider prd{};
        prd.source.ptr = nullptr;
        prd.read_callback = Http2ClientSession::data_source_read_cb;
        rv = nghttp2_submit_response(st_.session->session_.get(), st_.stream_id, nva.data(),
                                     nva.size(), &prd);
    }
    if (rv != 0) {
        st_.reset_counted = true;
        WorkerStats::inc(st_.session->worker_.stats().h2_rst_streams);
        (void)nghttp2_submit_rst_stream(st_.session->session_.get(), NGHTTP2_FLAG_NONE,
                                        st_.stream_id, NGHTTP2_INTERNAL_ERROR);
        st_.session->schedule_flush();
        return false;
    }
    st_.session->schedule_flush();
    return true;
}

bool Http2ClientSession::H2StreamSink::send_response_body_chunk(std::span<const std::byte> data) {
    if (!st_.session || st_.session->closed_ || !st_.session->session_ || st_.resp_eof) {
        return false;
    }
    if (data.empty()) {
        return true;
    }
    if (!st_.resp_body.append(data)) {
        return false;
    }
    if (st_.resp_body.size() >= Http2ClientSession::kStreamBodyHighWater) {
        st_.write_backpressured = true;
    }
    st_.session->notify_stream_body_ready(st_);
    return true;
}

void Http2ClientSession::H2StreamSink::finish_response() {
    if (!st_.session || st_.session->closed_ || !st_.session->session_) {
        return;
    }
    st_.resp_eof = true;
    st_.session->notify_stream_body_ready(st_);
}

void Http2ClientSession::H2StreamSink::send_local_error(
    uint16_t status,
    std::string_view body,
    bool /*keep_alive*/,
    std::string_view cache_status,
    std::span<const ResponseHeaderField> extra_headers) {
    if (!st_.session || st_.session->closed_ || !st_.session->session_) {
        return;
    }
    st_.session->submit_local_error_response(st_.stream_id, status, body, cache_status,
                                             extra_headers);
}

void Http2ClientSession::H2StreamSink::request_more_body() noexcept {
    if (!st_.session || st_.session->closed_) {
        return;
    }
    if (!st_.req_body_buf.empty() || st_.req_eof) {
        st_.session->enqueue_data_stream(st_);
        st_.session->schedule_flush();
    }
}

void Http2ClientSession::H2StreamSink::detach_backend() noexcept {
    st_.virtual_conn = nullptr;
    st_.backend_closed = true;
    if (st_.session && st_.session->session_ && st_.req_unconsumed_h2_data > 0) {
        (void)nghttp2_session_consume_connection(
            st_.session->session_.get(), st_.req_unconsumed_h2_data);
        st_.req_unconsumed_h2_data = 0;
    }
}

void Http2ClientSession::H2StreamSink::abort_stream() noexcept {
    st_.virtual_conn = nullptr;
    st_.backend_closed = true;
    if (!st_.session || st_.session->closed_ || !st_.session->session_) {
        return;
    }
    if (st_.req_unconsumed_h2_data > 0) {
        (void)nghttp2_session_consume_connection(
            st_.session->session_.get(), st_.req_unconsumed_h2_data);
        st_.req_unconsumed_h2_data = 0;
    }
    if (!st_.resp_headers_submitted || !st_.resp_eof) {
        st_.pinned_body_ptr = nullptr;
        st_.pinned_body_len = 0;
        st_.pinned_cached_payload = std::monostate{};
        st_.reset_counted = true;
        WorkerStats::inc(st_.session->worker_.stats().h2_rst_streams);
        (void)nghttp2_submit_rst_stream(st_.session->session_.get(), NGHTTP2_FLAG_NONE,
                                        st_.stream_id, NGHTTP2_INTERNAL_ERROR);
        st_.session->schedule_flush();
    }
}

Http2ClientSession::Http2ClientSession(Worker& worker,
                                       uint64_t conn_id,
                                       std::unique_ptr<net::Transport> transport,
                                       std::string peer_ip,
                                       shield::ClientNetKey client_net_key,
                                       shield::ClientIpAddr client_ip_addr)
    : worker_(worker),
      conn_id_(conn_id),
      transport_(std::move(transport)),
      peer_ip_(std::move(peer_ip)),
      client_ip_addr_(client_ip_addr.valid() ? client_ip_addr
                                             : shield::make_client_ip_addr(peer_ip_)) {
    client_net_key_ = client_net_key.valid()
                          ? client_net_key
                          : client_ip_addr_.mask_for_rate_limit(
                                worker.snapshot()->shield.ipv6_prefix_len());
}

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

void Http2ClientSession::pump_stream_req_body(StreamState& st) {
    if (closed_ || !st.virtual_conn) {
        return;
    }
    if (st.req_body_buf.empty() && !st.req_eof) {
        return;
    }
    const size_t consumed =
        st.virtual_conn->feed_h2_request_body(st.req_body_buf.readable(), st.req_eof);
    if (consumed > 0) {
        st.req_body_buf.consume(consumed);
        const size_t d_take = std::min(consumed, st.req_unconsumed_h2_data);
        st.req_unconsumed_h2_data -= d_take;
        if (d_take > 0 && session_) {
            (void)nghttp2_session_consume(session_.get(), st.stream_id, d_take);
            schedule_flush();
        }
    }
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
    nghttp2_session_callbacks_set_on_frame_send_callback(cbs.get(), on_frame_send_cb);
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
    // Keep nghttp2's internal reset limiter slightly above kMaxRstStreamsPerSec so our explicit
    // GOAWAY(ENHANCE_YOUR_CALM, "rapid reset") always fires deterministically on reset #101.
    nghttp2_option_set_stream_reset_rate_limit(opt.get(), kMaxRstStreamsPerSec + 20, 33);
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
    to_abort.reserve(streams_.size() + pending_closed_streams_.size());
    auto detach_stream = [&](const std::shared_ptr<StreamState>& st) {
        if (!st) return;
        if (std::exchange(st->h2_slot_acquired, false)) {
            worker_.release_h2_stream();
        }
        st->session = nullptr;
        st->pinned_body_ptr = nullptr;
        st->pinned_body_len = 0;
        st->pinned_cached_payload = std::monostate{};
        if (st->virtual_conn) {
            to_abort.push_back(std::exchange(st->virtual_conn, nullptr));
        }
    };
    for (auto& [sid, st] : streams_) {
        (void)sid;
        detach_stream(st);
    }
    for (auto& st : pending_closed_streams_) {
        detach_stream(st);
    }
    for (ClientConn* vc : to_abort) {
        vc->on_sink_closed();
    }
    streams_.clear();
    pending_ready_streams_.clear();
    pending_data_streams_.clear();
    pending_writable_streams_.clear();
    pending_closed_streams_.clear();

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
    bool hit_want_read = false;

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

    // V200-HIGH-01 + v3.0.1 (#205 #1): Only schedule a deferred resume when exiting on a tick cap
    // with decrypted SSL_pending() bytes; NEVER schedule deferred reads after WantRead/WouldBlock.
    if (!hit_want_read && !client_eof_ && !closing_after_flush_ && !want_write_for_read_ &&
        transport_ && transport_->has_pending_read_bytes()) {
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
                ClientConn* vc = std::exchange(st->virtual_conn, nullptr);
                vc->on_sink_closed();
            }
        }
    }

    // 2. Spawn stream-scoped virtual ClientConns wired natively to StreamState::sink.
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
            if ((st->rejected_local && !st->req_body_limit_exceeded) || st->virtual_conn != nullptr) {
                continue;
            }

            const uint64_t vcid = worker_.next_conn_id();
            auto vconn = std::make_unique<ClientConn>(
                worker_, vcid, &st->sink, peer_ip_, client_net_key_, client_ip_addr_);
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

            const std::string_view effective_host =
                st->has_authority ? std::string_view(st->authority)
                                  : std::string_view(st->host_header);
            ClientRequestMeta meta;
            meta.method = http::parse_method(st->method);
            meta.method_raw = st->method;
            meta.scheme = st->scheme;
            meta.authority = effective_host;
            meta.target_uri = st->path;
            meta.peer_ip = peer_ip_;
            meta.http_major = 2;
            meta.http_minor = 0;
            meta.peer_is_trusted = is_peer_trusted();
            meta.is_tls = true;

            std::vector<ResponseHeaderField> hdrs;
            hdrs.reserve(st->regular_headers.size() + (st->cookie_joined.empty() ? 0u : 1u));
            for (const auto& [k, v] : st->regular_headers) {
                hdrs.push_back(ResponseHeaderField{k, v});
            }
            if (!st->cookie_joined.empty()) {
                hdrs.push_back(ResponseHeaderField{"cookie", st->cookie_joined});
            }

            const bool head_only_done = st->req_eof && st->req_body_buf.empty();
            const bool has_body = !head_only_done && (st->has_req_body || !st->req_body_buf.empty());
            const std::optional<uint64_t> cl_opt =
                st->has_content_length ? std::optional<uint64_t>(st->content_length) : std::nullopt;
            const uint64_t init_body_bytes =
                std::exchange(st->req_body_limit_exceeded, false) ? st->req_body_bytes : 0u;
            vraw->start_h2_request(meta, hdrs, has_body, head_only_done, cl_opt,
                                   !st->req_body_buf.empty(), init_body_bytes);

            // Feed any DATA/END_STREAM that already arrived alongside HEADERS in the same read.
            if (!closed_ && st->virtual_conn != nullptr && !st->rejected_local &&
                (!st->req_body_buf.empty() || (st->req_eof && !head_only_done))) {
                pump_stream_req_body(*st);
            }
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
            if (std::exchange(it->second->req_body_limit_exceeded, false)) {
                it->second->virtual_conn->reject_h2_body_limit_exceeded(it->second->req_body_bytes);
                continue;
            }
            pump_stream_req_body(*it->second);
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
            it->second->virtual_conn->on_sink_writable();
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

void Http2ClientSession::submit_local_error_response(
    int32_t stream_id,
    uint16_t status,
    std::string_view body,
    std::string_view cache_status,
    std::span<const ResponseHeaderField> extra_headers) {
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

    std::vector<std::pair<std::string, std::string>> lowered;
    lowered.reserve(4 + extra_headers.size());
    lowered.emplace_back(":status", u64_to_string(status));
    if (!body.empty()) {
        lowered.emplace_back("content-type", "text/plain; charset=utf-8");
    }
    if (status != 204 && !(status >= 100 && status <= 199)) {
        lowered.emplace_back("content-length", u64_to_string(body.size()));
    }
    if (!cache_status.empty()) {
        lowered.emplace_back("cache-status", std::string(cache_status));
    }
    for (const auto& h : extra_headers) {
        std::string lname = ascii_to_lower(h.name);
        if (lname.empty() || lname[0] == ':' || is_forbidden_h2_response_header(lname)) {
            continue;
        }
        lowered.emplace_back(std::move(lname), std::string(h.value));
    }

    std::vector<nghttp2_nv> nva;
    nva.reserve(lowered.size());
    for (const auto& [k, v] : lowered) {
        nva.push_back(make_nv(k, v));
    }

    const bool head_only = st.request_was_head;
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

void Http2ClientSession::notify_stream_body_ready(StreamState& st) {
    if (closed_ || !session_) {
        return;
    }
    if (st.data_deferred &&
        (!st.resp_body.empty() || st.pinned_body_off < st.pinned_body_len || st.resp_eof)) {
        st.data_deferred = false;
        (void)nghttp2_session_resume_data(session_.get(), st.stream_id);
    }
    schedule_flush();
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
        // v3.0.2 (#228 #2): Reclaim all prior buffered request bytes + current chunk on the
        // connection flow-control window, clear req_body_buf, and reset if headers already sent.
        const size_t to_consume = st.req_unconsumed_h2_data + len;
        st.req_unconsumed_h2_data = 0;
        st.req_body_buf.clear();
        if (to_consume > 0) {
            (void)nghttp2_session_consume_connection(session, to_consume);
        }
        st.rejected_local = true;
        st.deferred_deadline_ns = 0;
        if (st.resp_headers_submitted) {
            WorkerStats::inc(self->worker_.stats().client_errors);
            (void)nghttp2_submit_rst_stream(
                session, NGHTTP2_FLAG_NONE, stream_id, NGHTTP2_CANCEL);
            if (st.virtual_conn) {
                self->pending_closed_streams_.push_back(it->second);
            }
            return 0;
        }
        // v3.0.2 (#226 #5): On lengthless H2 DATA, enforce a tighter Shield max_content_length
        // status/counter before falling back to global max_request_body_bytes 413.
        if (!st.has_content_length && st.virtual_conn != nullptr &&
            st.virtual_conn->has_tighter_shield_body_limit(max_body)) {
            st.req_body_limit_exceeded = true;
            self->enqueue_data_stream(st);
            return 0;
        }
        const auto& snap = *self->worker_.snapshot();
        if (!st.has_content_length && st.virtual_conn == nullptr &&
            snap.shield.enabled() && snap.shield.has_request_checks()) {
            st.req_body_limit_exceeded = true;
            if (!st.headers_dispatched) {
                st.has_req_body = true;
                st.headers_dispatched = true;
                self->pending_ready_streams_.push_back(stream_id);
            }
            return 0;
        }
        WorkerStats::inc(self->worker_.stats().client_errors);
        self->submit_local_error_response(stream_id, 413, "Content Too Large\n");
        if (st.virtual_conn) {
            self->pending_closed_streams_.push_back(it->second);
        }
        return 0;
    }

    try {
        if (!st.headers_dispatched) {
            // Deferred GET/HEAD without END_STREAM actually sent a non-empty body.
            st.has_req_body = true;
            st.headers_dispatched = true;
            st.deferred_deadline_ns = 0;
            self->pending_ready_streams_.push_back(stream_id);
        }

        const std::span<const std::byte> slice{reinterpret_cast<const std::byte*>(data), len};
        if (!st.req_body_buf.append(slice)) {
            (void)nghttp2_session_consume_connection(session, len);
            (void)nghttp2_submit_rst_stream(session, NGHTTP2_FLAG_NONE, stream_id,
                                            NGHTTP2_FLOW_CONTROL_ERROR);
            return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
        }
        st.req_unconsumed_h2_data += len;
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

    if (frame->hd.type == NGHTTP2_DATA && frame->hd.length <= frame->data.padlen &&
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

        // #63 LOW-03 + v2.2.1 (#128 High #1): Defer bodyless GET/HEAD sent without END_STREAM on
        // HEADERS until empty DATA/END_STREAM arrives (avoiding bypass), while enforcing
        // client_header_timeout so stalled deferred streams cannot live indefinitely.
        if (!end_stream && !st.has_content_length &&
            (st.method == "GET" || st.method == "HEAD")) {
            st.has_req_body = false;
            st.req_eof = false;
            st.headers_dispatched = false;
            const MonotonicNs now_ns = self->worker_.reactor().cached_mono_ns();
            const auto hdr_to = self->worker_.snapshot()->cfg->limits.client_header_timeout;
            st.deferred_deadline_ns = now_ns + hdr_to.count() * 1'000'000LL;
            return 0;
        }

        st.has_req_body = !end_stream && (!st.has_content_length || st.content_length > 0);
        st.req_eof = end_stream;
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
                st.has_req_body = false;
                st.req_eof = true;
                st.headers_dispatched = true;
                st.deferred_deadline_ns = 0;
                self->pending_ready_streams_.push_back(frame->hd.stream_id);
                return 0;
            }
            st.req_eof = true;
            self->enqueue_data_stream(st);
        }
        return 0;
    }

    return 0;
}

int Http2ClientSession::on_frame_send_cb(nghttp2_session* session,
                                         const nghttp2_frame* frame,
                                         void* user_data) {
    auto* self = static_cast<Http2ClientSession*>(user_data);
    if ((frame->hd.type == NGHTTP2_HEADERS || frame->hd.type == NGHTTP2_DATA) &&
        (frame->hd.flags & NGHTTP2_FLAG_END_STREAM) != 0u) {
        if (auto it = self->streams_.find(frame->hd.stream_id);
            it != self->streams_.end() && it->second && !it->second->req_eof) {
            // v3.0.2 (#228 #2, RFC 9113 §8.1): Response completed (END_STREAM) while request is
            // still open (half-closed local). Submit RST_STREAM(NO_ERROR) so on_stream_close_cb
            // immediately reclaims streams_, active_h2_streams_, and connection window.
            (void)nghttp2_submit_rst_stream(
                session, NGHTTP2_FLAG_NONE, frame->hd.stream_id, NGHTTP2_NO_ERROR);
        }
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
            st->pinned_body_ptr = nullptr;
            st->pinned_body_len = 0;
            st->pinned_cached_payload = std::monostate{};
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

    // Zero-copy direct read from pinned L0 LocalResponse / L1+L2 StoredResponse (including 206 sub-ranges).
    if (st.pinned_body_ptr != nullptr && st.pinned_body_off < st.pinned_body_len) {
        const size_t rem = st.pinned_body_len - st.pinned_body_off;
        const size_t take = std::min(rem, length);
        std::memcpy(buf, st.pinned_body_ptr + st.pinned_body_off, take);
        st.pinned_body_off += take;
        if (st.pinned_body_off == st.pinned_body_len) {
            *data_flags |= NGHTTP2_DATA_FLAG_EOF;
            st.pinned_body_ptr = nullptr;
            st.pinned_body_off = 0;
            st.pinned_body_len = 0;
            st.pinned_cached_payload = std::monostate{};
        }
        return static_cast<ssize_t>(take);
    }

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
