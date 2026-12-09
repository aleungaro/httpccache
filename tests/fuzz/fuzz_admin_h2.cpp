#include "fuzz_targets.hpp"

#include "admin/admin_server.hpp"
#include "cache/key.hpp"
#include "http/cache_control.hpp"
#include "http/parser.hpp"
#include "util/string_util.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

#ifdef HTTPCCACHE_ENABLE_H2
#include <nghttp2/nghttp2.h>
#endif

namespace httpccache::fuzz {

namespace {

constexpr size_t kAdminMaxHeaderBytes = admin::AdminServer::kMaxHeaderBytes;
constexpr size_t kAdminMaxPurgeTags = admin::AdminServer::kMaxPurgeTagsPerRequest;

[[nodiscard]] bool has_ctl_or_nul(std::string_view sv) noexcept {
    for (char c : sv) {
        const auto uc = static_cast<unsigned char>(c);
        if (uc < 0x20u || uc == 0x7Fu) {
            return true;
        }
    }
    return false;
}

[[nodiscard]] bool validate_batch_invariants(const admin::BatchPurgeRequest& batch) noexcept {
    if (batch.raw_ops > admin::AdminServer::kMaxPurgeBatchOps) return false;
    if (batch.prefixes.size() > admin::AdminServer::kMaxPurgeBatchPrefixes) return false;
    if (batch.scheme.has_value() && *batch.scheme != "http" && *batch.scheme != "https") {
        return false;
    }
    if (batch.host.has_value() && (batch.host->empty() || has_ctl_or_nul(*batch.host))) {
        return false;
    }
    for (const auto& u : batch.urls) {
        if (!admin::is_valid_admin_origin_uri(u)) return false;
    }
    for (const auto& p : batch.prefixes) {
        if (!admin::is_valid_admin_origin_uri(p)) return false;
    }
    for (const auto& t : batch.tags) {
        if (!admin::is_valid_admin_purge_tag(t)) return false;
    }
    return true;
}

[[nodiscard]] bool split_purge_tags(std::string_view raw,
                                    std::vector<std::string>& out,
                                    std::unordered_set<std::string>& seen) {
    size_t i = 0;
    while (i < raw.size()) {
        while (i < raw.size() && is_ows(raw[i])) ++i;
        const size_t start = i;
        while (i < raw.size() && !is_ows(raw[i])) ++i;
        if (i > start) {
            const std::string_view tok = raw.substr(start, i - start);
            if (!admin::is_valid_admin_purge_tag(tok)) return false;
            std::string owned(tok);
            if (!seen.contains(owned)) {
                if (out.size() >= kAdminMaxPurgeTags) return false;
                seen.insert(owned);
                out.push_back(std::move(owned));
            }
        }
    }
    return true;
}

} // namespace

bool fuzz_admin_request_one(std::span<const uint8_t> data) {
    if (data.empty()) return true;

    // 1. Directly fuzz the production AdminServer RFC 8259 JSON batch purge parser.
    {
        const std::string_view raw_sv(reinterpret_cast<const char*>(data.data()), data.size());
        admin::BatchPurgeRequest batch;
        const auto json_res = admin::parse_batch_purge_json(raw_sv, batch);
        if (json_res.ok && !validate_batch_invariants(batch)) {
            return false;
        }
    }

    http::ParserLimits limits{};
    limits.max_request_line_bytes = 4 * 1024;
    limits.max_header_bytes = kAdminMaxHeaderBytes;
    limits.max_single_header_bytes = kAdminMaxHeaderBytes;
    limits.max_headers_count = 64;
    limits.max_chunk_ext_bytes = 256;
    limits.max_trailer_bytes = 1024;
    limits.reject_dot_segments = true;

    const auto bytes = std::as_bytes(data);
    http::HttpParser p1(http::HttpParser::Mode::Request, limits);
    http::HttpParser p2(http::HttpParser::Mode::Request, limits);
    const auto r1 = p1.consume_head(bytes);
    const auto r2 = p2.consume_head_zero_copy(bytes);
    if (r1.status != r2.status || r1.error != r2.error) {
        return false;
    }
    if (r1.status != http::HttpParser::StepStatus::HeadComplete) {
        return true;
    }

    // 2. If the HTTP request carries a body (fixed or chunked), parse it and feed the
    //    production JSON batch purge parser.
    const auto& head = p1.head();
    if (head.framing == http::BodyFraming::ContentLength ||
        head.framing == http::BodyFraming::Chunked) {
        std::string body_buf;
        auto body_span = bytes.subspan(r1.consumed);
        (void)p1.consume_body(body_span, [&](std::span<const std::byte> chunk) -> bool {
            if (body_buf.size() + chunk.size() > admin::AdminServer::kMaxBodyBytes) {
                return false;
            }
            body_buf.append(reinterpret_cast<const char*>(chunk.data()), chunk.size());
            return true;
        });
        if (!body_buf.empty()) {
            admin::BatchPurgeRequest batch;
            const auto json_res = admin::parse_batch_purge_json(body_buf, batch);
            if (json_res.ok && !validate_batch_invariants(batch)) {
                return false;
            }
        }
    }

    const std::string_view base = p1.head_buf();
    const std::string_view target = head.raw_target.view(base);

    // Split path and query string as AdminServer::dispatch_request / handle_purge do
    const size_t qpos = target.find('?');
    const std::string_view path = (qpos == std::string_view::npos) ? target : target.substr(0, qpos);
    const std::string_view query =
        (qpos == std::string_view::npos) ? std::string_view{} : target.substr(qpos + 1);
    (void)path;

    std::string purge_host;
    std::string purge_uri;
    std::string purge_prefix;
    std::string purge_scheme = "http";

    // Parse query parameters using production AdminServer validators
    size_t pos = 0;
    while (pos < query.size()) {
        const size_t amp = query.find('&', pos);
        const std::string_view kv =
            (amp == std::string_view::npos) ? query.substr(pos) : query.substr(pos, amp - pos);
        const size_t eq = kv.find('=');
        if (eq != std::string_view::npos) {
            const std::string_view k = kv.substr(0, eq);
            const std::string_view v = kv.substr(eq + 1);
            if (auto dec = admin::percent_decode_admin_param(v)) {
                if (has_ctl_or_nul(*dec)) return false; // Oracle: decoder must reject CTL/NUL
                if (k == "host") purge_host = *dec;
                else if (k == "uri" || k == "url") purge_uri = *dec;
                else if (k == "prefix") purge_prefix = *dec;
                else if (k == "scheme") {
                    if (auto norm = admin::normalize_admin_purge_scheme(*dec)) {
                        purge_scheme = *norm;
                    }
                } else if (k == "mode") {
                    (void)admin::parse_admin_purge_mode(*dec);
                }
            }
        }
        if (amp == std::string_view::npos) break;
        pos = amp + 1;
    }

    // Parse Admin purge headers & Bearer auth header using production validators
    std::vector<std::string> tags;
    std::unordered_set<std::string> seen_tags;
    for (const auto& h : head.headers) {
        const std::string_view name = h.name.view(base);
        const std::string_view val = h.value.view(base);
        if (ascii_iequals(name, "X-Purge-Host")) {
            purge_host.assign(trim_ows(val));
        } else if (ascii_iequals(name, "X-Purge-URI") || ascii_iequals(name, "X-Purge-URL")) {
            purge_uri.assign(trim_ows(val));
        } else if (ascii_iequals(name, "X-Purge-Prefix")) {
            purge_prefix.assign(trim_ows(val));
        } else if (ascii_iequals(name, "X-Purge-Scheme")) {
            if (auto norm = admin::normalize_admin_purge_scheme(trim_ows(val))) {
                purge_scheme = *norm;
            }
        } else if (ascii_iequals(name, "X-Purge-Mode")) {
            (void)admin::parse_admin_purge_mode(trim_ows(val));
        } else if (ascii_iequals(name, "Surrogate-Key") || ascii_iequals(name, "X-Purge-Tag")) {
            (void)split_purge_tags(val, tags, seen_tags);
            if (tags.size() > kAdminMaxPurgeTags) return false;
        } else if (ascii_iequals(name, "Authorization")) {
            const std::string_view trimmed = trim_ows(val);
            if (trimmed.size() >= 7 && ascii_iequals(trimmed.substr(0, 7), "Bearer ")) {
                const std::string_view tok = trim_ows(trimmed.substr(7));
                (void)tok;
            }
        }
    }

    // Normalize purge host & build GET/HEAD PrimaryKeys when purge target is syntactically valid
    const std::string_view norm_scheme = ascii_iequals(purge_scheme, "https") ? "https" : "http";
    std::string norm_host;
    if (!purge_host.empty() && !has_ctl_or_nul(purge_host) &&
        http::HttpParser::validate_and_normalize_host(purge_host, norm_scheme, norm_host) &&
        admin::is_valid_admin_origin_uri(purge_uri)) {
        cache::PrimaryKey pk_get;
        cache::PrimaryKey pk_head;
        cache::build_primary_key_into(pk_get, http::Method::Get, norm_scheme, norm_host, purge_uri);
        cache::build_primary_key_into(pk_head, http::Method::Head, norm_scheme, norm_host, purge_uri);
        if (pk_get.raw.empty() || pk_head.raw.empty() || pk_get.raw == pk_head.raw) {
            return false;
        }
    }
    if (!purge_prefix.empty()) {
        (void)admin::is_valid_admin_origin_uri(purge_prefix);
    }

    return true;
}

#ifdef HTTPCCACHE_ENABLE_H2
namespace {

struct H2FuzzState {
    uint32_t consecutive_continuations{0};
    uint32_t rst_count{0};
    uint32_t header_bytes{0};
    std::string method;
    std::string path;
    std::string authority;
    std::string scheme;
    std::string synth_headers;
    bool stream_invalid{false};

    void reset_stream_head() {
        header_bytes = 0;
        method.clear();
        path.clear();
        authority.clear();
        scheme.clear();
        synth_headers.clear();
        stream_invalid = false;
    }
};

bool is_forbidden_h2_header(std::string_view name, std::string_view value) noexcept {
    if (name == "connection" || name == "keep-alive" || name == "proxy-connection" ||
        name == "transfer-encoding" || name == "upgrade" || name == "http2-settings") {
        return true;
    }
    if (name == "te" && !ascii_iequals(trim_ows(value), "trailers")) {
        return true;
    }
    return false;
}

int h2_on_begin_frame_cb(nghttp2_session* session,
                         const nghttp2_frame_hd* hd,
                         void* user_data) {
    auto* st = static_cast<H2FuzzState*>(user_data);
    if (hd->type == NGHTTP2_CONTINUATION) {
        if (++st->consecutive_continuations > 8u) {
            nghttp2_submit_goaway(session, NGHTTP2_FLAG_NONE,
                                  nghttp2_session_get_last_proc_stream_id(session),
                                  NGHTTP2_ENHANCE_YOUR_CALM, nullptr, 0);
            return NGHTTP2_ERR_CALLBACK_FAILURE;
        }
    } else {
        st->consecutive_continuations = 0;
    }
    return 0;
}

int h2_on_begin_headers_cb(nghttp2_session*, const nghttp2_frame* frame, void* user_data) {
    auto* st = static_cast<H2FuzzState*>(user_data);
    if (frame->hd.type == NGHTTP2_HEADERS && frame->headers.cat == NGHTTP2_HCAT_REQUEST) {
        st->reset_stream_head();
    }
    return 0;
}

int h2_on_header_cb(nghttp2_session*,
                    const nghttp2_frame* frame,
                    const uint8_t* name,
                    size_t namelen,
                    const uint8_t* value,
                    size_t valuelen,
                    uint8_t,
                    void* user_data) {
    auto* st = static_cast<H2FuzzState*>(user_data);
    if (frame->hd.type != NGHTTP2_HEADERS || frame->headers.cat != NGHTTP2_HCAT_REQUEST) {
        return 0;
    }
    const std::string_view n(reinterpret_cast<const char*>(name), namelen);
    const std::string_view v(reinterpret_cast<const char*>(value), valuelen);
    st->header_bytes += static_cast<uint32_t>(namelen + valuelen + 4u);
    if (st->header_bytes > 32u * 1024u) {
        st->stream_invalid = true;
        return 0;
    }
    if (!n.empty() && n.front() == ':') {
        if (n == ":method") st->method.assign(v);
        else if (n == ":path") st->path.assign(v);
        else if (n == ":authority") st->authority.assign(v);
        else if (n == ":scheme") st->scheme.assign(v);
        else st->stream_invalid = true;
        return 0;
    }
    if (is_forbidden_h2_header(n, v)) {
        st->stream_invalid = true;
        return 0;
    }
    if (st->synth_headers.size() + namelen + valuelen + 4u <= 32u * 1024u) {
        st->synth_headers.append(n);
        st->synth_headers.append(": ");
        st->synth_headers.append(v);
        st->synth_headers.append("\r\n");
    }
    return 0;
}

int h2_on_frame_recv_cb(nghttp2_session* session, const nghttp2_frame* frame, void* user_data) {
    auto* st = static_cast<H2FuzzState*>(user_data);
    if (frame->hd.type == NGHTTP2_RST_STREAM) {
        if (++st->rst_count > 100u) {
            nghttp2_submit_goaway(session, NGHTTP2_FLAG_NONE,
                                  nghttp2_session_get_last_proc_stream_id(session),
                                  NGHTTP2_ENHANCE_YOUR_CALM, nullptr, 0);
        }
    } else if (frame->hd.type == NGHTTP2_HEADERS && frame->headers.cat == NGHTTP2_HCAT_REQUEST &&
               !st->stream_invalid && !st->method.empty() && !st->path.empty()) {
        std::string h1;
        h1.reserve(st->method.size() + st->path.size() + st->authority.size() +
                   st->synth_headers.size() + 32u);
        h1.append(st->method);
        h1.push_back(' ');
        h1.append(st->path);
        h1.append(" HTTP/1.1\r\n");
        if (!st->authority.empty()) {
            h1.append("Host: ");
            h1.append(st->authority);
            h1.append("\r\n");
        }
        h1.append(st->synth_headers);
        h1.append("\r\n");

        http::HttpParser hp(http::HttpParser::Mode::Request);
        (void)hp.consume_head(std::as_bytes(std::span<const char>{h1.data(), h1.size()}));
    }
    return 0;
}

bool run_h2_session_once(std::span<const uint8_t> wire, size_t chunk_size) {
    nghttp2_session_callbacks* cbs = nullptr;
    if (nghttp2_session_callbacks_new(&cbs) != 0) {
        return false;
    }
    nghttp2_session_callbacks_set_on_begin_frame_callback(cbs, h2_on_begin_frame_cb);
    nghttp2_session_callbacks_set_on_begin_headers_callback(cbs, h2_on_begin_headers_cb);
    nghttp2_session_callbacks_set_on_header_callback(cbs, h2_on_header_cb);
    nghttp2_session_callbacks_set_on_frame_recv_callback(cbs, h2_on_frame_recv_cb);

    nghttp2_option* opt = nullptr;
    if (nghttp2_option_new(&opt) != 0) {
        nghttp2_session_callbacks_del(cbs);
        return false;
    }
    nghttp2_option_set_max_deflate_dynamic_table_size(opt, 4096u);
    nghttp2_option_set_no_closed_streams(opt, 1);

    H2FuzzState st{};
    nghttp2_session* session = nullptr;
    const int rc = nghttp2_session_server_new2(&session, cbs, &st, opt);
    nghttp2_option_del(opt);
    nghttp2_session_callbacks_del(cbs);
    if (rc != 0 || session == nullptr) {
        return false;
    }

    const std::array<nghttp2_settings_entry, 2> settings = {{
        {NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS, 64u},
        {NGHTTP2_SETTINGS_MAX_HEADER_LIST_SIZE, 32u * 1024u},
    }};
    (void)nghttp2_submit_settings(session, NGHTTP2_FLAG_NONE, settings.data(), settings.size());

    size_t off = 0;
    while (off < wire.size()) {
        const size_t step = std::min<size_t>(chunk_size, wire.size() - off);
        const nghttp2_ssize n = nghttp2_session_mem_recv2(session, wire.data() + off, step);
        if (n < 0) {
            break;
        }
        off += step;
        for (int drain = 0; drain < 8; ++drain) {
            const uint8_t* out_ptr = nullptr;
            const nghttp2_ssize out_n = nghttp2_session_mem_send2(session, &out_ptr);
            if (out_n <= 0) break;
        }
    }

    nghttp2_session_del(session);
    return true;
}

} // namespace

bool fuzz_h2_frames_one(std::span<const uint8_t> data) {
    if (data.empty()) return true;

    static constexpr std::string_view kClientPreface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    std::vector<uint8_t> framed;
    if ((data[0] & 1u) != 0u) {
        framed.reserve(kClientPreface.size() + data.size() - 1u);
        framed.insert(framed.end(), kClientPreface.begin(), kClientPreface.end());
        framed.insert(framed.end(), data.begin() + 1, data.end());
    } else {
        framed.assign(data.begin(), data.end());
    }

    if (!run_h2_session_once(framed, framed.size())) return false;
    if (!run_h2_session_once(framed, 13u)) return false;
    return true;
}
#endif

} // namespace httpccache::fuzz

#ifdef HTTPCCACHE_LIBFUZZER
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    const std::span<const uint8_t> input{data, size};
    if (!httpccache::fuzz::fuzz_admin_request_one(input)) {
        __builtin_trap();
    }
#ifdef HTTPCCACHE_ENABLE_H2
    if (!httpccache::fuzz::fuzz_h2_frames_one(input)) {
        __builtin_trap();
    }
#endif
    return 0;
}
#endif
