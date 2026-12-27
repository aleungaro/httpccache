#include "proxy/client_conn.hpp"

#include "http/date.hpp"
#include "http/range.hpp"
#include "http/serializer.hpp"
#include "proxy/client_conn_internal.hpp"
#include "proxy/worker.hpp"
#include "util/logger.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <sys/uio.h>

namespace httpccache::proxy {

using namespace detail;

namespace {

// Extract raw Last-Modified header value from pre-serialized static_headers_only() wire bytes.
std::string_view extract_header_from_static_wire(std::span<const std::byte> wire,
                                                 std::string_view target_name) noexcept {
    const std::string_view sv(reinterpret_cast<const char*>(wire.data()), wire.size());
    size_t pos = 0;
    while (pos < sv.size()) {
        const size_t eol = sv.find("\r\n", pos);
        if (eol == std::string_view::npos || eol == pos) break;
        const std::string_view line = sv.substr(pos, eol - pos);
        const size_t colon = line.find(':');
        if (colon != std::string_view::npos) {
            const std::string_view name = line.substr(0, colon);
            if (name.size() == target_name.size() && ascii_iequals(name, target_name)) {
                return trim_ows(line.substr(colon + 1));
            }
        }
        pos = eol + 2;
    }
    return {};
}

// Append filtered static headers (skipping Content-Length, Content-Range, Accept-Ranges) for 206.
void append_filtered_206_static_headers(std::string& dst, std::span<const std::byte> wire) {
    const std::string_view sv(reinterpret_cast<const char*>(wire.data()), wire.size());
    size_t pos = 0;
    while (pos < sv.size()) {
        const size_t eol = sv.find("\r\n", pos);
        if (eol == std::string_view::npos || eol == pos) break;
        const std::string_view line = sv.substr(pos, eol - pos);
        const size_t colon = line.find(':');
        if (colon != std::string_view::npos) {
            const std::string_view name = line.substr(0, colon);
            if (!ascii_iequals(name, "Content-Length") &&
                !ascii_iequals(name, "Content-Range") &&
                !ascii_iequals(name, "Accept-Ranges")) {
                dst.append(line);
                dst.append("\r\n");
            }
        }
        pos = eol + 2;
    }
}

} // namespace

void ClientConn::format_server_timing_into(std::string& dst, std::string_view st_desc) const {
    const MonotonicNs now_ns = worker_.reactor().cached_mono_ns();
    const uint64_t dur_us =
        (req_start_mono_ns_ > 0 && now_ns > req_start_mono_ns_)
            ? static_cast<uint64_t>((now_ns - req_start_mono_ns_) / 1000LL)
            : 0ULL;
    const uint64_t ms_whole = dur_us / 1000ULL;
    const uint64_t ms_tenth = (dur_us % 1000ULL) / 100ULL;
    dst.clear();
    dst.append("cache;desc=");
    dst.append(st_desc);
    dst.append(";dur=");
    char num_buf[24];
    if (const auto [p, ec] = std::to_chars(num_buf, num_buf + sizeof(num_buf), ms_whole);
        ec == std::errc{}) {
        dst.append(num_buf, static_cast<size_t>(p - num_buf));
    }
    dst.push_back('.');
    dst.push_back(static_cast<char>('0' + ms_tenth));
}

void ClientConn::append_observability_headers(std::string& dst,
                                              bool emit_server_timing,
                                              std::string_view st_desc,
                                              bool emit_req_id) const {
    if (emit_server_timing) {
        const MonotonicNs now_ns = worker_.reactor().cached_mono_ns();
        const uint64_t dur_us =
            (req_start_mono_ns_ > 0 && now_ns > req_start_mono_ns_)
                ? static_cast<uint64_t>((now_ns - req_start_mono_ns_) / 1000LL)
                : 0ULL;
        const uint64_t ms_whole = dur_us / 1000ULL;
        const uint64_t ms_tenth = (dur_us % 1000ULL) / 100ULL;
        dst.append("Server-Timing: cache;desc=");
        dst.append(st_desc);
        dst.append(";dur=");
        char num_buf[24];
        if (const auto [p, ec] = std::to_chars(num_buf, num_buf + sizeof(num_buf), ms_whole);
            ec == std::errc{}) {
            dst.append(num_buf, static_cast<size_t>(p - num_buf));
        }
        dst.push_back('.');
        dst.push_back(static_cast<char>('0' + ms_tenth));
        dst.append("\r\n");
    }
    if (emit_req_id && req_id_len_ > 0) {
        dst.append("X-Request-Id: ");
        dst.append(req_id_view());
        dst.append("\r\n");
    }
}

void ClientConn::insert_observability_headers_before_body(std::string& raw,
                                                          bool emit_server_timing,
                                                          std::string_view st_desc,
                                                          bool emit_req_id) const {
    if (!emit_server_timing && !(emit_req_id && req_id_len_ > 0)) {
        return;
    }
    const size_t pos = raw.find("\r\n\r\n");
    if (pos == std::string::npos) {
        return;
    }
    std::string extra;
    extra.reserve(128);
    append_observability_headers(extra, emit_server_timing, st_desc, emit_req_id);
    if (!extra.empty()) {
        raw.insert(pos + 2, extra);
    }
}

void ClientConn::serve_l0_fast_hit(cache::LocalResponsePtr l0_hit,
                                   int64_t age_s,
                                   int64_t ttl_s) {
    const auto& snap = active_snap();
    const auto& cfg = *snap.cfg;
    const bool emit_rid = (client_sent_req_id_ || cfg.server.emit_request_id_header);
    if (emit_rid && req_id_len_ == 0) {
        ensure_req_id_generated();
    }
    const bool have_rid = emit_rid && req_id_len_ > 0;
    const bool is_head = (req_head().method == http::Method::Head);
    const MonotonicNs now_ns = worker_.reactor().cached_mono_ns();
    const auto& lr = *l0_hit;

    resp_status_ = lr.status_code;
    resp_is_cache_hit_ = true;
    access_cache_label_ = "l0_hit";
    resp_bytes_sent_ = is_head ? 0u : lr.body_len;

    bool valid_inline = lr.cached_prefix_len > 0 &&
                        now_ns >= lr.cached_prefix_sec_start_ns &&
                        now_ns < lr.cached_prefix_sec_end_ns &&
                        lr.cached_prefix_cfg_gen == snap.generation;

    if (!valid_inline) [[unlikely]] {
        build_via_header_into(via_scratch_, lr.upstream_via, cfg.server.via_pseudonym);
        cs_scratch_.clear();
        if (cfg.cache.cache_status_header) {
            http::format_cache_status_into(cs_scratch_, http::CacheStatusInfo{
                .proxy_name = cfg.server.via_pseudonym,
                .hit = true,
                .ttl_s = ttl_s,
            });
        }
        http::format_dynamic_response_prefix_into(dynamic_prefix_, http::DynamicPrefixOptions{
            .status_code = lr.status_code,
            .reason = lr.reason_phrase,
            .age_s = age_s,
            .via_value = via_scratch_,
            .cache_status_value = cs_scratch_,
            .keep_alive = true,
            .client_minor_version = 1,
        });
        if (cfg.cache.cache_status_header) {
            dynamic_prefix_.append("Server-Timing: cache;desc=HIT;dur=0.0\r\n");
        }
        // PERF3-H1 + SEC4-INFO-01: Single-threaded detach invariant — any suspended connection
        // already detached mid-prefix bytes into dynamic_prefix_ before yielding to epoll, so
        // mutating lr's inline prefix headroom here is always safe even while refcount > 2.
        if (lr.write_inline_prefix(dynamic_prefix_)) {
            const int64_t resident_s =
                now_ns > lr.response_mono_ns ? ((now_ns - lr.response_mono_ns) / 1'000'000'000LL)
                                             : 0;
            lr.cached_prefix_sec_start_ns = lr.response_mono_ns + resident_s * 1'000'000'000LL;
            lr.cached_prefix_sec_end_ns = lr.cached_prefix_sec_start_ns + 1'000'000'000LL;
            lr.cached_prefix_cfg_gen = snap.generation;
            lr.cached_prefix_age_s = age_s;
            lr.cached_prefix_ttl_s = ttl_s;
            valid_inline = true;
        }
    }

    if (valid_inline && !have_rid) [[likely]] {
        const auto wire = lr.inline_wire_span(is_head);
        struct iovec iov{};
        iov.iov_base = const_cast<std::byte*>(wire.data());
        iov.iov_len = wire.size();
        auto io = client_writev(std::span<const struct iovec>{&iov, 1});
        size_t sent = (io.status == net::IoStatus::Ok) ? io.bytes : 0u;
        // PERF-V1612: Single short-write retry on large (32-64 KiB) L0 inline hits before
        // paying State::FlushingClient + epoll_ctl(MOD), matching flush_to_client() Path A0.
        if (io.status == net::IoStatus::Ok && sent > 0 && sent < wire.size()) {
            iov.iov_base = const_cast<std::byte*>(wire.data() + sent);
            iov.iov_len = wire.size() - sent;
            io = client_writev(std::span<const struct iovec>{&iov, 1});
            if (io.status == net::IoStatus::Ok) {
                sent += io.bytes;
            }
        }
        if (io.status == net::IoStatus::Ok && sent == wire.size()) [[likely]] {
            client_want_read_for_write_ = false;
            // 100% synchronous hit: zero std::variant, zero cached_handle_, zero flush!
            finish_transaction();
            return;
        }
        if (io.status == net::IoStatus::Error || io.status == net::IoStatus::Eof) {
            destroy_self();
            return;
        }
        client_want_read_for_write_ = (io.status == net::IoStatus::WantRead);
        const uint16_t plen = lr.cached_prefix_len;
        const size_t body_limit = is_head ? lr.static_hdr_len : (lr.static_hdr_len + lr.body_len);
        if (sent < plen) {
            // Detach remaining prefix bytes into per-connection dynamic_prefix_ so headroom stays free.
            dynamic_prefix_.assign(reinterpret_cast<const char*>(wire.data() + sent), plen - sent);
            active_prefix_view_ = dynamic_prefix_;
            prefix_off_ = 0;
            storage_off_ = 0;
            storage_end_ = body_limit;
            using_inline_l0_wire_ = false;
            inline_wire_ptr_ = nullptr;
            inline_prefix_len_ = 0;
        } else {
            // sent >= plen: remaining bytes live strictly inside immutable [kInlinePrefixHeadroom..end).
            using_inline_l0_wire_ = true;
            inline_wire_ptr_ = wire.data();
            inline_prefix_len_ = plen;
            prefix_off_ = 0;
            storage_off_ = sent;
            storage_end_ = wire.size();
        }
        cached_handle_ = std::move(l0_hit);
        state_ = State::FlushingClient;
        arm_timer(TimerKind::ClientWrite, cfg.limits.client_write_timeout);
        update_client_interest();
        return;
    }

    // v3.0.1 (#204 #11): Preserve L0 inline headroom fast path with X-Request-Id via 3-iovec writev!
    if (valid_inline && have_rid) {
        char rid_line[96];
        std::memcpy(rid_line, "X-Request-Id: ", 14);
        std::memcpy(rid_line + 14, req_id_buf_.data(), req_id_len_);
        rid_line[14 + req_id_len_] = '\r';
        rid_line[15 + req_id_len_] = '\n';
        const size_t rid_line_len = 16u + req_id_len_;

        const std::string_view pfx = lr.inline_prefix_view();
        const auto static_and_body = lr.static_headers_and_body();
        const size_t body_limit = is_head ? lr.static_hdr_len : (lr.static_hdr_len + lr.body_len);
        const size_t total_len = pfx.size() + rid_line_len + body_limit;

        std::array<struct iovec, 3> iovs{};
        iovs[0].iov_base = const_cast<char*>(pfx.data());
        iovs[0].iov_len = pfx.size();
        iovs[1].iov_base = rid_line;
        iovs[1].iov_len = rid_line_len;
        iovs[2].iov_base = const_cast<std::byte*>(static_and_body.data());
        iovs[2].iov_len = body_limit;

        auto io = client_writev(std::span<const struct iovec>{iovs.data(), 3});
        size_t sent = (io.status == net::IoStatus::Ok) ? io.bytes : 0u;
        if (io.status == net::IoStatus::Ok && sent > 0 && sent < total_len) {
            std::array<struct iovec, 3> rem_iovs{};
            size_t rem_cnt = 0;
            size_t skip = sent;
            for (size_t idx = 0; idx < 3; ++idx) {
                if (skip >= iovs[idx].iov_len) {
                    skip -= iovs[idx].iov_len;
                    continue;
                }
                rem_iovs[rem_cnt].iov_base = static_cast<char*>(iovs[idx].iov_base) + skip;
                rem_iovs[rem_cnt].iov_len = iovs[idx].iov_len - skip;
                skip = 0;
                ++rem_cnt;
            }
            if (rem_cnt > 0) {
                io = client_writev(std::span<const struct iovec>{rem_iovs.data(), rem_cnt});
                if (io.status == net::IoStatus::Ok) {
                    sent += io.bytes;
                }
            }
        }
        if (io.status == net::IoStatus::Ok && sent == total_len) [[likely]] {
            client_want_read_for_write_ = false;
            finish_transaction();
            return;
        }
        if (io.status == net::IoStatus::Error || io.status == net::IoStatus::Eof) {
            destroy_self();
            return;
        }
        client_want_read_for_write_ = (io.status == net::IoStatus::WantRead);
        const size_t pfx_and_rid = pfx.size() + rid_line_len;
        if (sent < pfx_and_rid) {
            dynamic_prefix_.clear();
            if (sent < pfx.size()) {
                dynamic_prefix_.append(pfx.data() + sent, pfx.size() - sent);
                dynamic_prefix_.append(rid_line, rid_line_len);
            } else {
                const size_t roff = sent - pfx.size();
                dynamic_prefix_.append(rid_line + roff, rid_line_len - roff);
            }
            active_prefix_view_ = dynamic_prefix_;
            prefix_off_ = 0;
            storage_off_ = 0;
            storage_end_ = body_limit;
        } else {
            active_prefix_view_ = {};
            prefix_off_ = 0;
            storage_off_ = sent - pfx_and_rid;
            storage_end_ = body_limit;
        }
        using_inline_l0_wire_ = false;
        inline_wire_ptr_ = nullptr;
        inline_prefix_len_ = 0;
        cached_handle_ = std::move(l0_hit);
        state_ = State::FlushingClient;
        arm_timer(TimerKind::ClientWrite, cfg.limits.client_write_timeout);
        update_client_interest();
        return;
    }

    // Fallback when prefix > 256B: per-connection dynamic_prefix_ + Path A1
    if (have_rid) {
        dynamic_prefix_.append("X-Request-Id: ");
        dynamic_prefix_.append(req_id_view());
        dynamic_prefix_.append("\r\n");
    }
    const size_t body_limit = is_head ? lr.static_hdr_len : (lr.static_hdr_len + lr.body_len);
    cached_handle_ = std::move(l0_hit);
    active_prefix_view_ = dynamic_prefix_;
    prefix_off_ = 0;
    storage_off_ = 0;
    storage_end_ = body_limit;
    using_inline_l0_wire_ = false;
    inline_wire_ptr_ = nullptr;
    inline_prefix_len_ = 0;
    state_ = State::FlushingClient;
    flush_to_client();
    if (state_ == State::FlushingClient) {
        arm_timer(TimerKind::ClientWrite, cfg.limits.client_write_timeout);
    }
}

void ClientConn::serve_cached_hit(CachedPayloadHandle handle,
                                  bool is_l2_hit,
                                  bool collapsed_waiter,
                                  std::string_view fwd_reason,
                                  std::optional<uint16_t> fwd_status,
                                  bool stored_flag,
                                  std::optional<int64_t> precomputed_age_s,
                                  std::optional<int64_t> precomputed_ttl_s,
                                  std::string_view detail_override) {
    const auto& snap = active_snap();
    const auto& cfg = *snap.cfg;
    const auto& req = req_head();
    const std::string_view req_base = req_head_buf();
    const MonotonicNs now_ns = worker_.reactor().cached_mono_ns();

    uint16_t status_code = 200;
    std::string_view reason;
    std::string_view etag;
    std::optional<int64_t> lm_s;
    std::string_view upstream_via;
    std::span<const std::byte> stored_hdrs_wire;
    int64_t age_s = 0;
    int64_t ttl_s = 0;
    size_t sh_len = 0;
    size_t body_len = 0;

    std::visit(
        [&](const auto& ptr) {
            using T = std::decay_t<decltype(ptr)>;
            if constexpr (!std::is_same_v<T, std::monostate>) {
                status_code = ptr->status_code;
                reason = ptr->reason_phrase;
                etag = ptr->etag;
                lm_s = ptr->last_modified_epoch_s;
                upstream_via = ptr->upstream_via;
                stored_hdrs_wire = ptr->static_headers_only();
                if (precomputed_age_s && precomputed_ttl_s) {
                    age_s = *precomputed_age_s;
                    ttl_s = *precomputed_ttl_s;
                } else {
                    age_s = ptr->current_age_s(now_ns);
                    ttl_s = ptr->freshness_lifetime_s > age_s
                                ? (ptr->freshness_lifetime_s - age_s)
                                : 0;
                }
                sh_len = ptr->static_hdr_len;
                body_len = ptr->body_len;
            }
        },
        handle);

    const auto cond = cache::evaluate_client_conditionals(req, req_base, status_code, etag, lm_s);
    const bool is_head = (req.method == http::Method::Head);
    const bool pure_hit = fwd_reason.empty();
    const bool is_l0 = std::holds_alternative<cache::LocalResponsePtr>(handle);
    std::string_view tier = "l1_hit";
    if (detail_override == "stale-while-revalidate") {
        tier = "swr_hit";
    } else if (detail_override == "stale-if-error") {
        tier = "sie_hit";
    } else if (fwd_reason == "stale" && fwd_status == 304) {
        tier = "reval_304";
    } else if (collapsed_waiter) {
        tier = "coalesced";
    } else if (!fwd_reason.empty()) {
        tier = stored_flag ? "miss_stored" : "miss";
    } else if (is_l2_hit) {
        tier = "l2_hit";
    } else if (is_l0) {
        tier = "l0_hit";
    }
    const uint16_t eff_status =
        (cond == cache::ClientConditionalAction::Return412)
            ? 412u
            : (cond == cache::ClientConditionalAction::Return304 ? 304u : status_code);
    resp_status_ = eff_status;
    resp_is_cache_hit_ = pure_hit;
    access_cache_label_ = tier;
    resp_bytes_sent_ = (is_head || eff_status == 304 || eff_status == 412) ? 0u : body_len;

    if (debug_log_enabled() && !cfg.server.access_log) [[unlikely]] {
        const auto& clusters = snap.clusters;
        const std::string_view up_name =
            (cluster_idx_ < clusters.size()) ? std::string_view(clusters[cluster_idx_].cfg.name)
                                             : std::string_view("-");
        const std::string_view ep =
            (up_ && !up_->backend_endpoint_key.empty())
                ? std::string_view(up_->backend_endpoint_key)
                : std::string_view("-");
        const int64_t dur_us =
            std::max<int64_t>(0, (now_ns - req_start_mono_ns_) / 1000LL);
        log_debug("access",
                  "worker={} peer={} method={} host={} uri={} status={} cache={} upstream={} "
                  "backend={} age_s={} ttl_s={} dur_us={}",
                  worker_.id(), peer_ip_, http::to_string(req.method),
                  format_logfmt_value(target_.normalized_authority),
                  format_safe_log_uri(target_.target_uri), eff_status, tier,
                  up_name, ep, age_s, ttl_s, dur_us);
    }

    const bool emit_st = cfg.cache.cache_status_header;
    const bool emit_rid = client_sent_req_id_ || cfg.server.emit_request_id_header;
    const std::string_view st_desc =
        (pure_hit || detail_override == "stale-if-error") ? "HIT" : "MISS";

    const std::string_view eff_detail =
        detail_override.empty() ? (is_l2_hit ? std::string_view("l2-hit") : std::string_view{})
                                : detail_override;

    if (sink_ != nullptr) {
        cs_scratch_.clear();
        if (cfg.cache.cache_status_header) {
            http::format_cache_status_into(cs_scratch_, http::CacheStatusInfo{
                .proxy_name = cfg.server.via_pseudonym,
                .hit = pure_hit,
                .ttl_s = pure_hit ? std::optional<int64_t>(ttl_s) : std::nullopt,
                .fwd = fwd_reason,
                .fwd_status = fwd_status,
                .stored = stored_flag,
                .collapsed = collapsed_waiter,
                .detail = eff_detail,
            });
        }
        if (cond == cache::ClientConditionalAction::Return412) {
            send_local_error(412, "Precondition Failed\n", false, cs_scratch_);
            return;
        }
        build_via_header_into(via_scratch_, upstream_via, cfg.server.via_pseudonym);
        std::string st_val;
        if (emit_st) {
            format_server_timing_into(st_val, st_desc);
        }
        const bool is_304 = (cond == cache::ClientConditionalAction::Return304);
        CachedDeliveryMeta meta;
        meta.is_l2_hit = is_l2_hit;
        meta.collapsed_waiter = collapsed_waiter;
        meta.stored = stored_flag;
        meta.fwd_reason = fwd_reason;
        meta.fwd_status = fwd_status;
        meta.precomputed_age_s = age_s;
        meta.precomputed_ttl_s = ttl_s;
        meta.detail = eff_detail;
        meta.status_code = eff_status;
        meta.age_s = age_s;
        meta.via_value = via_scratch_;
        meta.cache_status_value = cs_scratch_;
        meta.server_timing_value = st_val;
        meta.request_id_value = (emit_rid && req_id_len_ > 0) ? req_id_view() : std::string_view{};
        meta.is_304 = is_304;
        meta.is_head = is_head;
        meta.body_offset = 0;
        meta.body_length = (is_head || is_304 || eff_status == 204) ? 0u : body_len;

        sink_->send_cached_response(std::move(handle), meta);
        sink_response_done_ = true;
        finish_transaction();
        return;
    }

    if (cond != cache::ClientConditionalAction::ServeFull) {
        cs_scratch_.clear();
        if (cfg.cache.cache_status_header) {
            http::format_cache_status_into(cs_scratch_, http::CacheStatusInfo{
                .proxy_name = cfg.server.via_pseudonym,
                .hit = fwd_reason.empty(),
                .ttl_s = fwd_reason.empty() ? std::optional<int64_t>(ttl_s) : std::nullopt,
                .fwd = fwd_reason,
                .fwd_status = fwd_status,
                .stored = stored_flag,
                .collapsed = collapsed_waiter,
                .detail = eff_detail,
            });
        }
        if (cond == cache::ClientConditionalAction::Return412) {
            send_local_error(412, "Precondition Failed\n", keep_alive_client_, cs_scratch_);
            return;
        }
        build_via_header_into(via_scratch_, upstream_via, cfg.server.via_pseudonym);
        std::string raw304 = cache::format_cached_304_response(
            stored_hdrs_wire, age_s, via_scratch_, cs_scratch_, keep_alive_client_,
            req.minor_version);
        insert_observability_headers_before_body(raw304, emit_st, st_desc, emit_rid);
        // SEC3-HIGH-02: Preserve any buffered interim 100 Continue bytes by appending rather than clearing!
        if (!client_write_buf_.append(raw304)) {
            destroy_self();
            return;
        }
        state_ = State::FlushingClient;
        flush_to_client();
        if (state_ == State::FlushingClient) {
            arm_timer(TimerKind::ClientWrite, cfg.limits.client_write_timeout);
        }
        return;
    }

    using_inline_l0_wire_ = false;
    inline_wire_ptr_ = nullptr;
    inline_prefix_len_ = 0;

    // PERF2-01 + SEC2-CRIT-01 + PERF2-10: Inline 256B prefix headroom in LocalResponse::storage!
    if (auto* l0_ptr = std::get_if<cache::LocalResponsePtr>(&handle);
        l0_ptr && *l0_ptr && pure_hit && keep_alive_client_ && req.minor_version == 1 && !is_l2_hit &&
        detail_override.empty() && !emit_rid) {
        const auto& lr = **l0_ptr;
        const bool valid_inline =
            lr.cached_prefix_len > 0 &&
            now_ns >= lr.cached_prefix_sec_start_ns &&
            now_ns < lr.cached_prefix_sec_end_ns &&
            lr.cached_prefix_cfg_gen == snap.generation;

        if (valid_inline) [[likely]] {
            cached_handle_ = std::move(handle);
            const auto& clr = *std::get<cache::LocalResponsePtr>(cached_handle_);
            const auto wire = clr.inline_wire_span(is_head);
            using_inline_l0_wire_ = true;
            inline_wire_ptr_ = wire.data();
            inline_prefix_len_ = clr.cached_prefix_len;
            prefix_off_ = 0;
            storage_off_ = 0;
            storage_end_ = wire.size();
        } else {
            build_via_header_into(via_scratch_, upstream_via, cfg.server.via_pseudonym);
            cs_scratch_.clear();
            if (cfg.cache.cache_status_header) {
                http::format_cache_status_into(cs_scratch_, http::CacheStatusInfo{
                    .proxy_name = cfg.server.via_pseudonym,
                    .hit = true,
                    .ttl_s = ttl_s,
                });
            }
            http::format_dynamic_response_prefix_into(dynamic_prefix_, http::DynamicPrefixOptions{
                .status_code = status_code,
                .reason = reason,
                .age_s = age_s,
                .via_value = via_scratch_,
                .cache_status_value = cs_scratch_,
                .keep_alive = true,
                .client_minor_version = 1,
            });
            if (cfg.cache.cache_status_header) {
                dynamic_prefix_.append("Server-Timing: cache;desc=HIT;dur=0.0\r\n");
            }

            if (lr.write_inline_prefix(dynamic_prefix_)) {
                const int64_t resident_s =
                    now_ns > lr.response_mono_ns ? ((now_ns - lr.response_mono_ns) / 1'000'000'000LL)
                                                 : 0;
                lr.cached_prefix_sec_start_ns = lr.response_mono_ns + resident_s * 1'000'000'000LL;
                lr.cached_prefix_sec_end_ns = lr.cached_prefix_sec_start_ns + 1'000'000'000LL;
                lr.cached_prefix_cfg_gen = snap.generation;
                lr.cached_prefix_age_s = age_s;
                lr.cached_prefix_ttl_s = ttl_s;

                cached_handle_ = std::move(handle);
                const auto& clr = *std::get<cache::LocalResponsePtr>(cached_handle_);
                const auto wire = clr.inline_wire_span(is_head);
                using_inline_l0_wire_ = true;
                inline_wire_ptr_ = wire.data();
                inline_prefix_len_ = clr.cached_prefix_len;
                prefix_off_ = 0;
                storage_off_ = 0;
                storage_end_ = wire.size();
            } else {
                cached_handle_ = std::move(handle);
                active_prefix_view_ = dynamic_prefix_;
                prefix_off_ = 0;
                storage_off_ = 0;
                storage_end_ = is_head ? sh_len : (sh_len + body_len);
            }
        }
    } else {
        build_via_header_into(via_scratch_, upstream_via, cfg.server.via_pseudonym);
        cs_scratch_.clear();
        if (cfg.cache.cache_status_header) {
            http::format_cache_status_into(cs_scratch_, http::CacheStatusInfo{
                .proxy_name = cfg.server.via_pseudonym,
                .hit = pure_hit,
                .ttl_s = pure_hit ? std::optional<int64_t>(ttl_s) : std::nullopt,
                .fwd = fwd_reason,
                .fwd_status = fwd_status,
                .stored = stored_flag,
                .collapsed = collapsed_waiter,
                .detail = eff_detail,
            });
        }
        http::format_dynamic_response_prefix_into(dynamic_prefix_, http::DynamicPrefixOptions{
            .status_code = status_code,
            .reason = reason,
            .age_s = age_s,
            .via_value = via_scratch_,
            .cache_status_value = cs_scratch_,
            .keep_alive = keep_alive_client_,
            .client_minor_version = req.minor_version,
        });
        append_observability_headers(dynamic_prefix_, emit_st, st_desc, emit_rid);
        cached_handle_ = std::move(handle);
        active_prefix_view_ = dynamic_prefix_;
        prefix_off_ = 0;
        storage_off_ = 0;
        storage_end_ = is_head ? sh_len : (sh_len + body_len);
    }

    state_ = State::FlushingClient;
    flush_to_client();
    if (state_ == State::FlushingClient) {
        // SEC2-CRIT-01 defense-in-depth: if suspended mid-prefix on inline L0 headroom, detach
        // remaining prefix bytes into per-connection dynamic_prefix_ so nothing ever aliases headroom.
        if (using_inline_l0_wire_ && storage_off_ < inline_prefix_len_) {
            const size_t rem_p = inline_prefix_len_ - storage_off_;
            dynamic_prefix_.assign(
                reinterpret_cast<const char*>(inline_wire_ptr_ + storage_off_), rem_p);
            active_prefix_view_ = dynamic_prefix_;
            prefix_off_ = 0;
            storage_off_ = 0;
            storage_end_ = is_head ? sh_len : (sh_len + body_len);
            using_inline_l0_wire_ = false;
            inline_wire_ptr_ = nullptr;
            inline_prefix_len_ = 0;
        }
        arm_timer(TimerKind::ClientWrite, cfg.limits.client_write_timeout);
    }
}

void ClientConn::serve_range_416(uint64_t total_len,
                                 bool is_l2_hit,
                                 bool is_l0,
                                 int64_t ttl_s) {
    const auto& cfg = *active_snap().cfg;
    resp_status_ = 416;
    resp_is_cache_hit_ = true;
    access_cache_label_ = is_l2_hit ? "l2_hit" : (is_l0 ? "l0_hit" : "l1_hit");
    resp_bytes_sent_ = 0;
    if ((cfg.server.access_log || cfg.server.emit_request_id_header) && req_id_len_ == 0) {
        ensure_req_id_generated();
    }

    char cr_buf[48];
    std::string_view cr_val;
    {
        std::memcpy(cr_buf, "bytes */", 8);
        if (const auto [p, ec] = std::to_chars(cr_buf + 8, cr_buf + sizeof(cr_buf), total_len);
            ec == std::errc{}) {
            cr_val = std::string_view(cr_buf, static_cast<size_t>(p - cr_buf));
        }
    }

    cs_scratch_.clear();
    if (cfg.cache.cache_status_header) {
        http::format_cache_status_into(cs_scratch_, http::CacheStatusInfo{
            .proxy_name = cfg.server.via_pseudonym,
            .hit = true,
            .ttl_s = ttl_s,
            .detail = is_l2_hit ? std::string_view("l2-hit") : std::string_view{},
        });
    }

    const bool emit_st = cfg.cache.cache_status_header;
    const bool emit_rid = client_sent_req_id_ || cfg.server.emit_request_id_header;
    if (sink_ != nullptr) {
        std::array<ResponseHeaderField, 3> extra{};
        size_t extra_n = 0;
        if (!cr_val.empty()) {
            extra[extra_n++] = ResponseHeaderField{"Content-Range", cr_val};
        }
        std::string st_val;
        if (emit_st) {
            format_server_timing_into(st_val, "HIT");
            extra[extra_n++] = ResponseHeaderField{"Server-Timing", st_val};
        }
        if (emit_rid && req_id_len_ > 0) {
            extra[extra_n++] = ResponseHeaderField{"X-Request-Id", req_id_view()};
        }
        sink_->send_local_error(416, {}, false, cs_scratch_,
                                std::span<const ResponseHeaderField>{extra.data(), extra_n});
        sink_response_done_ = true;
        finish_transaction();
        return;
    }

    consume_pending_head_materialized();
    std::string raw;
    raw.reserve(256);
    raw.append(req_head().minor_version == 0 ? "HTTP/1.0 416 Range Not Satisfiable\r\n"
                                             : "HTTP/1.1 416 Range Not Satisfiable\r\n");
    if (!cr_val.empty()) {
        raw.append("Content-Range: ");
        raw.append(cr_val);
        raw.append("\r\n");
    }
    raw.append("Content-Length: 0\r\n");
    if (!cs_scratch_.empty()) {
        raw.append("Cache-Status: ");
        raw.append(cs_scratch_);
        raw.append("\r\n");
    }
    append_observability_headers(raw, emit_st, "HIT", emit_rid);
    raw.append(keep_alive_client_ ? "Connection: keep-alive\r\n\r\n" : "Connection: close\r\n\r\n");

    if (!client_write_buf_.append(raw)) {
        destroy_self();
        return;
    }
    state_ = State::FlushingClient;
    flush_to_client();
    if (state_ == State::FlushingClient) {
        arm_timer(TimerKind::ClientWrite, cfg.limits.client_write_timeout);
    }
}

bool ClientConn::try_serve_range_from_cached(CachedPayloadHandle handle,
                                             bool is_l2_hit,
                                             int64_t age_s,
                                             int64_t ttl_s) {
    const auto& snap = active_snap();
    const auto& cfg = *snap.cfg;
    const auto& req = req_head();
    const std::string_view req_base = req_head_buf();

    uint16_t status_code = 200;
    std::string_view etag;
    std::optional<int64_t> lm_s;
    std::string_view lm_str;
    std::string_view upstream_via;
    std::span<const std::byte> stored_hdrs_wire;
    size_t sh_len = 0;
    size_t body_len = 0;
    const bool is_l0 = std::holds_alternative<cache::LocalResponsePtr>(handle);

    std::visit(
        [&](const auto& ptr) {
            using T = std::decay_t<decltype(ptr)>;
            if constexpr (!std::is_same_v<T, std::monostate>) {
                status_code = ptr->status_code;
                etag = ptr->etag;
                lm_s = ptr->last_modified_epoch_s;
                upstream_via = ptr->upstream_via;
                stored_hdrs_wire = ptr->static_headers_only();
                sh_len = ptr->static_hdr_len;
                body_len = ptr->body_len;
                if constexpr (std::is_same_v<T, std::shared_ptr<const cache::StoredResponse>>) {
                    lm_str = ptr->last_modified;
                } else {
                    lm_str = extract_header_from_static_wire(stored_hdrs_wire, "Last-Modified");
                }
            }
        },
        handle);

    if (status_code != 200) {
        return false;
    }

    // RFC 9110 §13.2.2: If-Match / If-Unmodified-Since / If-None-Match / If-Modified-Since
    // take precedence before Range / If-Range evaluation.
    const auto cond = cache::evaluate_client_conditionals(req, req_base, status_code, etag, lm_s);
    if (cond != cache::ClientConditionalAction::ServeFull) {
        serve_cached_hit(std::move(handle), is_l2_hit, false, {}, std::nullopt, false, age_s, ttl_s);
        return true;
    }

    const auto range_vals = req.all_headers(req_base, "Range");
    if (range_vals.size() != 1) {
        return false;
    }

    // RFC 9110 §13.1.5: If-Range mismatch -> ignore Range and serve full cached 200.
    if (req.has_flag(http::kHdrIfRange)) {
        const auto if_range_vals = req.all_headers(req_base, "If-Range");
        if (!if_range_vals.empty()) {
            std::optional<int64_t> cached_date_s;
            const std::string_view date_hdr =
                extract_header_from_static_wire(stored_hdrs_wire, "Date");
            if (!date_hdr.empty()) {
                cached_date_s = http::parse_http_date(date_hdr);
            }
            const bool if_range_ok =
                (if_range_vals.size() == 1) &&
                http::evaluate_if_range(if_range_vals[0], etag, lm_str, cached_date_s);
            if (!if_range_ok) {
                serve_cached_hit(std::move(handle), is_l2_hit, false, {}, std::nullopt, false,
                                 age_s, ttl_s);
                return true;
            }
        }
    }

    const auto rres = http::parse_single_byte_range(range_vals[0], body_len);
    if (rres.status == http::RangeStatus::UnsupportedMultiOrSyntax ||
        rres.status == http::RangeStatus::None) {
        return false;
    }
    if (rres.status == http::RangeStatus::Unsatisfiable) {
        serve_range_416(body_len, is_l2_hit, is_l0, ttl_s);
        return true;
    }

    // Satisfiable single byte range -> zero-copy 206 Partial Content!
    const size_t start = static_cast<size_t>(rres.start);
    const size_t range_len = static_cast<size_t>(rres.content_length());
    char cr_buf[96];
    std::string_view cr_val;
    {
        char* cur = cr_buf;
        char* const end = cr_buf + sizeof(cr_buf);
        std::memcpy(cur, "bytes ", 6);
        cur += 6;
        if (const auto [p1, ec1] = std::to_chars(cur, end, rres.start);
            ec1 == std::errc{} && p1 < end) {
            cur = p1;
            *cur++ = '-';
            if (const auto [p2, ec2] = std::to_chars(cur, end, rres.end);
                ec2 == std::errc{} && p2 < end) {
                cur = p2;
                *cur++ = '/';
                if (const auto [p3, ec3] = std::to_chars(cur, end, rres.total_len);
                    ec3 == std::errc{}) {
                    cr_val = std::string_view(cr_buf, static_cast<size_t>(p3 - cr_buf));
                }
            }
        }
    }

    resp_status_ = 206;
    resp_is_cache_hit_ = true;
    access_cache_label_ = is_l2_hit ? "l2_hit" : (is_l0 ? "l0_hit" : "l1_hit");
    resp_bytes_sent_ = range_len;

    const bool emit_st = cfg.cache.cache_status_header;
    const bool emit_rid = client_sent_req_id_ || cfg.server.emit_request_id_header;
    const std::string_view eff_detail =
        is_l2_hit ? std::string_view("l2-hit") : std::string_view{};

    build_via_header_into(via_scratch_, upstream_via, cfg.server.via_pseudonym);
    cs_scratch_.clear();
    if (cfg.cache.cache_status_header) {
        http::format_cache_status_into(cs_scratch_, http::CacheStatusInfo{
            .proxy_name = cfg.server.via_pseudonym,
            .hit = true,
            .ttl_s = ttl_s,
            .detail = eff_detail,
        });
    }

    if (sink_ != nullptr) {
        std::string st_val;
        if (emit_st) {
            format_server_timing_into(st_val, "HIT");
        }
        CachedDeliveryMeta meta;
        meta.is_l2_hit = is_l2_hit;
        meta.precomputed_age_s = age_s;
        meta.precomputed_ttl_s = ttl_s;
        meta.detail = eff_detail;
        meta.status_code = 206;
        meta.age_s = age_s;
        meta.via_value = via_scratch_;
        meta.cache_status_value = cs_scratch_;
        meta.server_timing_value = st_val;
        meta.request_id_value = (emit_rid && req_id_len_ > 0) ? req_id_view() : std::string_view{};
        meta.content_range_value = cr_val;
        meta.emit_accept_ranges_bytes = true;
        meta.is_304 = false;
        meta.is_head = false;
        meta.body_offset = start;
        meta.body_length = range_len;

        sink_->send_cached_response(std::move(handle), meta);
        sink_response_done_ = true;
        finish_transaction();
        return true;
    }

    // HTTP/1.1 zero-copy 2-iovec delivery via Path A1:
    //   iov[0] = dynamic_prefix_ (206 head + dynamic + filtered static + Content-Range + Accept-Ranges + Content-Length + \r\n)
    //   iov[1] = storage_base + sh_len + start  (length = range_len)
    http::format_dynamic_response_prefix_into(dynamic_prefix_, http::DynamicPrefixOptions{
        .status_code = 206,
        .reason = "Partial Content",
        .age_s = age_s,
        .via_value = via_scratch_,
        .cache_status_value = cs_scratch_,
        .keep_alive = keep_alive_client_,
        .client_minor_version = req.minor_version,
    });
    append_observability_headers(dynamic_prefix_, emit_st, "HIT", emit_rid);
    append_filtered_206_static_headers(dynamic_prefix_, stored_hdrs_wire);
    dynamic_prefix_.append("Accept-Ranges: bytes\r\nContent-Range: ");
    dynamic_prefix_.append(cr_val);
    dynamic_prefix_.append("\r\nContent-Length: ");
    char cl_buf[24];
    if (const auto [p, ec] = std::to_chars(cl_buf, cl_buf + sizeof(cl_buf), range_len);
        ec == std::errc{}) {
        dynamic_prefix_.append(cl_buf, static_cast<size_t>(p - cl_buf));
    }
    dynamic_prefix_.append("\r\n\r\n");

    using_inline_l0_wire_ = false;
    inline_wire_ptr_ = nullptr;
    inline_prefix_len_ = 0;
    cached_handle_ = std::move(handle);
    active_prefix_view_ = dynamic_prefix_;
    prefix_off_ = 0;
    storage_off_ = sh_len + start;
    storage_end_ = sh_len + start + range_len;

    state_ = State::FlushingClient;
    flush_to_client();
    if (state_ == State::FlushingClient) {
        arm_timer(TimerKind::ClientWrite, cfg.limits.client_write_timeout);
    }
    return true;
}

void ClientConn::send_cached_response(CachedPayloadHandle handle, const CachedDeliveryMeta& meta) {
    serve_cached_hit(std::move(handle), meta.is_l2_hit, meta.collapsed_waiter, meta.fwd_reason,
                     meta.fwd_status, meta.stored, meta.precomputed_age_s, meta.precomputed_ttl_s,
                     meta.detail);
}

bool ClientConn::send_interim_1xx(uint16_t status_code) {
    if (orphaned_ || state_ == State::Closed) return false;
    if (sink_ != nullptr) {
        return sink_->send_interim_1xx(status_code);
    }
    if (status_code == 100 && req_head().minor_version >= 1) {
        if (!client_write_buf_.append("HTTP/1.1 100 Continue\r\n\r\n")) {
            return false;
        }
        flush_to_client();
        return state_ != State::Closed && !orphaned_;
    }
    return true;
}

bool ClientConn::send_response_headers(const StreamResponseHeaders& hdrs) {
    if (orphaned_ || state_ == State::Closed) return false;
    if (sink_ != nullptr) {
        if (!sink_->send_response_headers(hdrs)) {
            return false;
        }
        if (up_) {
            up_->client_headers_sent = true;
            up_->stream_chunked_to_client = false;
        }
        if (hdrs.end_stream) {
            sink_response_done_ = true;
            finish_transaction();
        }
        return state_ != State::Closed;
    }
    const auto& req = req_head();
    std::string out;
    out.reserve(512);
    const std::string_view reason =
        hdrs.reason.empty() ? http::default_reason_phrase(hdrs.status_code) : hdrs.reason;
    out.append(req.minor_version == 0 ? "HTTP/1.0 " : "HTTP/1.1 ");
    char num_buf[24];
    if (const auto [p, ec] = std::to_chars(num_buf, num_buf + sizeof(num_buf), hdrs.status_code);
        ec == std::errc{}) {
        out.append(num_buf, static_cast<size_t>(p - num_buf));
    }
    out.push_back(' ');
    out.append(reason);
    out.append("\r\n");
    for (const auto& f : hdrs.headers) {
        out.append(f.name);
        out.append(": ");
        out.append(f.value);
        out.append("\r\n");
    }
    if (!hdrs.via_value.empty()) {
        out.append("Via: ");
        out.append(hdrs.via_value);
        out.append("\r\n");
    }
    if (!hdrs.cache_status_value.empty()) {
        out.append("Cache-Status: ");
        out.append(hdrs.cache_status_value);
        out.append("\r\n");
    }
    const bool suppress_cl =
        (hdrs.status_code == 204 || (hdrs.status_code >= 100 && hdrs.status_code <= 199));
    if (hdrs.content_length && !suppress_cl) {
        out.append("Content-Length: ");
        if (const auto [p, ec] =
                std::to_chars(num_buf, num_buf + sizeof(num_buf), *hdrs.content_length);
            ec == std::errc{}) {
            out.append(num_buf, static_cast<size_t>(p - num_buf));
        }
        out.append("\r\n");
    } else if (hdrs.stream_chunked) {
        out.append("Transfer-Encoding: chunked\r\n");
    }
    out.append(keep_alive_client_ ? "Connection: keep-alive\r\n\r\n" : "Connection: close\r\n\r\n");
    if (!client_write_buf_.append(out)) {
        return false;
    }
    if (up_) {
        up_->client_headers_sent = true;
        up_->stream_chunked_to_client = hdrs.stream_chunked;
    }
    if (hdrs.end_stream) {
        finish_response();
    }
    return state_ != State::Closed;
}

void ClientConn::consume_h2_upstream_data(size_t bytes) noexcept {
#ifdef HTTPCCACHE_ENABLE_H2
    if (!up_ || !up_->is_h2_upstream || up_->h2_stream_handle == 0 || bytes == 0) {
        return;
    }
    const size_t take = std::min(bytes, up_->h2_unconsumed_resp_bytes);
    if (take > 0) {
        up_->h2_unconsumed_resp_bytes -= take;
        try {
            worker_.h2_upstream_pool().consume_data(up_->h2_stream_handle, take);
        } catch (...) {
        }
    }
#else
    (void)bytes;
#endif
}

void ClientConn::drain_pending_body_to_sink() {
    if (!up_ || !sink_ || orphaned_ || state_ == State::Closed) return;
    auto& up = *up_;
    size_t drained = 0;
    while (up.pending_body_off < up.pending_body_buf.size() && !sink_->is_stream_backpressured()) {
        const size_t rem = up.pending_body_buf.size() - up.pending_body_off;
        const size_t take = std::min<size_t>(rem, 16 * 1024);
        const std::span<const std::byte> slice{up.pending_body_buf.data() + up.pending_body_off,
                                               take};
        if (!sink_->send_response_body_chunk(slice)) {
            destroy_self();
            return;
        }
        up.pending_body_off += take;
        drained += take;
    }
    if (up.pending_body_off >= up.pending_body_buf.size() && !up.pending_body_buf.empty()) {
        free_pending_body_buf();
    }
    if (drained > 0) {
        if (timer_kind_ == TimerKind::ClientWrite) {
            refresh_idle_progress_timer(TimerKind::ClientWrite,
                                        active_snap().cfg->limits.client_write_timeout);
        }
        consume_h2_upstream_data(drained);
    }
}

bool ClientConn::send_response_body_chunk(std::span<const std::byte> data) {
    if (orphaned_ || state_ == State::Closed) return false;
    if (data.empty()) return true;
    resp_bytes_sent_ += data.size();

    auto append_pending_bounded = [&](std::span<const std::byte> chunk) -> bool {
        if (!up_) return false;
        if (up_->pending_body_off > 0 && up_->pending_body_off >= 64 * 1024) {
            up_->pending_body_buf.erase(
                up_->pending_body_buf.begin(),
                up_->pending_body_buf.begin() + static_cast<ptrdiff_t>(up_->pending_body_off));
            up_->pending_body_off = 0;
        }
        const size_t live_pending = up_->pending_body_buf.size() - up_->pending_body_off;
        const size_t max_cap = kMaxPendingBodyBytes + up_->reserved_inflight_bytes;
        if (chunk.size() > max_cap || live_pending > max_cap - chunk.size()) {
            WorkerStats::inc(worker_.stats().client_errors);
            teardown_upstream(/*recycle_to_pool=*/false);
            destroy_self();
            return false;
        }
        up_->pending_body_buf.insert(up_->pending_body_buf.end(), chunk.begin(), chunk.end());
        return true;
    };

    if (sink_ != nullptr) {
        if (up_ && (!up_->pending_body_buf.empty() || sink_->is_stream_backpressured())) {
            if (!append_pending_bounded(data)) {
                return false;
            }
            drain_pending_body_to_sink();
            return state_ != State::Closed && !orphaned_;
        }
        if (!sink_->send_response_body_chunk(data)) {
            destroy_self();
            return false;
        }
        if (timer_kind_ == TimerKind::ClientWrite) {
            refresh_idle_progress_timer(TimerKind::ClientWrite,
                                        active_snap().cfg->limits.client_write_timeout);
        }
        if (!sink_->is_stream_backpressured()) {
            consume_h2_upstream_data(data.size());
        }
        return state_ != State::Closed && !orphaned_;
    }
    const bool chunked = up_ && up_->stream_chunked_to_client;
    const size_t needed = chunked ? (data.size() + 26) : data.size();
    if (up_ && (!up_->pending_body_buf.empty() || client_write_buf_.remaining_capacity() < needed)) {
        if (!append_pending_bounded(data)) {
            return false;
        }
        drain_pending_body_into_write_buf();
    } else if (chunked) {
        if (!append_chunk_to_iobuf(client_write_buf_, data)) {
            if (!append_pending_bounded(data)) return false;
            drain_pending_body_into_write_buf();
        }
    } else if (!client_write_buf_.append(data)) {
        if (!append_pending_bounded(data)) return false;
        drain_pending_body_into_write_buf();
    }
    // #62 PERF-02: Batch passthrough chunk writes into client_write_buf_ and only flush eagerly
    // when reaching kHighWater (or overflowing into pending_body_buf); read_from_upstream()
    // performs a single coalesced flush_to_client() per tick after consume_body().
    if (client_write_buf_.size() >= kHighWater || (up_ && !up_->pending_body_buf.empty())) {
        flush_to_client();
    }
    return state_ != State::Closed && !orphaned_;
}

void ClientConn::finish_response() {
    if (orphaned_ || state_ == State::Closed) return;
    if (sink_ != nullptr) {
        if (up_ && !up_->pending_body_buf.empty()) {
            drain_pending_body_to_sink();
            if (state_ == State::Closed || orphaned_) return;
            if (up_ && !up_->pending_body_buf.empty()) {
                state_ = State::FlushingClient;
                const auto write_to = active_snap().cfg->limits.client_write_timeout;
                if (up_->stream_deadline_ns > 0) {
                    const MonotonicNs now_ns = worker_.reactor().cached_mono_ns();
                    const MonotonicNs cand = sat_add_ms(now_ns, write_to);
                    last_progress_refresh_ns_ = now_ns;
                    arm_timer_deadline(TimerKind::ClientWrite,
                                       std::min(cand, up_->stream_deadline_ns));
                } else {
                    arm_timer(TimerKind::ClientWrite, write_to);
                }
                return;
            }
        }
        sink_->finish_response();
        sink_response_done_ = true;
        finish_transaction();
        return;
    }
    if (up_ && up_->stream_chunked_to_client) {
        if (!up_->pending_body_buf.empty() || !client_write_buf_.append(http::kFinalChunk)) {
            up_->pending_final_chunk = true;
        }
    }
    state_ = State::FlushingClient;
    flush_to_client();
    if (state_ == State::FlushingClient) {
        const auto write_to = active_snap().cfg->limits.client_write_timeout;
        if (up_ && up_->stream_deadline_ns > 0) {
            const MonotonicNs now_ns = worker_.reactor().cached_mono_ns();
            const MonotonicNs cand = sat_add_ms(now_ns, write_to);
            last_progress_refresh_ns_ = now_ns;
            arm_timer_deadline(TimerKind::ClientWrite, std::min(cand, up_->stream_deadline_ns));
        } else {
            arm_timer(TimerKind::ClientWrite, write_to);
        }
    }
}

void ClientConn::send_local_error(uint16_t status,
                                  std::string_view body,
                                  bool keep_alive,
                                  std::string_view cache_status,
                                  std::span<const ResponseHeaderField> extra_headers) {
    consume_pending_head_materialized();
    if (orphaned_) {
        destroy_self();
        return;
    }
    const auto& cfg = *active_snap().cfg;
    const bool head_only = (req_head().method == http::Method::Head);
    resp_status_ = status;
    resp_is_cache_hit_ = false;
    access_cache_label_ = "local_error";
    resp_bytes_sent_ = head_only ? 0u : body.size();
    if ((cfg.server.access_log || cfg.server.emit_request_id_header) && req_id_len_ == 0) {
        ensure_req_id_generated();
    }
    if (debug_log_enabled() && !cfg.server.access_log) [[unlikely]] {
        const MonotonicNs now_ns = worker_.reactor().cached_mono_ns();
        const int64_t dur_us = req_start_mono_ns_ > 0
                                   ? std::max<int64_t>(0, (now_ns - req_start_mono_ns_) / 1000LL)
                                   : 0;
        const std::string_view host_sv =
            target_.normalized_authority.empty() ? std::string_view("-")
                                                 : std::string_view(target_.normalized_authority);
        log_debug("access",
                  "worker={} peer={} method={} host={} uri={} status={} cache=local_error dur_us={}",
                  worker_.id(), peer_ip_, http::to_string(req_head().method),
                  format_logfmt_value(host_sv), format_safe_log_uri(target_.target_uri),
                  status, dur_us);
    }
    keep_alive_client_ = keep_alive;

    if (sink_ != nullptr) {
        std::vector<ResponseHeaderField> extra(extra_headers.begin(), extra_headers.end());
        std::string st_val;
        if (cfg.cache.cache_status_header) {
            format_server_timing_into(st_val, "MISS");
            extra.push_back(ResponseHeaderField{"Server-Timing", st_val});
        }
        if ((client_sent_req_id_ || cfg.server.emit_request_id_header) && req_id_len_ > 0) {
            extra.push_back(ResponseHeaderField{"X-Request-Id", req_id_view()});
        }
        sink_->send_local_error(status, body, false, cache_status, extra);
        sink_response_done_ = true;
        finish_transaction();
        return;
    }

    // SEC4-HIGH-02: Omit local error body bytes on HEAD responses per RFC 9112 §6.3 Rule 1.
    std::string raw =
        http::format_local_response(status, body, keep_alive, cache_status, head_only);
    if (!extra_headers.empty()) {
        if (const size_t pos = raw.find("\r\n\r\n"); pos != std::string::npos) {
            std::string extra_str;
            for (const auto& h : extra_headers) {
                extra_str.append(h.name);
                extra_str.append(": ");
                extra_str.append(h.value);
                extra_str.append("\r\n");
            }
            raw.insert(pos + 2, extra_str);
        }
    }
    insert_observability_headers_before_body(
        raw, cfg.cache.cache_status_header, "MISS",
        client_sent_req_id_ || cfg.server.emit_request_id_header);
    // SEC3-HIGH-02: Never discard buffered partial 100 Continue bytes; append cleanly or close.
    if (!client_write_buf_.append(raw)) {
        destroy_self();
        return;
    }
    state_ = State::FlushingClient;
    flush_to_client();
    if (state_ == State::FlushingClient) {
        arm_timer(TimerKind::ClientWrite, worker_.snapshot()->cfg->limits.client_write_timeout);
    }
}

void ClientConn::flush_to_client() {
    if (orphaned_ || state_ == State::Closed) return;

    // SEC3-HIGH-02: If any interim bytes (e.g. 100 Continue) sit in client_write_buf_, drain them
    // completely BEFORE entering Path A0/A1 so cached/304 responses never interleave mid-line!
    const bool has_cached_payload =
        using_inline_l0_wire_ || !std::holds_alternative<std::monostate>(cached_handle_);
    if (has_cached_payload && !client_write_buf_.empty()) [[unlikely]] {
        size_t interim_written = 0;
        while (!client_write_buf_.empty()) {
            const auto span = client_write_buf_.readable();
            struct iovec iov{};
            iov.iov_base = const_cast<std::byte*>(span.data());
            iov.iov_len = span.size();
            const auto io = client_writev(std::span<const struct iovec>{&iov, 1});
            if (io.status == net::IoStatus::Ok) {
                client_want_read_for_write_ = false;
                client_write_buf_.consume(io.bytes);
                interim_written += io.bytes;
                if (io.bytes < span.size()) break;
            } else if (io.status == net::IoStatus::WouldBlock ||
                       io.status == net::IoStatus::WantWrite) {
                client_want_read_for_write_ = false;
                break;
            } else if (io.status == net::IoStatus::WantRead) {
                client_want_read_for_write_ = true;
                break;
            } else {
                destroy_self();
                return;
            }
        }
        if (interim_written > 0 && timer_kind_ == TimerKind::ClientWrite) {
            refresh_idle_progress_timer(TimerKind::ClientWrite,
                                        active_snap().cfg->limits.client_write_timeout);
        }
        if (!client_write_buf_.empty()) {
            update_client_interest();
            return;
        }
    }

    // Path A0 (PERF2-01 + PERF5-M1): Single contiguous ::send() for L0 inline-headroom hits.
    if (using_inline_l0_wire_) [[likely]] {
        constexpr size_t kMaxTickWriteBytes = 512 * 1024;
        size_t written_this_tick = 0;
        bool retried_short = false;

        while (storage_off_ < storage_end_) {
            const size_t req_len = storage_end_ - storage_off_;
            struct iovec iov{};
            iov.iov_base = const_cast<std::byte*>(inline_wire_ptr_ + storage_off_);
            iov.iov_len = req_len;

            const auto io = client_writev(std::span<const struct iovec>{&iov, 1});
            if (io.status == net::IoStatus::Ok) {
                client_want_read_for_write_ = false;
                storage_off_ += io.bytes;
                written_this_tick += io.bytes;
                if (written_this_tick >= kMaxTickWriteBytes) {
                    break;
                }
                if (io.bytes < req_len) {
                    if (!is_plain_tcp_ && io.bytes > 0) {
                        continue;
                    }
                    if (!retried_short && req_len >= 32 * 1024 && io.bytes > 0) {
                        retried_short = true;
                        continue;
                    }
                    break;
                }
            } else if (io.status == net::IoStatus::WouldBlock ||
                       io.status == net::IoStatus::WantWrite) {
                client_want_read_for_write_ = false;
                break;
            } else if (io.status == net::IoStatus::WantRead) {
                client_want_read_for_write_ = true;
                break;
            } else {
                destroy_self();
                return;
            }
        }

        if (storage_off_ == storage_end_) [[likely]] {
            using_inline_l0_wire_ = false;
            inline_wire_ptr_ = nullptr;
            inline_prefix_len_ = 0;
            cached_handle_ = std::monostate{};
            finish_transaction();
            return;
        }
        if (written_this_tick > 0 && timer_kind_ == TimerKind::ClientWrite) {
            refresh_idle_progress_timer(TimerKind::ClientWrite,
                                        active_snap().cfg->limits.client_write_timeout);
        }
        update_client_interest();
        return;
    }

    // Path A1: 2-iovec writev for L1 / dynamic-prefix cached responses
    if (!std::holds_alternative<std::monostate>(cached_handle_)) {
        const std::byte* storage_base = nullptr;
        std::visit(
            [&](const auto& ptr) {
                using T = std::decay_t<decltype(ptr)>;
                if constexpr (std::is_same_v<T, cache::LocalResponsePtr>) {
                    storage_base = ptr->static_headers_and_body().data();
                } else if constexpr (std::is_same_v<T, std::shared_ptr<const cache::StoredResponse>>) {
                    storage_base = ptr->storage.get();
                }
            },
            cached_handle_);

        constexpr size_t kMaxTickWriteBytes = 512 * 1024;
        size_t written_this_tick = 0;
        bool retried_short = false;

        while (prefix_off_ < active_prefix_view_.size() || storage_off_ < storage_end_) {
            std::array<struct iovec, 2> iovs{};
            size_t count = 0;
            size_t req_len = 0;
            if (prefix_off_ < active_prefix_view_.size()) {
                const size_t n = active_prefix_view_.size() - prefix_off_;
                iovs[count].iov_base = const_cast<char*>(active_prefix_view_.data() + prefix_off_);
                iovs[count].iov_len = n;
                req_len += n;
                ++count;
            }
            if (storage_off_ < storage_end_) {
                const size_t n = storage_end_ - storage_off_;
                iovs[count].iov_base = const_cast<std::byte*>(storage_base + storage_off_);
                iovs[count].iov_len = n;
                req_len += n;
                ++count;
            }

            const auto io = client_writev(std::span<const struct iovec>{iovs.data(), count});
            if (io.status == net::IoStatus::Ok) {
                client_want_read_for_write_ = false;
                size_t rem = io.bytes;
                written_this_tick += io.bytes;
                if (prefix_off_ < active_prefix_view_.size()) {
                    const size_t p_take = std::min(rem, active_prefix_view_.size() - prefix_off_);
                    prefix_off_ += p_take;
                    rem -= p_take;
                }
                if (rem > 0 && storage_off_ < storage_end_) {
                    const size_t s_take = std::min(rem, storage_end_ - storage_off_);
                    storage_off_ += s_take;
                }
                if (written_this_tick >= kMaxTickWriteBytes) {
                    break;
                }
                if (io.bytes < req_len) {
                    if (!is_plain_tcp_ && io.bytes > 0) {
                        continue;
                    }
                    if (!retried_short && req_len >= 32 * 1024 && io.bytes > 0) {
                        retried_short = true;
                        continue;
                    }
                    break;
                }
            } else if (io.status == net::IoStatus::WouldBlock ||
                       io.status == net::IoStatus::WantWrite) {
                client_want_read_for_write_ = false;
                break;
            } else if (io.status == net::IoStatus::WantRead) {
                client_want_read_for_write_ = true;
                break;
            } else {
                destroy_self();
                return;
            }
        }

        if (prefix_off_ == active_prefix_view_.size() && storage_off_ == storage_end_) {
            active_prefix_view_ = {};
            cached_handle_ = std::monostate{};
            finish_transaction();
            return;
        }
        if (written_this_tick > 0 && timer_kind_ == TimerKind::ClientWrite) {
            refresh_idle_progress_timer(TimerKind::ClientWrite,
                                        active_snap().cfg->limits.client_write_timeout);
        }
        update_client_interest();
        return;
    }

    // Path B: Buffered stream / pending passthrough body / local error writev
    if (up_) {
        drain_pending_body_into_write_buf();
    }

    constexpr size_t kMaxTickWriteBytesB = 512 * 1024;
    size_t written_this_tick_b = 0;
    while (!client_write_buf_.empty()) {
        const auto span = client_write_buf_.readable();
        struct iovec iov{};
        iov.iov_base = const_cast<std::byte*>(span.data());
        iov.iov_len = span.size();

        const auto io = client_writev(std::span<const struct iovec>{&iov, 1});
        if (io.status == net::IoStatus::Ok) {
            client_want_read_for_write_ = false;
            client_write_buf_.consume(io.bytes);
            written_this_tick_b += io.bytes;
            if (up_ && (!up_->pending_body_buf.empty() || up_->pending_final_chunk)) {
                drain_pending_body_into_write_buf();
            }
            if (io.bytes < span.size() || written_this_tick_b >= kMaxTickWriteBytesB) break;
        } else if (io.status == net::IoStatus::WouldBlock ||
                   io.status == net::IoStatus::WantWrite) {
            client_want_read_for_write_ = false;
            break;
        } else if (io.status == net::IoStatus::WantRead) {
            client_want_read_for_write_ = true;
            break;
        } else {
            close_client_side_or_orphan();
            return;
        }
    }

    if (written_this_tick_b > 0 && timer_kind_ == TimerKind::ClientWrite) {
        refresh_idle_progress_timer(TimerKind::ClientWrite,
                                    active_snap().cfg->limits.client_write_timeout);
    }

    // v3.0.1 (#205 #4): Replenish H2 upstream manual flow-control window only as bytes actually
    // drain out of pending_body_buf / client_write_buf_ toward the client socket.
    if (up_ && up_->is_h2_upstream && up_->h2_stream_handle != 0 &&
        up_->h2_unconsumed_resp_bytes > 0) {
        const size_t pending_rem =
            (up_->pending_body_buf.size() > up_->pending_body_off)
                ? (up_->pending_body_buf.size() - up_->pending_body_off)
                : 0u;
        if (pending_rem == 0 && client_write_buf_.size() < kHighWater) {
            consume_h2_upstream_data(up_->h2_unconsumed_resp_bytes);
        } else {
            const size_t buffered_now = pending_rem + client_write_buf_.size();
            if (up_->h2_unconsumed_resp_bytes > buffered_now) {
                consume_h2_upstream_data(up_->h2_unconsumed_resp_bytes - buffered_now);
            }
        }
    }

    if ((state_ == State::StreamingUpstreamBody || state_ == State::ReadingUpstreamHeaders) &&
        up_ && up_->pending_body_buf.empty() && client_write_buf_.size() <= kLowWater) {
        update_upstream_interest();
        if (state_ == State::Closed) return;
    }

    if (state_ == State::FlushingClient && client_write_buf_.empty() &&
        (!up_ || (up_->pending_body_buf.empty() && !up_->pending_final_chunk))) {
        finish_transaction();
        return;
    }

    update_client_interest();
}

} // namespace httpccache::proxy
