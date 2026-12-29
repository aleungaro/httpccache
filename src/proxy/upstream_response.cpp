#include "proxy/client_conn.hpp"

#include "http/date.hpp"
#include "http/serializer.hpp"
#include "proxy/client_conn_internal.hpp"
#include "proxy/worker.hpp"
#include "util/logger.hpp"
#include "util/string_util.hpp"

#include <algorithm>
#include <charconv>

namespace httpccache::proxy {

using namespace detail;

bool ClientConn::try_handle_passthrough_client_conditionals() {
    if (!up_ || orphaned_ || !up_->stripped_client_conditionals) {
        return false;
    }
    const auto& resp = up_->resp_parser.head();
    if (resp.status_code != 200) {
        return false;
    }
    const auto& req = req_head();
    const std::string_view req_base = req_head_buf();
    const std::string_view resp_base = up_->resp_parser.head_buf();

    const std::string_view etag = resp.find_header(resp_base, "ETag").value_or("");
    std::optional<int64_t> lm_s;
    if (const auto lm_hdr = resp.find_header(resp_base, "Last-Modified")) {
        lm_s = http::parse_http_date(*lm_hdr);
    }
    const auto cond = cache::evaluate_client_conditionals(req, req_base, 200, etag, lm_s);
    if (cond == cache::ClientConditionalAction::ServeFull) {
        return false;
    }

    const auto& snap = active_snap();
    const auto& cfg = *snap.cfg;
    const bool body_done = (up_->resp_parser.state() == http::HttpParser::State::Complete);
    const bool recycle = body_done && resp.keep_alive &&
                         resp.framing != http::BodyFraming::CloseDelimited &&
                         up_->upstream_req_body_done && !up_->upstream_no_recycle &&
                         up_->upstream_write_buf.empty() && up_->upstream_read_buf.empty() &&
                         !worker_.is_draining();
    if (up_->upstream_started_in_balancer) {
        const MonotonicNs now_ns = worker_.reactor().cached_mono_ns();
        const double rtt_us =
            static_cast<double>(std::max<MonotonicNs>(1, now_ns - up_->upstream_start_mono_ns)) /
            1000.0;
        worker_.balancer().on_request_done(
            up_->backend_id, up_->backend_endpoint_key, /*failure=*/false, rtt_us,
            snap.clusters[cluster_idx_].cfg, now_ns, snap.generation, up_->is_half_open_probe,
            up_->backend_shared_health);
        up_->upstream_started_in_balancer = false;
        up_->is_half_open_probe = false;
        up_->backend_shared_health = nullptr;
    }
    free_cache_body_buf();
    if (up_->reserved_inflight_bytes > 0) {
        worker_.cache_mgr().release_inflight_bytes(up_->reserved_inflight_bytes);
        up_->reserved_inflight_bytes = 0;
    }

    if (cond == cache::ClientConditionalAction::Return412) {
        teardown_upstream(recycle);
        send_local_error(412, "Precondition Failed\n", keep_alive_client_);
        return true;
    }

    std::vector<http::OwnedHeader> hdrs_304;
    std::string upstream_via;
    for (const auto& h : resp.headers) {
        const std::string_view n = h.name.view(resp_base);
        const std::string_view v = h.value.view(resp_base);
        if (ascii_iequals(n, "Via")) {
            if (!upstream_via.empty()) upstream_via.append(", ");
            upstream_via.append(v);
        } else if (cache::LocalResponse::is_304_relevant_header(n)) {
            hdrs_304.push_back(http::OwnedHeader{.name = std::string(n), .value = std::string(v)});
        }
    }
    build_via_header_into(via_scratch_, upstream_via, cfg.server.via_pseudonym);
    cs_scratch_.clear();
    if (cfg.cache.cache_status_header) {
        http::format_cache_status_into(cs_scratch_, http::CacheStatusInfo{
            .proxy_name = cfg.server.via_pseudonym,
            .hit = false,
            .fwd = up_->stale_entry ? "stale" : "miss",
            .fwd_status = 200,
        });
    }
    resp_status_ = 304;
    resp_is_cache_hit_ = false;
    access_cache_label_ = "miss";
    resp_bytes_sent_ = 0;
    const bool emit_st = cfg.cache.cache_status_header;
    const bool emit_rid = client_sent_req_id_ || cfg.server.emit_request_id_header;
    if (sink_ != nullptr) {
        std::vector<ResponseHeaderField> fields;
        fields.reserve(hdrs_304.size() + 1);
        fields.push_back(ResponseHeaderField{"Age", "0"});
        for (const auto& h : hdrs_304) {
            fields.push_back(ResponseHeaderField{h.name, h.value});
        }
        std::string st_val;
        if (emit_st) {
            format_server_timing_into(st_val, "MISS");
        }
        StreamResponseHeaders s_hdrs;
        s_hdrs.status_code = 304;
        s_hdrs.reason = "Not Modified";
        s_hdrs.headers = fields;
        s_hdrs.via_value = via_scratch_;
        s_hdrs.cache_status_value = cs_scratch_;
        s_hdrs.server_timing_value = st_val;
        s_hdrs.request_id_value =
            (emit_rid && req_id_len_ > 0) ? req_id_view() : std::string_view{};
        s_hdrs.end_stream = true;
        teardown_upstream(recycle);
        if (!sink_->send_response_headers(s_hdrs)) {
            destroy_self();
            return true;
        }
        sink_response_done_ = true;
        finish_transaction();
        return true;
    }
    std::string raw304 = cache::format_cached_304_response(
        hdrs_304, /*age_s=*/0, via_scratch_, cs_scratch_, keep_alive_client_, req.minor_version);
    insert_observability_headers_before_body(raw304, emit_st, "MISS", emit_rid);
    teardown_upstream(recycle);
    if (!client_write_buf_.append(raw304)) {
        destroy_self();
        return true;
    }
    state_ = State::FlushingClient;
    flush_to_client();
    if (state_ == State::FlushingClient) {
        arm_timer(TimerKind::ClientWrite, cfg.limits.client_write_timeout);
    }
    return true;
}

bool ClientConn::append_passthrough_response_headers(std::string_view fwd_reason,
                                                     bool include_content_length) {
    auto& up = *up_;
    const auto& cfg = *active_snap().cfg;
    const auto& req = req_head();
    const auto& resp = up.resp_parser.head();
    const std::string_view resp_base = up.resp_parser.head_buf();

    const auto nominated = http::collect_connection_nominated(resp, resp_base);
    auto is_nom = [&](std::string_view n) {
        for (const auto& s : nominated) {
            if (ascii_iequals(s, n)) return true;
        }
        return false;
    };

    cs_scratch_.clear();
    if (cfg.cache.cache_status_header) {
        http::format_cache_status_into(cs_scratch_, http::CacheStatusInfo{
            .proxy_name = cfg.server.via_pseudonym,
            .fwd = fwd_reason,
            .fwd_status = resp.status_code,
        });
    }

    const bool emit_req_id = client_sent_req_id_ || cfg.server.emit_request_id_header;
    const std::string_view reason =
        resp.reason.empty() ? http::default_reason_phrase(resp.status_code)
                            : resp.reason.view(resp_base);
    const std::string_view st_desc =
        (req_cache_mode_ == cache::RequestCacheMode::Bypass) ? "PASS" : "MISS";

    if (sink_ != nullptr) {
        std::vector<ResponseHeaderField> fields;
        fields.reserve(resp.headers.size());
        std::string up_via;
        for (const auto& h : resp.headers) {
            const std::string_view name = h.name.view(resp_base);
            const std::string_view val = h.value.view(resp_base);
            if (http::is_fixed_hop_by_hop(name) || (!nominated.empty() && is_nom(name)) ||
                is_proxy_internal_response_header(name) || ascii_iequals(name, "Content-Length") ||
                (emit_req_id && ascii_iequals(name, "X-Request-Id"))) {
                continue;
            }
            if (ascii_iequals(name, "Via")) {
                if (!up_via.empty()) up_via.append(", ");
                up_via.append(val);
                continue;
            }
            fields.push_back(ResponseHeaderField{name, val});
        }
        build_via_header_into(via_scratch_, up_via, cfg.server.via_pseudonym);
        std::string st_val;
        if (cfg.cache.cache_status_header) {
            format_server_timing_into(st_val, st_desc);
        }
        resp_status_ = resp.status_code;
        resp_is_cache_hit_ = false;
        access_cache_label_ =
            (req_cache_mode_ == cache::RequestCacheMode::Bypass) ? "bypass" : "miss";
        resp_bytes_sent_ = 0;

        const bool suppress_cl =
            (resp.status_code == 204 || (resp.status_code >= 100 && resp.status_code <= 199));
        StreamResponseHeaders s_hdrs;
        s_hdrs.status_code = resp.status_code;
        s_hdrs.reason = reason;
        s_hdrs.headers = fields;
        s_hdrs.via_value = via_scratch_;
        s_hdrs.cache_status_value = cs_scratch_;
        s_hdrs.server_timing_value = st_val;
        s_hdrs.request_id_value =
            (emit_req_id && req_id_len_ > 0) ? req_id_view() : std::string_view{};
        if (include_content_length && resp.has_content_length && !suppress_cl) {
            s_hdrs.content_length = resp.content_length;
        }
        s_hdrs.stream_chunked = false;
        s_hdrs.end_stream = false;
        if (!sink_->send_response_headers(s_hdrs)) {
            return false;
        }
        up.client_headers_sent = true;
        return true;
    }

    auto& hdrs = up.passthrough_hdr_scratch;
    hdrs.clear();
    if (hdrs.capacity() < 512) hdrs.reserve(512);
    hdrs.append(req.minor_version == 0 ? "HTTP/1.0 " : "HTTP/1.1 ");
    char num_buf[24];
    if (const auto [p, ec] = std::to_chars(num_buf, num_buf + sizeof(num_buf), resp.status_code);
        ec == std::errc{}) {
        hdrs.append(num_buf, static_cast<size_t>(p - num_buf));
    }
    hdrs.push_back(' ');
    hdrs.append(reason);
    hdrs.append("\r\n");

    std::string up_via;
    for (const auto& h : resp.headers) {
        const std::string_view name = h.name.view(resp_base);
        const std::string_view val = h.value.view(resp_base);
        if (http::is_fixed_hop_by_hop(name) || (!nominated.empty() && is_nom(name)) ||
            is_proxy_internal_response_header(name) || ascii_iequals(name, "Content-Length") ||
            (emit_req_id && ascii_iequals(name, "X-Request-Id"))) {
            continue;
        }
        if (ascii_iequals(name, "Via")) {
            if (!up_via.empty()) up_via.append(", ");
            up_via.append(val);
            continue;
        }
        hdrs.append(name);
        hdrs.append(": ");
        hdrs.append(val);
        hdrs.append("\r\n");
    }
    build_via_header_into(via_scratch_, up_via, cfg.server.via_pseudonym);
    hdrs.append("Via: ");
    hdrs.append(via_scratch_);
    hdrs.append("\r\n");
    if (!cs_scratch_.empty()) {
        hdrs.append("Cache-Status: ");
        hdrs.append(cs_scratch_);
        hdrs.append("\r\n");
    }
    const bool suppress_cl =
        (resp.status_code == 204 || (resp.status_code >= 100 && resp.status_code <= 199));
    if (include_content_length && resp.has_content_length && !suppress_cl) {
        hdrs.append("Content-Length: ");
        if (const auto [p, ec] =
                std::to_chars(num_buf, num_buf + sizeof(num_buf), resp.content_length);
            ec == std::errc{}) {
            hdrs.append(num_buf, static_cast<size_t>(p - num_buf));
        }
        hdrs.append("\r\n");
    } else if (up.stream_chunked_to_client) {
        hdrs.append("Transfer-Encoding: chunked\r\n");
    }
    resp_status_ = resp.status_code;
    resp_is_cache_hit_ = false;
    access_cache_label_ = (req_cache_mode_ == cache::RequestCacheMode::Bypass) ? "bypass" : "miss";
    resp_bytes_sent_ = 0;
    append_observability_headers(
        hdrs, cfg.cache.cache_status_header, st_desc, emit_req_id);
    hdrs.append(keep_alive_client_ ? "Connection: keep-alive\r\n\r\n" : "Connection: close\r\n\r\n");

    if (!client_write_buf_.append(hdrs)) {
        return false;
    }
    up.client_headers_sent = true;
    return true;
}

void ClientConn::handle_upstream_headers() {
    auto& up = *up_;
    const auto& snap = active_snap();
    const auto& cfg = *snap.cfg;
    const auto& req = req_head();
    const std::string_view req_base = req_head_buf();
    const auto& resp = up.resp_parser.head();
    const std::string_view resp_base = up.resp_parser.head_buf();

    // Opt-in WebSocket 101 Switching Protocols upgrade handoff -> State::Tunneling.
    if (resp.status_code == 101) {
        if (!ws_upgrade_requested_ || orphaned_ || sink_ != nullptr) {
            handle_upstream_io_error(false);
            return;
        }
        const auto client_ws_key = req.find_header(req_base, "Sec-WebSocket-Key");
        if (!client_ws_key || !http::is_valid_websocket_key(*client_ws_key)) {
            handle_upstream_io_error(false);
            return;
        }
        const std::string expected_accept = http::compute_websocket_accept(*client_ws_key);

        bool has_ws_upgrade = false;
        bool has_conn_upgrade = false;
        size_t accept_count = 0;
        bool accept_matched = false;
        for (const auto& h : resp.headers) {
            const std::string_view name = h.name.view(resp_base);
            const std::string_view val = trim_ows(h.value.view(resp_base));
            if (ascii_iequals(name, "Upgrade")) {
                if (ascii_iequals(val, "websocket")) {
                    has_ws_upgrade = true;
                } else {
                    handle_upstream_io_error(false);
                    return;
                }
            } else if (ascii_iequals(name, "Connection")) {
                size_t pos = 0;
                while (pos < val.size()) {
                    const size_t comma = val.find(',', pos);
                    const std::string_view tok = trim_ows(
                        comma == std::string_view::npos ? val.substr(pos)
                                                        : val.substr(pos, comma - pos));
                    if (ascii_iequals(tok, "upgrade")) {
                        has_conn_upgrade = true;
                    }
                    if (comma == std::string_view::npos) break;
                    pos = comma + 1;
                }
            } else if (ascii_iequals(name, "Sec-WebSocket-Accept")) {
                ++accept_count;
                accept_matched = (val == expected_accept);
            }
        }
        if (!has_ws_upgrade || !has_conn_upgrade || accept_count != 1 || !accept_matched) {
            handle_upstream_io_error(false);
            return;
        }

        const auto conn_nominated = http::collect_connection_nominated(resp, resp_base);
        auto is_nominated = [&](std::string_view name) noexcept {
            for (const auto& n : conn_nominated) {
                if (ascii_iequals(n, name)) return true;
            }
            return false;
        };

        if (up.upstream_started_in_balancer) {
            const MonotonicNs now_mono = worker_.reactor().cached_mono_ns();
            const double rtt_us =
                static_cast<double>(
                    std::max<MonotonicNs>(1, now_mono - up.upstream_start_mono_ns)) /
                1000.0;
            worker_.balancer().on_request_done(
                up.backend_id, up.backend_endpoint_key, /*failure=*/false, rtt_us,
                snap.clusters[cluster_idx_].cfg, now_mono, snap.generation, up.is_half_open_probe,
                up.backend_shared_health);
            up.upstream_started_in_balancer = false;
            up.is_half_open_probe = false;
            up.backend_shared_health = nullptr;
        }

        auto& hdrs = up.passthrough_hdr_scratch;
        hdrs.clear();
        if (hdrs.capacity() < 512) hdrs.reserve(512);
        const std::string_view reason =
            resp.reason.empty() ? std::string_view("Switching Protocols")
                                : resp.reason.view(resp_base);
        hdrs.append("HTTP/1.1 101 ");
        hdrs.append(reason);
        hdrs.append("\r\n");
        for (const auto& h : resp.headers) {
            const std::string_view name = h.name.view(resp_base);
            const std::string_view val = h.value.view(resp_base);
            if (http::is_fixed_hop_by_hop(name) || is_proxy_internal_response_header(name)) {
                continue;
            }
            if (!conn_nominated.empty() && !ascii_istarts_with(name, "Sec-WebSocket-") &&
                is_nominated(name)) {
                continue;
            }
            hdrs.append(name);
            hdrs.append(": ");
            hdrs.append(val);
            hdrs.append("\r\n");
        }
        hdrs.append("Upgrade: websocket\r\nConnection: Upgrade\r\n\r\n");
        if (!client_write_buf_.append(hdrs)) {
            teardown_upstream(false);
            destroy_self();
            return;
        }
        up.client_headers_sent = true;
        resp_status_ = 101;
        resp_is_cache_hit_ = false;
        access_cache_label_ = "websocket";
        resp_bytes_sent_ = 0;
        enter_websocket_tunnel();
        return;
    }

    // Relay 1xx interim responses (SEC-17, SEC-20, SEC2-MED-04: cap at 8 consecutive 1xx).
    if (resp.status_code >= 100 && resp.status_code <= 199) {
        if (++up.interim_1xx_count > 8) {
            handle_upstream_io_error(false);
            return;
        }
        if (resp.status_code == 100 && req.minor_version >= 1 && !orphaned_) {
            if (!send_interim_1xx(100)) {
                teardown_upstream(false);
                destroy_self();
                return;
            }
            if (state_ == State::Closed || !up_) return;
        }
        up.resp_parser.reset(http::HttpParser::Mode::Response, req.method == http::Method::Head);
        if (ws_upgrade_requested_) {
            up.resp_parser.set_allow_101(true);
        }
        if (up.upstream_req_body_done && up.upstream_write_buf.empty()) {
            state_ = State::ReadingUpstreamHeaders;
        }
        return;
    }

    // SEC-01 + GAP-MED-06: Force Connection: close on client, stop flushing unsent request bytes,
    // and forbid recycling upstream socket if upstream replied before client body finished!
    if (!up.upstream_req_body_done || !up.upstream_write_buf.empty()) {
        keep_alive_client_ = false;
        up.upstream_write_buf.clear();
        up.upstream_no_recycle = true;
    }

    // RFC 9111 §4.4: unsafe method returning 2xx/3xx invalidates target + Location/Content-Location.
    if (!http::is_safe_method(req.method) && resp.status_code >= 200 && resp.status_code <= 399) {
        const bool include_head = worker_.cache_mgr().l1().has_seen_head_entries();
        size_t invalidated_count = 0;
        if (!resp.has_flag(http::kHdrLocation | http::kHdrContentLocation)) [[likely]] {
            if (include_head && !route_query_policy_.is_identity()) {
                cache::normalize_target_uri_query_into(
                    norm_uri_scratch_, target_.target_uri, route_query_policy_);
                cache::build_primary_key_into(primary_key_, http::Method::Get, target_.scheme,
                                              target_.normalized_authority, norm_uri_scratch_);
                worker_.cache_mgr().invalidate_keys(
                    std::span<const cache::PrimaryKey>{&primary_key_, 1}, &worker_.stats());
                cache::build_primary_key_into(get_key_, http::Method::Head, target_.scheme,
                                              target_.normalized_authority, norm_uri_scratch_);
                worker_.cache_mgr().invalidate_keys(
                    std::span<const cache::PrimaryKey>{&get_key_, 1}, &worker_.stats());
                invalidated_count = 2;
            } else {
                cache::build_primary_key_into(primary_key_, http::Method::Get, target_.scheme,
                                              target_.normalized_authority, target_.target_uri,
                                              route_query_policy_);
                worker_.cache_mgr().invalidate_keys(
                    std::span<const cache::PrimaryKey>{&primary_key_, 1}, &worker_.stats());
                invalidated_count = 1;
                if (include_head) {
                    cache::build_primary_key_into(get_key_, http::Method::Head, target_.scheme,
                                                  target_.normalized_authority, target_.target_uri);
                    worker_.cache_mgr().invalidate_keys(
                        std::span<const cache::PrimaryKey>{&get_key_, 1}, &worker_.stats());
                    invalidated_count = 2;
                }
            }
        } else {
            const std::string_view stripped_pfx =
                route_strip_prefix_ ? route_matched_prefix_ : std::string_view{};
            auto keys = cache::collect_invalidation_keys(
                req.method, resp.status_code, target_, resp, resp_base, include_head, stripped_pfx);
            // v2.2.0: Normalize query strings in invalidation keys according to each target URI's
            // matching route QueryKeyPolicy so POST/PUT/DELETE invalidations hit normalized cache keys.
            for (auto& k : keys) {
                const std::string_view raw = k.raw;
                const size_t n1 = raw.find('\0');
                if (n1 == std::string_view::npos) continue;
                const size_t n2 = raw.find('\0', n1 + 1);
                if (n2 == std::string_view::npos) continue;
                const size_t n3 = raw.find('\0', n2 + 1);
                if (n3 == std::string_view::npos) continue;
                const std::string_view k_uri = raw.substr(n3 + 1);
                std::string_view k_path = k_uri;
                if (const size_t qpos = k_path.find('?'); qpos != std::string_view::npos) {
                    k_path = k_path.substr(0, qpos);
                }
                const std::string_view k_host = raw.substr(n2 + 1, n3 - n2 - 1);
                const auto meta = snap.routes.match(k_host, k_path);
                if (meta && !meta->query_key_policy.is_identity()) {
                    const std::string_view k_method_sv = raw.substr(0, n1);
                    const http::Method k_method =
                        (k_method_sv == "HEAD") ? http::Method::Head : http::Method::Get;
                    const std::string_view k_scheme = raw.substr(n1 + 1, n2 - n1 - 1);
                    k = cache::build_primary_key(k_method, k_scheme, k_host, k_uri,
                                                 meta->query_key_policy);
                }
            }
            worker_.cache_mgr().invalidate_keys(keys, &worker_.stats());
            invalidated_count = keys.size();
        }
        if (debug_log_enabled() && !cfg.server.access_log) [[unlikely]] {
            log_debug("cache",
                      "worker={} event=invalidate method={} status={} host={} uri={} keys={}",
                      worker_.id(), http::to_string(req.method), resp.status_code,
                      format_logfmt_value(target_.normalized_authority),
                      format_safe_log_uri(target_.target_uri), invalidated_count);
        }
    }

    // Handle 304 Not Modified on conditional revalidation
    if (up.stale_entry && resp.status_code == 304) {
        const MonotonicNs resp_mono = worker_.reactor().cached_mono_ns();
        const int64_t resp_wall = worker_.reactor().cached_wall_epoch_s();
        const MonotonicNs up_req_mono =
            up.upstream_start_mono_ns > 0 ? up.upstream_start_mono_ns : req_start_mono_ns_;
        auto merged = cache::merge_304_response(
            *up.stale_entry, req, req_base, resp, resp_base, up_req_mono, resp_mono, resp_wall,
            cfg.cache, target_.peer_is_trusted, route_ttl_);

        const cache::PrimaryKey& store_key = up.head_revalidating_get ? get_key_ : primary_key_;
        const uint64_t reval_epoch =
            up.head_revalidating_get ? up.get_inval_epoch : start_inval_epoch_;
        bool stored_ok = false;
        if (merged.etag_mismatch || merged.should_evict || !merged.updated) {
            invalidate_l1_and_l2_variant(
                worker_.cache_mgr(), store_key, up.stale_entry->vary, reval_epoch);
            release_singleflight_pass_if_leader();
        } else {
            WorkerStats::inc(worker_.stats().revalidations_304);
            const cache::StoreStatus store_st = worker_.cache_mgr().store_detailed(
                store_key, merged.updated, reval_epoch, &worker_.stats(), resp_mono, resp_wall);
            stored_ok = (store_st == cache::StoreStatus::Stored);
            if (stored_ok) {
                release_singleflight_cached_if_leader(merged.updated);
            } else if (store_st == cache::StoreStatus::EpochMismatch) {
                release_singleflight_retry_if_leader();
            } else {
                invalidate_l1_and_l2_variant(
                    worker_.cache_mgr(), store_key, up.stale_entry->vary, reval_epoch);
                release_singleflight_pass_if_leader();
            }
        }

        if (up.upstream_started_in_balancer) {
            const double rtt_us =
                static_cast<double>(std::max<MonotonicNs>(1, resp_mono - up.upstream_start_mono_ns)) /
                1000.0;
            worker_.balancer().on_request_done(
                up.backend_id, up.backend_endpoint_key, /*failure=*/false, rtt_us,
                snap.clusters[cluster_idx_].cfg, resp_mono, snap.generation, up.is_half_open_probe,
                up.backend_shared_health);
            up.upstream_started_in_balancer = false;
            up.is_half_open_probe = false;
            up.backend_shared_health = nullptr;
        }
        const bool recycle = resp.keep_alive && up.upstream_req_body_done &&
                             !up.upstream_no_recycle && up.upstream_write_buf.empty() &&
                             up.upstream_read_buf.empty() && !worker_.is_draining();
        teardown_upstream(recycle);

        if (orphaned_) {
            destroy_self();
            return;
        }
        if (merged.updated) {
            serve_cached_hit(std::move(merged.updated), false, false, "stale", 304, stored_ok);
        } else {
            send_local_error(502, "Bad Gateway\n", false);
        }
        return;
    }

    // v2.3.0: Upstream 5xx retry with ClusterRetryBudget (idempotent GET/HEAD without body,
    // before any client response headers are flushed, and before stale-if-error fallback).
    const bool is_retryable_5xx =
        (resp.status_code == 502 || resp.status_code == 503 || resp.status_code == 504);
    const auto& cluster = snap.clusters[cluster_idx_];
    const auto& ucfg = cluster.cfg;
    const bool is_bodyless_get_or_head =
        (req.method == http::Method::Get || req.method == http::Method::Head) &&
        (req.framing == http::BodyFraming::None ||
         (req.framing == http::BodyFraming::ContentLength && req.content_length == 0)) &&
        !up.req_body_bytes_consumed && up.upstream_req_body_done;
    if (bg_reval_id_ == 0 && ucfg.retry_on_5xx && is_retryable_5xx && is_bodyless_get_or_head &&
        !up.client_headers_sent && up.retries < ucfg.max_retries &&
        cluster.backends.size() > 1) {
        const MonotonicNs now_retry = worker_.reactor().cached_mono_ns();
        if (worker_.balancer().try_consume_retry(cluster, now_retry)) {
            if (up.upstream_started_in_balancer) {
                const double rtt_us =
                    static_cast<double>(
                        std::max<MonotonicNs>(1, now_retry - up.upstream_start_mono_ns)) /
                    1000.0;
                worker_.balancer().on_request_done(
                    up.backend_id, up.backend_endpoint_key, /*failure=*/true, rtt_us, ucfg,
                    now_retry, snap.generation, up.is_half_open_probe, up.backend_shared_health);
                up.upstream_started_in_balancer = false;
                up.is_half_open_probe = false;
                up.backend_shared_health = nullptr;
            }
            teardown_upstream(/*recycle_to_pool=*/false);
            if (debug_log_enabled()) [[unlikely]] {
                log_debug("upstream",
                          "worker={} event=retry_5xx status={} backend={} attempt={}",
                          worker_.id(), resp.status_code, up.backend_endpoint_key,
                          static_cast<unsigned>(up.retries + 1));
            }
            if (up.backend_idx) {
                up.record_tried_backend(*up.backend_idx);
            }
            ++up.retries;
            start_upstream_fetch(/*is_retry=*/true);
            return;
        }
    }

    // RFC 5861 §4 stale-if-error on upstream 500/502/503/504 before any client headers are sent.
    const bool is_sie_status = (resp.status_code == 500 || resp.status_code == 502 ||
                                resp.status_code == 503 || resp.status_code == 504);
    if (is_sie_status && !orphaned_ && !up.client_headers_sent && up.stale_entry != nullptr) {
        const MonotonicNs now_mono = worker_.reactor().cached_mono_ns();
        const int64_t age = up.stale_entry->current_age_s(now_mono);
        if (cache::evaluate_stale_if_error(*up.stale_entry, req, req_base, age, cfg.cache)) {
            WorkerStats::inc(worker_.stats().stale_if_error_hits);
            if (up.upstream_started_in_balancer) {
                const double rtt_us =
                    static_cast<double>(
                        std::max<MonotonicNs>(1, now_mono - up.upstream_start_mono_ns)) /
                    1000.0;
                worker_.balancer().on_request_done(
                    up.backend_id, up.backend_endpoint_key, /*failure=*/true, rtt_us,
                    snap.clusters[cluster_idx_].cfg, now_mono, snap.generation,
                    up.is_half_open_probe, up.backend_shared_health);
                up.upstream_started_in_balancer = false;
                up.is_half_open_probe = false;
                up.backend_shared_health = nullptr;
            }
            const bool body_done = (up.resp_parser.state() == http::HttpParser::State::Complete);
            const bool recycle = body_done && resp.keep_alive &&
                                 resp.framing != http::BodyFraming::CloseDelimited &&
                                 up.upstream_req_body_done && !up.upstream_no_recycle &&
                                 up.upstream_write_buf.empty() && up.upstream_read_buf.empty() &&
                                 !worker_.is_draining();
            const uint16_t err_status = resp.status_code;
            release_singleflight_stale_if_error_if_leader(up.stale_entry);
            teardown_upstream(recycle);
            auto stale = std::move(up.stale_entry);
            serve_cached_hit(std::move(stale), /*is_l2_hit=*/false, /*collapsed_waiter=*/false,
                             "stale", err_status, /*stored_flag=*/false, age,
                             /*precomputed_ttl_s=*/0, "stale-if-error");
            return;
        }
    }

    const bool parser_body_done = (up.resp_parser.state() == http::HttpParser::State::Complete);
    // v3.0.1 (#205 #12): For H2 upstreams, wait for END_STREAM before tearing down the H2 stream
    // so origins sending HEADERS(CL:0/HEAD) + empty DATA(END_STREAM) do not receive RST_STREAM(CANCEL).
    const bool resp_already_complete =
        up.is_h2_upstream ? up.h2_resp_end_stream : parser_body_done;
    const bool no_body_payload = resp_already_complete || parser_body_done;
    const size_t declared_len = resp.has_content_length ? static_cast<size_t>(resp.content_length) : 0;
    const size_t body_len_for_policy = no_body_payload ? 0u : declared_len;
    const MonotonicNs now_mono = worker_.reactor().cached_mono_ns();
    up.upstream_headers_mono_ns = now_mono;
    const bool may_store_route =
        route_cache_enabled_ && req_cache_mode_ != cache::RequestCacheMode::Bypass;
    if (may_store_route) {
        const int64_t now_wall = worker_.reactor().cached_wall_epoch_s();
        const MonotonicNs up_req_mono =
            up.upstream_start_mono_ns > 0 ? up.upstream_start_mono_ns : req_start_mono_ns_;
        up.prelim_decision = cache::evaluate_storability(
            req, req_base, resp, resp_base, body_len_for_policy, /*complete=*/true, up_req_mono,
            now_mono, now_wall, cfg.cache, target_.peer_is_trusted, route_ttl_);
        up.prelim_decision_valid = no_body_payload || resp.has_content_length;
    } else {
        up.prelim_decision = cache::StoreDecision{};
        up.prelim_decision_valid = false;
    }

    if (up.head_revalidating_get && up.stale_entry && resp.status_code != 304 &&
        (resp.status_code < 500 || up.prelim_decision.should_store)) {
        invalidate_l1_and_l2_variant(
            worker_.cache_mgr(), get_key_, up.stale_entry->vary, up.get_inval_epoch);
    }

    // Never buffer Server-Sent Events (text/event-stream) for cache: stream directly to client.
    bool is_event_stream = false;
    if (const auto ct = resp.find_header(resp_base, "Content-Type")) {
        std::string_view media = trim_ows(*ct);
        if (const size_t semi = media.find(';'); semi != std::string_view::npos) {
            media = trim_ows(media.substr(0, semi));
        }
        is_event_stream = ascii_iequals(media, "text/event-stream");
    }

    const bool can_buffer =
        !is_event_stream && may_store_route && up.prelim_decision.should_store &&
        resp.framing != http::BodyFraming::CloseDelimited &&
        (no_body_payload || !resp.has_content_length ||
         resp.content_length <= cfg.cache.max_object_bytes);

    if (can_buffer) {
        const size_t reserve_sz =
            no_body_payload ? 0u : (resp.has_content_length ? declared_len : 16 * 1024);
        if (reserve_sz == 0 || worker_.cache_mgr().try_reserve_inflight_bytes(reserve_sz)) {
            up.reserved_inflight_bytes = reserve_sz;
            up.buffering_for_cache = true;
            if (!no_body_payload && resp.has_content_length && declared_len > 0) {
                up.cache_body_buf.reserve(declared_len);
            }
        }
    }

    if (!up.buffering_for_cache) {
        const bool is_5xx = (resp.status_code >= 500 && resp.status_code <= 599);
        // V200-HIGH-09 (#60 HIGH-06 / #62 HIGH-04): Never evict a valid stale entry on 5xx
        // (preserves SIE for other clients) and always pass expected_epoch atomically.
        if (up.stale_entry && !is_5xx) {
            const uint64_t expected_ep =
                up.head_revalidating_get ? up.get_inval_epoch : start_inval_epoch_;
            invalidate_l1_and_l2_variant(
                worker_.cache_mgr(), up.head_revalidating_get ? get_key_ : primary_key_,
                up.stale_entry->vary, expected_ep);
        }
        if (up.prelim_decision.should_mark_hit_for_miss &&
            req_cache_mode_ == cache::RequestCacheMode::Cacheable) {
            worker_.cache_mgr().l1().put_hit_for_miss(primary_key_, 30, now_mono);
        }
        if (is_sie_status && up.stale_entry != nullptr) {
            release_singleflight_stale_if_error_if_leader(up.stale_entry);
        } else {
            release_singleflight_pass_if_leader();
        }

        if (orphaned_) {
            if (up.upstream_started_in_balancer) {
                const double rtt_us =
                    static_cast<double>(
                        std::max<MonotonicNs>(1, now_mono - up.upstream_start_mono_ns)) /
                    1000.0;
                worker_.balancer().on_request_done(
                    up.backend_id, up.backend_endpoint_key, is_5xx, rtt_us,
                    snap.clusters[cluster_idx_].cfg, now_mono, snap.generation,
                    up.is_half_open_probe, up.backend_shared_health);
                up.upstream_started_in_balancer = false;
                up.is_half_open_probe = false;
                up.backend_shared_health = nullptr;
            }
            const bool recycle = resp_already_complete && resp.keep_alive &&
                                 !up.upstream_no_recycle &&
                                 resp.framing != http::BodyFraming::CloseDelimited &&
                                 up.upstream_req_body_done && up.upstream_write_buf.empty() &&
                                 up.upstream_read_buf.empty() && !worker_.is_draining();
            teardown_upstream(recycle);
            destroy_self();
            return;
        }

        if (try_handle_passthrough_client_conditionals()) {
            return;
        }

        const std::string_view fwd =
            (req_cache_mode_ == cache::RequestCacheMode::Bypass)
                ? "bypass"
                : (up.stale_entry ? "stale" : "miss");

        const bool is_bodyless = (no_body_payload && !resp.has_content_length);
        up.stream_chunked_to_client =
            (sink_ == nullptr) && !is_bodyless && !resp.has_content_length && req.minor_version == 1;
        if (sink_ == nullptr && !is_bodyless && !resp.has_content_length && req.minor_version == 0) {
            keep_alive_client_ = false;
        }

        if (!append_passthrough_response_headers(fwd, /*include_content_length=*/true)) {
            teardown_upstream(false);
            destroy_self();
            return;
        }
    }

    if (resp_already_complete) {
        finish_upstream_response();
        return;
    }

    state_ = State::StreamingUpstreamBody;
    const auto body_to = snap.clusters[cluster_idx_].cfg.body_timeout;
    if (route_max_stream_duration_ms_ > 0) {
        up.stream_deadline_ns = sat_add_ms_u64(now_mono, route_max_stream_duration_ms_);
        const MonotonicNs cand = sat_add_ms(now_mono, body_to);
        last_progress_refresh_ns_ = now_mono;
        arm_timer_deadline(TimerKind::UpstreamBody, std::min(cand, up.stream_deadline_ns));
    } else {
        up.stream_deadline_ns = 0;
        arm_timer(TimerKind::UpstreamBody, body_to);
    }
}

void ClientConn::handle_upstream_body_chunk(std::span<const std::byte> data) {
    if (data.empty() || !up_) return;
    auto& up = *up_;

    if (up.buffering_for_cache) {
        const size_t max_obj = static_cast<size_t>(active_snap().cfg->cache.max_object_bytes);
        const size_t new_len = up.cache_body_buf.size() + data.size();
        if (new_len <= max_obj) {
            if (new_len > up.reserved_inflight_bytes) {
                const size_t delta = new_len - up.reserved_inflight_bytes;
                if (worker_.cache_mgr().try_reserve_inflight_bytes(delta)) {
                    up.reserved_inflight_bytes += delta;
                } else {
                    switch_buffered_to_passthrough(/*oversized=*/false);
                }
            }
            if (up_ && up_->buffering_for_cache) {
                up_->cache_body_buf.insert(up_->cache_body_buf.end(), data.begin(), data.end());
                consume_h2_upstream_data(data.size());
                return;
            }
        } else {
            switch_buffered_to_passthrough(/*oversized=*/true);
        }
    }

    if (state_ != State::StreamingUpstreamBody || !up_ ||
        (!up_->upstream_tok.valid() && !up_->is_h2_upstream)) {
        return;
    }

    if (orphaned_) {
        teardown_upstream(false);
        destroy_self();
        return;
    }

    (void)send_response_body_chunk(data);
    if (state_ != State::Closed && up_) {
        update_upstream_interest();
    }
}

void ClientConn::switch_buffered_to_passthrough(bool oversized) {
    auto& up = *up_;
    up.buffering_for_cache = false;

    if (up.stale_entry) {
        const uint16_t sc = up.resp_parser.head().status_code;
        if (!(sc >= 500 && sc <= 599)) {
            const uint64_t expected_ep =
                up.head_revalidating_get ? up.get_inval_epoch : start_inval_epoch_;
            invalidate_l1_and_l2_variant(
                worker_.cache_mgr(), up.head_revalidating_get ? get_key_ : primary_key_,
                up.stale_entry->vary, expected_ep);
        }
    }
    if (oversized && req_cache_mode_ == cache::RequestCacheMode::Cacheable) {
        worker_.cache_mgr().l1().put_hit_for_miss(
            primary_key_, 30, worker_.reactor().cached_mono_ns());
    }
    release_singleflight_pass_if_leader();

    if (orphaned_) {
        free_cache_body_buf();
        if (up.reserved_inflight_bytes > 0) {
            worker_.cache_mgr().release_inflight_bytes(up.reserved_inflight_bytes);
            up.reserved_inflight_bytes = 0;
        }
        return;
    }

    if (try_handle_passthrough_client_conditionals()) {
        return;
    }

    const auto& req = req_head();
    up.stream_chunked_to_client = (sink_ == nullptr) && (req.minor_version == 1);
    if (sink_ == nullptr && !up.stream_chunked_to_client) keep_alive_client_ = false;

    if (!append_passthrough_response_headers(up.stale_entry ? "stale" : "miss",
                                             /*include_content_length=*/false)) {
        free_cache_body_buf();
        if (up.reserved_inflight_bytes > 0) {
            worker_.cache_mgr().release_inflight_bytes(up.reserved_inflight_bytes);
            up.reserved_inflight_bytes = 0;
        }
        teardown_upstream(false);
        destroy_self();
        return;
    }

    if (!up.cache_body_buf.empty()) {
        resp_bytes_sent_ += up.cache_body_buf.size();
        up.pending_body_buf = std::move(up.cache_body_buf);
        up.pending_body_off = 0;
        free_cache_body_buf();
        if (sink_ != nullptr) {
            drain_pending_body_to_sink();
        } else {
            drain_pending_body_into_write_buf();
        }
    } else if (up.reserved_inflight_bytes > 0) {
        worker_.cache_mgr().release_inflight_bytes(up.reserved_inflight_bytes);
        up.reserved_inflight_bytes = 0;
    }
}

void ClientConn::drain_pending_body_into_write_buf() {
    if (!up_) return;
    auto& up = *up_;

    while (up.pending_body_off < up.pending_body_buf.size()) {
        const size_t avail = client_write_buf_.remaining_capacity();
        if (avail < 64) break;
        const size_t rem = up.pending_body_buf.size() - up.pending_body_off;
        const size_t chunk_cap = up.stream_chunked_to_client ? (avail - 32) : avail;
        const size_t take = std::min<size_t>({rem, chunk_cap, 32 * 1024});
        const std::span<const std::byte> slice{up.pending_body_buf.data() + up.pending_body_off,
                                               take};
        bool ok = false;
        if (up.stream_chunked_to_client) {
            ok = append_chunk_to_iobuf(client_write_buf_, slice);
        } else {
            ok = client_write_buf_.append(slice);
        }
        if (!ok) break;
        up.pending_body_off += take;
    }

    if (up.pending_body_off >= up.pending_body_buf.size() && !up.pending_body_buf.empty()) {
        free_pending_body_buf();
    }

    if (up.pending_body_buf.empty() && up.pending_final_chunk) {
        if (client_write_buf_.append(http::kFinalChunk)) {
            up.pending_final_chunk = false;
        }
    }
}

void ClientConn::finish_upstream_response() {
    auto& up = *up_;
    const auto& snap = active_snap();
    const auto& cfg = *snap.cfg;
    const auto& req = req_head();
    const std::string_view req_base = req_head_buf();
    const auto& resp = up.resp_parser.head();
    const std::string_view resp_base = up.resp_parser.head_buf();

    const bool recycle = resp.keep_alive && resp.framing != http::BodyFraming::CloseDelimited &&
                         up.upstream_req_body_done && !up.upstream_no_recycle &&
                         up.upstream_write_buf.empty() && up.upstream_read_buf.empty() &&
                         !worker_.is_draining();
    const bool is_5xx = (resp.status_code >= 500 && resp.status_code <= 599);
    const MonotonicNs resp_mono = worker_.reactor().cached_mono_ns();
    const int64_t resp_wall = worker_.reactor().cached_wall_epoch_s();

    if (up.upstream_started_in_balancer) {
        const double rtt_us =
            static_cast<double>(std::max<MonotonicNs>(1, resp_mono - up.upstream_start_mono_ns)) /
            1000.0;
        worker_.balancer().on_request_done(
            up.backend_id, up.backend_endpoint_key, is_5xx, rtt_us,
            snap.clusters[cluster_idx_].cfg, resp_mono, snap.generation, up.is_half_open_probe,
            up.backend_shared_health);
        up.upstream_started_in_balancer = false;
        up.is_half_open_probe = false;
        up.backend_shared_health = nullptr;
    }
    teardown_upstream(recycle);

    if (up.buffering_for_cache) {
        up.buffering_for_cache = false;
        const bool fast_reuse =
            up.prelim_decision_valid &&
            (req.method == http::Method::Head ||
             (resp.has_content_length && up.cache_body_buf.size() == resp.content_length)) &&
            (resp_mono - up.upstream_headers_mono_ns) < 1'000'000'000LL;
        const MonotonicNs up_req_mono =
            up.upstream_start_mono_ns > 0 ? up.upstream_start_mono_ns : req_start_mono_ns_;
        const cache::StoreDecision decision =
            fast_reuse
                ? up.prelim_decision
                : cache::evaluate_storability(req, req_base, resp, resp_base,
                                              up.cache_body_buf.size(), /*complete=*/true,
                                              up_req_mono, resp_mono, resp_wall, cfg.cache,
                                              target_.peer_is_trusted, route_ttl_);
        const MonotonicNs store_mono = fast_reuse ? up.upstream_headers_mono_ns : resp_mono;

        auto stored_resp = cache::build_stored_response(
            resp, resp_base, up.cache_body_buf, decision, store_mono, resp_wall,
            req.method == http::Method::Head);

        free_cache_body_buf();
        if (up.reserved_inflight_bytes > 0) {
            worker_.cache_mgr().release_inflight_bytes(up.reserved_inflight_bytes);
            up.reserved_inflight_bytes = 0;
        }

        cache::StoreStatus store_st = cache::StoreStatus::Rejected;
        if (decision.should_store) {
            store_st = worker_.cache_mgr().store_detailed(
                primary_key_, stored_resp, start_inval_epoch_, &worker_.stats(), resp_mono,
                resp_wall);
        }
        if (up.stale_entry && store_st == cache::StoreStatus::Rejected) {
            const cache::PrimaryKey& stale_key =
                up.head_revalidating_get ? get_key_ : primary_key_;
            const uint64_t expected_ep =
                up.head_revalidating_get ? up.get_inval_epoch : start_inval_epoch_;
            invalidate_l1_and_l2_variant(
                worker_.cache_mgr(), stale_key, up.stale_entry->vary, expected_ep);
        }
        const bool stored = (store_st == cache::StoreStatus::Stored);
        // V200-CRIT-03 defense-in-depth: Never deliver a bodyless HEAD StoredResponse onto a GET
        // singleflight key (even if a caller ever mis-keyed flight_key).
        const bool head_on_get_flight =
            (req.method == http::Method::Head && up.flight_key.starts_with("GET"));
        if (stored && !head_on_get_flight) {
            release_singleflight_cached_if_leader(stored_resp);
        } else if (store_st == cache::StoreStatus::EpochMismatch || head_on_get_flight) {
            release_singleflight_retry_if_leader();
        } else {
            release_singleflight_pass_if_leader();
        }

        if (orphaned_) {
            destroy_self();
            return;
        }

        const std::string_view fwd = up.stale_entry ? "stale" : "miss";
        serve_cached_hit(std::move(stored_resp), false, false, fwd, resp.status_code, stored);
        return;
    }

    if (orphaned_) {
        free_pending_body_buf();
        destroy_self();
        return;
    }

    if (debug_log_enabled() && !cfg.server.access_log) [[unlikely]] {
        const std::string_view cache_label =
            (req_cache_mode_ == cache::RequestCacheMode::Bypass) ? "bypass" : "miss";
        const int64_t dur_us =
            std::max<int64_t>(0, (resp_mono - req_start_mono_ns_) / 1000LL);
        log_debug("access",
                  "worker={} peer={} method={} host={} uri={} status={} cache={} upstream={} "
                  "backend={} dur_us={}",
                  worker_.id(), peer_ip_, http::to_string(req.method),
                  format_logfmt_value(target_.normalized_authority),
                  format_safe_log_uri(target_.target_uri), resp.status_code, cache_label,
                  snap.clusters[cluster_idx_].cfg.name, up.backend_endpoint_key, dur_us);
    }

    finish_response();
}

} // namespace httpccache::proxy
