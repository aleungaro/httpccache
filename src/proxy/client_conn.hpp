#pragma once

#include "cache/coalesce.hpp"
#include "cache/entry.hpp"
#include "cache/key.hpp"
#include "cache/l2_disk.hpp"
#include "cache/policy.hpp"
#include "http/parser.hpp"
#include "net/reactor.hpp"
#include "net/transport.hpp"
#include "proxy/client_sink.hpp"
#include "proxy/runtime_snapshot.hpp"
#include "proxy/worker.hpp"
#include "util/buffer.hpp"

#include <array>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <variant>
#include <vector>

namespace httpccache::http {
struct UpstreamRequestOptions;
}

namespace httpccache::proxy {

class Worker;

// PERF2-02: Cold upstream / singleflight / streaming state (~1.2 KiB) split out of ClientConn
// and recycled via a per-worker freelist. Remains nullptr on 100% of L0/L1 hits!
struct UpstreamTxn {
    static constexpr size_t kLowWater = 16 * 1024;
    static constexpr size_t kHighWater = 64 * 1024;

    IoBuffer upstream_write_buf{kHighWater * 2};
    IoBuffer upstream_read_buf{kHighWater};
    http::HttpParser resp_parser;
    std::string upstream_req_scratch;
    std::string passthrough_hdr_scratch;

    std::shared_ptr<const cache::StoredResponse> stale_entry;
    cache::StoreDecision prelim_decision;
    std::vector<std::byte> cache_body_buf;
    std::vector<std::byte> pending_body_buf;
    size_t pending_body_off{0};
    size_t reserved_inflight_bytes{0};

    std::string flight_key;
    uint64_t flight_hash{0};
    uint64_t flight_id{0};
    uint64_t flight_leader_gen{0};
    uint64_t waiter_id{0};
    uint64_t l2_read_id{0}; // GAP-CRIT-01: monotonic per-ClientConn L2 correlation token

    std::string upstream_target_uri;
    std::optional<size_t> backend_idx;
    uint32_t backend_id{0};
    const upstream::SharedBackendHealth* backend_shared_health{nullptr};
    uint64_t pool_purge_epoch{0};
    uint64_t get_inval_epoch{0};
    std::string backend_endpoint_key;
    std::unique_ptr<net::Transport> upstream_io;
    net::FdToken upstream_tok;
    uint64_t h2_stream_handle{0};
    uint64_t h2_resp_body_bytes{0};
    size_t h2_unconsumed_resp_bytes{0};
    size_t h2_pending_req_body_len{0};

    MonotonicNs upstream_start_mono_ns{0};
    MonotonicNs upstream_headers_mono_ns{0};
    MonotonicNs stream_deadline_ns{0};
    uint64_t req_body_bytes_received{0};
    uint8_t interim_1xx_count{0};
    uint8_t retries{0};
    std::array<size_t, 4> tried_backends{};
    uint8_t tried_count{0};
    uint8_t coalesce_retries_{0};   // PERF5-H1: bounded post-invalidation RetryLookup loop
    uint8_t epollerr_zero_reads{0}; // V161-HIGH-03: bound 0-byte WouldBlock retries under EPOLLERR
    int failed_addr_family{0};      // RFC 8305 Happy Eyeballs fast alternate-family fallback

    bool head_revalidating_get{false};
    bool stripped_client_conditionals{false};
    bool bypass_coalesce{false};
    bool was_coalesced_waiter{false};
    bool is_flight_leader{false};
    bool is_flight_waiter{false};
    bool req_body_bytes_consumed{false};
    bool req_body_too_large{false};
    bool req_body_shield_blocked{false};
    bool upstream_reused{false};
    bool upstream_retried{false};
    bool retry_prefer_alt_family{false};
    bool upstream_req_bytes_written{false};
    bool upstream_resp_bytes_received{false};
    bool upstream_req_body_done{false};
    bool upstream_no_recycle{false};   // GAP-MED-06: forbid pooling after early upstream response
    bool upstream_err_deferred{false}; // V161-MED-03: upstream FD detached while client backpressured
    bool upstream_started_in_balancer{false};
    bool is_half_open_probe{false};
    bool buffering_for_cache{false};
    bool stream_chunked_to_client{false};
    bool client_headers_sent{false};
    bool pending_final_chunk{false};
    bool prelim_decision_valid{false};

    // Transport cross-interest flags (TLS handshake, renegotiation & key updates in Wave B).
    bool want_read_for_write{false};
    bool want_write_for_read{false};
    bool handshake_want_write{false};
    bool upstream_hit_want_read{false};
    bool upstream_read_deferred{false};
    bool tunnel_upstream_eof{false};
    bool tunnel_upstream_hup{false};
    bool tunnel_upstream_shutdown_wr{false};
    bool is_h2_upstream{false};
    bool h2_fallback_http1{false};
    bool h2_resp_end_stream{false};

    void record_tried_backend(size_t idx) noexcept {
        for (uint8_t i = 0; i < tried_count; ++i) {
            if (tried_backends[i] == idx) return;
        }
        if (tried_count < tried_backends.size()) {
            tried_backends[tried_count++] = idx;
        }
    }

    void reset_for_reuse() noexcept {
        stale_entry.reset();
        flight_key.clear();
        flight_hash = 0;
        flight_id = 0;
        flight_leader_gen = 0;
        waiter_id = 0;
        l2_read_id = 0;
        upstream_target_uri.clear();
        backend_idx.reset();
        backend_id = 0;
        backend_shared_health = nullptr;
        pool_purge_epoch = 0;
        get_inval_epoch = 0;
        backend_endpoint_key.clear();
        if (upstream_io) {
            upstream_io->close();
            upstream_io.reset();
        }
        h2_stream_handle = 0;
        h2_resp_body_bytes = 0;
        h2_unconsumed_resp_bytes = 0;
        h2_pending_req_body_len = 0;
        upstream_start_mono_ns = 0;
        upstream_headers_mono_ns = 0;
        stream_deadline_ns = 0;
        req_body_bytes_received = 0;
        interim_1xx_count = 0;
        retries = 0;
        tried_count = 0;
        coalesce_retries_ = 0;
        epollerr_zero_reads = 0;
        failed_addr_family = 0;
        head_revalidating_get = false;
        stripped_client_conditionals = false;
        bypass_coalesce = false;
        was_coalesced_waiter = false;
        is_flight_leader = false;
        is_flight_waiter = false;
        req_body_bytes_consumed = false;
        req_body_too_large = false;
        req_body_shield_blocked = false;
        upstream_reused = false;
        upstream_retried = false;
        retry_prefer_alt_family = false;
        upstream_req_bytes_written = false;
        upstream_resp_bytes_received = false;
        upstream_req_body_done = false;
        upstream_no_recycle = false;
        upstream_err_deferred = false;
        upstream_started_in_balancer = false;
        is_half_open_probe = false;
        buffering_for_cache = false;
        stream_chunked_to_client = false;
        client_headers_sent = false;
        pending_final_chunk = false;
        prelim_decision_valid = false;
        want_read_for_write = false;
        want_write_for_read = false;
        handshake_want_write = false;
        upstream_hit_want_read = false;
        upstream_read_deferred = false;
        tunnel_upstream_eof = false;
        tunnel_upstream_hup = false;
        tunnel_upstream_shutdown_wr = false;
        is_h2_upstream = false;
        h2_fallback_http1 = false;
        h2_resp_end_stream = false;
        // PERF3-M4: Retain <=32 KiB cache_body_buf capacity across misses to avoid malloc/free thrash.
        if (cache_body_buf.capacity() <= 32 * 1024) {
            cache_body_buf.clear();
        } else {
            std::vector<std::byte>{}.swap(cache_body_buf);
        }
        std::vector<std::byte>{}.swap(pending_body_buf);
        pending_body_off = 0;
        reserved_inflight_bytes = 0;
        upstream_write_buf.clear();
        upstream_read_buf.clear();
        upstream_write_buf.shrink_if_over(16 * 1024);
        upstream_read_buf.shrink_if_over(16 * 1024);
    }
};

struct BackgroundRevalParams {
    size_t cluster_idx{0};
    std::string cluster_name;
    cache::PrimaryKey primary_key;
    cache::PrimaryKey get_key;
    bool head_revalidating_get{false};
    uint64_t start_inval_epoch{0};
    uint64_t get_inval_epoch{0};
    std::string flight_key;
    uint64_t flight_hash{0};
    std::shared_ptr<const cache::StoredResponse> stale_entry;
    cache::RouteTtlOverrides route_ttl{};
    std::string upstream_target_uri;
    std::string normalized_host;
    std::string peer_ip;
    std::string scheme;
    bool peer_is_trusted{false};
    http::ParsedHead req_head;
    std::string req_head_buf;
};

// Singleflight-deduped background conditional revalidation for RFC 5861 stale-while-revalidate.
// Delegates 100% of upstream connect/TLS/pool/balancer/1xx/304/storability/retry to ClientConn.
class BackgroundReval {
public:
    BackgroundReval(Worker& worker,
                    uint64_t reval_id,
                    BackgroundRevalParams params,
                    uint64_t flight_id,
                    uint64_t flight_leader_gen);
    ~BackgroundReval();

    BackgroundReval(const BackgroundReval&) = delete;
    BackgroundReval& operator=(const BackgroundReval&) = delete;

    void start();
    void on_timeout() noexcept;
    void on_deferred_read() noexcept;
    [[nodiscard]] MonotonicNs deadline_ns() const noexcept;

private:
    Worker& worker_;
    uint64_t reval_id_{0};
    BackgroundRevalParams params_;
    uint64_t flight_id_{0};
    uint64_t flight_leader_gen_{0};
    std::unique_ptr<ClientConn> conn_;
};

// Per-client HTTP/1.1 keep-alive connection and active transaction state machine.
// Owned exclusively by one Worker thread; never accessed from another thread.
// Implements ClientSession (for Worker lifecycle) and ClientSink (for shared cache/upstream seam).
class ClientConn final : public ClientSession, public ClientSink {
public:
    static constexpr size_t kLowWater = 16 * 1024;
    static constexpr size_t kHighWater = 64 * 1024;
    static constexpr size_t kMaxPendingBodyBytes = 2 * 1024 * 1024;

    // Zero-allocation PlainTcpTransport constructor (hot path for plain HTTP/1.1).
    ClientConn(Worker& worker,
               uint64_t conn_id,
               UniqueFd client_fd,
               std::string peer_ip,
               shield::ClientNetKey client_net_key = {},
               shield::ClientIpAddr client_ip_addr = {});
    // Generic Transport constructor (Wave B TLS ingress, mock transports, etc.).
    ClientConn(Worker& worker,
               uint64_t conn_id,
               std::unique_ptr<net::Transport> transport,
               std::string peer_ip,
               shield::ClientNetKey client_net_key = {},
               shield::ClientIpAddr client_ip_addr = {});
    // Native ClientSink constructor (HTTP/2 stream via H2StreamSink; zero HTTP/1.1 translation).
    ClientConn(Worker& worker,
               uint64_t conn_id,
               ClientSink* sink,
               std::string peer_ip,
               shield::ClientNetKey client_net_key = {},
               shield::ClientIpAddr client_ip_addr = {});
    ~ClientConn() override;

    ClientConn(const ClientConn&) = delete;
    ClientConn& operator=(const ClientConn&) = delete;

    // ClientSession overrides
    [[nodiscard]] VoidResult start() override;
    [[nodiscard]] bool is_idle() const noexcept override;
    void mark_force_close() noexcept override { force_close_after_txn_ = true; }
    void force_abort_now() noexcept override;
    void on_coalesce_done(cache::CoalesceNotification notif) noexcept override;
    void on_disk_read_done(uint64_t flight_id, cache::L2ReadResult result) noexcept override;
    void on_pipelined_resume() noexcept override;
    void on_timeout() noexcept override;
    [[nodiscard]] MonotonicNs deadline_ns() const noexcept override { return deadline_ns_; }

    // ClientSink overrides
    [[nodiscard]] std::string_view protocol_name() const noexcept override { return "http/1.1"; }
    [[nodiscard]] bool is_stream_backpressured() const noexcept override {
        return is_client_backpressured();
    }
    [[nodiscard]] bool is_stream_closed() const noexcept override {
        return state_ == State::Closed || orphaned_;
    }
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
    void abort_stream() noexcept override { destroy_self(); }

    // Native structured HTTP/2 request/body & sink callbacks (when sink_ != nullptr).
    void start_h2_request(const ClientRequestMeta& meta,
                          std::span<const ResponseHeaderField> headers,
                          bool has_body,
                          bool end_stream = true,
                          std::optional<uint64_t> content_length = std::nullopt,
                          bool has_initial_body_bytes = false,
                          uint64_t initial_body_bytes = 0);
    [[nodiscard]] size_t feed_h2_request_body(std::span<const std::byte> data, bool end_stream);
    [[nodiscard]] bool has_tighter_shield_body_limit(uint64_t max_req_body) const noexcept {
        return shield_max_content_length_ > 0 && shield_max_content_length_ <= max_req_body;
    }
    void reject_h2_body_limit_exceeded(uint64_t body_bytes);
    void on_sink_writable() noexcept;
    void on_sink_closed() noexcept;

    // Unified background SWR revalidation entry point (called by BackgroundReval).
    void start_background_reval(uint64_t bg_reval_id,
                                BackgroundRevalParams params,
                                uint64_t flight_id,
                                uint64_t flight_leader_gen);

private:
    struct StructuredRequest {
        http::ParsedHead head;
        std::string buf;
        uint64_t initial_body_bytes{0};
        bool body_done{true};
        bool is_tls{false};
        bool has_initial_body_bytes{false};
    };

    enum class State : uint8_t {
        TlsHandshake = 0,
        ReadingReqHeaders,
        WaitingCoalesce,
        WaitingDiskRead,
        ConnectingUpstream,
        UpstreamTlsHandshake,
        StreamingToUpstream,
        ReadingUpstreamHeaders,
        StreamingUpstreamBody,
        Tunneling,
        FlushingClient,
        Closed,
    };

    enum class TimerKind : uint8_t {
        None = 0,
        Idle,
        ClientHeader,
        ClientBody,
        ClientWrite,
        CoalesceWait,
        DiskRead,
        OrphanFetch,
        UpstreamConnect,
        UpstreamHeader,
        UpstreamBody,
        TunnelIdle,
    };

    // Zero-overhead client transport helpers (direct non-virtual dispatch on PlainTcpTransport).
    [[nodiscard]] net::Transport& client_io() noexcept {
        return is_plain_tcp_ ? static_cast<net::Transport&>(plain_client_io_) : *custom_client_io_;
    }
    [[nodiscard]] const net::Transport& client_io() const noexcept {
        return is_plain_tcp_ ? static_cast<const net::Transport&>(plain_client_io_)
                             : *custom_client_io_;
    }
    [[nodiscard]] bool client_is_tls() const noexcept {
        if (structured_req_) return structured_req_->is_tls;
        if (is_plain_tcp_) return false;
        return custom_client_io_ ? custom_client_io_->is_tls() : false;
    }
    [[nodiscard]] net::IoResult client_read(std::span<std::byte> dst) noexcept {
        return is_plain_tcp_ ? plain_client_io_.read(dst) : custom_client_io_->read(dst);
    }
    [[nodiscard]] net::IoResult client_writev(std::span<const struct iovec> iovs) noexcept {
        return is_plain_tcp_ ? plain_client_io_.writev(iovs) : custom_client_io_->writev(iovs);
    }
    [[nodiscard]] bool client_has_pending_read_bytes() const noexcept {
        return !is_plain_tcp_ && custom_client_io_ && custom_client_io_->has_pending_read_bytes();
    }
    [[nodiscard]] bool is_virtual_stream() const noexcept {
        return sink_ != nullptr || bg_reval_id_ != 0;
    }
    [[nodiscard]] const http::ParsedHead& req_head() const noexcept {
        return structured_req_ ? structured_req_->head : req_parser_.head();
    }
    [[nodiscard]] std::string_view req_head_buf() const noexcept {
        return structured_req_ ? std::string_view(structured_req_->buf) : req_parser_.head_buf();
    }
    [[nodiscard]] bool is_req_body_complete() const noexcept {
        return structured_req_ ? structured_req_->body_done
                               : (req_parser_.state() == http::HttpParser::State::Complete);
    }
    void close_client_io() noexcept {
        if (is_plain_tcp_) {
            plain_client_io_.close();
        } else if (custom_client_io_) {
            custom_client_io_->close();
        }
    }

    [[nodiscard]] const RuntimeSnapshot& active_snap() const noexcept;
    void pin_snapshot() noexcept;
    void unpin_snapshot() noexcept;
    void consume_pending_head_materialized();
    UpstreamTxn& ensure_up();
    void release_up() noexcept;
    void refresh_peer_trusted_if_needed(const RuntimeSnapshot& snap) noexcept;
    [[nodiscard]] bool is_client_backpressured() const noexcept;
    void free_cache_body_buf() noexcept;
    void free_pending_body_buf() noexcept;
    [[nodiscard]] bool try_handle_passthrough_client_conditionals();
    [[nodiscard]] bool append_passthrough_response_headers(std::string_view fwd_reason,
                                                           bool include_content_length);
    void drain_pending_body_into_write_buf();
    void drain_pending_body_to_sink();
    void consume_h2_upstream_data(size_t bytes) noexcept;
    void abort_client_stall(uint16_t status_if_unsent);
    void pump_request_body_to_upstream();

    // Opt-in WebSocket 101 bidirectional byte tunnel (src/proxy/client_conn.cpp)
    void enter_websocket_tunnel();
    void on_tunnel_client_event(uint32_t events);
    void on_tunnel_upstream_event(uint32_t events);
    void pump_tunnel();
    void update_tunnel_interests() noexcept;
    [[nodiscard]] std::chrono::milliseconds tunnel_idle_timeout() const noexcept;

    // Client socket & TLS handshake handlers (src/proxy/client_conn.cpp)
    enum class HandshakeOutcome : uint8_t {
        InProgress = 0,
        CompletedHttp1,
        HandedOffAlpn,
        Failed,
    };
    [[nodiscard]] HandshakeOutcome advance_client_handshake();
    void on_client_event(uint32_t events) noexcept;
    void on_client_event_impl(uint32_t events);
    void on_pipelined_resume_impl();
    void on_timeout_impl();
    void read_from_client();
    void flush_to_client();
    void update_client_interest() noexcept;
    void schedule_deferred_client_read() noexcept;
    void schedule_deferred_upstream_read() noexcept;
    void schedule_deferred_tunnel_drain() noexcept;

    // Request dispatch & cached wire delivery (src/proxy/client_conn.cpp)
    void handle_parsed_request();
    void send_shield_block(uint16_t status, uint32_t retry_after_s, bool keep_alive);
    void serve_l0_fast_hit(cache::LocalResponsePtr l0_hit, int64_t age_s, int64_t ttl_s);
    void serve_cached_hit(CachedPayloadHandle handle,
                          bool is_l2_hit,
                          bool collapsed_waiter,
                          std::string_view fwd_reason,
                          std::optional<uint16_t> fwd_status,
                          bool stored_flag,
                          std::optional<int64_t> precomputed_age_s = std::nullopt,
                          std::optional<int64_t> precomputed_ttl_s = std::nullopt,
                          std::string_view detail_override = {});
    [[nodiscard]] bool try_serve_range_from_cached(CachedPayloadHandle handle,
                                                   bool is_l2_hit,
                                                   int64_t age_s,
                                                   int64_t ttl_s);
    void serve_range_416(uint64_t total_len,
                         bool is_l2_hit,
                         bool is_l0,
                         int64_t ttl_s);
    void format_server_timing_into(std::string& dst, std::string_view st_desc) const;

    // Cache lookup, singleflight, L2 async read & SWR trigger (src/proxy/cache_handler.cpp)
    void try_serve_from_l0_or_l1();
    void on_coalesce_done_impl(cache::CoalesceNotification notif);
    void on_disk_read_done_impl(uint64_t flight_id, cache::L2ReadResult result);
    void launch_swr_revalidation(const cache::PrimaryKey& lookup_key,
                                 bool is_head_on_get,
                                 uint64_t observed_epoch,
                                 std::span<const std::string> known_vary_names,
                                 const std::shared_ptr<const cache::StoredResponse>& stale_entry);
    void enter_singleflight_or_fetch(const std::vector<std::string>& known_vary_names,
                                     uint64_t reval_vary_sig_hash);
    void start_l2_or_upstream();
    void release_singleflight_pass_if_leader();
    void release_singleflight_retry_if_leader();
    void release_singleflight_abort_if_leader();
    void release_singleflight_error_if_leader();
    void release_singleflight_timeout_if_leader();
    void release_singleflight_stale_if_error_if_leader(
        std::shared_ptr<const cache::StoredResponse> stale_resp);
    void release_singleflight_cached_if_leader(std::shared_ptr<const cache::StoredResponse> resp);
    [[nodiscard]] bool try_serve_waiter_stale_if_error(
        std::shared_ptr<const cache::StoredResponse> candidate,
        bool collapsed_waiter);

    // Upstream connection, TLS handshake & streaming (src/proxy/upstream_exchange.cpp)
    struct UpstreamReadOutcome {
        size_t bytes{0};
        bool hit_would_block{false};
    };

    void start_upstream_fetch(bool is_retry);
#ifdef HTTPCCACHE_ENABLE_H2
    [[nodiscard]] bool try_start_h2_upstream_fetch(const upstream::ClusterInfo& cluster,
                                                   const upstream::BackendInfo& backend,
                                                   const http::UpstreamRequestOptions& uopts);
    void on_h2_upstream_headers(
        uint16_t status,
        std::span<const std::pair<std::string, std::string>> headers,
        bool end_stream);
    void on_h2_upstream_data(std::span<const std::byte> data, bool end_stream);
    void on_h2_upstream_fallback_http1();
    void on_h2_upstream_error(bool during_connect);
#endif
    void advance_upstream_handshake();
    void on_upstream_event(uint32_t events) noexcept;
    void on_upstream_event_impl(uint32_t events);
    void send_to_upstream();
    UpstreamReadOutcome read_from_upstream();
    void handle_upstream_headers();
    void handle_upstream_body_chunk(std::span<const std::byte> data);
    void switch_buffered_to_passthrough(bool oversized);
    void finish_upstream_response();
    void handle_upstream_io_error(bool during_connect, bool is_timeout = false);
    void teardown_upstream(bool recycle_to_pool);
    void update_upstream_interest();

    // Lifecycle & cleanup (src/proxy/client_conn.cpp)
    [[nodiscard]] std::string_view req_id_view() const noexcept {
        return {req_id_buf_.data(), req_id_len_};
    }
    [[nodiscard]] std::string_view traceparent_view() const noexcept {
        return {traceparent_buf_.data(), traceparent_len_};
    }
    void extract_or_generate_trace_ids(const http::ParsedHead& req,
                                       std::string_view req_base,
                                       bool generate_if_absent) noexcept;
    void ensure_req_id_generated() noexcept;
    void append_observability_headers(std::string& dst,
                                      bool emit_server_timing,
                                      std::string_view st_desc,
                                      bool emit_req_id) const;
    void insert_observability_headers_before_body(std::string& raw,
                                                  bool emit_server_timing,
                                                  std::string_view st_desc,
                                                  bool emit_req_id) const;
    void emit_access_log(uint64_t dur_us) const;
    void record_txn_latency() noexcept;
    void finish_transaction();
    void reset_transaction_state();
    void close_client_side_or_orphan();
    void destroy_self() noexcept;
    void arm_timer(TimerKind kind, std::chrono::milliseconds delay) noexcept;
    void arm_timer_deadline(TimerKind kind, MonotonicNs deadline_ns) noexcept;
    void refresh_idle_progress_timer(TimerKind expected_kind,
                                     std::chrono::milliseconds timeout) noexcept;
    void cancel_timer() noexcept;

    Worker& worker_;
    uint64_t conn_id_{0};
    std::string peer_ip_;
    shield::ClientNetKey client_net_key_{};
    shield::ClientIpAddr client_ip_addr_{};

    net::PlainTcpTransport plain_client_io_{UniqueFd{}};
    std::unique_ptr<net::Transport> custom_client_io_;
    ClientSink* sink_{nullptr};
    net::FdToken client_tok_;
    IoBuffer client_read_buf_{kHighWater};
    IoBuffer client_write_buf_{kHighWater * 2};

    // Hot transaction flags & state (packed into first cache lines)
    State state_{State::ReadingReqHeaders};
    TimerKind timer_kind_{TimerKind::None};
    bool is_plain_tcp_{true};
    bool client_eof_{false};
    bool orphaned_{false};
    bool force_close_after_txn_{false};
    bool header_timer_armed_{false};
    bool keep_alive_client_{true};
    bool route_cache_enabled_{true};
    bool route_strip_prefix_{false};
    bool route_allow_websocket_{false};
    bool ws_upgrade_requested_{false};
    bool sink_response_done_{false};
    bool using_inline_l0_wire_{false};
    bool peer_is_trusted_{false};
    bool client_interest_updated_{false};
    bool client_want_read_for_write_{false};
    bool client_want_write_for_read_{false};
    bool client_handshake_want_write_{false};
    bool client_hit_want_read_{false};
    bool client_read_deferred_{false};
    bool has_route_{false};
    bool resp_is_cache_hit_{false};
    bool txn_metrics_recorded_{false};
    bool client_sent_req_id_{false};
    bool shield_rate_limited_{false};
    uint16_t resp_status_{0};
    uint8_t req_id_len_{0};
    uint8_t traceparent_len_{0};
    uint32_t requests_served_{0};

    MonotonicNs deadline_ns_{0};
    MonotonicNs orphan_deadline_ns_{0};
    MonotonicNs last_progress_refresh_ns_{0};
    MonotonicNs req_start_mono_ns_{0};
    Worker::TimerWheelNode timer_node_{};
    uint64_t limits_snap_gen_{0};
    uint64_t trusted_snap_gen_{0};

    // Cached hit delivery state (inline single-send for L0 or 2-iovec writev for L1/dynamic)
    CachedPayloadHandle cached_handle_;
    const std::byte* inline_wire_ptr_{nullptr};
    uint16_t inline_prefix_len_{0};
    size_t prefix_off_{0};
    size_t storage_off_{0};
    size_t storage_end_{0};
    std::string_view active_prefix_view_;
    std::string dynamic_prefix_;
    std::string via_scratch_;
    std::string cs_scratch_;

    // Request parsing & identity
    const RuntimeSnapshot* txn_snap_{nullptr};
    size_t pending_head_consume_{0};
    http::HostMemoHint host_memo_;
    http::HttpParser req_parser_;
    cache::NormalizedTarget target_;
    size_t cluster_idx_{0};
    size_t route_idx_{0};
    uint64_t resp_bytes_sent_{0};
    std::string_view access_cache_label_{"none"};
    std::array<char, 64> req_id_buf_{};
    std::array<char, 64> traceparent_buf_{};
    std::string_view route_matched_prefix_; // GAP-LOW-09: zero-alloc view into pinned snap.routes
    cache::RouteTtlOverrides route_ttl_{};
    cache::QueryKeyPolicy route_query_policy_{};
    uint64_t route_max_stream_duration_ms_{0};
    uint64_t shield_max_content_length_{0};
    uint16_t shield_max_content_length_status_{403};
    uint16_t shield_max_content_length_rule_id_{0};
    std::string_view shield_max_content_length_rule_name_{};
    cache::RequestCacheMode req_cache_mode_{cache::RequestCacheMode::Bypass};
    cache::PrimaryKey primary_key_;
    cache::PrimaryKey get_key_;
    std::string norm_uri_scratch_;
    uint64_t start_inval_epoch_{0};
    uint64_t l2_read_seq_{0}; // GAP-CRIT-01: strictly monotonic per-connection L2 correlation ID

    // Cold upstream/singleflight/streaming state (nullptr on 100% of L0/L1 hits!)
    std::unique_ptr<UpstreamTxn> up_;
    // Cold structured request state for native HTTP/2 & BackgroundReval (nullptr on HTTP/1.1!)
    std::unique_ptr<StructuredRequest> structured_req_;
    uint64_t bg_reval_id_{0};
};

} // namespace httpccache::proxy
