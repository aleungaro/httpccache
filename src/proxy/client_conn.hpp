#pragma once

#include "cache/coalesce.hpp"
#include "cache/entry.hpp"
#include "cache/key.hpp"
#include "cache/l2_disk.hpp"
#include "cache/policy.hpp"
#include "http/parser.hpp"
#include "net/reactor.hpp"
#include "net/transport.hpp"
#include "proxy/runtime_snapshot.hpp"
#include "util/buffer.hpp"

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <variant>
#include <vector>

namespace httpccache::proxy {

class Worker;

// Per-client HTTP/1.1 keep-alive connection and active transaction state machine.
// Owned exclusively by one Worker thread; never accessed from another thread.
class ClientConn {
public:
    static constexpr size_t kLowWater = 16 * 1024;
    static constexpr size_t kHighWater = 64 * 1024;

    ClientConn(Worker& worker, uint64_t conn_id, UniqueFd client_fd, std::string peer_ip);
    ~ClientConn();

    ClientConn(const ClientConn&) = delete;
    ClientConn& operator=(const ClientConn&) = delete;

    [[nodiscard]] VoidResult start();

    // True when no active transaction is running and no buffered request bytes exist.
    [[nodiscard]] bool is_idle() const noexcept;
    void mark_force_close() noexcept { force_close_after_txn_ = true; }
    void force_abort_now();

    // Cross-thread async callbacks & worker sweep hooks (invoked on Worker's epoll thread).
    void on_coalesce_done(cache::CoalesceNotification notif);
    void on_disk_read_done(uint64_t flight_id, cache::L2ReadResult result);
    void on_pipelined_resume();
    void on_timeout();
    [[nodiscard]] MonotonicNs deadline_ns() const noexcept { return deadline_ns_; }

private:
    enum class State : uint8_t {
        ReadingReqHeaders = 0,
        WaitingCoalesce,
        WaitingDiskRead,
        ConnectingUpstream,
        StreamingToUpstream,
        ReadingUpstreamHeaders,
        StreamingUpstreamBody,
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
        OrphanFetch,
        UpstreamConnect,
        UpstreamHeader,
        UpstreamBody,
    };

    using CachedPayloadHandle = std::variant<std::monostate,
                                             cache::LocalResponsePtr,
                                             std::shared_ptr<const cache::StoredResponse>>;

    [[nodiscard]] const RuntimeSnapshot& active_snap() const noexcept;
    void pin_snapshot();
    void free_cache_body_buf() noexcept;
    void free_pending_body_buf() noexcept;
    [[nodiscard]] bool append_passthrough_response_headers(std::string_view fwd_reason,
                                                           bool include_content_length);
    void drain_pending_body_into_write_buf();
    void abort_client_stall(uint16_t status_if_unsent);

    // Client socket handlers
    void on_client_event(uint32_t events);
    void read_from_client();
    void flush_to_client();
    void update_client_interest() noexcept;

    // Request dispatch & cache lookup
    void handle_parsed_request();
    void try_serve_from_l0_or_l1();
    void serve_cached_hit(CachedPayloadHandle handle,
                          bool is_l2_hit,
                          bool collapsed_waiter,
                          std::string_view fwd_reason,
                          std::optional<uint16_t> fwd_status,
                          bool stored_flag);
    void send_local_error(uint16_t status,
                          std::string_view body,
                          bool keep_alive = false,
                          std::string_view cache_status = {});

    // Singleflight & L2 helpers
    void enter_singleflight_or_fetch(const std::vector<std::string>& known_vary_names,
                                     uint64_t reval_vary_sig_hash);
    void start_l2_or_upstream();
    void release_singleflight_pass_if_leader();
    void release_singleflight_error_if_leader();
    void release_singleflight_cached_if_leader(std::shared_ptr<const cache::StoredResponse> resp);

    // Upstream connection & streaming
    void start_upstream_fetch(bool is_retry);
    void on_upstream_event(uint32_t events);
    void send_to_upstream();
    void read_from_upstream();
    void handle_upstream_headers();
    void handle_upstream_body_chunk(std::span<const std::byte> data);
    void switch_buffered_to_passthrough();
    void finish_upstream_response();
    void handle_upstream_io_error(bool during_connect);
    void teardown_upstream(bool recycle_to_pool);
    void update_upstream_interest() noexcept;

    // Lifecycle & cleanup
    void finish_transaction();
    void reset_transaction_state();
    void close_client_side_or_orphan();
    void destroy_self();
    void arm_timer(TimerKind kind, std::chrono::milliseconds delay) noexcept;
    void cancel_timer() noexcept;

    Worker& worker_;
    uint64_t conn_id_{0};
    std::string peer_ip_;

    net::PlainTcpTransport client_io_;
    net::FdToken client_tok_;
    IoBuffer client_read_buf_{kHighWater};
    IoBuffer client_write_buf_{kHighWater * 2};
    bool client_eof_{false};
    bool orphaned_{false}; // Client closed while leader has singleflight waiters
    bool force_close_after_txn_{false};
    uint32_t requests_served_{0};

    // 2-iovec writev state for cached responses (avoids copying body into client_write_buf_)
    CachedPayloadHandle cached_handle_;
    std::string dynamic_prefix_;
    std::string_view active_prefix_view_;
    std::string via_scratch_;
    std::string cs_scratch_;
    size_t prefix_off_{0};
    size_t storage_off_{0};
    size_t storage_end_{0};

    // Active transaction state
    State state_{State::ReadingReqHeaders};
    TimerKind timer_kind_{TimerKind::None};
    MonotonicNs deadline_ns_{0};
    bool header_timer_armed_{false};
    std::shared_ptr<const RuntimeSnapshot> txn_snap_;
    http::HttpParser req_parser_;
    MonotonicNs req_start_mono_ns_{0};

    // Normalized request & route metadata
    cache::NormalizedTarget target_;
    size_t cluster_idx_{0};
    bool route_cache_enabled_{true};
    bool route_strip_prefix_{false};
    std::string route_matched_prefix_;
    std::string upstream_target_uri_;
    cache::RequestCacheMode req_cache_mode_{cache::RequestCacheMode::Bypass};
    cache::PrimaryKey primary_key_;       // Effective key (GET or HEAD)
    cache::PrimaryKey get_key_;           // Always GET key (for HEAD-from-GET)
    bool head_revalidating_get_{false};
    uint64_t start_inval_epoch_{0};
    bool keep_alive_client_{true};
    bool bypass_coalesce_{false};
    bool was_coalesced_waiter_{false};
    uint64_t req_body_bytes_received_{0};
    bool req_body_bytes_consumed_{false};
    bool req_body_too_large_{false};

    // Revalidation state
    std::shared_ptr<const cache::StoredResponse> stale_entry_;

    // Singleflight ownership
    std::string flight_key_;
    uint64_t flight_id_{0};
    uint64_t waiter_id_{0};
    bool is_flight_leader_{false};
    bool is_flight_waiter_{false};

    // Upstream socket & response state
    std::optional<size_t> backend_idx_;
    std::string backend_endpoint_key_;
    net::PlainTcpTransport upstream_io_{UniqueFd{}};
    net::FdToken upstream_tok_;
    bool upstream_reused_{false};
    bool upstream_retried_{false};
    bool upstream_req_bytes_written_{false};
    bool upstream_resp_bytes_received_{false};
    bool upstream_req_body_done_{false};
    bool upstream_started_in_balancer_{false};
    MonotonicNs upstream_start_mono_ns_{0};

    IoBuffer upstream_write_buf_{kHighWater * 2};
    IoBuffer upstream_read_buf_{kHighWater};
    http::HttpParser resp_parser_;

    // Response buffering vs streaming mode
    bool buffering_for_cache_{false};
    bool stream_chunked_to_client_{false};
    bool client_headers_sent_{false};
    bool pending_final_chunk_{false};
    cache::StoreDecision prelim_decision_;
    bool prelim_decision_valid_{false};
    std::vector<std::byte> cache_body_buf_;
    std::vector<std::byte> pending_body_buf_;
    size_t pending_body_off_{0};
    size_t reserved_inflight_bytes_{0};
};

} // namespace httpccache::proxy
