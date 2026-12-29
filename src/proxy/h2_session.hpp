#pragma once

#include "net/reactor.hpp"
#include "net/transport.hpp"
#include "proxy/client_sink.hpp"
#include "shield/shield.hpp"
#include "util/clock.hpp"
#include "util/error.hpp"

#include <nghttp2/nghttp2.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace httpccache::proxy {

class Worker;
class ClientConn;

// Opt-in HTTP/2 ingress session (compiled when -DHTTPCCACHE_ENABLE_H2=ON, requires TLS).
// Adopted into Worker::conns_ upon ALPN "h2" handoff. Owns the TLS transport and libnghttp2
// session, enforces RFC 9113, CVE-2023-44487 rapid-reset, MadeYouReset, and CONTINUATION flood
// limits, and multiplexes concurrent streams directly through ClientConn + native H2StreamSink
// with zero HTTP/1.1 translation and zero-copy cached payload delivery.
class Http2ClientSession final : public ClientSession {
public:
    static constexpr size_t kMaxRstStreamsPerSec = 100;
    static constexpr size_t kMaxCtrlFramesPerSec = 200;
    static constexpr uint32_t kMaxConsecutiveContinuations = 8;
    static constexpr size_t kStreamBodyHighWater = 64 * 1024;
    static constexpr size_t kStreamBodyLowWater = 16 * 1024;
    static constexpr size_t kStreamReqBufCap = 256 * 1024;
    static constexpr size_t kStreamRespBodyCap = 128 * 1024;
    static constexpr uint32_t kStreamInitialWindow = 128 * 1024;
    static constexpr int32_t kConnLocalWindow = 512 * 1024;
    static constexpr MonotonicNs kSettingsAckTimeoutNs = 5'000'000'000LL;
    static constexpr MonotonicNs kGoawayPhase1GraceNs = 250'000'000LL;
    static constexpr std::array<uint8_t, 8> kDrainPingOpaque = {'h', 't', 't', 'p',
                                                                'c', 'd', 'r', 'n'};

    Http2ClientSession(Worker& worker,
                       uint64_t conn_id,
                       std::unique_ptr<net::Transport> transport,
                       std::string peer_ip,
                       shield::ClientNetKey client_net_key = {},
                       shield::ClientIpAddr client_ip_addr = {});
    ~Http2ClientSession() override;

    Http2ClientSession(const Http2ClientSession&) = delete;
    Http2ClientSession& operator=(const Http2ClientSession&) = delete;

    // ClientSession overrides
    [[nodiscard]] VoidResult start() override;
    [[nodiscard]] bool is_idle() const noexcept override;
    void mark_force_close() noexcept override;
    void force_abort_now() noexcept override;
    void on_coalesce_done(cache::CoalesceNotification notif) noexcept override;
    void on_disk_read_done(uint64_t flight_id, cache::L2ReadResult result) noexcept override;
    void on_pipelined_resume() noexcept override;
    void on_timeout() noexcept override;
    [[nodiscard]] MonotonicNs deadline_ns() const noexcept override { return deadline_ns_; }

    struct StreamState;

private:
    struct Nghttp2SessionDeleter {
        void operator()(nghttp2_session* s) const noexcept {
            if (s) {
                nghttp2_session_del(s);
            }
        }
    };
    using UniqueNghttp2Session = std::unique_ptr<nghttp2_session, Nghttp2SessionDeleter>;

    void on_io_event(uint32_t events) noexcept;
    void on_io_event_impl(uint32_t events);
    void read_from_client();
    void pump_writes();
    void flush_outbound_buffer(size_t& written_this_tick);
    void update_interest() noexcept;
    void refresh_deadline() noexcept;
    void dispatch_pending_streams();
    void pump_stream_req_body(StreamState& st);
    void schedule_flush() noexcept;
    void submit_local_error_response(int32_t stream_id,
                                     uint16_t status,
                                     std::string_view body,
                                     std::string_view cache_status = {},
                                     std::span<const ResponseHeaderField> extra_headers = {});
    void submit_interim_100(StreamState& st);
    void notify_stream_body_ready(StreamState& st);
    void enqueue_data_stream(StreamState& st);
    void enqueue_writable_stream(StreamState& st);
    [[nodiscard]] bool is_peer_trusted() noexcept;
    [[nodiscard]] bool record_abnormal_reset(nghttp2_session* session);
    [[nodiscard]] bool record_control_frame(nghttp2_session* session, std::string_view reason);
    void submit_calm_goaway(nghttp2_session* session, std::string_view reason);
    void enter_drain_phase2() noexcept;
    void destroy_self() noexcept;

    // libnghttp2 C callbacks
    static int on_begin_frame_cb(nghttp2_session* session,
                                 const nghttp2_frame_hd* hd,
                                 void* user_data);
    static int on_begin_headers_cb(nghttp2_session* session,
                                   const nghttp2_frame* frame,
                                   void* user_data);
    static int on_header_cb(nghttp2_session* session,
                            const nghttp2_frame* frame,
                            const uint8_t* name,
                            size_t namelen,
                            const uint8_t* value,
                            size_t valuelen,
                            uint8_t flags,
                            void* user_data);
    static int on_invalid_header_cb(nghttp2_session* session,
                                    const nghttp2_frame* frame,
                                    const uint8_t* name,
                                    size_t namelen,
                                    const uint8_t* value,
                                    size_t valuelen,
                                    uint8_t flags,
                                    void* user_data);
    static int on_data_chunk_recv_cb(nghttp2_session* session,
                                     uint8_t flags,
                                     int32_t stream_id,
                                     const uint8_t* data,
                                     size_t len,
                                     void* user_data);
    static int on_frame_recv_cb(nghttp2_session* session,
                                const nghttp2_frame* frame,
                                void* user_data);
    static int on_frame_send_cb(nghttp2_session* session,
                                const nghttp2_frame* frame,
                                void* user_data);
    static int on_invalid_frame_recv_cb(nghttp2_session* session,
                                        const nghttp2_frame* frame,
                                        int lib_error_code,
                                        void* user_data);
    static int on_stream_close_cb(nghttp2_session* session,
                                  int32_t stream_id,
                                  uint32_t error_code,
                                  void* user_data);
    static ssize_t data_source_read_cb(nghttp2_session* session,
                                       int32_t stream_id,
                                       uint8_t* buf,
                                       size_t length,
                                       uint32_t* data_flags,
                                       nghttp2_data_source* source,
                                       void* user_data);

    class H2StreamSink;
    friend class H2StreamSink;

    Worker& worker_;
    uint64_t conn_id_{0};
    std::unique_ptr<net::Transport> transport_;
    std::string peer_ip_;
    shield::ClientNetKey client_net_key_{};
    shield::ClientIpAddr client_ip_addr_{};
    net::FdToken fd_tok_{};

    UniqueNghttp2Session session_;
    std::unordered_map<int32_t, std::shared_ptr<StreamState>> streams_;

    // Deferred post-callback queues to guarantee zero re-entrancy into nghttp2_session_mem_recv/send.
    std::vector<int32_t> pending_ready_streams_;
    std::vector<int32_t> pending_data_streams_;
    std::vector<int32_t> pending_writable_streams_;
    std::vector<std::shared_ptr<StreamState>> pending_closed_streams_;

    // CVE-2023-44487 & MadeYouReset 1-second rolling window for abnormal stream resets/closes.
    std::deque<MonotonicNs> rst_timestamps_;
    // Rolling 1-second window for control frame floods (non-ACK PING/SETTINGS/empty DATA).
    std::deque<MonotonicNs> ctrl_timestamps_;
    uint32_t consecutive_continuations_{0};

    // Outbound TLS write buffer for partial writes from nghttp2_session_mem_send.
    std::vector<std::byte> out_buf_;
    size_t out_off_{0};

    enum class DrainPhase : uint8_t {
        None = 0,
        ShutdownNotice = 1, // RFC 9113 §6.8 Phase 1: GOAWAY(2^31-1) + PING grace window
        FinalGoaway = 2,    // RFC 9113 §6.8 Phase 2: GOAWAY(last_proc_stream_id)
    };

    MonotonicNs deadline_ns_{0};
    MonotonicNs settings_ack_deadline_ns_{0};
    MonotonicNs goaway_phase1_deadline_ns_{0};
    uint64_t trusted_snap_gen_{0};
    DrainPhase drain_phase_{DrainPhase::None};
    bool peer_is_trusted_{false};
    bool settings_acked_{false};
    bool want_read_for_write_{false};
    bool want_write_for_read_{false};
    bool client_eof_{false};
    bool draining_{false};
    bool goaway_sent_{false};
    bool closing_after_flush_{false};
    bool closed_{false};
    bool in_nghttp2_cb_{false};
    bool in_pump_writes_{false};
    bool flush_deferred_{false};
};

} // namespace httpccache::proxy
