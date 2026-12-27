#pragma once

#include "cache/coalesce.hpp"
#include "cache/entry.hpp"
#include "cache/l0_hot_cache.hpp"
#include "cache/l2_disk.hpp"
#include "http/types.hpp"
#include "util/clock.hpp"
#include "util/error.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string_view>
#include <variant>

namespace httpccache::proxy {

using CachedPayloadHandle = std::variant<std::monostate,
                                         cache::LocalResponsePtr,
                                         std::shared_ptr<const cache::StoredResponse>>;

// Protocol-agnostic request metadata supplied by HTTP/1.1 (ClientConn) or HTTP/2 streams (Wave C).
struct ClientRequestMeta {
    http::Method method{http::Method::Other};
    std::string_view method_raw;
    std::string_view scheme;
    std::string_view authority;
    std::string_view target_uri;
    std::string_view peer_ip;
    uint8_t http_major{1};
    uint8_t http_minor{1};
    bool peer_is_trusted{false};
    bool is_tls{false};
};

// Metadata describing a cached response being delivered to a ClientSink.
struct CachedDeliveryMeta {
    bool is_l2_hit{false};
    bool collapsed_waiter{false};
    bool stored{false};
    std::string_view fwd_reason;
    std::optional<uint16_t> fwd_status;
    std::optional<int64_t> precomputed_age_s;
    std::optional<int64_t> precomputed_ttl_s;
    std::string_view detail;

    // Structured response delivery fields populated for native ClientSink implementations (e.g. HTTP/2).
    uint16_t status_code{200};
    int64_t age_s{0};
    std::string_view via_value;
    std::string_view cache_status_value;
    std::string_view server_timing_value;
    std::string_view request_id_value;
    std::string_view content_range_value; // Non-empty for 206 Partial Content
    bool emit_accept_ranges_bytes{false}; // True for 206 Partial Content
    bool is_304{false};                   // True for 304 Not Modified (filter to 304-relevant headers)
    bool is_head{false};                  // True for HEAD (omit response body)
    size_t body_offset{0};                // Byte sub-range start offset (0 for full response)
    size_t body_length{0};                // Byte length to deliver (0 for HEAD/304)
};

struct ResponseHeaderField {
    std::string_view name;
    std::string_view value;
};

// Metadata for streaming/passthrough final response headers delivered to a ClientSink.
struct StreamResponseHeaders {
    uint16_t status_code{200};
    std::string_view reason;
    std::span<const ResponseHeaderField> headers;
    std::string_view via_value;
    std::string_view cache_status_value;
    std::string_view server_timing_value;
    std::string_view request_id_value;
    std::optional<uint64_t> content_length;
    bool stream_chunked{false};
    bool end_stream{false};
};

// Protocol-agnostic response delivery interface decoupling cache/upstream logic from HTTP framing.
// Implemented by ClientConn (HTTP/1.1) and Http2ClientSession's native H2StreamSink (HTTP/2).
class ClientSink {
public:
    virtual ~ClientSink() = default;

    [[nodiscard]] virtual std::string_view protocol_name() const noexcept = 0;
    [[nodiscard]] virtual bool is_stream_backpressured() const noexcept = 0;
    [[nodiscard]] virtual bool is_stream_closed() const noexcept = 0;

    // Deliver a complete cached response (L0 LocalResponsePtr or L1/L2 StoredResponse),
    // including 200, 304, and 206 byte sub-ranges described by `meta`.
    virtual void send_cached_response(CachedPayloadHandle handle,
                                      const CachedDeliveryMeta& meta) = 0;

    // Deliver an interim 1xx status (e.g. 100 Continue). Returns false on sink abort.
    virtual bool send_interim_1xx(uint16_t status_code) = 0;

    // Deliver passthrough/streaming final response headers. Returns false on sink overflow/abort.
    virtual bool send_response_headers(const StreamResponseHeaders& headers) = 0;

    // Deliver a decoded passthrough response body chunk. Returns false if stream aborted.
    virtual bool send_response_body_chunk(std::span<const std::byte> data) = 0;

    // Signal end of a streaming/passthrough response body.
    virtual void finish_response() = 0;

    // Deliver a locally-generated error response (400/404/412/413/416/502/504/etc.).
    virtual void send_local_error(uint16_t status,
                                  std::string_view body,
                                  bool keep_alive = false,
                                  std::string_view cache_status = {},
                                  std::span<const ResponseHeaderField> extra_headers = {}) = 0;

    // Signal that upstream write capacity opened up and more buffered request body / EOF may be fed.
    virtual void request_more_body() noexcept {}

    // Detach backend cleanly after response submission (leaving any pinned payload draining on sink).
    virtual void detach_backend() noexcept {}

    // Immediately abort/reset the client stream (TCP close for HTTP/1.1; RST_STREAM for HTTP/2).
    virtual void abort_stream() noexcept = 0;
};

// Abstract client connection/session interface managed by Worker's connection map.
// Implemented by ClientConn (HTTP/1.1) and Wave C's Http2ClientSession (HTTP/2).
class ClientSession {
public:
    virtual ~ClientSession() = default;

    [[nodiscard]] virtual VoidResult start() = 0;
    [[nodiscard]] virtual bool is_idle() const noexcept = 0;
    virtual void mark_force_close() noexcept = 0;
    virtual void force_abort_now() noexcept = 0;
    virtual void on_coalesce_done(cache::CoalesceNotification notif) noexcept = 0;
    virtual void on_disk_read_done(uint64_t flight_id, cache::L2ReadResult result) noexcept = 0;
    virtual void on_pipelined_resume() noexcept {}
    virtual void on_timeout() noexcept = 0;
    [[nodiscard]] virtual MonotonicNs deadline_ns() const noexcept = 0;
};

} // namespace httpccache::proxy
