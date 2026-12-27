#pragma once

#ifdef HTTPCCACHE_ENABLE_H2

#include "config/units.hpp"
#include "net/reactor.hpp"
#include "net/socket.hpp"
#include "net/tls_context.hpp"
#include "util/clock.hpp"
#include "util/error.hpp"
#include "util/hash.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <sys/types.h>
#include <unordered_map>
#include <utility>
#include <vector>

namespace httpccache::upstream {

// Request descriptor submitted to H2UpstreamPool::start_stream().
// All string_view / span inputs are copied synchronously during start_stream() so caller buffers
// need not outlive the async exchange.
struct H2UpstreamRequest {
    std::string_view method;
    std::string_view scheme{"https"};
    std::string_view authority;
    std::string_view path{"/"};
    // Lowercased, hop-by-hop stripped headers (defensively normalized & filtered by the pool).
    std::span<const std::pair<std::string_view, std::string_view>> headers{};
    // Optional contiguous request body payload (for buffered POST/PUT/PATCH).
    std::span<const std::byte> body{};
    // Set true when streaming a request body via body_reader or H2UpstreamPool::send_body_chunk().
    // Automatically treated as true if `body` is non-empty or `body_reader` is set.
    bool has_body{false};
    // Optional pull-based streaming body callback.
    // Returns >0 bytes written into `dst`, 0 with `eof=true` on clean EOF, 0 with `eof=false` to
    // defer until resumed via send_body_chunk() / resume, or <0 to abort the stream.
    std::function<ssize_t(std::span<std::byte> dst, bool& eof)> body_reader{};
    // When false (default), the pool automatically replenishes HTTP/2 flow-control windows as
    // chunks are delivered to on_data. When true, callers drive backpressure by calling
    // H2UpstreamPool::consume_data(handle_id, bytes) once downstream bytes are actually flushed.
    bool manual_flow_control{false};
};

// Per-stream asynchronous callbacks invoked on the Reactor thread (never re-entrantly inside
// start_stream() or libnghttp2 callbacks).
struct H2UpstreamCallbacks {
    std::function<void(uint16_t status,
                       std::vector<std::pair<std::string, std::string>> headers,
                       bool end_stream)>
        on_headers;
    std::function<void(std::span<const std::byte> chunk, bool end_stream)> on_data;
    std::function<void(uint32_t error_code)> on_reset;
    std::function<void(Error err)> on_error;
    // Preferred over `on_error` when set: passes `before_request_sent == true` only if the
    // request was never submitted/transmitted to the origin (or rejected via REFUSED_STREAM /
    // unprocessed GOAWAY), so callers can safely gate non-idempotent retries per RFC 9110 §9.2.2.
    std::function<void(Error err, bool before_request_sent)> on_error_detail;
    // Invoked if TLS ALPN negotiated a non-"h2" protocol (e.g. "http/1.1") instead of "h2".
    std::function<void()> on_fallback_http1;
};

// Strictly per-worker multiplexed HTTP/2 upstream client connection pool.
// Keyed by (pool_key, tls_ctx->content_fingerprint()) so distinct endpoints and TLS/mTLS/CRL
// profiles never alias. Supports concurrent stream multiplexing, SETTINGS MAX_CONCURRENT_STREAMS
// spillover, manual flow control, SSL_pending() deferred drain, GOAWAY graceful retirement,
// ALPN "http/1.1" fallback signaling, per-stream cancellation, and idle sweeps.
class H2UpstreamPool {
public:
    static constexpr uint32_t kDefaultMaxConcurrentStreams = 100;
    static constexpr uint32_t kStreamInitialWindowBytes = 256 * 1024;
    static constexpr int32_t kConnLocalWindowBytes = 1024 * 1024;
    static constexpr size_t kDefaultMaxConnsPerKey = 64;
    static constexpr size_t kMaxResponseHeaders = 256;
    static constexpr size_t kMaxResponseHeaderBytes = 64 * 1024;
    static constexpr uint32_t kMaxInterim1xxResponses = 8;
    static constexpr MonotonicNs kNegativeAlpnTtlNs = 60'000'000'000LL;
    static constexpr size_t kMaxNegativeAlpnEntries = 1024;

    explicit H2UpstreamPool(net::Reactor& reactor,
                            const IClock& clock = SystemClock::instance()) noexcept;
    ~H2UpstreamPool();

    H2UpstreamPool(const H2UpstreamPool&) = delete;
    H2UpstreamPool& operator=(const H2UpstreamPool&) = delete;
    H2UpstreamPool(H2UpstreamPool&&) = delete;
    H2UpstreamPool& operator=(H2UpstreamPool&&) = delete;

    // Start an async HTTP/2 stream to `addr` under `pool_key` (typically backend_endpoint_key +
    // tls_profile_key). Returns non-zero `handle_id` on acceptance, or 0 on immediate error.
    [[nodiscard]] uint64_t start_stream(std::string_view pool_key,
                                        const config::EndpointAddr& addr,
                                        std::string_view sni,
                                        std::shared_ptr<const net::TlsClientContext> tls_ctx,
                                        const H2UpstreamRequest& req,
                                        H2UpstreamCallbacks cbs,
                                        int64_t connect_timeout_ms);

    // Pre-resolved overload avoiding synchronous DNS resolution on the worker event loop.
    [[nodiscard]] uint64_t start_stream(std::string_view pool_key,
                                        const net::ResolvedAddr& resolved_addr,
                                        std::string_view sni,
                                        std::shared_ptr<const net::TlsClientContext> tls_ctx,
                                        const H2UpstreamRequest& req,
                                        H2UpstreamCallbacks cbs,
                                        int64_t connect_timeout_ms);

    // Push additional request body bytes for a streaming stream started with `has_body = true`.
    // Returns false if `handle_id` is unknown, already finished, or cancelled.
    [[nodiscard]] bool send_body_chunk(uint64_t handle_id,
                                       std::span<const std::byte> data,
                                       bool end_stream);

    // Replenish HTTP/2 stream and connection flow-control windows for a stream started with
    // `manual_flow_control = true`. Safe no-op for unknown/completed/cancelled handle_ids.
    void consume_data(uint64_t handle_id, size_t bytes);

    // Check whether (pool_key, tls_ctx, sni) recently negotiated non-h2 ALPN (cached for 60s).
    [[nodiscard]] bool is_alpn_negatively_cached(
        std::string_view pool_key,
        const std::shared_ptr<const net::TlsClientContext>& tls_ctx,
        std::string_view sni) const noexcept;

    // Cancel a single stream (submits RST_STREAM NGHTTP2_CANCEL if active) without disturbing
    // sibling streams sharing the same HTTP/2 connection. Guarantees no further callbacks fire
    // for `handle_id`.
    void cancel_stream(uint64_t handle_id);

    // Retire all connections whose pool_key matches or contains `tls_profile_key` (e.g. on
    // SIGHUP TLS/CRL/http2 config reload). Idle connections close immediately; active connections
    // stop accepting new streams and drain cleanly.
    void purge_profile(std::string_view tls_profile_key);

    // Immediately close all connections and release all Reactor FDs/timers without firing
    // callbacks on remaining streams.
    void close_all();

    // Close idle HTTP/2 connections whose last activity is older than `idle_timeout_ns`.
    void sweep_idle(int64_t now_ns, int64_t idle_timeout_ns);

    void set_max_conns_per_key(size_t max_conns) noexcept {
        max_conns_per_key_ = max_conns > 0 ? max_conns : 1;
    }

    [[nodiscard]] size_t active_connection_count() const noexcept;
    [[nodiscard]] size_t draining_connection_count() const noexcept;
    [[nodiscard]] size_t active_stream_count() const noexcept;

private:
    struct BucketKey {
        std::string pool_key;
        uint64_t tls_fingerprint{0};
        std::string sni;

        [[nodiscard]] bool operator==(const BucketKey& other) const noexcept {
            return tls_fingerprint == other.tls_fingerprint && pool_key == other.pool_key &&
                   sni == other.sni;
        }
    };

    struct BucketKeyHash {
        [[nodiscard]] size_t operator()(const BucketKey& k) const noexcept {
            return static_cast<size_t>(
                mix64(mix64(hash64(k.pool_key), k.tls_fingerprint), hash64(k.sni)));
        }
    };

    struct StreamEntry;
    class H2UpstreamConn;

    struct Bucket {
        BucketKey key;
        net::ResolvedAddr resolved_addr{};
        std::string sni;
        std::shared_ptr<const net::TlsClientContext> tls_ctx;
        int64_t connect_timeout_ms{3000};
        uint32_t known_max_concurrent_streams{kDefaultMaxConcurrentStreams};
        std::vector<std::shared_ptr<H2UpstreamConn>> conns;
    };

    struct HandleLocation {
        std::weak_ptr<H2UpstreamConn> conn;
        std::shared_ptr<StreamEntry> stream;
    };

    [[nodiscard]] std::shared_ptr<H2UpstreamConn> pick_or_spawn_conn(Bucket& bucket);
    [[nodiscard]] std::shared_ptr<H2UpstreamConn> spawn_conn(Bucket& bucket);
    void on_conn_closed(const BucketKey& key, const H2UpstreamConn* conn) noexcept;
    void on_conn_retiring(const BucketKey& key, std::shared_ptr<H2UpstreamConn> conn);
    void update_bucket_max_streams(const BucketKey& key, uint32_t max_streams) noexcept;
    void redispatch_queued_streams(const BucketKey& key,
                                   std::vector<std::shared_ptr<StreamEntry>> streams,
                                   bool defer_errors = false);
    void defer_stream_error(std::shared_ptr<StreamEntry> st,
                            Error err,
                            bool before_request_sent);
    void defer_alpn_fallback(std::shared_ptr<StreamEntry> st);
    void record_negative_alpn(const BucketKey& key);
    void unregister_handle(uint64_t handle_id) noexcept;
    [[nodiscard]] MonotonicNs now_mono_ns() const noexcept;

    net::Reactor& reactor_;
    const IClock& clock_;
    uint64_t next_handle_id_{1};
    size_t max_conns_per_key_{kDefaultMaxConnsPerKey};
    bool closing_all_{false};
    std::shared_ptr<bool> alive_guard_{std::make_shared<bool>(true)};

    std::unordered_map<BucketKey, Bucket, BucketKeyHash> buckets_;
    std::vector<std::shared_ptr<H2UpstreamConn>> draining_conns_;
    std::unordered_map<uint64_t, HandleLocation> handle_index_;
    std::unordered_map<BucketKey, MonotonicNs, BucketKeyHash> negative_alpn_until_;
};

} // namespace httpccache::upstream

#endif // HTTPCCACHE_ENABLE_H2
