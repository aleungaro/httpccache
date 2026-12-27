#pragma once

#include "http/types.hpp"

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace httpccache::http {

// Fixed RFC 9110 §7.6.1 hop-by-hop headers (always stripped in both directions).
[[nodiscard]] bool is_fixed_hop_by_hop(std::string_view name) noexcept;

// Untrusted forwarding/poisoning headers stripped by default before sending upstream.
[[nodiscard]] bool is_untrusted_proxy_header(std::string_view name) noexcept;

// Headers stripped or rewritten by serialize_upstream_request_head() (unsafe as Vary keys
// because the upstream observes the proxy's value rather than the raw client value).
[[nodiscard]] bool is_proxy_rewritten_header(std::string_view name, bool peer_is_trusted) noexcept;

// Headers that Connection-nominated hop-by-hop stripping must NEVER remove (anti-poisoning).
[[nodiscard]] bool is_protected_end_to_end_header(std::string_view name) noexcept;

// Extract all header field names nominated by Connection header(s) (ASCII lowercased),
// excluding protected end-to-end/security headers.
[[nodiscard]] std::vector<std::string> collect_connection_nominated(const ParsedHead& head,
                                                                    std::string_view base);

// Detect Via loops or excessive hop counts (RFC 9110 §7.6.3 -> 508 Loop Detected).
[[nodiscard]] bool check_via_loop(const ParsedHead& head,
                                  std::string_view base,
                                  std::string_view own_pseudonym,
                                  uint32_t max_hops) noexcept;

struct UpstreamRequestOptions {
    std::string_view method{};
    std::string_view target_uri{};      // Canonical origin-form (or '*' for OPTIONS *)
    std::string_view normalized_host{}; // Exact normalized Host matching PrimaryKey
    std::string_view peer_ip{};
    std::string_view scheme{};          // "http" or "https"
    bool peer_is_trusted{false};
    std::string_view via_pseudonym{"httpccache"};
    bool keep_alive{true};
    bool strip_client_conditionals{false};
    bool strip_expect{false};
    std::optional<std::string_view> if_none_match{};
    std::optional<std::string_view> if_modified_since{};
    bool forward_websocket_upgrade{false};
};

// Serialize a clean HTTP/1.1 request head to send upstream (zero-alloc reuse variant).
// Strips client Connection-nominated headers BEFORE injecting Host/Via/X-Forwarded-*.
// When `forward_websocket_upgrade` (or `opts.forward_websocket_upgrade`) is true, emits
// Upgrade: websocket + Connection: Upgrade and preserves Sec-WebSocket-* headers.
void serialize_upstream_request_head_into(std::string& out,
                                          const ParsedHead& req,
                                          std::string_view req_base,
                                          const UpstreamRequestOptions& opts,
                                          bool forward_websocket_upgrade = false);
[[nodiscard]] std::string serialize_upstream_request_head(const ParsedHead& req,
                                                          std::string_view req_base,
                                                          const UpstreamRequestOptions& opts,
                                                          bool forward_websocket_upgrade = false);

// Serialize static cacheable response headers (stripping hop-by-hop, Age, Via, and optionally
// Set-Cookie) ending with the header-terminating "\r\n", ready to pack contiguously with body.
[[nodiscard]] std::string serialize_static_response_headers(const ParsedHead& resp,
                                                            std::string_view resp_base,
                                                            std::optional<uint64_t> final_body_len,
                                                            bool strip_set_cookie,
                                                            uint16_t status_code = 200);

[[nodiscard]] std::string serialize_static_response_headers(
    std::span<const OwnedHeader> headers, std::optional<uint64_t> final_body_len,
    bool strip_set_cookie, uint16_t status_code = 200);

// Dynamic response prefix for iov[0] in our 2-iovec writev hit path:
// "HTTP/1.1 <status> <reason>\r\n[Age: ...][Via: ...][Cache-Status: ...]Connection: ...\r\n"
struct DynamicPrefixOptions {
    uint16_t status_code{200};
    std::string_view reason{};
    std::optional<int64_t> age_s{};
    std::string_view via_value{};          // Existing upstream Via + our hop
    std::string_view cache_status_value{}; // RFC 9211 Cache-Status (empty = omit)
    bool keep_alive{true};
    uint8_t client_minor_version{1};
};

// Zero-allocation formatter appending into caller's reusable buffer (clears `out` first).
void format_dynamic_response_prefix_into(std::string& out, const DynamicPrefixOptions& opts);
[[nodiscard]] std::string format_dynamic_response_prefix(const DynamicPrefixOptions& opts);

// Format a complete local HTTP/1.1 response (e.g., 400, 405, 412, 414, 431, 502, 504, 508).
// SEC4-HIGH-02: When `head_only` is true, emit Content-Length but omit body bytes per RFC 9112 §6.3.
[[nodiscard]] std::string format_local_response(uint16_t status_code,
                                                std::string_view body,
                                                bool keep_alive = false,
                                                std::string_view cache_status = {},
                                                bool head_only = false);

[[nodiscard]] std::string_view default_reason_phrase(uint16_t status_code) noexcept;

// Format a single HTTP/1.1 chunk ("<hex>\r\n<data>\r\n").
[[nodiscard]] std::string format_chunk(std::span<const std::byte> data);
// Write "<hex>\r\n" chunk header into a stack buffer, returning byte count written.
[[nodiscard]] size_t format_chunk_header_into(char (&buf)[24], size_t chunk_len) noexcept;
inline constexpr std::string_view kFinalChunk = "0\r\n\r\n";

} // namespace httpccache::http
