#pragma once

#include "http/types.hpp"

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>

namespace httpccache::http {

struct ParserLimits {
    size_t max_request_line_bytes{8 * 1024};
    size_t max_header_bytes{32 * 1024};
    size_t max_single_header_bytes{8 * 1024};
    size_t max_headers_count{100};
    size_t max_chunk_ext_bytes{256};
    size_t max_trailer_bytes{4 * 1024};
    bool reject_dot_segments{true};
};

struct HostMemoHint {
    std::string raw;
    std::string_view scheme{};
    std::string normalized;

    void clear() noexcept {
        raw.clear();
        scheme = {};
        normalized.clear();
    }
};

// Shared incremental RFC 9112 HTTP/1.1 parser for both client requests and upstream responses.
// Strict smuggling resistance: rejects CL+TE, duplicate CL, non-chunked TE, bare CR/LF,
// obs-fold, whitespace before ':', CTLs, missing/duplicate Host, and authority mismatches.
class HttpParser {
public:
    enum class Mode : uint8_t { Request, Response };

    enum class State : uint8_t {
        StartLine = 0,
        Headers,
        BodyFixed,
        ChunkSizeLine,
        ChunkData,
        ChunkDataCrLf,
        ChunkTrailers,
        Complete,
        Error,
    };

    enum class StepStatus : uint8_t {
        NeedMore = 0,
        HeadComplete,
        BodyComplete,
        Error,
    };

    struct StepResult {
        StepStatus status{StepStatus::NeedMore};
        size_t consumed{0};
        ParseError error{ParseError::None};
        std::string_view detail{};

        static constexpr StepResult need_more(size_t n) noexcept {
            return {StepStatus::NeedMore, n, ParseError::None, {}};
        }
        static constexpr StepResult head_complete(size_t n) noexcept {
            return {StepStatus::HeadComplete, n, ParseError::None, {}};
        }
        static constexpr StepResult body_complete(size_t n) noexcept {
            return {StepStatus::BodyComplete, n, ParseError::None, {}};
        }
        static constexpr StepResult err(ParseError e, std::string_view msg = {}) noexcept {
            return {StepStatus::Error, 0, e, msg};
        }
    };

    explicit HttpParser(Mode mode = Mode::Request,
                        ParserLimits limits = {},
                        bool request_was_head = false);

    void reset(Mode mode, bool request_was_head = false);
    void set_limits(ParserLimits limits) noexcept { limits_ = limits; }
    void set_allow_101(bool allow) noexcept { allow_101_ = allow; }
    [[nodiscard]] bool allow_101() const noexcept { return allow_101_; }

    [[nodiscard]] State state() const noexcept { return state_; }
    [[nodiscard]] const ParsedHead& head() const noexcept { return head_; }
    [[nodiscard]] std::string_view head_buf() const noexcept { return active_head_view_; }

    // Feed bytes until HeadComplete (or Error). Copies head bytes into owned head_buf_.
    [[nodiscard]] StepResult consume_head(std::span<const std::byte> in,
                                          HostMemoHint* host_memo = nullptr);

    // PERF3-H3: Zero-copy fast path for callers (like ClientConn) that keep `in` alive until
    // synchronous completion or call materialize_head_buf() before consuming `in`.
    [[nodiscard]] StepResult consume_head_zero_copy(std::span<const std::byte> in,
                                                    HostMemoHint* host_memo = nullptr);

    // Materialize a zero-copy head view into owned head_buf_ before `in` is invalidated.
    void materialize_head_buf() {
        if (head_buf_.empty() && !active_head_view_.empty()) {
            head_buf_.assign(active_head_view_);
            active_head_view_ = head_buf_;
        }
    }

    // Feed body bytes into `sink(std::span<const std::byte>) -> bool`.
    // Returning false from `sink` aborts body consumption immediately.
    template <typename Sink>
    [[nodiscard]] StepResult consume_body(std::span<const std::byte> in, Sink&& sink) {
        if (state_ == State::Complete) {
            return StepResult::body_complete(0);
        }
        if (state_ == State::Error) {
            return StepResult::err(last_error_);
        }

        if (head_.framing == BodyFraming::CloseDelimited) {
            // SEC4-CRIT-01: Capture error before calling sink() because sink() may destroy the
            // owning UpstreamTxn/HttpParser synchronously when returning false.
            const ParseError abort_err = mode_error();
            if (!in.empty() && !sink(in)) {
                return StepResult::err(abort_err, "body sink aborted");
            }
            return StepResult::need_more(in.size());
        }

        if (state_ == State::BodyFixed) {
            const size_t take = static_cast<size_t>(
                std::min<uint64_t>(in.size(), body_remaining_));
            const ParseError abort_err = mode_error();
            if (take > 0 && !sink(in.first(take))) {
                return StepResult::err(abort_err, "body sink aborted");
            }
            body_remaining_ -= take;
            if (body_remaining_ == 0) {
                state_ = State::Complete;
                return StepResult::body_complete(take);
            }
            return StepResult::need_more(take);
        }

        return consume_chunked_impl(in, [&](std::span<const std::byte> chunk) -> bool {
            return sink(chunk);
        });
    }

    // Mark a CloseDelimited upstream response complete on clean TCP EOF.
    [[nodiscard]] StepResult finish_close_delimited() noexcept;

    // Validate host[:port] syntax (RFC 9110 §7.2) and normalize lowercase + strip default port.
    [[nodiscard]] static bool validate_and_normalize_host(std::string_view raw,
                                                          std::string_view scheme,
                                                          std::string& normalized_out);

private:
    struct ChunkSinkRef {
        void* ctx;
        bool (*fn)(void*, std::span<const std::byte>);
        bool operator()(std::span<const std::byte> data) const { return fn(ctx, data); }
    };

    template <typename Fn>
    StepResult consume_chunked_impl(std::span<const std::byte> in, Fn&& fn) {
        auto thunk = [](void* p, std::span<const std::byte> d) -> bool {
            return (*static_cast<Fn*>(p))(d);
        };
        return consume_chunked(in, ChunkSinkRef{&fn, thunk});
    }

    StepResult consume_chunked(std::span<const std::byte> in, ChunkSinkRef sink);

    [[nodiscard]] ParseError mode_error(ParseError req_err = ParseError::BadRequest) const noexcept {
        return mode_ == Mode::Request ? req_err : ParseError::BadGateway;
    }

    StepResult fail(ParseError err, std::string_view detail) noexcept;

    StepResult parse_start_line(size_t line_start, size_t line_end);
    StepResult parse_request_line(size_t line_start, size_t line_end);
    StepResult parse_response_line(size_t line_start, size_t line_end);
    StepResult parse_header_line(size_t line_start, size_t line_end);
    StepResult finalize_headers(HostMemoHint* host_memo = nullptr);
    StepResult validate_uri_and_extract(Slice target);

    Mode mode_{Mode::Request};
    ParserLimits limits_;
    bool request_was_head_{false};
    bool allow_101_{false};
    State state_{State::StartLine};
    ParseError last_error_{ParseError::None};

    std::string head_buf_;
    std::string_view active_head_view_{};
    size_t scan_pos_{0};
    size_t header_block_start_{0};
    ParsedHead head_;

    // Body / chunked state
    uint64_t body_remaining_{0};
    std::string chunk_line_buf_;
    uint8_t crlf_seen_{0};
    size_t trailer_bytes_{0};
};

// RFC 6455 §4.1 canonical 24-char Base64 Sec-WebSocket-Key validation (16-byte nonce).
[[nodiscard]] bool is_valid_websocket_key(std::string_view key) noexcept;

// RFC 6455 §4.2.1 WebSocket upgrade request validation (pure, zero-alloc).
// Checks: GET, HTTP/1.1, Connection contains "upgrade", Upgrade == "websocket" (case-insensitive),
// single canonical 24-char Base64 Sec-WebSocket-Key, single Sec-WebSocket-Version == "13",
// and no request body (!has_content_length && !has_transfer_encoding && framing == None).
[[nodiscard]] bool is_valid_websocket_upgrade_request(const ParsedHead& req,
                                                      std::string_view base) noexcept;

// RFC 6455 §1.3 / §4.2.2 Sec-WebSocket-Accept = Base64(SHA-1(key || GUID)) (pure, zero-dep).
[[nodiscard]] std::string compute_websocket_accept(std::string_view key);

} // namespace httpccache::http
