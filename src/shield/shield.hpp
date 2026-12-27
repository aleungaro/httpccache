#pragma once

#include "config/config.hpp"
#include "http/types.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <vector>

namespace httpccache::shield {

// Canonical network identity key for per-prefix rate limiting and connection bucketing.
// IPv4 (and IPv4-mapped IPv6 ::ffff:a.b.c.d) normalize to family=AF_INET, prefix_len=32,
// bytes[0..3]=IPv4 octets, bytes[4..15]=0.
// Native IPv6 normalizes to family=AF_INET6, prefix_len=ipv6_prefix_len (default /64),
// with host bits masked to zero.
struct ClientNetKey {
    uint8_t family{0};
    std::array<uint8_t, 16> bytes{};
    uint8_t prefix_len{0};

    [[nodiscard]] constexpr bool valid() const noexcept {
        return family == AF_INET || family == AF_INET6;
    }

    [[nodiscard]] bool operator==(const ClientNetKey&) const noexcept = default;
};

// Canonical unmasked client IP address for exact CIDR ACL matching (/0../32 IPv4, /0../128 IPv6).
// IPv4 (and IPv4-mapped IPv6 ::ffff:a.b.c.d) normalize to family=AF_INET,
// bytes[0..3]=IPv4 octets, bytes[4..15]=0.
// Native IPv6 keeps all 128 host bits intact (family=AF_INET6).
struct ClientIpAddr {
    uint8_t family{0};
    std::array<uint8_t, 16> bytes{};

    [[nodiscard]] constexpr bool valid() const noexcept {
        return family == AF_INET || family == AF_INET6;
    }

    // Derive the prefix-masked rate-limit/connection-bucketing key without re-parsing IP text.
    [[nodiscard]] ClientNetKey mask_for_rate_limit(uint8_t ipv6_prefix_len = 64) const noexcept;

    [[nodiscard]] bool operator==(const ClientIpAddr&) const noexcept = default;
};

// Build a canonical unmasked ClientIpAddr from sockaddr_storage or IP string (zero heap allocs).
[[nodiscard]] ClientIpAddr make_client_ip_addr(const sockaddr_storage& sa) noexcept;
[[nodiscard]] ClientIpAddr make_client_ip_addr(std::string_view peer_ip) noexcept;

// Build a canonical masked ClientNetKey from a sockaddr_storage (zero heap allocations).
[[nodiscard]] ClientNetKey make_client_net_key(const sockaddr_storage& sa,
                                               uint8_t ipv6_prefix_len = 64) noexcept;

// Build a canonical masked ClientNetKey from a literal IPv4/IPv6 string (zero heap allocations).
[[nodiscard]] ClientNetKey make_client_net_key(std::string_view peer_ip,
                                               uint8_t ipv6_prefix_len = 64) noexcept;

// DoS-resistant keyed SipHash-1-3 hash of a ClientNetKey (via process-seeded httpccache::hash64).
[[nodiscard]] uint64_t hash_client_net_key(const ClientNetKey& key) noexcept;

enum class Action : uint8_t {
    Allow = 0,
    ShadowMatch = 1,
    Deny = 2,
    RateLimit = 3,
};

struct ShieldVerdict {
    Action action{Action::Allow};
    uint16_t status{403};
    uint16_t rule_id{0};
    uint32_t retry_after_s{0};
    std::string_view rule_name{};
    // Tightest matching Enforce rule's max_content_length (> 0 when a matching Enforce rule
    // constrains body size, including lengthless chunked/H2 streams where !req.has_content_length).
    uint64_t enforced_max_content_length{0};
    uint16_t enforced_max_content_length_status{403};
    uint16_t enforced_max_content_length_rule_id{0};
    std::string_view enforced_max_content_length_rule_name{};

    [[nodiscard]] constexpr bool is_blocked() const noexcept {
        return action == Action::Deny || action == Action::RateLimit;
    }

    [[nodiscard]] constexpr bool is_shadow() const noexcept {
        return action == Action::ShadowMatch;
    }
};

// Immutable, lock-free compiled L7 shield policy built once per RuntimeSnapshot.
// Zero regexes; zero per-request heap allocations.
class CompiledShieldPolicy {
public:
    CompiledShieldPolicy() = default;
    explicit CompiledShieldPolicy(const config::ShieldConfig& cfg);

    [[nodiscard]] static CompiledShieldPolicy compile(const config::ShieldConfig& cfg) {
        return CompiledShieldPolicy(cfg);
    }

    [[nodiscard]] bool enabled() const noexcept { return enabled_; }
    [[nodiscard]] config::ShieldMode mode() const noexcept { return mode_; }
    [[nodiscard]] bool has_ip_acl() const noexcept {
        return enabled_ && (!allow_v4_.empty() || !allow_v6_.empty() || !deny_v4_.empty() ||
                            !deny_v6_.empty());
    }
    [[nodiscard]] bool has_tls_rate_limit() const noexcept {
        return enabled_ && has_tls_rate_limit_;
    }
    [[nodiscard]] bool has_request_rate_limit() const noexcept {
        return enabled_ && has_request_rate_limit_;
    }
    [[nodiscard]] bool has_4xx_rate_limit() const noexcept {
        return enabled_ && has_4xx_rate_limit_;
    }
    [[nodiscard]] bool has_request_checks() const noexcept {
        return enabled_ && !rules_.empty();
    }
    [[nodiscard]] uint8_t ipv6_prefix_len() const noexcept { return ipv6_prefix_len_; }
    [[nodiscard]] size_t rule_count() const noexcept { return rules_.size(); }

    // True if `addr` matches any configured ip_allowlist CIDR (overrides denylist & rules).
    // Prefer ClientIpAddr overloads so IPv6 /65../128 CIDRs match against all 128 host bits.
    [[nodiscard]] bool is_allowlisted(const ClientIpAddr& addr) const noexcept;
    [[nodiscard]] bool is_allowlisted(const ClientNetKey& key) const noexcept;

    // Evaluate accept-time IP ACL (allowlist overrides denylist; honors DetectOnly).
    [[nodiscard]] ShieldVerdict check_accept(const ClientIpAddr& addr) const noexcept;
    [[nodiscard]] ShieldVerdict check_accept(const ClientNetKey& key) const noexcept;

    // Evaluate declarative L7 request rules (zero heap allocations; allowlist bypasses rules;
    // case-insensitive header-name/header-value/UA matching; honors per-rule or global DetectOnly).
    // Populates verdict.enforced_max_content_length for streaming enforcement when !req.has_content_length.
    [[nodiscard]] ShieldVerdict check_request(const ClientIpAddr& addr,
                                              std::string_view method,
                                              std::string_view canonical_path,
                                              std::string_view query,
                                              const http::ParsedHead& req,
                                              std::string_view req_base) const noexcept;
    [[nodiscard]] ShieldVerdict check_request(const ClientNetKey& key,
                                              std::string_view method,
                                              std::string_view canonical_path,
                                              std::string_view query,
                                              const http::ParsedHead& req,
                                              std::string_view req_base) const noexcept;

    // Return the tightest matching Enforce rule's max_content_length (0 if none or allowlisted),
    // even when !req.has_content_length (for chunked/H2 streaming body enforcement).
    [[nodiscard]] uint64_t effective_max_content_length(const ClientIpAddr& addr,
                                                        std::string_view method,
                                                        std::string_view canonical_path,
                                                        std::string_view query,
                                                        const http::ParsedHead& req,
                                                        std::string_view req_base) const noexcept;

private:
    struct CompiledCidrV4 {
        uint32_t network{0};
        uint32_t mask{0};
    };

    struct CompiledCidrV6 {
        uint64_t net_hi{0};
        uint64_t net_lo{0};
        uint64_t mask_hi{0};
        uint64_t mask_lo{0};
    };

    struct CompiledRule {
        uint16_t id{0};
        uint16_t status{403};
        config::ShieldMode mode{config::ShieldMode::Enforce};
        bool header_missing{false};
        uint32_t max_query_bytes{0};
        uint64_t max_content_length{0};
        std::string name{};
        std::string route_prefix{};
        std::vector<std::string> deny_methods{};
        std::vector<std::string> allow_methods{};
        std::vector<std::string> path_prefixes{};
        std::vector<std::string> path_contains{};
        std::string header_name{};
        std::vector<std::string> header_contains_lower{};
        std::vector<std::string> user_agent_contains_lower{};
    };

    [[nodiscard]] static bool matches_cidr_list(uint8_t family,
                                                const std::array<uint8_t, 16>& bytes,
                                                const std::vector<CompiledCidrV4>& v4,
                                                const std::vector<CompiledCidrV6>& v6) noexcept;
    [[nodiscard]] static bool rule_matches_head_predicates(const CompiledRule& rule,
                                                           std::string_view method,
                                                           std::string_view canonical_path,
                                                           std::string_view query,
                                                           const http::ParsedHead& req,
                                                           std::string_view req_base) noexcept;

    bool enabled_{false};
    config::ShieldMode mode_{config::ShieldMode::Enforce};
    uint8_t ipv6_prefix_len_{64};
    bool has_tls_rate_limit_{false};
    bool has_request_rate_limit_{false};
    bool has_4xx_rate_limit_{false};
    std::vector<CompiledCidrV4> allow_v4_{};
    std::vector<CompiledCidrV6> allow_v6_{};
    std::vector<CompiledCidrV4> deny_v4_{};
    std::vector<CompiledCidrV6> deny_v6_{};
    std::vector<CompiledRule> rules_{};
};

// Fixed-capacity, thread-local (per-worker) open-addressed SipHash-1-3 rate limiter with
// bounded-probe Clock/LRU eviction and nanosecond-precision GCRA token buckets.
// Steady-state memory: 48 bytes/slot (1.50 MiB at default 32,768 slots), 0 steady-state allocs.
class WorkerRateLimiter {
public:
    static constexpr size_t kMaxProbe = 16;

    WorkerRateLimiter() = default;

    // Configure or hot-reload limits. Resizes table only if target capacity changes;
    // preserves existing per-IP buckets across reloads when table_size is unchanged.
    void configure(const config::ShieldConfig& cfg);

    [[nodiscard]] ShieldVerdict consume_tls_handshake(const ClientNetKey& key,
                                                      int64_t now_ns) noexcept;
    [[nodiscard]] ShieldVerdict consume_request(const ClientNetKey& key,
                                                int64_t now_ns) noexcept;
    void record_4xx(const ClientNetKey& key, int64_t now_ns) noexcept;
    [[nodiscard]] ShieldVerdict check_4xx_throttle(const ClientNetKey& key,
                                                   int64_t now_ns) const noexcept;

    [[nodiscard]] bool enabled() const noexcept { return enabled_; }
    [[nodiscard]] size_t capacity() const noexcept { return table_.size(); }
    [[nodiscard]] size_t size() const noexcept { return occupied_; }
    [[nodiscard]] uint64_t evictions() const noexcept { return evictions_; }

private:
    struct BucketParams {
        uint64_t emission_ns{0}; // 0 = disabled
        uint64_t tau_ns{0};      // burst * emission_ns (capped)
    };

    struct Slot {
        int64_t tls_tat_ns{0};
        int64_t req_tat_ns{0};
        mutable int64_t err4xx_tat_ns{0};
        uint32_t hash_tag{0};
        ClientNetKey key{};
        uint8_t occupied{0};
        uint8_t ref_bit{0};
    };

    static_assert(sizeof(Slot) == 48, "WorkerRateLimiter::Slot must stay 48B (1.5MiB at 32768 slots)");

    [[nodiscard]] static BucketParams make_bucket_params(uint32_t rate_per_sec,
                                                         uint32_t burst) noexcept;
    [[nodiscard]] const Slot* find_slot_const(const ClientNetKey& key,
                                              uint64_t hash,
                                              uint32_t tag) const noexcept;
    [[nodiscard]] Slot& find_or_insert_slot(const ClientNetKey& key, int64_t now_ns) noexcept;
    [[nodiscard]] ShieldVerdict consume_gcra(int64_t& tat_ns,
                                             const BucketParams& params,
                                             int64_t now_ns,
                                             std::string_view rule_name) const noexcept;

    bool enabled_{false};
    config::ShieldMode mode_{config::ShieldMode::Enforce};
    BucketParams tls_params_{};
    BucketParams req_params_{};
    BucketParams err4xx_params_{};
    std::vector<Slot> table_{};
    size_t mask_{0};
    size_t occupied_{0};
    uint32_t clock_hand_{0};
    uint64_t evictions_{0};
};

} // namespace httpccache::shield
