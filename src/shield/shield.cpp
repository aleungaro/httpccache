#include "shield/shield.hpp"

#include "util/hash.hpp"
#include "util/string_util.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <bit>
#include <cstring>
#include <limits>
#include <netinet/in.h>

namespace httpccache::shield {

namespace {

constexpr std::array<uint8_t, 12> kV4MappedPrefix = {
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF,
};

constexpr int64_t kUnsetTat = std::numeric_limits<int64_t>::min();
constexpr uint64_t kNsPerSec = 1'000'000'000ULL;
constexpr uint64_t kMaxTauNs = 86'400ULL * kNsPerSec; // 24h cap prevents int64 overflow

[[nodiscard]] constexpr uint8_t clamp_v6_prefix(uint8_t prefix_len) noexcept {
    if (prefix_len < 32u) return 32u;
    if (prefix_len > 128u) return 128u;
    return prefix_len;
}

void mask_ipv6_bytes(std::array<uint8_t, 16>& bytes, uint8_t prefix_len) noexcept {
    const size_t full_bytes = static_cast<size_t>(prefix_len) / 8u;
    const uint8_t rem_bits = static_cast<uint8_t>(prefix_len % 8u);
    if (full_bytes < 16u) {
        if (rem_bits > 0u) {
            const auto mask = static_cast<uint8_t>(0xFFu << (8u - rem_bits));
            bytes[full_bytes] = static_cast<uint8_t>(bytes[full_bytes] & mask);
        } else {
            bytes[full_bytes] = 0u;
        }
        for (size_t i = full_bytes + 1u; i < 16u; ++i) {
            bytes[i] = 0u;
        }
    }
}

[[nodiscard]] constexpr int64_t sat_add_i64_u64(int64_t base, uint64_t delta) noexcept {
    constexpr int64_t kMaxI64 = std::numeric_limits<int64_t>::max();
    const uint64_t headroom =
        (base >= 0) ? static_cast<uint64_t>(kMaxI64 - base)
                    : static_cast<uint64_t>(kMaxI64) + static_cast<uint64_t>(-(base + 1)) + 1ULL;
    if (delta >= headroom) {
        return kMaxI64;
    }
    return static_cast<int64_t>(static_cast<uint64_t>(base) + delta);
}

[[nodiscard]] constexpr uint64_t diff_pos_i64(int64_t a, int64_t b) noexcept {
    if (a <= b) return 0ULL;
    return static_cast<uint64_t>(a) - static_cast<uint64_t>(b);
}

[[nodiscard]] constexpr uint32_t ns_to_retry_after_s(uint64_t wait_ns) noexcept {
    if (wait_ns == 0ULL) return 1u;
    const uint64_t secs = (wait_ns - 1ULL) / kNsPerSec + 1ULL;
    constexpr uint64_t kMaxU32 = std::numeric_limits<uint32_t>::max();
    return static_cast<uint32_t>(std::min<uint64_t>(secs, kMaxU32));
}

[[nodiscard]] ClientIpAddr normalize_v6_ip_addr(const uint8_t raw[16]) noexcept {
    ClientIpAddr addr{};
    if (std::memcmp(raw, kV4MappedPrefix.data(), kV4MappedPrefix.size()) == 0) {
        addr.family = static_cast<uint8_t>(AF_INET);
        std::memcpy(addr.bytes.data(), raw + 12, 4);
        return addr;
    }
    addr.family = static_cast<uint8_t>(AF_INET6);
    std::memcpy(addr.bytes.data(), raw, 16);
    return addr;
}

[[nodiscard]] uint32_t load_be32(const uint8_t* p) noexcept {
    return (static_cast<uint32_t>(p[0]) << 24u) | (static_cast<uint32_t>(p[1]) << 16u) |
           (static_cast<uint32_t>(p[2]) << 8u) | static_cast<uint32_t>(p[3]);
}

[[nodiscard]] uint64_t load_be64(const uint8_t* p) noexcept {
    return (static_cast<uint64_t>(p[0]) << 56u) | (static_cast<uint64_t>(p[1]) << 48u) |
           (static_cast<uint64_t>(p[2]) << 40u) | (static_cast<uint64_t>(p[3]) << 32u) |
           (static_cast<uint64_t>(p[4]) << 24u) | (static_cast<uint64_t>(p[5]) << 16u) |
           (static_cast<uint64_t>(p[6]) << 8u) | static_cast<uint64_t>(p[7]);
}

[[nodiscard]] bool ascii_icontains_prelowered(std::string_view haystack,
                                              std::string_view lower_needle) noexcept {
    if (lower_needle.empty()) return true;
    if (lower_needle.size() > haystack.size()) return false;
    const char first = lower_needle[0];
    const size_t limit = haystack.size() - lower_needle.size();
    for (size_t i = 0; i <= limit; ++i) {
        if (ascii_lower(haystack[i]) != first) continue;
        size_t j = 1;
        while (j < lower_needle.size() && ascii_lower(haystack[i + j]) == lower_needle[j]) {
            ++j;
        }
        if (j == lower_needle.size()) {
            return true;
        }
    }
    return false;
}

} // namespace

ClientNetKey ClientIpAddr::mask_for_rate_limit(uint8_t ipv6_prefix_len) const noexcept {
    if (family == AF_INET) {
        ClientNetKey key{};
        key.family = static_cast<uint8_t>(AF_INET);
        key.prefix_len = 32u;
        std::memcpy(key.bytes.data(), bytes.data(), 4);
        return key;
    }
    if (family == AF_INET6) {
        const uint8_t pfx = clamp_v6_prefix(ipv6_prefix_len);
        ClientNetKey key{};
        key.family = static_cast<uint8_t>(AF_INET6);
        key.prefix_len = pfx;
        key.bytes = bytes;
        mask_ipv6_bytes(key.bytes, pfx);
        return key;
    }
    return ClientNetKey{};
}

ClientIpAddr make_client_ip_addr(const sockaddr_storage& sa) noexcept {
    if (sa.ss_family == AF_INET) {
        sockaddr_in sin{};
        std::memcpy(&sin, &sa, sizeof(sin));
        ClientIpAddr addr{};
        addr.family = static_cast<uint8_t>(AF_INET);
        std::memcpy(addr.bytes.data(), &sin.sin_addr, 4);
        return addr;
    }
    if (sa.ss_family == AF_INET6) {
        sockaddr_in6 sin6{};
        std::memcpy(&sin6, &sa, sizeof(sin6));
        return normalize_v6_ip_addr(sin6.sin6_addr.s6_addr);
    }
    return ClientIpAddr{};
}

ClientIpAddr make_client_ip_addr(std::string_view peer_ip) noexcept {
    if (peer_ip.empty() || peer_ip.size() >= INET6_ADDRSTRLEN ||
        peer_ip.find('\0') != std::string_view::npos) {
        return ClientIpAddr{};
    }
    char buf[INET6_ADDRSTRLEN]{};
    std::memcpy(buf, peer_ip.data(), peer_ip.size());

    struct in_addr addr4{};
    if (::inet_pton(AF_INET, buf, &addr4) == 1) {
        ClientIpAddr addr{};
        addr.family = static_cast<uint8_t>(AF_INET);
        std::memcpy(addr.bytes.data(), &addr4, 4);
        return addr;
    }
    struct in6_addr addr6{};
    if (::inet_pton(AF_INET6, buf, &addr6) == 1) {
        return normalize_v6_ip_addr(addr6.s6_addr);
    }
    return ClientIpAddr{};
}

ClientNetKey make_client_net_key(const sockaddr_storage& sa, uint8_t ipv6_prefix_len) noexcept {
    return make_client_ip_addr(sa).mask_for_rate_limit(ipv6_prefix_len);
}

ClientNetKey make_client_net_key(std::string_view peer_ip, uint8_t ipv6_prefix_len) noexcept {
    return make_client_ip_addr(peer_ip).mask_for_rate_limit(ipv6_prefix_len);
}

uint64_t hash_client_net_key(const ClientNetKey& key) noexcept {
    std::array<std::byte, 18> packed{};
    packed[0] = static_cast<std::byte>(key.family);
    packed[1] = static_cast<std::byte>(key.prefix_len);
    std::memcpy(packed.data() + 2, key.bytes.data(), key.bytes.size());
    return httpccache::hash64(std::span<const std::byte>{packed});
}

CompiledShieldPolicy::CompiledShieldPolicy(const config::ShieldConfig& cfg)
    : enabled_(cfg.enabled),
      mode_(cfg.mode),
      ipv6_prefix_len_(clamp_v6_prefix(cfg.ipv6_prefix_len)),
      has_tls_rate_limit_(cfg.max_tls_handshakes_per_sec > 0u),
      has_request_rate_limit_(cfg.max_requests_per_sec > 0u),
      has_4xx_rate_limit_(cfg.max_4xx_per_sec > 0u) {
    if (!enabled_) {
        return;
    }

    auto compile_cidrs = [](const std::vector<config::CidrPrefix>& src,
                            std::vector<CompiledCidrV4>& out_v4,
                            std::vector<CompiledCidrV6>& out_v6) {
        for (const auto& c : src) {
            if (!c.is_ipv6) {
                const uint32_t mask =
                    (c.prefix_len == 0u) ? 0u : (~0u << (32u - std::min<uint8_t>(c.prefix_len, 32u)));
                const uint32_t net = load_be32(c.network.data()) & mask;
                out_v4.push_back(CompiledCidrV4{.network = net, .mask = mask});
            } else {
                const uint8_t pfx = std::min<uint8_t>(c.prefix_len, 128u);
                uint64_t mask_hi = 0;
                uint64_t mask_lo = 0;
                if (pfx == 0u) {
                    mask_hi = 0;
                    mask_lo = 0;
                } else if (pfx <= 64u) {
                    mask_hi = ~0ULL << (64u - pfx);
                    mask_lo = 0;
                } else {
                    mask_hi = ~0ULL;
                    mask_lo = ~0ULL << (128u - pfx);
                }
                const uint64_t net_hi = load_be64(c.network.data()) & mask_hi;
                const uint64_t net_lo = load_be64(c.network.data() + 8) & mask_lo;
                out_v6.push_back(CompiledCidrV6{
                    .net_hi = net_hi,
                    .net_lo = net_lo,
                    .mask_hi = mask_hi,
                    .mask_lo = mask_lo,
                });
            }
        }
    };

    compile_cidrs(cfg.ip_allowlist, allow_v4_, allow_v6_);
    compile_cidrs(cfg.ip_denylist, deny_v4_, deny_v6_);

    rules_.reserve(cfg.rules.size());
    for (size_t i = 0; i < cfg.rules.size(); ++i) {
        const auto& r = cfg.rules[i];
        CompiledRule cr{};
        cr.id = static_cast<uint16_t>(i + 1u);
        cr.status = r.status;
        cr.mode = r.mode.value_or(cfg.mode);
        cr.header_missing = r.header_missing;
        cr.max_query_bytes = r.max_query_bytes;
        cr.max_content_length = r.max_content_length;
        cr.name = r.name;
        cr.route_prefix = r.route_prefix;
        cr.deny_methods = r.deny_methods;
        cr.allow_methods = r.allow_methods;
        cr.path_prefixes = r.path_prefixes;
        cr.path_contains = r.path_contains;
        cr.header_name = r.header_name;
        cr.header_contains_lower.reserve(r.header_contains.size());
        for (const auto& s : r.header_contains) {
            cr.header_contains_lower.push_back(ascii_to_lower(s));
        }
        cr.user_agent_contains_lower.reserve(r.user_agent_contains.size());
        for (const auto& s : r.user_agent_contains) {
            cr.user_agent_contains_lower.push_back(ascii_to_lower(s));
        }
        rules_.push_back(std::move(cr));
    }
}

bool CompiledShieldPolicy::matches_cidr_list(uint8_t family,
                                             const std::array<uint8_t, 16>& bytes,
                                             const std::vector<CompiledCidrV4>& v4,
                                             const std::vector<CompiledCidrV6>& v6) noexcept {
    if (family == AF_INET) {
        if (v4.empty()) return false;
        const uint32_t addr = load_be32(bytes.data());
        for (const auto& c : v4) {
            if ((addr & c.mask) == c.network) {
                return true;
            }
        }
        return false;
    }
    if (family == AF_INET6) {
        if (v6.empty()) return false;
        const uint64_t hi = load_be64(bytes.data());
        const uint64_t lo = load_be64(bytes.data() + 8);
        for (const auto& c : v6) {
            if ((hi & c.mask_hi) == c.net_hi && (lo & c.mask_lo) == c.net_lo) {
                return true;
            }
        }
        return false;
    }
    return false;
}

bool CompiledShieldPolicy::is_allowlisted(const ClientIpAddr& addr) const noexcept {
    if (!enabled_ || !addr.valid()) return false;
    return matches_cidr_list(addr.family, addr.bytes, allow_v4_, allow_v6_);
}

bool CompiledShieldPolicy::is_allowlisted(const ClientNetKey& key) const noexcept {
    return is_allowlisted(ClientIpAddr{.family = key.family, .bytes = key.bytes});
}

ShieldVerdict CompiledShieldPolicy::check_accept(const ClientIpAddr& addr) const noexcept {
    if (!enabled_ || !addr.valid()) {
        return ShieldVerdict{};
    }
    if (matches_cidr_list(addr.family, addr.bytes, allow_v4_, allow_v6_)) {
        return ShieldVerdict{};
    }
    if (matches_cidr_list(addr.family, addr.bytes, deny_v4_, deny_v6_)) {
        return ShieldVerdict{
            .action = (mode_ == config::ShieldMode::DetectOnly) ? Action::ShadowMatch
                                                                : Action::Deny,
            .status = 403u,
            .rule_id = 0u,
            .retry_after_s = 0u,
            .rule_name = "ip_denylist",
        };
    }
    return ShieldVerdict{};
}

ShieldVerdict CompiledShieldPolicy::check_accept(const ClientNetKey& key) const noexcept {
    return check_accept(ClientIpAddr{.family = key.family, .bytes = key.bytes});
}

bool CompiledShieldPolicy::rule_matches_head_predicates(const CompiledRule& rule,
                                                        std::string_view method,
                                                        std::string_view canonical_path,
                                                        std::string_view query,
                                                        const http::ParsedHead& req,
                                                        std::string_view req_base) noexcept {
    if (!rule.route_prefix.empty()) {
        const std::string_view pfx = rule.route_prefix;
        if (!canonical_path.starts_with(pfx)) {
            return false;
        }
        if (pfx != "/" && pfx.back() != '/' && canonical_path.size() > pfx.size() &&
            canonical_path[pfx.size()] != '/') {
            return false;
        }
    }

    if (!rule.deny_methods.empty()) {
        bool matched = false;
        for (const auto& m : rule.deny_methods) {
            if (method == m) {
                matched = true;
                break;
            }
        }
        if (!matched) return false;
    }

    if (!rule.allow_methods.empty()) {
        bool allowed = false;
        for (const auto& m : rule.allow_methods) {
            if (method == m) {
                allowed = true;
                break;
            }
        }
        if (allowed) return false;
    }

    if (!rule.path_prefixes.empty()) {
        bool matched = false;
        for (const auto& p : rule.path_prefixes) {
            if (canonical_path.starts_with(p)) {
                matched = true;
                break;
            }
        }
        if (!matched) return false;
    }

    if (!rule.path_contains.empty()) {
        bool matched = false;
        for (const auto& s : rule.path_contains) {
            if (canonical_path.find(s) != std::string_view::npos) {
                matched = true;
                break;
            }
        }
        if (!matched) return false;
    }

    if (!rule.header_name.empty()) {
        const bool check_host = ascii_iequals(rule.header_name, "host") && !req.host.empty();
        if (rule.header_missing) {
            if (check_host) {
                return false;
            }
            for (const auto& h : req.headers) {
                if (ascii_iequals(h.name.view(req_base), rule.header_name)) {
                    return false;
                }
            }
        } else if (!rule.header_contains_lower.empty()) {
            bool matched = false;
            if (check_host) {
                const std::string_view host_val = req.host.view(req_base);
                for (const auto& needle : rule.header_contains_lower) {
                    if (ascii_icontains_prelowered(host_val, needle)) {
                        matched = true;
                        break;
                    }
                }
            }
            if (!matched) {
                for (const auto& h : req.headers) {
                    if (!ascii_iequals(h.name.view(req_base), rule.header_name)) continue;
                    const std::string_view val = h.value.view(req_base);
                    for (const auto& needle : rule.header_contains_lower) {
                        if (ascii_icontains_prelowered(val, needle)) {
                            matched = true;
                            break;
                        }
                    }
                    if (matched) break;
                }
            }
            if (!matched) return false;
        } else {
            bool present = check_host;
            if (!present) {
                for (const auto& h : req.headers) {
                    if (ascii_iequals(h.name.view(req_base), rule.header_name)) {
                        present = true;
                        break;
                    }
                }
            }
            if (!present) return false;
        }
    }

    if (!rule.user_agent_contains_lower.empty()) {
        bool matched = false;
        for (const auto& h : req.headers) {
            if (!ascii_iequals(h.name.view(req_base), "user-agent")) continue;
            const std::string_view ua = h.value.view(req_base);
            for (const auto& needle : rule.user_agent_contains_lower) {
                if (ascii_icontains_prelowered(ua, needle)) {
                    matched = true;
                    break;
                }
            }
            if (matched) break;
        }
        if (!matched) return false;
    }

    if (rule.max_query_bytes > 0u && query.size() <= rule.max_query_bytes) {
        return false;
    }

    return true;
}

ShieldVerdict CompiledShieldPolicy::check_request(const ClientIpAddr& addr,
                                                  std::string_view method,
                                                  std::string_view canonical_path,
                                                  std::string_view query,
                                                  const http::ParsedHead& req,
                                                  std::string_view req_base) const noexcept {
    if (!enabled_ || rules_.empty()) {
        return ShieldVerdict{};
    }
    if (addr.valid() && matches_cidr_list(addr.family, addr.bytes, allow_v4_, allow_v6_)) {
        return ShieldVerdict{};
    }

    ShieldVerdict first_shadow{};
    bool has_shadow = false;
    uint64_t tightest_max_cl = 0u;
    uint16_t tightest_max_cl_status = 403u;
    uint16_t tightest_max_cl_rule_id = 0u;
    std::string_view tightest_max_cl_rule_name{};

    for (const auto& rule : rules_) {
        if (!rule_matches_head_predicates(rule, method, canonical_path, query, req, req_base)) {
            continue;
        }
        if (rule.max_content_length > 0u) {
            if (rule.mode == config::ShieldMode::Enforce &&
                (tightest_max_cl == 0u || rule.max_content_length < tightest_max_cl)) {
                tightest_max_cl = rule.max_content_length;
                tightest_max_cl_status = rule.status;
                tightest_max_cl_rule_id = rule.id;
                tightest_max_cl_rule_name = rule.name;
            }
            if (!req.has_content_length || req.content_length <= rule.max_content_length) {
                continue;
            }
        }
        const ShieldVerdict v{
            .action = (rule.mode == config::ShieldMode::DetectOnly) ? Action::ShadowMatch
                                                                    : Action::Deny,
            .status = rule.status,
            .rule_id = rule.id,
            .retry_after_s = (rule.status == 429u) ? 1u : 0u,
            .rule_name = rule.name,
            .enforced_max_content_length = tightest_max_cl,
            .enforced_max_content_length_status = tightest_max_cl_status,
            .enforced_max_content_length_rule_id = tightest_max_cl_rule_id,
            .enforced_max_content_length_rule_name = tightest_max_cl_rule_name,
        };
        if (v.action == Action::Deny) {
            return v;
        }
        if (!has_shadow) {
            first_shadow = v;
            has_shadow = true;
        }
    }

    ShieldVerdict out = has_shadow ? first_shadow : ShieldVerdict{};
    out.enforced_max_content_length = tightest_max_cl;
    out.enforced_max_content_length_status = tightest_max_cl_status;
    out.enforced_max_content_length_rule_id = tightest_max_cl_rule_id;
    out.enforced_max_content_length_rule_name = tightest_max_cl_rule_name;
    return out;
}

ShieldVerdict CompiledShieldPolicy::check_request(const ClientNetKey& key,
                                                  std::string_view method,
                                                  std::string_view canonical_path,
                                                  std::string_view query,
                                                  const http::ParsedHead& req,
                                                  std::string_view req_base) const noexcept {
    return check_request(ClientIpAddr{.family = key.family, .bytes = key.bytes}, method,
                         canonical_path, query, req, req_base);
}

uint64_t CompiledShieldPolicy::effective_max_content_length(
    const ClientIpAddr& addr,
    std::string_view method,
    std::string_view canonical_path,
    std::string_view query,
    const http::ParsedHead& req,
    std::string_view req_base) const noexcept {
    if (!enabled_ || rules_.empty()) {
        return 0u;
    }
    if (addr.valid() && matches_cidr_list(addr.family, addr.bytes, allow_v4_, allow_v6_)) {
        return 0u;
    }
    uint64_t tightest = 0u;
    for (const auto& rule : rules_) {
        if (rule.max_content_length == 0u || rule.mode != config::ShieldMode::Enforce) {
            continue;
        }
        if (!rule_matches_head_predicates(rule, method, canonical_path, query, req, req_base)) {
            continue;
        }
        if (tightest == 0u || rule.max_content_length < tightest) {
            tightest = rule.max_content_length;
        }
    }
    return tightest;
}

WorkerRateLimiter::BucketParams WorkerRateLimiter::make_bucket_params(uint32_t rate_per_sec,
                                                                      uint32_t burst) noexcept {
    if (rate_per_sec == 0u) {
        return BucketParams{};
    }
    const uint64_t emission = std::max<uint64_t>(1ULL, kNsPerSec / static_cast<uint64_t>(rate_per_sec));
    const uint64_t eff_burst =
        (burst > 0u) ? static_cast<uint64_t>(burst) : static_cast<uint64_t>(rate_per_sec);
    uint64_t tau = kMaxTauNs;
    if (eff_burst <= kMaxTauNs / emission) {
        tau = eff_burst * emission;
    }
    return BucketParams{.emission_ns = emission, .tau_ns = tau};
}

void WorkerRateLimiter::configure(const config::ShieldConfig& cfg) {
    enabled_ = cfg.enabled;
    mode_ = cfg.mode;
    tls_params_ = make_bucket_params(cfg.max_tls_handshakes_per_sec, cfg.tls_handshake_burst);
    req_params_ = make_bucket_params(cfg.max_requests_per_sec, cfg.request_burst);
    err4xx_params_ = make_bucket_params(cfg.max_4xx_per_sec, cfg.error_4xx_burst);

    const bool any_limit = (tls_params_.emission_ns > 0u) || (req_params_.emission_ns > 0u) ||
                           (err4xx_params_.emission_ns > 0u);
    if (!enabled_ || !any_limit) {
        table_.clear();
        table_.shrink_to_fit();
        mask_ = 0u;
        occupied_ = 0u;
        clock_hand_ = 0u;
        return;
    }

    const size_t clamped =
        std::clamp<size_t>(static_cast<size_t>(cfg.rate_limit_table_size), 256u, 262144u);
    const size_t target_cap = std::bit_ceil(clamped);
    if (table_.size() != target_cap) {
        table_.assign(target_cap, Slot{
                                      .tls_tat_ns = kUnsetTat,
                                      .req_tat_ns = kUnsetTat,
                                      .err4xx_tat_ns = kUnsetTat,
                                      .hash_tag = 0u,
                                      .key = {},
                                      .occupied = 0u,
                                      .pad = 0u,
                                  });
        mask_ = target_cap - 1u;
        occupied_ = 0u;
        clock_hand_ = 0u;
    }
}

const WorkerRateLimiter::Slot* WorkerRateLimiter::find_slot_const(const ClientNetKey& key,
                                                                  uint64_t hash,
                                                                  uint32_t tag) const noexcept {
    if (table_.empty()) return nullptr;
    const size_t home = static_cast<size_t>(hash) & mask_;
    for (size_t i = 0; i < kMaxProbe; ++i) {
        const Slot& s = table_[(home + i) & mask_];
        if (s.occupied && s.hash_tag == tag && s.key == key) {
            return &s;
        }
    }
    return nullptr;
}

WorkerRateLimiter::Slot& WorkerRateLimiter::find_or_insert_slot(const ClientNetKey& key,
                                                                int64_t now_ns) noexcept {
    const uint64_t hash = hash_client_net_key(key);
    const auto tag = static_cast<uint32_t>(hash >> 32u);
    const size_t home = static_cast<size_t>(hash) & mask_;

    size_t first_empty = table_.size();
    for (size_t i = 0; i < kMaxProbe; ++i) {
        const size_t idx = (home + i) & mask_;
        Slot& s = table_[idx];
        if (s.occupied) {
            if (s.hash_tag == tag && s.key == key) {
                return s;
            }
        } else if (first_empty == table_.size()) {
            first_empty = idx;
        }
    }

    if (first_empty < table_.size()) {
        Slot& s = table_[first_empty];
        s.tls_tat_ns = kUnsetTat;
        s.req_tat_ns = kUnsetTat;
        s.err4xx_tat_ns = kUnsetTat;
        s.hash_tag = tag;
        s.key = key;
        s.occupied = 1u;
        ++occupied_;
        return s;
    }

    // Bounded-probe eviction within [home, home + kMaxProbe):
    // 1) Prefer an idle/expired slot whose TATs have all elapsed <= now_ns.
    // 2) Otherwise evict oldest_victim (smallest max_tat) so actively throttled abusers
    //    with high future TATs are retained over quieter/nearly-expired slots.
    size_t victim = (home + (clock_hand_ & (kMaxProbe - 1u))) & mask_;
    bool found_idle = false;
    size_t oldest_victim = victim;
    size_t oldest_offset = clock_hand_ & (kMaxProbe - 1u);
    int64_t oldest_tat = std::numeric_limits<int64_t>::max();

    for (size_t step = 0; step < kMaxProbe; ++step) {
        const size_t offset = (clock_hand_ + step) & (kMaxProbe - 1u);
        const size_t idx = (home + offset) & mask_;
        Slot& s = table_[idx];
        const int64_t max_tat = std::max({s.tls_tat_ns, s.req_tat_ns, s.err4xx_tat_ns});
        if (max_tat <= now_ns) {
            victim = idx;
            clock_hand_ = static_cast<uint32_t>((offset + 1u) & (kMaxProbe - 1u));
            found_idle = true;
            break;
        }
        if (max_tat < oldest_tat) {
            oldest_tat = max_tat;
            oldest_victim = idx;
            oldest_offset = offset;
        }
    }

    if (!found_idle) {
        victim = oldest_victim;
        clock_hand_ = static_cast<uint32_t>((oldest_offset + 1u) & (kMaxProbe - 1u));
    }

    Slot& dst = table_[victim];
    dst.tls_tat_ns = kUnsetTat;
    dst.req_tat_ns = kUnsetTat;
    dst.err4xx_tat_ns = kUnsetTat;
    dst.hash_tag = tag;
    dst.key = key;
    dst.occupied = 1u;
    ++evictions_;
    return dst;
}

ShieldVerdict WorkerRateLimiter::consume_gcra(int64_t& tat_ns,
                                              const BucketParams& params,
                                              int64_t now_ns,
                                              std::string_view rule_name) const noexcept {
    if (params.emission_ns == 0u) {
        return ShieldVerdict{};
    }
    const int64_t base = (tat_ns == kUnsetTat || tat_ns < now_ns) ? now_ns : tat_ns;
    // Clamp carried TAT on reload to stricter limits so old bursts don't linger indefinitely.
    const int64_t max_carry = sat_add_i64_u64(now_ns, params.tau_ns + params.emission_ns);
    const int64_t clamped_base = std::min(base, max_carry);
    if (tat_ns != kUnsetTat && tat_ns > max_carry) {
        tat_ns = max_carry;
    }
    const int64_t new_tat = sat_add_i64_u64(clamped_base, params.emission_ns);
    const int64_t limit_tat = sat_add_i64_u64(now_ns, params.tau_ns);

    if (new_tat > limit_tat) {
        const uint64_t wait_ns = diff_pos_i64(new_tat, limit_tat);
        const uint32_t retry_s = ns_to_retry_after_s(wait_ns);
        return ShieldVerdict{
            .action = (mode_ == config::ShieldMode::DetectOnly) ? Action::ShadowMatch
                                                                : Action::RateLimit,
            .status = 429u,
            .rule_id = 0u,
            .retry_after_s = retry_s,
            .rule_name = rule_name,
        };
    }

    tat_ns = new_tat;
    return ShieldVerdict{};
}

ShieldVerdict WorkerRateLimiter::consume_tls_handshake(const ClientNetKey& key,
                                                       int64_t now_ns) noexcept {
    if (!enabled_ || tls_params_.emission_ns == 0u || table_.empty() || !key.valid()) {
        return ShieldVerdict{};
    }
    Slot& slot = find_or_insert_slot(key, now_ns);
    return consume_gcra(slot.tls_tat_ns, tls_params_, now_ns, "tls_rate_limit");
}

ShieldVerdict WorkerRateLimiter::consume_request(const ClientNetKey& key,
                                                 int64_t now_ns) noexcept {
    if (!enabled_ || req_params_.emission_ns == 0u || table_.empty() || !key.valid()) {
        return ShieldVerdict{};
    }
    Slot& slot = find_or_insert_slot(key, now_ns);
    return consume_gcra(slot.req_tat_ns, req_params_, now_ns, "request_rate_limit");
}

void WorkerRateLimiter::record_4xx(const ClientNetKey& key, int64_t now_ns) noexcept {
    if (!enabled_ || err4xx_params_.emission_ns == 0u || table_.empty() || !key.valid()) {
        return;
    }
    Slot& slot = find_or_insert_slot(key, now_ns);
    const int64_t base =
        (slot.err4xx_tat_ns == kUnsetTat || slot.err4xx_tat_ns < now_ns) ? now_ns
                                                                         : slot.err4xx_tat_ns;
    const int64_t next_tat = sat_add_i64_u64(base, err4xx_params_.emission_ns);
    const int64_t cap_tat =
        sat_add_i64_u64(now_ns, err4xx_params_.tau_ns + err4xx_params_.emission_ns);
    slot.err4xx_tat_ns = std::min(next_tat, cap_tat);
}

ShieldVerdict WorkerRateLimiter::check_4xx_throttle(const ClientNetKey& key,
                                                    int64_t now_ns) const noexcept {
    if (!enabled_ || err4xx_params_.emission_ns == 0u || table_.empty() || !key.valid()) {
        return ShieldVerdict{};
    }
    const uint64_t hash = hash_client_net_key(key);
    const auto tag = static_cast<uint32_t>(hash >> 32u);
    const Slot* slot = find_slot_const(key, hash, tag);
    if (!slot || slot->err4xx_tat_ns == kUnsetTat) {
        return ShieldVerdict{};
    }
    const int64_t max_carry =
        sat_add_i64_u64(now_ns, err4xx_params_.tau_ns + err4xx_params_.emission_ns);
    const int64_t eff_tat = std::min(slot->err4xx_tat_ns, max_carry);
    if (slot->err4xx_tat_ns > max_carry) {
        slot->err4xx_tat_ns = eff_tat;
    }
    const int64_t limit_tat = sat_add_i64_u64(now_ns, err4xx_params_.tau_ns);
    if (eff_tat > limit_tat) {
        const uint64_t wait_ns = diff_pos_i64(eff_tat, limit_tat);
        const uint32_t retry_s = ns_to_retry_after_s(wait_ns);
        return ShieldVerdict{
            .action = (mode_ == config::ShieldMode::DetectOnly) ? Action::ShadowMatch
                                                                : Action::RateLimit,
            .status = 429u,
            .rule_id = 0u,
            .retry_after_s = retry_s,
            .rule_name = "error_4xx_rate_limit",
        };
    }
    return ShieldVerdict{};
}

} // namespace httpccache::shield
