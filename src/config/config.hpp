#pragma once

#include "config/toml_parser.hpp"
#include "config/units.hpp"
#include "util/error.hpp"
#include "util/logger.hpp"
#include "util/secure_zero.hpp"

#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace httpccache::config {

enum class SetCookiePolicy : uint8_t {
    NoStore = 0,
    StripAndStore = 1,
    RfcStrict = 2,
};

enum class BalancerPolicy : uint8_t {
    P2cEwma = 0,
    RoundRobin = 1,
};

enum class QueryKeyMode : uint8_t {
    Raw = 0,
    StripAll = 1,
    StripList = 2,
    AllowList = 3,
};

enum class ReadinessPolicy : uint8_t {
    DrainOnly = 0,
    AnyCluster = 1,
    AllClusters = 2,
    RequiredClusters = 3,
};

enum class L2SyncMode : uint8_t {
    None = 0,
    Tombstones = 1,
    Batch = 2,
};

enum class ShieldMode : uint8_t {
    Enforce = 0,
    DetectOnly = 1,
};

struct SniCertificateConfig {
    std::vector<std::string> domains{};
    std::string cert_file{};
    std::string key_file{};
    std::string ocsp_staple_file{};

    [[nodiscard]] bool operator==(const SniCertificateConfig&) const noexcept = default;
};

struct ServerTlsConfig {
    bool enabled{false};
    std::string cert_file{};
    std::string key_file{};
    std::string min_version{"1.3"}; // "1.2" or "1.3"
    std::string client_ca_file{};
    bool require_client_cert{false};
    bool http2{true};
    uint32_t max_concurrent_streams{128};
    bool session_tickets{false};
    uint32_t auto_reload_interval_ms{0}; // 0 = disabled (manual SIGHUP); else [1000, 86400000]
    std::string ocsp_staple_file{};
    std::string crl_file{};
    std::vector<SniCertificateConfig> certificates{};

    [[nodiscard]] bool operator==(const ServerTlsConfig&) const noexcept = default;
};

struct ServerConfig {
    EndpointAddr listen{.host = "0.0.0.0", .port = 8080};
    uint32_t workers{0}; // 0 = auto-detect hardware_concurrency()
    bool reuseport{true};
    bool cpu_affinity{true}; // PERF3-H7: Pin workers to distinct physical cores when available
    uint32_t backlog{4096};
    std::chrono::milliseconds shutdown_grace{15'000};
    std::string via_pseudonym{"httpccache"};
    uint32_t max_via_hops{16};
    std::string default_scheme{"http"};
    std::vector<CidrPrefix> trusted_proxies;
    std::vector<std::string> allowed_hosts;
    LogLevel log_level{LogLevel::Info};
    uint32_t max_total_h2_streams{4096};
    uint32_t max_connections_per_ip{0}; // 0 = unlimited
    bool access_log{false};
    bool emit_request_id_header{false};
    bool disable_core_dumps{true};
    bool strict_edge{false};
    ServerTlsConfig tls{};

    [[nodiscard]] bool operator==(const ServerConfig&) const noexcept = default;
};

struct AdminConfig {
    bool enabled{false};
    EndpointAddr listen{.host = "127.0.0.1", .port = 9090};
    std::string auth_token{};
    std::string auth_token_file{};
    bool auth_token_loaded_from_file{false};
    bool require_metrics_auth{false};
    uint32_t purge_rate_limit_per_sec{100}; // 0 = unlimited
    bool tls_enabled{false};
    std::string tls_cert_file{};
    std::string tls_key_file{};
    std::string tls_client_ca_file{};
    std::string tls_crl_file{};
    ReadinessPolicy readiness_policy{ReadinessPolicy::RequiredClusters};

    AdminConfig() = default;
    AdminConfig(const AdminConfig&) = default;
    AdminConfig& operator=(const AdminConfig& other) {
        if (this != &other) {
            util::secure_zero_string(auth_token);
            enabled = other.enabled;
            listen = other.listen;
            auth_token = other.auth_token;
            auth_token_file = other.auth_token_file;
            auth_token_loaded_from_file = other.auth_token_loaded_from_file;
            require_metrics_auth = other.require_metrics_auth;
            purge_rate_limit_per_sec = other.purge_rate_limit_per_sec;
            tls_enabled = other.tls_enabled;
            tls_cert_file = other.tls_cert_file;
            tls_key_file = other.tls_key_file;
            tls_client_ca_file = other.tls_client_ca_file;
            tls_crl_file = other.tls_crl_file;
            readiness_policy = other.readiness_policy;
        }
        return *this;
    }
    AdminConfig(AdminConfig&& other) noexcept
        : enabled(other.enabled),
          listen(std::move(other.listen)),
          auth_token(std::move(other.auth_token)),
          auth_token_file(std::move(other.auth_token_file)),
          auth_token_loaded_from_file(other.auth_token_loaded_from_file),
          require_metrics_auth(other.require_metrics_auth),
          purge_rate_limit_per_sec(other.purge_rate_limit_per_sec),
          tls_enabled(other.tls_enabled),
          tls_cert_file(std::move(other.tls_cert_file)),
          tls_key_file(std::move(other.tls_key_file)),
          tls_client_ca_file(std::move(other.tls_client_ca_file)),
          tls_crl_file(std::move(other.tls_crl_file)),
          readiness_policy(other.readiness_policy) {
        util::secure_zero_string(other.auth_token);
    }
    AdminConfig& operator=(AdminConfig&& other) noexcept {
        if (this != &other) {
            util::secure_zero_string(auth_token);
            enabled = other.enabled;
            listen = std::move(other.listen);
            auth_token = std::move(other.auth_token);
            auth_token_file = std::move(other.auth_token_file);
            auth_token_loaded_from_file = other.auth_token_loaded_from_file;
            require_metrics_auth = other.require_metrics_auth;
            purge_rate_limit_per_sec = other.purge_rate_limit_per_sec;
            tls_enabled = other.tls_enabled;
            tls_cert_file = std::move(other.tls_cert_file);
            tls_key_file = std::move(other.tls_key_file);
            tls_client_ca_file = std::move(other.tls_client_ca_file);
            tls_crl_file = std::move(other.tls_crl_file);
            readiness_policy = other.readiness_policy;
            util::secure_zero_string(other.auth_token);
        }
        return *this;
    }
    ~AdminConfig() noexcept {
        util::secure_zero_string(auth_token);
    }

    [[nodiscard]] bool operator==(const AdminConfig&) const noexcept = default;
};

struct LimitsConfig {
    uint64_t max_request_line_bytes{8 * 1024};
    uint64_t max_header_bytes{32 * 1024};
    uint32_t max_headers_count{100};
    uint64_t max_request_body_bytes{10 * 1024 * 1024};
    uint32_t max_connections_per_worker{4096};
    uint32_t max_requests_per_connection{1000};
    std::chrono::milliseconds client_header_timeout{10'000};
    std::chrono::milliseconds client_body_timeout{30'000};
    std::chrono::milliseconds client_write_timeout{30'000};
    std::chrono::milliseconds client_idle_timeout{60'000};

    [[nodiscard]] bool operator==(const LimitsConfig&) const noexcept = default;
};

struct CacheL0Config {
    bool enabled{true};
    uint64_t max_bytes_per_worker{4 * 1024 * 1024};
    uint64_t max_object_bytes{64 * 1024};
    uint32_t max_variants_per_key{4};
    uint32_t max_entries_per_worker{256}; // PERF5-H2: caps per-worker L0 clone RSS under Zipf

    [[nodiscard]] bool operator==(const CacheL0Config&) const noexcept = default;
};

struct CacheL1Config {
    uint64_t max_bytes{512ULL * 1024 * 1024};
    uint32_t shards{64};

    [[nodiscard]] bool operator==(const CacheL1Config&) const noexcept = default;
};

struct CacheL2Config {
    bool enabled{false};
    std::string dir{"/var/cache/httpccache"};
    uint64_t max_bytes{4ULL * 1024 * 1024 * 1024};
    uint64_t segment_size{64ULL * 1024 * 1024};
    std::chrono::milliseconds min_ttl{30'000};
    uint32_t reader_threads{4};
    uint64_t max_pending_write_bytes{64ULL * 1024 * 1024};
    uint64_t max_index_entries{1'000'000};
    uint64_t max_tag_index_bytes{64ULL * 1024 * 1024};
    uint32_t dir_mode{0700};
    L2SyncMode sync_mode{L2SyncMode::Tombstones};

    [[nodiscard]] bool operator==(const CacheL2Config&) const noexcept = default;
};

struct CacheConfig {
    bool enabled{true};
    uint64_t max_object_bytes{2 * 1024 * 1024};
    bool heuristic_freshness_enabled{false};
    std::chrono::milliseconds heuristic_max_ttl{86'400'000};
    SetCookiePolicy set_cookie_policy{SetCookiePolicy::NoStore};
    bool respect_client_cache_control{true};
    bool cache_5xx{false};
    bool reject_dot_segments{true};
    bool cache_status_header{true};
    uint32_t max_vary_fields{8};
    uint32_t max_variants_per_key{8};
    std::chrono::milliseconds singleflight_wait_timeout{15'000};
    std::chrono::milliseconds orphan_fetch_timeout{5'000};
    uint32_t max_waiters_per_flight{1024};
    uint64_t max_inflight_fetch_bytes{128ULL * 1024 * 1024};
    bool stale_while_revalidate_enabled{true};
    bool stale_if_error_enabled{true};
    uint32_t max_tags_per_object{32};
    uint32_t max_tag_length{128};
    bool serve_range_from_cache{true};

    CacheL0Config l0;
    CacheL1Config l1;
    CacheL2Config l2;

    [[nodiscard]] bool operator==(const CacheConfig&) const noexcept = default;
};

struct UpstreamConfig {
    std::string name;
    std::vector<EndpointAddr> servers;
    BalancerPolicy balancer{BalancerPolicy::P2cEwma};
    std::chrono::milliseconds connect_timeout{3'000};
    std::chrono::milliseconds header_timeout{15'000};
    std::chrono::milliseconds body_timeout{30'000};
    uint32_t pool_max_idle_per_worker{64};
    std::chrono::milliseconds pool_idle_timeout{60'000};
    std::string health_check_path{"/healthz"};
    std::chrono::milliseconds health_check_interval{5'000};
    std::chrono::milliseconds health_check_timeout{2'000};
    uint32_t health_fall{3};
    uint32_t health_rise{2};
    uint32_t passive_fail_threshold{5};
    std::chrono::milliseconds passive_eject_duration{10'000};
    std::chrono::milliseconds dns_refresh_interval{30'000}; // 0 = disabled
    bool tls{false};
    bool http2{false};
    std::string tls_sni{};
    std::string tls_ca_file{};
    std::string tls_crl_file{};
    bool tls_verify{true};
    std::string tls_client_cert{};
    std::string tls_client_key{};
    bool required_for_readyz{true};
    bool retry_on_5xx{false};
    uint32_t max_retries{1};
    uint32_t retry_budget_percent{20};
    bool happy_eyeballs{true};

    [[nodiscard]] bool operator==(const UpstreamConfig&) const noexcept = default;
};

struct RouteConfig {
    std::string host{"*"};
    std::string prefix{"/"};
    std::string upstream;
    bool strip_prefix{false};
    bool cache_enabled{true};
    std::optional<std::chrono::milliseconds> default_ttl{std::nullopt};
    std::optional<std::chrono::milliseconds> min_ttl{std::nullopt};
    std::optional<std::chrono::milliseconds> max_ttl{std::nullopt};
    bool allow_ttl_synthesis_with_cookie{false};
    QueryKeyMode query_key_mode{QueryKeyMode::Raw};
    std::vector<std::string> query_strip_params{};
    std::vector<std::string> query_allow_params{};
    bool query_sort_params{false};
    uint64_t max_stream_duration_ms{0}; // 0 = unlimited
    bool allow_websocket{false};

    [[nodiscard]] bool operator==(const RouteConfig&) const noexcept = default;
};

struct ShieldRuleConfig {
    std::string name{};
    std::optional<ShieldMode> mode{}; // inherits [shield].mode when unset
    std::string route_prefix{};
    std::vector<std::string> deny_methods{};
    std::vector<std::string> allow_methods{};
    std::vector<std::string> path_prefixes{};
    std::vector<std::string> path_contains{};
    std::string header_name{};
    std::vector<std::string> header_contains{};
    bool header_missing{false};
    std::vector<std::string> user_agent_contains{};
    uint32_t max_query_bytes{0};
    uint64_t max_content_length{0};
    uint16_t status{403}; // 403 | 405 | 429

    [[nodiscard]] bool operator==(const ShieldRuleConfig&) const noexcept = default;
};

struct ShieldConfig {
    bool enabled{false};
    ShieldMode mode{ShieldMode::Enforce};
    uint8_t ipv6_prefix_len{64}; // [32, 128]
    std::vector<CidrPrefix> ip_allowlist{};
    std::vector<CidrPrefix> ip_denylist{};
    uint32_t max_tls_handshakes_per_sec{0};
    uint32_t tls_handshake_burst{0};
    uint32_t max_requests_per_sec{0};
    uint32_t request_burst{0};
    uint32_t max_4xx_per_sec{0};
    uint32_t error_4xx_burst{0};
    uint32_t rate_limit_table_size{32768}; // [256, 262144]
    std::vector<ShieldRuleConfig> rules{}; // max 128 rules

    [[nodiscard]] bool operator==(const ShieldConfig&) const noexcept = default;
};

struct Config {
    ServerConfig server{};
    AdminConfig admin{};
    LimitsConfig limits{};
    CacheConfig cache{};
    ShieldConfig shield{};
    std::vector<UpstreamConfig> upstreams{};
    std::vector<RouteConfig> routes{};

    [[nodiscard]] bool operator==(const Config&) const noexcept = default;
};

// Parse and semantically validate a Config from a TOML string or file.
[[nodiscard]] Result<Config> parse_config_string(std::string_view toml_text);
[[nodiscard]] Result<Config> load_config_file(std::string_view path);
[[nodiscard]] Result<Config> build_config(const TomlTable& root);
[[nodiscard]] VoidResult validate_config(const Config& cfg);

// Load an admin bearer token from a file with O_NONBLOCK (allowing K8s Secret symlinks
// while preventing FIFO hangs), regular-file, ownership (uid == euid || 0), and permission
// checks (07137 mask), trimming trailing CR/LF.
[[nodiscard]] Result<std::string> load_admin_auth_token_file(std::string_view path);

} // namespace httpccache::config
