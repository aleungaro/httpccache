#include "config/config.hpp"

#include "util/secret_file.hpp"
#include "util/string_util.hpp"
#include "util/unique_fd.hpp"

#include <arpa/inet.h>
#include <bit>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <format>
#include <limits>
#include <set>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

namespace httpccache::config {

namespace {

VoidResult check_allowed_keys(const TomlTable& tbl,
                              std::string_view section,
                              std::initializer_list<std::string_view> allowed_values,
                              std::initializer_list<std::string_view> allowed_tables = {},
                              std::initializer_list<std::string_view> allowed_arrays = {}) {
    auto contains = [](std::initializer_list<std::string_view> list, std::string_view key) {
        for (auto k : list) {
            if (k == key) return true;
        }
        return false;
    };

    for (const auto& [k, v] : tbl.values) {
        if (!contains(allowed_values, k)) {
            return std::unexpected(Error::make_at(
                ErrorCode::ConfigError, v.line, v.col,
                std::format("unknown key '{}' in [{}]", k, section)));
        }
    }
    for (const auto& [k, t] : tbl.tables) {
        if (!contains(allowed_tables, k)) {
            return std::unexpected(Error::make_at(
                ErrorCode::ConfigError, t.line, t.col,
                std::format("unknown table '[{}.{}]'", section, k)));
        }
    }
    for (const auto& [k, a] : tbl.arrays_of_tables) {
        if (!contains(allowed_arrays, k)) {
            const uint32_t ln = a.empty() ? tbl.line : a.front().line;
            const uint32_t cl = a.empty() ? tbl.col : a.front().col;
            return std::unexpected(Error::make_at(
                ErrorCode::ConfigError, ln, cl,
                std::format("unknown array-of-tables '[[{}]]' in [{}]", k, section)));
        }
    }
    return {};
}

VoidResult read_bool(const TomlTable& tbl, std::string_view key, bool& out) {
    const auto* v = tbl.find_value(key);
    if (!v) return {};
    if (!v->is_bool()) {
        return std::unexpected(Error::make_at(
            ErrorCode::ConfigError, v->line, v->col,
            std::format("key '{}' expects boolean", key)));
    }
    out = v->as_bool();
    return {};
}

VoidResult read_string(const TomlTable& tbl, std::string_view key, std::string& out) {
    const auto* v = tbl.find_value(key);
    if (!v) return {};
    if (!v->is_string()) {
        return std::unexpected(Error::make_at(
            ErrorCode::ConfigError, v->line, v->col,
            std::format("key '{}' expects string", key)));
    }
    out = v->as_string();
    return {};
}

VoidResult read_u32(const TomlTable& tbl, std::string_view key, uint32_t& out) {
    const auto* v = tbl.find_value(key);
    if (!v) return {};
    if (!v->is_int()) {
        return std::unexpected(Error::make_at(
            ErrorCode::ConfigError, v->line, v->col,
            std::format("key '{}' expects integer", key)));
    }
    const int64_t val = v->as_int();
    if (val < 0 || val > static_cast<int64_t>(std::numeric_limits<uint32_t>::max())) {
        return std::unexpected(Error::make_at(
            ErrorCode::OutOfRange, v->line, v->col,
            std::format("key '{}' out of uint32 range", key)));
    }
    out = static_cast<uint32_t>(val);
    return {};
}

VoidResult read_u64(const TomlTable& tbl, std::string_view key, uint64_t& out) {
    const auto* v = tbl.find_value(key);
    if (!v) return {};
    if (!v->is_int()) {
        return std::unexpected(Error::make_at(
            ErrorCode::ConfigError, v->line, v->col,
            std::format("key '{}' expects integer", key)));
    }
    const int64_t val = v->as_int();
    if (val < 0) {
        return std::unexpected(Error::make_at(
            ErrorCode::OutOfRange, v->line, v->col,
            std::format("key '{}' cannot be negative", key)));
    }
    out = static_cast<uint64_t>(val);
    return {};
}

VoidResult read_bytes(const TomlTable& tbl, std::string_view key, uint64_t& out) {
    const auto* v = tbl.find_value(key);
    if (!v) return {};
    auto parsed = parse_byte_size(*v);
    if (!parsed) return std::unexpected(parsed.error());
    out = *parsed;
    return {};
}

VoidResult read_duration(const TomlTable& tbl, std::string_view key, std::chrono::milliseconds& out) {
    const auto* v = tbl.find_value(key);
    if (!v) return {};
    auto parsed = parse_duration_ms(*v);
    if (!parsed) return std::unexpected(parsed.error());
    out = *parsed;
    return {};
}

VoidResult read_optional_duration(const TomlTable& tbl,
                                  std::string_view key,
                                  std::optional<std::chrono::milliseconds>& out) {
    const auto* v = tbl.find_value(key);
    if (!v) return {};
    auto parsed = parse_duration_ms(*v);
    if (!parsed) return std::unexpected(parsed.error());
    out = *parsed;
    return {};
}

VoidResult read_octal_mode(const TomlTable& tbl, std::string_view key, uint32_t& out) {
    const auto* v = tbl.find_value(key);
    if (!v) return {};
    if (v->is_int()) {
        const int64_t val = v->as_int();
        if (val < 0 || val > 07777) {
            return std::unexpected(Error::make_at(
                ErrorCode::OutOfRange, v->line, v->col,
                std::format("key '{}' mode out of range", key)));
        }
        out = static_cast<uint32_t>(val);
        return {};
    }
    if (v->is_string()) {
        std::string_view sv = v->as_string();
        if (sv.starts_with("0o") || sv.starts_with("0O")) {
            sv.remove_prefix(2);
        }
        if (sv.empty() || sv.size() > 4) {
            return std::unexpected(Error::make_at(
                ErrorCode::ConfigError, v->line, v->col,
                std::format("key '{}' expects octal mode string (e.g. \"0700\")", key)));
        }
        uint32_t mode = 0;
        for (char c : sv) {
            if (c < '0' || c > '7') {
                return std::unexpected(Error::make_at(
                    ErrorCode::ConfigError, v->line, v->col,
                    std::format("key '{}' contains non-octal digit '{}'", key, c)));
            }
            mode = (mode << 3u) | static_cast<uint32_t>(c - '0');
        }
        out = mode;
        return {};
    }
    return std::unexpected(Error::make_at(
        ErrorCode::ConfigError, v->line, v->col,
        std::format("key '{}' expects octal string or integer mode", key)));
}

VoidResult read_string_array(const TomlTable& tbl, std::string_view key, std::vector<std::string>& out) {
    const auto* v = tbl.find_value(key);
    if (!v) return {};
    if (!v->is_array()) {
        return std::unexpected(Error::make_at(
            ErrorCode::ConfigError, v->line, v->col,
            std::format("key '{}' expects string array", key)));
    }
    std::vector<std::string> res;
    res.reserve(v->as_array().size());
    for (const auto& elem : v->as_array()) {
        if (!elem.is_string()) {
            return std::unexpected(Error::make_at(
                ErrorCode::ConfigError, elem.line, elem.col,
                std::format("key '{}' elements must be strings", key)));
        }
        res.push_back(elem.as_string());
    }
    out = std::move(res);
    return {};
}

VoidResult parse_server_section(const TomlTable& tbl, ServerConfig& out) {
    if (auto r = check_allowed_keys(
            tbl, "server",
            {"listen", "workers", "reuseport", "cpu_affinity", "backlog", "shutdown_grace",
             "via_pseudonym", "max_via_hops", "default_scheme", "trusted_proxies", "allowed_hosts",
             "log_level", "max_total_h2_streams", "max_connections_per_ip", "access_log",
             "emit_request_id_header", "disable_core_dumps"},
            {"tls"});
        !r) {
        return r;
    }

    if (const auto* listen = tbl.find_value("listen")) {
        if (!listen->is_string()) {
            return std::unexpected(Error::make_at(
                ErrorCode::ConfigError, listen->line, listen->col,
                "server.listen expects host:port string"));
        }
        auto ep = parse_endpoint(listen->as_string(), /*allow_zero_port=*/true);
        if (!ep) {
            return std::unexpected(Error::make_at(
                ep.error().code, listen->line, listen->col, ep.error().message));
        }
        out.listen = std::move(*ep);
    }

    if (auto r = read_u32(tbl, "workers", out.workers); !r) return r;
    if (auto r = read_bool(tbl, "reuseport", out.reuseport); !r) return r;
    if (auto r = read_bool(tbl, "cpu_affinity", out.cpu_affinity); !r) return r;
    if (auto r = read_u32(tbl, "backlog", out.backlog); !r) return r;
    if (auto r = read_duration(tbl, "shutdown_grace", out.shutdown_grace); !r) return r;
    if (auto r = read_string(tbl, "via_pseudonym", out.via_pseudonym); !r) return r;
    if (auto r = read_u32(tbl, "max_via_hops", out.max_via_hops); !r) return r;
    if (auto r = read_string(tbl, "default_scheme", out.default_scheme); !r) return r;
    out.default_scheme = ascii_to_lower(out.default_scheme);

    if (const auto* tp = tbl.find_value("trusted_proxies")) {
        std::vector<std::string> raw;
        if (auto r = read_string_array(tbl, "trusted_proxies", raw); !r) return r;
        out.trusted_proxies.clear();
        out.trusted_proxies.reserve(raw.size());
        for (const auto& s : raw) {
            auto cidr = parse_cidr(s);
            if (!cidr) {
                return std::unexpected(Error::make_at(
                    cidr.error().code, tp->line, tp->col, cidr.error().message));
            }
            out.trusted_proxies.push_back(*cidr);
        }
    }

    if (auto r = read_string_array(tbl, "allowed_hosts", out.allowed_hosts); !r) return r;
    for (auto& h : out.allowed_hosts) {
        h = ascii_to_lower(h);
    }

    if (const auto* ll = tbl.find_value("log_level")) {
        if (!ll->is_string()) {
            return std::unexpected(Error::make_at(
                ErrorCode::ConfigError, ll->line, ll->col, "server.log_level expects string"));
        }
        const auto parsed = parse_log_level(ll->as_string());
        if (!parsed) {
            return std::unexpected(Error::make_at(
                ErrorCode::ConfigError, ll->line, ll->col,
                std::format("invalid log_level '{}' (expected debug|info|warn|error)",
                            ll->as_string())));
        }
        out.log_level = *parsed;
    }

    if (auto r = read_u32(tbl, "max_total_h2_streams", out.max_total_h2_streams); !r) return r;
    if (auto r = read_u32(tbl, "max_connections_per_ip", out.max_connections_per_ip); !r) return r;
    if (auto r = read_bool(tbl, "access_log", out.access_log); !r) return r;
    if (auto r = read_bool(tbl, "emit_request_id_header", out.emit_request_id_header); !r) return r;
    if (auto r = read_bool(tbl, "disable_core_dumps", out.disable_core_dumps); !r) return r;

    if (const auto* tls = tbl.find_table("tls")) {
        if (auto r = check_allowed_keys(
                *tls, "server.tls",
                {"enabled", "cert_file", "key_file", "min_version", "client_ca_file",
                 "require_client_cert", "http2", "max_concurrent_streams", "session_tickets",
                 "auto_reload_interval_ms"});
            !r) {
            return r;
        }
        if (auto r = read_bool(*tls, "enabled", out.tls.enabled); !r) return r;
        if (auto r = read_string(*tls, "cert_file", out.tls.cert_file); !r) return r;
        if (auto r = read_string(*tls, "key_file", out.tls.key_file); !r) return r;
        if (auto r = read_string(*tls, "min_version", out.tls.min_version); !r) return r;
        if (auto r = read_string(*tls, "client_ca_file", out.tls.client_ca_file); !r) return r;
        if (auto r = read_bool(*tls, "require_client_cert", out.tls.require_client_cert); !r) return r;
        if (auto r = read_bool(*tls, "http2", out.tls.http2); !r) return r;
        if (auto r = read_u32(*tls, "max_concurrent_streams", out.tls.max_concurrent_streams); !r) {
            return r;
        }
        if (auto r = read_bool(*tls, "session_tickets", out.tls.session_tickets); !r) return r;
        if (auto r = read_u32(*tls, "auto_reload_interval_ms", out.tls.auto_reload_interval_ms); !r) {
            return r;
        }
    }

    return {};
}

VoidResult parse_admin_section(const TomlTable& tbl, AdminConfig& out) {
    if (auto r = check_allowed_keys(
            tbl, "admin",
            {"enabled", "listen", "auth_token", "auth_token_file", "require_metrics_auth",
             "purge_rate_limit_per_sec", "tls_enabled", "tls_cert_file", "tls_key_file",
             "tls_client_ca_file", "readiness_policy"});
        !r) {
        return r;
    }

    if (auto r = read_bool(tbl, "enabled", out.enabled); !r) return r;
    if (const auto* listen = tbl.find_value("listen")) {
        if (!listen->is_string()) {
            return std::unexpected(Error::make_at(
                ErrorCode::ConfigError, listen->line, listen->col,
                "admin.listen expects host:port string"));
        }
        auto ep = parse_endpoint(listen->as_string(), /*allow_zero_port=*/true);
        if (!ep) {
            return std::unexpected(Error::make_at(
                ep.error().code, listen->line, listen->col, ep.error().message));
        }
        out.listen = std::move(*ep);
    }
    if (auto r = read_string(tbl, "auth_token", out.auth_token); !r) return r;
    if (auto r = read_string(tbl, "auth_token_file", out.auth_token_file); !r) return r;
    if (auto r = read_bool(tbl, "require_metrics_auth", out.require_metrics_auth); !r) return r;
    if (auto r = read_u32(tbl, "purge_rate_limit_per_sec", out.purge_rate_limit_per_sec); !r) {
        return r;
    }
    if (auto r = read_bool(tbl, "tls_enabled", out.tls_enabled); !r) return r;
    if (auto r = read_string(tbl, "tls_cert_file", out.tls_cert_file); !r) return r;
    if (auto r = read_string(tbl, "tls_key_file", out.tls_key_file); !r) return r;
    if (auto r = read_string(tbl, "tls_client_ca_file", out.tls_client_ca_file); !r) return r;

    if (const auto* rp = tbl.find_value("readiness_policy")) {
        if (!rp->is_string()) {
            return std::unexpected(Error::make_at(
                ErrorCode::ConfigError, rp->line, rp->col,
                "admin.readiness_policy expects string"));
        }
        const std::string_view v = rp->as_string();
        if (v == "drain_only") {
            out.readiness_policy = ReadinessPolicy::DrainOnly;
        } else if (v == "any_cluster") {
            out.readiness_policy = ReadinessPolicy::AnyCluster;
        } else if (v == "all_clusters") {
            out.readiness_policy = ReadinessPolicy::AllClusters;
        } else if (v == "required_clusters") {
            out.readiness_policy = ReadinessPolicy::RequiredClusters;
        } else {
            return std::unexpected(Error::make_at(
                ErrorCode::ConfigError, rp->line, rp->col,
                std::format("invalid admin.readiness_policy '{}' "
                            "(expected drain_only|any_cluster|all_clusters|required_clusters)",
                            v)));
        }
    }

    if (!out.auth_token.empty() && !out.auth_token_file.empty()) {
        return std::unexpected(Error::make(
            ErrorCode::ConfigError,
            "admin.auth_token and admin.auth_token_file cannot both be set"));
    }
    if (!out.auth_token_file.empty()) {
        auto tok = load_admin_auth_token_file(out.auth_token_file);
        if (!tok) {
            return std::unexpected(tok.error());
        }
        out.auth_token = std::move(*tok);
        util::secure_zero_string(*tok);
        out.auth_token_loaded_from_file = true;
    }
    return {};
}

VoidResult parse_limits_section(const TomlTable& tbl, LimitsConfig& out) {
    if (auto r = check_allowed_keys(
            tbl, "limits",
            {"max_request_line_bytes", "max_header_bytes", "max_headers_count",
             "max_request_body_bytes", "max_connections_per_worker",
             "max_requests_per_connection", "client_header_timeout", "client_body_timeout",
             "client_write_timeout", "client_idle_timeout"});
        !r) {
        return r;
    }

    if (auto r = read_bytes(tbl, "max_request_line_bytes", out.max_request_line_bytes); !r) return r;
    if (auto r = read_bytes(tbl, "max_header_bytes", out.max_header_bytes); !r) return r;
    if (auto r = read_u32(tbl, "max_headers_count", out.max_headers_count); !r) return r;
    if (auto r = read_bytes(tbl, "max_request_body_bytes", out.max_request_body_bytes); !r) return r;
    if (auto r = read_u32(tbl, "max_connections_per_worker", out.max_connections_per_worker); !r) return r;
    if (auto r = read_u32(tbl, "max_requests_per_connection", out.max_requests_per_connection); !r) return r;
    if (auto r = read_duration(tbl, "client_header_timeout", out.client_header_timeout); !r) return r;
    if (auto r = read_duration(tbl, "client_body_timeout", out.client_body_timeout); !r) return r;
    if (auto r = read_duration(tbl, "client_write_timeout", out.client_write_timeout); !r) return r;
    if (auto r = read_duration(tbl, "client_idle_timeout", out.client_idle_timeout); !r) return r;
    return {};
}

VoidResult parse_cache_section(const TomlTable& tbl, CacheConfig& out) {
    if (auto r = check_allowed_keys(
            tbl, "cache",
            {"enabled", "max_object_bytes", "heuristic_freshness_enabled", "heuristic_max_ttl",
             "set_cookie_policy", "respect_client_cache_control", "cache_5xx",
             "reject_dot_segments", "cache_status_header", "max_vary_fields",
             "max_variants_per_key", "singleflight_wait_timeout", "orphan_fetch_timeout",
             "max_waiters_per_flight", "max_inflight_fetch_bytes",
             "stale_while_revalidate_enabled", "stale_if_error_enabled",
             "max_tags_per_object", "max_tag_length"},
            {"l0", "l1", "l2"});
        !r) {
        return r;
    }

    if (auto r = read_bool(tbl, "enabled", out.enabled); !r) return r;
    if (auto r = read_bytes(tbl, "max_object_bytes", out.max_object_bytes); !r) return r;
    if (auto r = read_bool(tbl, "heuristic_freshness_enabled", out.heuristic_freshness_enabled); !r) return r;
    if (auto r = read_duration(tbl, "heuristic_max_ttl", out.heuristic_max_ttl); !r) return r;

    if (const auto* scp = tbl.find_value("set_cookie_policy")) {
        if (!scp->is_string()) {
            return std::unexpected(Error::make_at(
                ErrorCode::ConfigError, scp->line, scp->col, "set_cookie_policy expects string"));
        }
        const std::string_view v = scp->as_string();
        if (v == "no_store") {
            out.set_cookie_policy = SetCookiePolicy::NoStore;
        } else if (v == "strip_and_store") {
            out.set_cookie_policy = SetCookiePolicy::StripAndStore;
        } else if (v == "rfc_strict") {
            out.set_cookie_policy = SetCookiePolicy::RfcStrict;
        } else {
            return std::unexpected(Error::make_at(
                ErrorCode::ConfigError, scp->line, scp->col,
                std::format("invalid set_cookie_policy '{}' (expected no_store|strip_and_store|rfc_strict)", v)));
        }
    }

    if (auto r = read_bool(tbl, "respect_client_cache_control", out.respect_client_cache_control); !r) return r;
    if (auto r = read_bool(tbl, "cache_5xx", out.cache_5xx); !r) return r;
    if (auto r = read_bool(tbl, "reject_dot_segments", out.reject_dot_segments); !r) return r;
    if (auto r = read_bool(tbl, "cache_status_header", out.cache_status_header); !r) return r;
    if (auto r = read_u32(tbl, "max_vary_fields", out.max_vary_fields); !r) return r;
    if (auto r = read_u32(tbl, "max_variants_per_key", out.max_variants_per_key); !r) return r;
    if (auto r = read_duration(tbl, "singleflight_wait_timeout", out.singleflight_wait_timeout); !r) return r;
    if (auto r = read_duration(tbl, "orphan_fetch_timeout", out.orphan_fetch_timeout); !r) return r;
    if (auto r = read_u32(tbl, "max_waiters_per_flight", out.max_waiters_per_flight); !r) return r;
    if (auto r = read_bytes(tbl, "max_inflight_fetch_bytes", out.max_inflight_fetch_bytes); !r) return r;
    if (auto r = read_bool(tbl, "stale_while_revalidate_enabled", out.stale_while_revalidate_enabled); !r) return r;
    if (auto r = read_bool(tbl, "stale_if_error_enabled", out.stale_if_error_enabled); !r) return r;
    if (auto r = read_u32(tbl, "max_tags_per_object", out.max_tags_per_object); !r) return r;
    if (auto r = read_u32(tbl, "max_tag_length", out.max_tag_length); !r) return r;

    if (const auto* l0 = tbl.find_table("l0")) {
        if (auto r = check_allowed_keys(
                *l0, "cache.l0",
                {"enabled", "max_bytes_per_worker", "max_object_bytes", "max_variants_per_key",
                 "max_entries_per_worker"});
            !r) {
            return r;
        }
        if (auto r = read_bool(*l0, "enabled", out.l0.enabled); !r) return r;
        if (auto r = read_bytes(*l0, "max_bytes_per_worker", out.l0.max_bytes_per_worker); !r) return r;
        if (auto r = read_bytes(*l0, "max_object_bytes", out.l0.max_object_bytes); !r) return r;
        if (auto r = read_u32(*l0, "max_variants_per_key", out.l0.max_variants_per_key); !r) return r;
        if (auto r = read_u32(*l0, "max_entries_per_worker", out.l0.max_entries_per_worker); !r) return r;
    }

    if (const auto* l1 = tbl.find_table("l1")) {
        if (auto r = check_allowed_keys(*l1, "cache.l1", {"max_bytes", "shards"}); !r) return r;
        if (auto r = read_bytes(*l1, "max_bytes", out.l1.max_bytes); !r) return r;
        if (auto r = read_u32(*l1, "shards", out.l1.shards); !r) return r;
    }

    if (const auto* l2 = tbl.find_table("l2")) {
        if (auto r = check_allowed_keys(
                *l2, "cache.l2",
                {"enabled", "dir", "max_bytes", "segment_size", "min_ttl", "reader_threads",
                 "max_pending_write_bytes", "max_index_entries", "max_tag_index_bytes",
                 "dir_mode", "sync_mode"});
            !r) {
            return r;
        }
        if (auto r = read_bool(*l2, "enabled", out.l2.enabled); !r) return r;
        if (auto r = read_string(*l2, "dir", out.l2.dir); !r) return r;
        if (auto r = read_bytes(*l2, "max_bytes", out.l2.max_bytes); !r) return r;
        if (auto r = read_bytes(*l2, "segment_size", out.l2.segment_size); !r) return r;
        if (auto r = read_duration(*l2, "min_ttl", out.l2.min_ttl); !r) return r;
        if (auto r = read_u32(*l2, "reader_threads", out.l2.reader_threads); !r) return r;
        if (auto r = read_bytes(*l2, "max_pending_write_bytes", out.l2.max_pending_write_bytes); !r) return r;
        if (auto r = read_u64(*l2, "max_index_entries", out.l2.max_index_entries); !r) return r;
        if (auto r = read_bytes(*l2, "max_tag_index_bytes", out.l2.max_tag_index_bytes); !r) return r;
        if (auto r = read_octal_mode(*l2, "dir_mode", out.l2.dir_mode); !r) return r;
        if (const auto* sm = l2->find_value("sync_mode")) {
            if (!sm->is_string()) {
                return std::unexpected(Error::make_at(
                    ErrorCode::ConfigError, sm->line, sm->col,
                    "cache.l2.sync_mode expects string"));
            }
            const std::string_view v = sm->as_string();
            if (v == "none") {
                out.l2.sync_mode = L2SyncMode::None;
            } else if (v == "tombstones") {
                out.l2.sync_mode = L2SyncMode::Tombstones;
            } else if (v == "batch") {
                out.l2.sync_mode = L2SyncMode::Batch;
            } else {
                return std::unexpected(Error::make_at(
                    ErrorCode::ConfigError, sm->line, sm->col,
                    std::format("invalid cache.l2.sync_mode '{}' (expected none|tombstones|batch)",
                                v)));
            }
        }
    }

    return {};
}

Result<UpstreamConfig> parse_upstream_entry(const TomlTable& tbl) {
    if (auto r = check_allowed_keys(
            tbl, "upstreams",
            {"name", "servers", "balancer", "connect_timeout", "header_timeout", "body_timeout",
             "pool_max_idle_per_worker", "pool_idle_timeout", "health_check_path",
             "health_check_interval", "health_check_timeout", "health_fall", "health_rise",
             "passive_fail_threshold", "passive_eject_duration", "dns_refresh_interval",
             "tls", "tls_sni", "tls_ca_file", "tls_verify", "tls_client_cert", "tls_client_key",
             "required_for_readyz", "retry_on_5xx", "max_retries", "retry_budget_percent",
             "happy_eyeballs"});
        !r) {
        return std::unexpected(r.error());
    }

    UpstreamConfig out;
    if (auto r = read_string(tbl, "name", out.name); !r) return std::unexpected(r.error());

    if (const auto* srv = tbl.find_value("servers")) {
        std::vector<std::string> raw;
        if (auto r = read_string_array(tbl, "servers", raw); !r) return std::unexpected(r.error());
        out.servers.reserve(raw.size());
        for (const auto& s : raw) {
            auto ep = parse_endpoint(s, /*allow_zero_port=*/false);
            if (!ep) {
                return std::unexpected(Error::make_at(
                    ep.error().code, srv->line, srv->col, ep.error().message));
            }
            out.servers.push_back(std::move(*ep));
        }
    }

    if (const auto* bal = tbl.find_value("balancer")) {
        if (!bal->is_string()) {
            return std::unexpected(Error::make_at(
                ErrorCode::ConfigError, bal->line, bal->col, "upstream.balancer expects string"));
        }
        const std::string_view v = bal->as_string();
        if (v == "p2c_ewma") {
            out.balancer = BalancerPolicy::P2cEwma;
        } else if (v == "round_robin") {
            out.balancer = BalancerPolicy::RoundRobin;
        } else {
            return std::unexpected(Error::make_at(
                ErrorCode::ConfigError, bal->line, bal->col,
                std::format("invalid balancer '{}' (expected p2c_ewma|round_robin)", v)));
        }
    }

    if (auto r = read_duration(tbl, "connect_timeout", out.connect_timeout); !r) return std::unexpected(r.error());
    if (auto r = read_duration(tbl, "header_timeout", out.header_timeout); !r) return std::unexpected(r.error());
    if (auto r = read_duration(tbl, "body_timeout", out.body_timeout); !r) return std::unexpected(r.error());
    if (auto r = read_u32(tbl, "pool_max_idle_per_worker", out.pool_max_idle_per_worker); !r) return std::unexpected(r.error());
    if (auto r = read_duration(tbl, "pool_idle_timeout", out.pool_idle_timeout); !r) return std::unexpected(r.error());
    if (auto r = read_string(tbl, "health_check_path", out.health_check_path); !r) return std::unexpected(r.error());
    if (auto r = read_duration(tbl, "health_check_interval", out.health_check_interval); !r) return std::unexpected(r.error());
    if (auto r = read_duration(tbl, "health_check_timeout", out.health_check_timeout); !r) return std::unexpected(r.error());
    if (auto r = read_u32(tbl, "health_fall", out.health_fall); !r) return std::unexpected(r.error());
    if (auto r = read_u32(tbl, "health_rise", out.health_rise); !r) return std::unexpected(r.error());
    if (auto r = read_u32(tbl, "passive_fail_threshold", out.passive_fail_threshold); !r) return std::unexpected(r.error());
    if (auto r = read_duration(tbl, "passive_eject_duration", out.passive_eject_duration); !r) return std::unexpected(r.error());
    if (const auto* dri = tbl.find_value("dns_refresh_interval")) {
        if (dri->is_int() && dri->as_int() == 0) {
            out.dns_refresh_interval = std::chrono::milliseconds{0};
        } else {
            auto parsed = parse_duration_ms(*dri);
            if (!parsed) return std::unexpected(parsed.error());
            out.dns_refresh_interval = *parsed;
        }
    }
    if (auto r = read_bool(tbl, "tls", out.tls); !r) return std::unexpected(r.error());
    if (auto r = read_string(tbl, "tls_sni", out.tls_sni); !r) return std::unexpected(r.error());
    if (auto r = read_string(tbl, "tls_ca_file", out.tls_ca_file); !r) return std::unexpected(r.error());
    if (auto r = read_bool(tbl, "tls_verify", out.tls_verify); !r) return std::unexpected(r.error());
    if (auto r = read_string(tbl, "tls_client_cert", out.tls_client_cert); !r) return std::unexpected(r.error());
    if (auto r = read_string(tbl, "tls_client_key", out.tls_client_key); !r) return std::unexpected(r.error());
    if (auto r = read_bool(tbl, "required_for_readyz", out.required_for_readyz); !r) return std::unexpected(r.error());
    if (auto r = read_bool(tbl, "retry_on_5xx", out.retry_on_5xx); !r) return std::unexpected(r.error());
    if (auto r = read_u32(tbl, "max_retries", out.max_retries); !r) return std::unexpected(r.error());
    if (auto r = read_u32(tbl, "retry_budget_percent", out.retry_budget_percent); !r) return std::unexpected(r.error());
    if (auto r = read_bool(tbl, "happy_eyeballs", out.happy_eyeballs); !r) return std::unexpected(r.error());

    return out;
}

Result<RouteConfig> parse_route_entry(const TomlTable& tbl) {
    if (auto r = check_allowed_keys(
            tbl, "routes",
            {"host", "prefix", "upstream", "strip_prefix", "cache_enabled",
             "default_ttl", "min_ttl", "max_ttl", "allow_ttl_synthesis_with_cookie",
             "query_key_mode", "query_strip_params", "query_allow_params", "query_sort_params",
             "max_stream_duration_ms"});
        !r) {
        return std::unexpected(r.error());
    }

    RouteConfig out;
    if (auto r = read_string(tbl, "host", out.host); !r) return std::unexpected(r.error());
    out.host = ascii_to_lower(out.host);
    if (auto r = read_string(tbl, "prefix", out.prefix); !r) return std::unexpected(r.error());
    if (auto r = read_string(tbl, "upstream", out.upstream); !r) return std::unexpected(r.error());
    if (auto r = read_bool(tbl, "strip_prefix", out.strip_prefix); !r) return std::unexpected(r.error());
    if (auto r = read_bool(tbl, "cache_enabled", out.cache_enabled); !r) return std::unexpected(r.error());
    if (auto r = read_optional_duration(tbl, "default_ttl", out.default_ttl); !r) return std::unexpected(r.error());
    if (auto r = read_optional_duration(tbl, "min_ttl", out.min_ttl); !r) return std::unexpected(r.error());
    if (auto r = read_optional_duration(tbl, "max_ttl", out.max_ttl); !r) return std::unexpected(r.error());
    if (auto r = read_bool(tbl, "allow_ttl_synthesis_with_cookie",
                           out.allow_ttl_synthesis_with_cookie);
        !r) {
        return std::unexpected(r.error());
    }
    if (const auto* qkm = tbl.find_value("query_key_mode")) {
        if (!qkm->is_string()) {
            return std::unexpected(Error::make_at(
                ErrorCode::ConfigError, qkm->line, qkm->col,
                "route.query_key_mode expects string"));
        }
        const std::string_view v = qkm->as_string();
        if (v == "raw") {
            out.query_key_mode = QueryKeyMode::Raw;
        } else if (v == "strip_all") {
            out.query_key_mode = QueryKeyMode::StripAll;
        } else if (v == "strip_list") {
            out.query_key_mode = QueryKeyMode::StripList;
        } else if (v == "allow_list") {
            out.query_key_mode = QueryKeyMode::AllowList;
        } else {
            return std::unexpected(Error::make_at(
                ErrorCode::ConfigError, qkm->line, qkm->col,
                std::format(
                    "invalid query_key_mode '{}' (expected raw|strip_all|strip_list|allow_list)",
                    v)));
        }
    }
    if (auto r = read_string_array(tbl, "query_strip_params", out.query_strip_params); !r) {
        return std::unexpected(r.error());
    }
    if (auto r = read_string_array(tbl, "query_allow_params", out.query_allow_params); !r) {
        return std::unexpected(r.error());
    }
    if (auto r = read_bool(tbl, "query_sort_params", out.query_sort_params); !r) {
        return std::unexpected(r.error());
    }
    if (auto r = read_u64(tbl, "max_stream_duration_ms", out.max_stream_duration_ms); !r) {
        return std::unexpected(r.error());
    }
    return out;
}

bool has_ctl_or_nul(std::string_view sv) noexcept {
    for (char c : sv) {
        const auto uc = static_cast<unsigned char>(c);
        if (uc < 0x20 || uc == 0x7F) return true;
    }
    return false;
}

bool is_valid_host_or_authority(std::string_view h,
                                bool allow_wildcard,
                                bool allow_bare_star = true) noexcept {
    if (h.empty() || h.size() > 255) return false;
    if (allow_wildcard && allow_bare_star && h == "*") return true;
    if (allow_wildcard && h.starts_with("*.")) {
        std::string_view suffix = h.substr(2);
        // Strip optional single trailing FQDN dot consistently with exact host validation.
        if (suffix.size() > 1 && suffix.back() == '.') {
            suffix.remove_suffix(1);
        }
        if (suffix.empty() || suffix.front() == '.' || suffix.back() == '.' ||
            suffix.find("..") != std::string_view::npos) {
            return false;
        }
        for (char c : suffix) {
            const auto uc = static_cast<unsigned char>(c);
            const bool ok = (uc >= 'a' && uc <= 'z') || (uc >= 'A' && uc <= 'Z') ||
                            (uc >= '0' && uc <= '9') || c == '-' || c == '.' || c == '_';
            if (!ok) return false;
        }
        return true;
    }
    if (h.front() == '[') {
        const size_t close = h.find(']');
        if (close == std::string_view::npos || close <= 1) return false;
        const std::string_view ip6_sv = h.substr(1, close - 1);
        if (ip6_sv.size() >= INET6_ADDRSTRLEN || ip6_sv.find('\0') != std::string_view::npos) {
            return false;
        }
        char ip6_buf[INET6_ADDRSTRLEN]{};
        std::memcpy(ip6_buf, ip6_sv.data(), ip6_sv.size());
        struct in6_addr addr6{};
        // CONF-MED-09: Mirror HttpParser::validate_and_normalize_host() via inet_pton(AF_INET6).
        if (::inet_pton(AF_INET6, ip6_buf, &addr6) != 1) {
            return false;
        }
        const std::string_view rest = h.substr(close + 1);
        if (!rest.empty()) {
            if (rest.front() != ':' || rest.size() == 1 || rest.size() > 6) return false;
            const std::string_view port_sv = rest.substr(1);
            if (port_sv.size() > 1 && port_sv.front() == '0') return false;
            uint32_t port = 0;
            for (char c : port_sv) {
                if (c < '0' || c > '9') return false;
                port = port * 10u + static_cast<uint32_t>(c - '0');
            }
            if (port == 0 || port > 65535u) return false;
        }
        return true;
    }
    std::string_view host_part = h;
    if (const size_t colon = h.find(':'); colon != std::string_view::npos) {
        if (h.find(':', colon + 1) != std::string_view::npos) return false;
        const std::string_view port_sv = h.substr(colon + 1);
        if (port_sv.empty() || port_sv.size() > 5) return false;
        // CONF-MED-09: Reject leading-zero ports to match HttpParser::validate_and_normalize_host().
        if (port_sv.size() > 1 && port_sv.front() == '0') return false;
        uint32_t port = 0;
        for (char c : port_sv) {
            if (c < '0' || c > '9') return false;
            port = port * 10u + static_cast<uint32_t>(c - '0');
        }
        if (port == 0 || port > 65535u) return false;
        host_part = h.substr(0, colon);
    }
    if (host_part.size() > 1 && host_part.back() == '.') {
        host_part.remove_suffix(1);
    }
    if (host_part.empty() || host_part == "." || host_part.front() == '.' ||
        host_part.back() == '.' || host_part.find("..") != std::string_view::npos) {
        return false;
    }
    for (char c : host_part) {
        const auto uc = static_cast<unsigned char>(c);
        const bool ok = (uc >= 'a' && uc <= 'z') || (uc >= 'A' && uc <= 'Z') ||
                        (uc >= '0' && uc <= '9') || c == '-' || c == '.' || c == '_';
        if (!ok) return false;
    }
    return true;
}

} // namespace

Result<std::string> load_admin_auth_token_file(std::string_view path) {
    if (path.empty() || has_ctl_or_nul(path)) {
        return std::unexpected(Error::make(
            ErrorCode::ConfigError,
            "admin.auth_token_file cannot be empty or contain control characters"));
    }
    const std::string path_str(path);
    // Allow symlinks (e.g. Kubernetes Secret ..data/ mounts) while using O_NONBLOCK so a FIFO
    // or special device cannot hang startup/SIGHUP before fstat() rejects non-regular files.
    UniqueFd fd(::open(path_str.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK));
    if (!fd.valid()) {
        return std::unexpected(Error::from_errno(
            errno, std::format("open admin.auth_token_file '{}'", path_str)));
    }
    struct stat st{};
    if (::fstat(fd.get(), &st) != 0) {
        return std::unexpected(Error::from_errno(
            errno, std::format("fstat admin.auth_token_file '{}'", path_str)));
    }
    if (auto r = util::validate_secret_file_stat(
            st, std::format("admin.auth_token_file '{}'", path_str));
        !r) {
        return std::unexpected(std::move(r.error()));
    }
    constexpr size_t kMaxTokenFileBytes = 4096;
    if (st.st_size > static_cast<off_t>(kMaxTokenFileBytes)) {
        return std::unexpected(Error::make(
            ErrorCode::ConfigError,
            std::format("admin.auth_token_file '{}' exceeds max size ({} bytes)",
                        path_str, kMaxTokenFileBytes)));
    }

    std::string raw;
    bool commit_raw = false;
    struct ErrorRawZeroGuard {
        std::string& s;
        bool& committed;
        ~ErrorRawZeroGuard() noexcept {
            if (!committed) {
                util::secure_zero_string(s);
            }
        }
    } raw_guard{raw, commit_raw};

    raw.reserve(st.st_size > 0 ? static_cast<size_t>(st.st_size) : 64u);
    char buf[512];
    util::SecureZeroBufferGuard buf_guard{buf, sizeof(buf)};
    while (true) {
        const ssize_t n = ::read(fd.get(), buf, sizeof(buf));
        if (n > 0) {
            if (raw.size() + static_cast<size_t>(n) > kMaxTokenFileBytes) {
                return std::unexpected(Error::make(
                    ErrorCode::ConfigError,
                    std::format("admin.auth_token_file '{}' exceeds max size ({} bytes)",
                                path_str, kMaxTokenFileBytes)));
            }
            raw.append(buf, static_cast<size_t>(n));
        } else if (n == 0) {
            break;
        } else if (errno == EINTR) {
            continue;
        } else {
            return std::unexpected(Error::from_errno(
                errno, std::format("read admin.auth_token_file '{}'", path_str)));
        }
    }

    while (!raw.empty() && (raw.back() == '\n' || raw.back() == '\r')) {
        raw.back() = '\0';
        raw.pop_back();
    }
    if (raw.empty()) {
        return std::unexpected(Error::make(
            ErrorCode::ConfigError,
            std::format("admin.auth_token_file '{}' is empty", path_str)));
    }
    if (has_ctl_or_nul(raw)) {
        return std::unexpected(Error::make(
            ErrorCode::ConfigError,
            std::format("admin.auth_token_file '{}' contains control characters", path_str)));
    }
    commit_raw = true;
    return raw;
}

VoidResult validate_config(const Config& cfg) {
    auto err = [](std::string msg) -> VoidResult {
        return std::unexpected(Error::make(ErrorCode::ConfigError, std::move(msg)));
    };

    // [server]
    if (cfg.server.default_scheme != "http" && cfg.server.default_scheme != "https") {
        return err(std::format("server.default_scheme '{}' must be 'http' or 'https'",
                               cfg.server.default_scheme));
    }
    if (cfg.server.via_pseudonym.empty()) {
        return err("server.via_pseudonym cannot be empty");
    }
    for (char c : cfg.server.via_pseudonym) {
        if (!is_tchar(c)) {
            return err(std::format("server.via_pseudonym contains invalid token char '{}'", c));
        }
    }
    if (cfg.server.max_via_hops == 0) {
        return err("server.max_via_hops must be >= 1");
    }
    if (cfg.server.backlog == 0) {
        return err("server.backlog must be >= 1");
    }
    if (cfg.server.shutdown_grace.count() <= 0) {
        return err("server.shutdown_grace must be > 0");
    }
    if (cfg.server.workers > 1024) {
        return err("server.workers must be <= 1024");
    }
    if (!cfg.server.reuseport && cfg.server.workers > 1) {
        return err("server.workers > 1 requires server.reuseport = true");
    }
    if (cfg.server.max_total_h2_streams == 0) {
        return err("server.max_total_h2_streams must be >= 1");
    }
    for (const auto& ah : cfg.server.allowed_hosts) {
        if (!is_valid_host_or_authority(ah, /*allow_wildcard=*/true, /*allow_bare_star=*/false)) {
            return err(std::format(
                "server.allowed_hosts entry '{}' must be a valid host/authority or '*.domain'",
                ah));
        }
    }

    // [server.tls]
    if (cfg.server.tls.min_version != "1.2" && cfg.server.tls.min_version != "1.3") {
        return err(std::format(
            "server.tls.min_version '{}' must be '1.2' or '1.3'", cfg.server.tls.min_version));
    }
    if (cfg.server.tls.max_concurrent_streams == 0 ||
        cfg.server.tls.max_concurrent_streams > 1024u) {
        return err("server.tls.max_concurrent_streams must be in [1, 1024]");
    }
    if (cfg.server.tls.auto_reload_interval_ms != 0u &&
        (cfg.server.tls.auto_reload_interval_ms < 1000u ||
         cfg.server.tls.auto_reload_interval_ms > 86'400'000u)) {
        return err(
            "server.tls.auto_reload_interval_ms must be 0 (disabled) or in [1000, 86400000]");
    }
    if (has_ctl_or_nul(cfg.server.tls.cert_file) || has_ctl_or_nul(cfg.server.tls.key_file) ||
        has_ctl_or_nul(cfg.server.tls.client_ca_file)) {
        return err("server.tls file paths cannot contain control characters");
    }
    if (cfg.server.tls.require_client_cert && cfg.server.tls.client_ca_file.empty()) {
        return err("server.tls.require_client_cert requires non-empty server.tls.client_ca_file");
    }
    if (cfg.server.tls.enabled) {
        if (cfg.server.tls.cert_file.empty() || cfg.server.tls.key_file.empty()) {
            return err("server.tls.enabled requires non-empty server.tls.cert_file and key_file");
        }
#ifndef HTTPCCACHE_ENABLE_TLS
        return err(
            "server.tls.enabled requires TLS support; rebuild with -DHTTPCCACHE_ENABLE_TLS=ON");
#endif
    }

    // [admin]
    if (cfg.admin.listen.host.empty()) {
        return err("admin.listen host cannot be empty");
    }
    for (char c : cfg.admin.listen.host) {
        const auto u = static_cast<unsigned char>(c);
        if (u <= 0x20 || u == 0x7F || c == '/' || c == '@') {
            return err(std::format("admin.listen host '{}' contains invalid character",
                                   cfg.admin.listen.host));
        }
    }
    if (has_ctl_or_nul(cfg.admin.auth_token)) {
        return err("admin.auth_token cannot contain control characters");
    }
    if (has_ctl_or_nul(cfg.admin.auth_token_file)) {
        return err("admin.auth_token_file cannot contain control characters");
    }
    if (!cfg.admin.auth_token_file.empty()) {
        if (!cfg.admin.auth_token.empty() && !cfg.admin.auth_token_loaded_from_file) {
            return err("admin.auth_token and admin.auth_token_file cannot both be set");
        }
        if (!cfg.admin.auth_token_loaded_from_file) {
            auto tok = load_admin_auth_token_file(cfg.admin.auth_token_file);
            if (!tok) {
                return std::unexpected(tok.error());
            }
            util::secure_zero_string(*tok);
        } else if (cfg.admin.auth_token.empty()) {
            return err("admin.auth_token_file loaded empty token");
        }
    }
    if (has_ctl_or_nul(cfg.admin.tls_cert_file) || has_ctl_or_nul(cfg.admin.tls_key_file) ||
        has_ctl_or_nul(cfg.admin.tls_client_ca_file)) {
        return err("admin TLS file paths cannot contain control characters");
    }
    if (cfg.admin.tls_enabled) {
        if (cfg.admin.tls_cert_file.empty() || cfg.admin.tls_key_file.empty()) {
            return err("admin.tls_enabled requires non-empty admin.tls_cert_file and tls_key_file");
        }
#ifndef HTTPCCACHE_ENABLE_TLS
        return err(
            "admin.tls_enabled requires TLS support; rebuild with -DHTTPCCACHE_ENABLE_TLS=ON");
#endif
    }

    // [limits]
    if (cfg.limits.max_request_line_bytes < 128) {
        return err("limits.max_request_line_bytes must be >= 128");
    }
    if (cfg.limits.max_header_bytes < 512) {
        return err("limits.max_header_bytes must be >= 512");
    }
    constexpr uint64_t kMaxHeadTotal = 112ULL * 1024ULL;
    // SEC3-LOW-02: Overflow-safe sum check (prevents uint64_t wraparound on extreme values).
    if (cfg.limits.max_request_line_bytes > kMaxHeadTotal ||
        cfg.limits.max_header_bytes > kMaxHeadTotal ||
        cfg.limits.max_request_line_bytes > kMaxHeadTotal - cfg.limits.max_header_bytes) {
        return err("limits.max_request_line_bytes + limits.max_header_bytes must be <= 112KiB");
    }
    if (cfg.limits.max_headers_count == 0) {
        return err("limits.max_headers_count must be >= 1");
    }
    if (cfg.limits.max_connections_per_worker == 0) {
        return err("limits.max_connections_per_worker must be >= 1");
    }
    if (cfg.limits.max_requests_per_connection == 0) {
        return err("limits.max_requests_per_connection must be >= 1");
    }
    if (cfg.limits.client_header_timeout.count() <= 0 ||
        cfg.limits.client_body_timeout.count() <= 0 ||
        cfg.limits.client_write_timeout.count() <= 0 ||
        cfg.limits.client_idle_timeout.count() <= 0) {
        return err("all limits.client_*_timeout values must be > 0");
    }

    // [cache]
    if (cfg.cache.l1.shards == 0 || cfg.cache.l1.shards > 256 ||
        !std::has_single_bit(cfg.cache.l1.shards)) {
        return err("cache.l1.shards must be a power of 2 in [1, 256]");
    }
    if (cfg.cache.max_vary_fields == 0 || cfg.cache.max_vary_fields > 32) {
        return err("cache.max_vary_fields must be in [1, 32]");
    }
    if (cfg.cache.max_variants_per_key == 0 || cfg.cache.max_variants_per_key > 16) {
        return err("cache.max_variants_per_key must be in [1, 16]");
    }
    if (cfg.cache.max_tags_per_object == 0 || cfg.cache.max_tags_per_object > 1024) {
        return err("cache.max_tags_per_object must be in [1, 1024]");
    }
    if (cfg.cache.max_tag_length == 0 || cfg.cache.max_tag_length > 1024) {
        return err("cache.max_tag_length must be in [1, 1024]");
    }
    if (cfg.cache.l0.enabled) {
        if (cfg.cache.l0.max_bytes_per_worker < 64 * 1024) {
            return err("cache.l0.max_bytes_per_worker must be >= 64KiB when enabled");
        }
        if (cfg.cache.l0.max_object_bytes < 1024 ||
            cfg.cache.l0.max_object_bytes > cfg.cache.l0.max_bytes_per_worker / 2) {
            return err("cache.l0.max_object_bytes must be in [1KiB, l0.max_bytes_per_worker/2]");
        }
        if (cfg.cache.l0.max_variants_per_key == 0 || cfg.cache.l0.max_variants_per_key > 8) {
            return err("cache.l0.max_variants_per_key must be in [1, 8]");
        }
        if (cfg.cache.l0.max_entries_per_worker > 1'000'000) {
            return err("cache.l0.max_entries_per_worker must be <= 1000000");
        }
    }

    if (cfg.cache.enabled) {
        if (cfg.cache.l1.max_bytes < static_cast<uint64_t>(cfg.cache.l1.shards) * 4096ULL) {
            return err("cache.l1.max_bytes must be at least 4KiB per shard");
        }
        const uint64_t shard_budget = cfg.cache.l1.max_bytes / cfg.cache.l1.shards;
        if (cfg.cache.max_object_bytes == 0 || cfg.cache.max_object_bytes > shard_budget / 4) {
            return err(std::format(
                "cache.max_object_bytes ({}) must be in [1, shard_budget/4 ({})]",
                cfg.cache.max_object_bytes, shard_budget / 4));
        }
        if (cfg.cache.singleflight_wait_timeout.count() <= 0 ||
            cfg.cache.orphan_fetch_timeout.count() <= 0) {
            return err("cache singleflight/orphan timeouts must be > 0");
        }
        if (cfg.cache.max_waiters_per_flight == 0) {
            return err("cache.max_waiters_per_flight must be >= 1");
        }
        if (cfg.cache.max_inflight_fetch_bytes < cfg.cache.max_object_bytes) {
            return err("cache.max_inflight_fetch_bytes must be >= cache.max_object_bytes");
        }
    }

    if (cfg.cache.l2.dir_mode != 0700u && cfg.cache.l2.dir_mode != 0750u &&
        cfg.cache.l2.dir_mode != 0770u) {
        return err(std::format(
            "cache.l2.dir_mode (0{:03o}) must be one of 0700, 0750, or 0770 (world access forbidden)",
            cfg.cache.l2.dir_mode));
    }

    if (cfg.cache.l2.enabled) {
        if (cfg.cache.l2.dir.empty() || has_ctl_or_nul(cfg.cache.l2.dir)) {
            return err("cache.l2.dir cannot be empty or contain control characters when L2 is enabled");
        }
        if (cfg.cache.l2.segment_size < 64 * 1024ULL ||
            cfg.cache.l2.segment_size > 1024ULL * 1024ULL * 1024ULL) {
            return err("cache.l2.segment_size must be in [64KiB, 1GiB]");
        }
        if (cfg.cache.l2.max_bytes / 2ULL < cfg.cache.l2.segment_size) {
            return err("cache.l2.max_bytes must be at least 2 * cache.l2.segment_size");
        }
        if (cfg.cache.l2.max_bytes / cfg.cache.l2.segment_size > 4096ULL) {
            return err("cache.l2 segment count (max_bytes / segment_size) must be <= 4096");
        }
        if (cfg.cache.l2.reader_threads == 0 || cfg.cache.l2.reader_threads > 256) {
            return err("cache.l2.reader_threads must be in [1, 256]");
        }
        if (cfg.cache.l2.max_pending_write_bytes < cfg.cache.max_object_bytes) {
            return err("cache.l2.max_pending_write_bytes must be >= cache.max_object_bytes");
        }
        if (cfg.cache.l2.max_index_entries == 0) {
            return err("cache.l2.max_index_entries must be >= 1");
        }
        if (cfg.cache.l2.max_tag_index_bytes == 0) {
            return err("cache.l2.max_tag_index_bytes must be >= 1");
        }
    }

    // [[upstreams]]
    if (cfg.upstreams.empty()) {
        return err("at least one [[upstreams]] entry is required");
    }
    std::set<std::string_view> upstream_names;
    for (const auto& u : cfg.upstreams) {
        if (u.name.empty() || has_ctl_or_nul(u.name)) {
            return err("upstream.name cannot be empty or contain control characters");
        }
        if (!upstream_names.insert(u.name).second) {
            return err(std::format("duplicate upstream name '{}'", u.name));
        }
        if (u.servers.empty()) {
            return err(std::format("upstream '{}' must define at least one server", u.name));
        }
        if (u.connect_timeout.count() <= 0 || u.header_timeout.count() <= 0 ||
            u.body_timeout.count() <= 0 || u.pool_idle_timeout.count() <= 0) {
            return err(std::format("upstream '{}' timeouts must be > 0", u.name));
        }
        if (u.pool_max_idle_per_worker == 0) {
            return err(std::format("upstream '{}' pool_max_idle_per_worker must be >= 1", u.name));
        }
        if (u.health_check_path.empty() || u.health_check_path.front() != '/') {
            return err(std::format("upstream '{}' health_check_path must start with '/'", u.name));
        }
        for (char c : u.health_check_path) {
            const auto uc = static_cast<unsigned char>(c);
            if (uc <= 0x20 || uc == 0x7F) {
                return err(std::format(
                    "upstream '{}' health_check_path contains forbidden control/whitespace byte",
                    u.name));
            }
        }
        if (u.health_check_interval.count() < 100 || u.health_check_timeout.count() < 10) {
            return err(std::format("upstream '{}' health check interval/timeout too small", u.name));
        }
        if (u.health_fall == 0 || u.health_rise == 0) {
            return err(std::format("upstream '{}' health_fall and health_rise must be >= 1", u.name));
        }
        if (u.passive_fail_threshold == 0 || u.passive_eject_duration.count() < 100) {
            return err(std::format("upstream '{}' passive health settings invalid", u.name));
        }
        if (u.dns_refresh_interval.count() < 0) {
            return err(std::format("upstream '{}' dns_refresh_interval cannot be negative", u.name));
        }
        if (u.dns_refresh_interval.count() > 0 && u.dns_refresh_interval.count() < 100) {
            return err(std::format(
                "upstream '{}' dns_refresh_interval must be 0 (disabled) or >= 100ms", u.name));
        }
        if (u.max_retries > 3u) {
            return err(std::format("upstream '{}' max_retries must be in [0, 3]", u.name));
        }
        if (u.retry_budget_percent > 100u) {
            return err(std::format(
                "upstream '{}' retry_budget_percent must be in [0, 100]", u.name));
        }
        if (has_ctl_or_nul(u.tls_sni) || has_ctl_or_nul(u.tls_ca_file) ||
            has_ctl_or_nul(u.tls_client_cert) || has_ctl_or_nul(u.tls_client_key)) {
            return err(std::format("upstream '{}' TLS fields cannot contain control characters",
                                   u.name));
        }
        if (u.tls_client_cert.empty() != u.tls_client_key.empty()) {
            return err(std::format(
                "upstream '{}' tls_client_cert and tls_client_key must be set together", u.name));
        }
        if (u.tls) {
#ifndef HTTPCCACHE_ENABLE_TLS
            return err(std::format(
                "upstream '{}' tls=true requires TLS support; rebuild with -DHTTPCCACHE_ENABLE_TLS=ON",
                u.name));
#endif
        }
    }

    // [[routes]]
    if (cfg.routes.empty()) {
        return err("at least one [[routes]] entry is required");
    }
    for (const auto& rt : cfg.routes) {
        if (rt.host.empty() || !is_valid_host_or_authority(rt.host, /*allow_wildcard=*/true)) {
            return err(std::format(
                "route.host '{}' must be '*', '*.domain', or a valid host/authority", rt.host));
        }
        if (rt.prefix.empty() || rt.prefix.front() != '/' || has_ctl_or_nul(rt.prefix) ||
            rt.prefix.find('?') != std::string::npos || rt.prefix.find('#') != std::string::npos ||
            rt.prefix.find("//") != std::string::npos) {
            return err(std::format(
                "route.prefix '{}' must start with '/' and contain no CTL, '?', '#', or '//'",
                rt.prefix));
        }
        if (!upstream_names.contains(rt.upstream)) {
            return err(std::format("route references unknown upstream '{}'", rt.upstream));
        }
        if (rt.default_ttl && rt.default_ttl->count() < 0) {
            return err("route.default_ttl cannot be negative");
        }
        if (rt.min_ttl && rt.min_ttl->count() < 0) {
            return err("route.min_ttl cannot be negative");
        }
        if (rt.max_ttl && rt.max_ttl->count() < 0) {
            return err("route.max_ttl cannot be negative");
        }
        if (rt.min_ttl && rt.max_ttl && *rt.min_ttl > *rt.max_ttl) {
            return err("route.min_ttl must be <= route.max_ttl");
        }
        auto validate_query_params = [&](const std::vector<std::string>& params,
                                         std::string_view field_name) -> VoidResult {
            constexpr size_t kMaxQueryParams = 128;
            if (params.size() > kMaxQueryParams) {
                return err(std::format("route.{} exceeds max {} entries", field_name,
                                       kMaxQueryParams));
            }
            for (const auto& p : params) {
                if (p.empty()) {
                    return err(std::format("route.{} cannot contain empty parameter name",
                                           field_name));
                }
                if (has_ctl_or_nul(p) || p.find('=') != std::string::npos ||
                    p.find('&') != std::string::npos || p.find('?') != std::string::npos) {
                    return err(std::format(
                        "route.{} entry '{}' cannot contain '=', '&', '?', or control characters",
                        field_name, p));
                }
            }
            return {};
        };
        if (auto r = validate_query_params(rt.query_strip_params, "query_strip_params"); !r) {
            return r;
        }
        if (auto r = validate_query_params(rt.query_allow_params, "query_allow_params"); !r) {
            return r;
        }
        constexpr uint64_t kMaxStreamDurationMs =
            static_cast<uint64_t>(std::numeric_limits<int64_t>::max() / 1'000'000LL);
        if (rt.max_stream_duration_ms > kMaxStreamDurationMs) {
            return err("route.max_stream_duration_ms out of range");
        }
    }

    return {};
}

Result<Config> build_config(const TomlTable& root) {
    if (auto r = check_allowed_keys(root, "root", {}, {"server", "admin", "limits", "cache"},
                                    {"upstreams", "routes"});
        !r) {
        return std::unexpected(r.error());
    }

    Config cfg;

    if (const auto* srv = root.find_table("server")) {
        if (auto r = parse_server_section(*srv, cfg.server); !r) return std::unexpected(r.error());
    }
    if (const auto* adm = root.find_table("admin")) {
        if (auto r = parse_admin_section(*adm, cfg.admin); !r) return std::unexpected(r.error());
    }
    if (const auto* lim = root.find_table("limits")) {
        if (auto r = parse_limits_section(*lim, cfg.limits); !r) return std::unexpected(r.error());
    }
    if (const auto* cache = root.find_table("cache")) {
        if (auto r = parse_cache_section(*cache, cfg.cache); !r) return std::unexpected(r.error());
    }
    if (const auto* ups = root.find_array_of_tables("upstreams")) {
        cfg.upstreams.reserve(ups->size());
        for (const auto& entry : *ups) {
            auto parsed = parse_upstream_entry(entry);
            if (!parsed) return std::unexpected(parsed.error());
            cfg.upstreams.push_back(std::move(*parsed));
        }
    }
    if (const auto* rts = root.find_array_of_tables("routes")) {
        cfg.routes.reserve(rts->size());
        for (const auto& entry : *rts) {
            auto parsed = parse_route_entry(entry);
            if (!parsed) return std::unexpected(parsed.error());
            cfg.routes.push_back(std::move(*parsed));
        }
    }

    if (auto v = validate_config(cfg); !v) {
        return std::unexpected(v.error());
    }
    return cfg;
}

Result<Config> parse_config_string(std::string_view toml_text) {
    auto tbl = parse_toml(toml_text);
    if (!tbl) return std::unexpected(tbl.error());
    return build_config(*tbl);
}

Result<Config> load_config_file(std::string_view path) {
    auto tbl = parse_toml_file(path);
    if (!tbl) return std::unexpected(tbl.error());
    return build_config(*tbl);
}

} // namespace httpccache::config
