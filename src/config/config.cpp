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
             "emit_request_id_header", "disable_core_dumps", "strict_edge"},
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
    if (auto r = read_bool(tbl, "strict_edge", out.strict_edge); !r) return r;

    if (const auto* tls = tbl.find_table("tls")) {
        if (auto r = check_allowed_keys(
                *tls, "server.tls",
                {"enabled", "cert_file", "key_file", "min_version", "client_ca_file",
                 "require_client_cert", "http2", "max_concurrent_streams", "session_tickets",
                 "auto_reload_interval_ms", "ocsp_staple_file", "crl_file"},
                {}, {"certificates"});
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
        if (auto r = read_string(*tls, "ocsp_staple_file", out.tls.ocsp_staple_file); !r) return r;
        if (auto r = read_string(*tls, "crl_file", out.tls.crl_file); !r) return r;

        if (const auto* certs = tls->find_array_of_tables("certificates")) {
            out.tls.certificates.clear();
            out.tls.certificates.reserve(certs->size());
            for (const auto& entry : *certs) {
                if (auto r = check_allowed_keys(
                        entry, "server.tls.certificates",
                        {"domains", "cert_file", "key_file", "ocsp_staple_file"});
                    !r) {
                    return r;
                }
                SniCertificateConfig sc;
                if (auto r = read_string_array(entry, "domains", sc.domains); !r) return r;
                for (auto& d : sc.domains) {
                    d = ascii_to_lower(d);
                }
                if (auto r = read_string(entry, "cert_file", sc.cert_file); !r) return r;
                if (auto r = read_string(entry, "key_file", sc.key_file); !r) return r;
                if (auto r = read_string(entry, "ocsp_staple_file", sc.ocsp_staple_file); !r) {
                    return r;
                }
                out.tls.certificates.push_back(std::move(sc));
            }
        }
    }

    return {};
}

VoidResult parse_admin_section(const TomlTable& tbl, AdminConfig& out) {
    if (auto r = check_allowed_keys(
            tbl, "admin",
            {"enabled", "listen", "auth_token", "auth_token_file", "require_metrics_auth",
             "purge_rate_limit_per_sec", "tls_enabled", "tls_cert_file", "tls_key_file",
             "tls_client_ca_file", "tls_crl_file", "readiness_policy"});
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
    if (auto r = read_string(tbl, "tls_crl_file", out.tls_crl_file); !r) return r;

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
             "max_tags_per_object", "max_tag_length", "serve_range_from_cache"},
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
    if (auto r = read_bool(tbl, "serve_range_from_cache", out.serve_range_from_cache); !r) return r;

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
             "tls", "http2", "tls_sni", "tls_ca_file", "tls_crl_file", "tls_verify", "tls_client_cert",
             "tls_client_key", "required_for_readyz", "retry_on_5xx", "max_retries",
             "retry_budget_percent", "happy_eyeballs"});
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
    if (auto r = read_bool(tbl, "http2", out.http2); !r) return std::unexpected(r.error());
    if (auto r = read_string(tbl, "tls_sni", out.tls_sni); !r) return std::unexpected(r.error());
    if (auto r = read_string(tbl, "tls_ca_file", out.tls_ca_file); !r) return std::unexpected(r.error());
    if (auto r = read_string(tbl, "tls_crl_file", out.tls_crl_file); !r) return std::unexpected(r.error());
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
             "max_stream_duration_ms", "allow_websocket"});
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
    if (auto r = read_bool(tbl, "allow_websocket", out.allow_websocket); !r) {
        return std::unexpected(r.error());
    }
    return out;
}

VoidResult parse_shield_mode(const TomlValue& v, std::string_view key, ShieldMode& out) {
    if (!v.is_string()) {
        return std::unexpected(Error::make_at(
            ErrorCode::ConfigError, v.line, v.col,
            std::format("{} expects string ('enforce' or 'detect')", key)));
    }
    const std::string_view sv = v.as_string();
    if (sv == "enforce") {
        out = ShieldMode::Enforce;
        return {};
    }
    if (sv == "detect") {
        out = ShieldMode::DetectOnly;
        return {};
    }
    return std::unexpected(Error::make_at(
        ErrorCode::ConfigError, v.line, v.col,
        std::format("invalid {} '{}' (expected enforce|detect)", key, sv)));
}

Result<ShieldRuleConfig> parse_shield_rule_entry(const TomlTable& tbl) {
    if (auto r = check_allowed_keys(
            tbl, "shield.rules",
            {"name", "mode", "route_prefix", "deny_methods", "allow_methods", "path_prefixes",
             "path_contains", "header_name", "header_contains", "header_missing",
             "user_agent_contains", "max_query_bytes", "max_content_length", "status"});
        !r) {
        return std::unexpected(r.error());
    }

    ShieldRuleConfig out;
    if (auto r = read_string(tbl, "name", out.name); !r) return std::unexpected(r.error());
    if (const auto* m = tbl.find_value("mode")) {
        ShieldMode parsed_mode = ShieldMode::Enforce;
        if (auto r = parse_shield_mode(*m, "shield.rules.mode", parsed_mode); !r) {
            return std::unexpected(r.error());
        }
        out.mode = parsed_mode;
    }
    if (auto r = read_string(tbl, "route_prefix", out.route_prefix); !r) {
        return std::unexpected(r.error());
    }
    if (auto r = read_string_array(tbl, "deny_methods", out.deny_methods); !r) {
        return std::unexpected(r.error());
    }
    if (auto r = read_string_array(tbl, "allow_methods", out.allow_methods); !r) {
        return std::unexpected(r.error());
    }
    if (auto r = read_string_array(tbl, "path_prefixes", out.path_prefixes); !r) {
        return std::unexpected(r.error());
    }
    if (auto r = read_string_array(tbl, "path_contains", out.path_contains); !r) {
        return std::unexpected(r.error());
    }
    if (auto r = read_string(tbl, "header_name", out.header_name); !r) {
        return std::unexpected(r.error());
    }
    if (auto r = read_string_array(tbl, "header_contains", out.header_contains); !r) {
        return std::unexpected(r.error());
    }
    if (auto r = read_bool(tbl, "header_missing", out.header_missing); !r) {
        return std::unexpected(r.error());
    }
    if (auto r = read_string_array(tbl, "user_agent_contains", out.user_agent_contains); !r) {
        return std::unexpected(r.error());
    }
    if (const auto* mqb = tbl.find_value("max_query_bytes")) {
        auto parsed = parse_byte_size(*mqb);
        if (!parsed) return std::unexpected(parsed.error());
        if (*parsed > std::numeric_limits<uint32_t>::max()) {
            return std::unexpected(Error::make_at(
                ErrorCode::OutOfRange, mqb->line, mqb->col,
                "shield.rules.max_query_bytes exceeds uint32 range"));
        }
        out.max_query_bytes = static_cast<uint32_t>(*parsed);
    }
    if (auto r = read_bytes(tbl, "max_content_length", out.max_content_length); !r) {
        return std::unexpected(r.error());
    }
    if (const auto* st = tbl.find_value("status")) {
        uint32_t raw_status = 403;
        if (auto r = read_u32(tbl, "status", raw_status); !r) {
            return std::unexpected(r.error());
        }
        if (raw_status != 403u && raw_status != 405u && raw_status != 429u) {
            return std::unexpected(Error::make_at(
                ErrorCode::ConfigError, st->line, st->col,
                std::format("invalid shield.rules.status {} (expected 403|405|429)", raw_status)));
        }
        out.status = static_cast<uint16_t>(raw_status);
    }
    return out;
}

VoidResult parse_shield_section(const TomlTable& tbl, ShieldConfig& out) {
    if (auto r = check_allowed_keys(
            tbl, "shield",
            {"enabled", "mode", "ipv6_prefix_len", "ip_allowlist", "ip_denylist",
             "max_tls_handshakes_per_sec", "tls_handshake_burst", "max_requests_per_sec",
             "request_burst", "max_4xx_per_sec", "error_4xx_burst", "rate_limit_table_size"},
            {}, {"rules"});
        !r) {
        return r;
    }

    if (auto r = read_bool(tbl, "enabled", out.enabled); !r) return r;
    if (const auto* m = tbl.find_value("mode")) {
        if (auto r = parse_shield_mode(*m, "shield.mode", out.mode); !r) return r;
    }
    if (const auto* pfx = tbl.find_value("ipv6_prefix_len")) {
        uint32_t raw_pfx = 64;
        if (auto r = read_u32(tbl, "ipv6_prefix_len", raw_pfx); !r) return r;
        if (raw_pfx < 32u || raw_pfx > 128u) {
            return std::unexpected(Error::make_at(
                ErrorCode::OutOfRange, pfx->line, pfx->col,
                "shield.ipv6_prefix_len must be in [32, 128]"));
        }
        out.ipv6_prefix_len = static_cast<uint8_t>(raw_pfx);
    }
    auto parse_cidr_list = [&](std::string_view key, std::vector<CidrPrefix>& dst) -> VoidResult {
        const auto* v = tbl.find_value(key);
        if (!v) return {};
        std::vector<std::string> raw;
        if (auto r = read_string_array(tbl, key, raw); !r) return r;
        dst.clear();
        dst.reserve(raw.size());
        for (const auto& s : raw) {
            auto cidr = parse_cidr(s);
            if (!cidr) {
                return std::unexpected(Error::make_at(
                    cidr.error().code, v->line, v->col, cidr.error().message));
            }
            dst.push_back(*cidr);
        }
        return {};
    };
    if (auto r = parse_cidr_list("ip_allowlist", out.ip_allowlist); !r) return r;
    if (auto r = parse_cidr_list("ip_denylist", out.ip_denylist); !r) return r;

    if (auto r = read_u32(tbl, "max_tls_handshakes_per_sec", out.max_tls_handshakes_per_sec); !r) {
        return r;
    }
    if (auto r = read_u32(tbl, "tls_handshake_burst", out.tls_handshake_burst); !r) return r;
    if (auto r = read_u32(tbl, "max_requests_per_sec", out.max_requests_per_sec); !r) return r;
    if (auto r = read_u32(tbl, "request_burst", out.request_burst); !r) return r;
    if (auto r = read_u32(tbl, "max_4xx_per_sec", out.max_4xx_per_sec); !r) return r;
    if (auto r = read_u32(tbl, "error_4xx_burst", out.error_4xx_burst); !r) return r;
    if (auto r = read_u32(tbl, "rate_limit_table_size", out.rate_limit_table_size); !r) return r;

    if (const auto* rules = tbl.find_array_of_tables("rules")) {
        out.rules.clear();
        out.rules.reserve(rules->size());
        for (const auto& entry : *rules) {
            auto parsed = parse_shield_rule_entry(entry);
            if (!parsed) return std::unexpected(parsed.error());
            out.rules.push_back(std::move(*parsed));
        }
    }
    return {};
}

bool has_ctl_or_nul(std::string_view sv) noexcept {
    for (char c : sv) {
        const auto uc = static_cast<unsigned char>(c);
        if (uc < 0x20 || uc == 0x7F) return true;
    }
    return false;
}

bool is_valid_sni_domain(std::string_view d) noexcept {
    if (d.empty() || d.size() > 253 || has_ctl_or_nul(d)) return false;
    std::string_view host = d;
    if (host.starts_with("*.")) {
        host.remove_prefix(2);
    }
    if (host.empty() || host.front() == '.' || host.back() == '.') return false;

    size_t pos = 0;
    while (pos < host.size()) {
        const size_t dot = host.find('.', pos);
        const std::string_view label =
            (dot == std::string_view::npos) ? host.substr(pos) : host.substr(pos, dot - pos);
        if (label.empty() || label.size() > 63 || label.front() == '-' || label.back() == '-') {
            return false;
        }
        for (char c : label) {
            const auto uc = static_cast<unsigned char>(c);
            const bool ok = (uc >= 'a' && uc <= 'z') || (uc >= 'A' && uc <= 'Z') ||
                            (uc >= '0' && uc <= '9') || c == '-';
            if (!ok) return false;
        }
        if (dot == std::string_view::npos) break;
        pos = dot + 1;
    }
    return true;
}

bool is_loopback_host(std::string_view host) noexcept {
    if (ascii_iequals(host, "localhost")) return true;
    if (host.empty() || host.size() >= INET6_ADDRSTRLEN || host.find('\0') != std::string_view::npos) {
        return false;
    }
    char buf[INET6_ADDRSTRLEN]{};
    std::memcpy(buf, host.data(), host.size());

    std::array<uint8_t, 4> addr4{};
    if (::inet_pton(AF_INET, buf, addr4.data()) == 1) {
        return addr4[0] == 127u;
    }
    std::array<uint8_t, 16> addr6{};
    if (::inet_pton(AF_INET6, buf, addr6.data()) == 1) {
        static constexpr std::array<uint8_t, 16> kV6Loopback = {
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
        if (addr6 == kV6Loopback) return true;
        static constexpr std::array<uint8_t, 12> kV4Mapped = {
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF};
        if (std::memcmp(addr6.data(), kV4Mapped.data(), 12) == 0 && addr6[12] == 127u) {
            return true;
        }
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
        has_ctl_or_nul(cfg.server.tls.client_ca_file) ||
        has_ctl_or_nul(cfg.server.tls.ocsp_staple_file) ||
        has_ctl_or_nul(cfg.server.tls.crl_file)) {
        return err("server.tls file paths cannot contain control characters");
    }
    if (cfg.server.tls.certificates.size() > 128u) {
        return err("server.tls.certificates exceeds max 128 entries");
    }
    std::set<std::string> seen_sni_domains;
    for (size_t i = 0; i < cfg.server.tls.certificates.size(); ++i) {
        const auto& sc = cfg.server.tls.certificates[i];
        if (sc.domains.empty()) {
            return err(std::format("server.tls.certificates[{}].domains cannot be empty", i));
        }
        for (const auto& d : sc.domains) {
            if (!is_valid_sni_domain(d)) {
                return err(std::format(
                    "server.tls.certificates[{}] invalid domain '{}' (expected hostname or '*.domain')",
                    i, d));
            }
            const std::string lower_dom = ascii_to_lower(d);
            if (!seen_sni_domains.insert(lower_dom).second) {
                return err(std::format(
                    "server.tls.certificates[{}] duplicate SNI domain '{}'", i, d));
            }
        }
        if (sc.cert_file.empty() || sc.key_file.empty()) {
            return err(std::format(
                "server.tls.certificates[{}] requires non-empty cert_file and key_file", i));
        }
        if (has_ctl_or_nul(sc.cert_file) || has_ctl_or_nul(sc.key_file) ||
            has_ctl_or_nul(sc.ocsp_staple_file)) {
            return err(std::format(
                "server.tls.certificates[{}] file paths cannot contain control characters", i));
        }
    }
    if (cfg.server.tls.require_client_cert && cfg.server.tls.client_ca_file.empty()) {
        return err("server.tls.require_client_cert requires non-empty server.tls.client_ca_file");
    }
    if (!cfg.server.tls.crl_file.empty() && cfg.server.tls.client_ca_file.empty()) {
        return err("server.tls.crl_file requires non-empty server.tls.client_ca_file");
    }
    if (cfg.server.tls.enabled) {
        if (cfg.server.tls.cert_file.empty() || cfg.server.tls.key_file.empty()) {
            return err("server.tls.enabled requires non-empty server.tls.cert_file and key_file");
        }
        if (cfg.server.strict_edge && cfg.server.tls.auto_reload_interval_ms == 0u) {
            return err(
                "server.strict_edge requires server.tls.auto_reload_interval_ms > 0 when "
                "server.tls.enabled is true");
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
        has_ctl_or_nul(cfg.admin.tls_client_ca_file) || has_ctl_or_nul(cfg.admin.tls_crl_file)) {
        return err("admin TLS file paths cannot contain control characters");
    }
    if (!cfg.admin.tls_crl_file.empty() && cfg.admin.tls_client_ca_file.empty()) {
        return err("admin.tls_crl_file requires non-empty admin.tls_client_ca_file");
    }
    if (cfg.server.strict_edge && cfg.admin.enabled &&
        !is_loopback_host(cfg.admin.listen.host)) {
        const bool has_admin_auth = !cfg.admin.auth_token.empty() ||
                                    !cfg.admin.auth_token_file.empty() ||
                                    !cfg.admin.tls_client_ca_file.empty();
        if (!cfg.admin.tls_enabled || !has_admin_auth) {
            return err(
                "server.strict_edge requires admin.tls_enabled=true and one of "
                "auth_token/auth_token_file/tls_client_ca_file when admin.listen is off-loopback");
        }
        if (cfg.admin.tls_client_ca_file.empty() && !cfg.admin.require_metrics_auth) {
            return err(
                "server.strict_edge requires admin.tls_client_ca_file or "
                "admin.require_metrics_auth=true when admin.listen is off-loopback");
        }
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
            has_ctl_or_nul(u.tls_crl_file) || has_ctl_or_nul(u.tls_client_cert) ||
            has_ctl_or_nul(u.tls_client_key)) {
            return err(std::format("upstream '{}' TLS fields cannot contain control characters",
                                   u.name));
        }
        if (!u.tls_crl_file.empty() && !u.tls_verify) {
            return err(std::format(
                "upstream '{}' tls_crl_file requires tls_verify=true", u.name));
        }
        if (u.tls_client_cert.empty() != u.tls_client_key.empty()) {
            return err(std::format(
                "upstream '{}' tls_client_cert and tls_client_key must be set together", u.name));
        }
        if (u.tls) {
            if (cfg.server.strict_edge && !u.tls_verify) {
                return err(std::format(
                    "server.strict_edge forbids upstream '{}' with tls=true and tls_verify=false",
                    u.name));
            }
#ifndef HTTPCCACHE_ENABLE_TLS
            return err(std::format(
                "upstream '{}' tls=true requires TLS support; rebuild with -DHTTPCCACHE_ENABLE_TLS=ON",
                u.name));
#endif
        }
        if (u.http2) {
            if (!u.tls) {
                return err(std::format(
                    "upstream '{}' http2=true requires tls=true (h2 over TLS ALPN)",
                    u.name));
            }
#ifndef HTTPCCACHE_ENABLE_H2
            return err(std::format(
                "upstream '{}' http2=true requires HTTP/2 support; rebuild with -DHTTPCCACHE_ENABLE_H2=ON",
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
        constexpr uint64_t kMaxStreamDurationMs = 31'536'000'000ULL; // 1 year (365d)
        if (rt.max_stream_duration_ms > kMaxStreamDurationMs) {
            return err("route.max_stream_duration_ms must be <= 31536000000 (1 year)");
        }
    }

    // [server.strict_edge] remaining fail-closed invariants
    if (cfg.server.strict_edge) {
        if (cfg.server.max_connections_per_ip == 0u) {
            return err("server.strict_edge requires server.max_connections_per_ip > 0");
        }
        if (cfg.server.allowed_hosts.empty()) {
            for (const auto& rt : cfg.routes) {
                if (rt.host == "*") {
                    return err(
                        "server.strict_edge requires non-empty server.allowed_hosts when any "
                        "route has host = '*'");
                }
            }
        }
    }

    // [shield]
    if (cfg.shield.ipv6_prefix_len < 32u || cfg.shield.ipv6_prefix_len > 128u) {
        return err("shield.ipv6_prefix_len must be in [32, 128]");
    }
    if (cfg.shield.rate_limit_table_size < 256u || cfg.shield.rate_limit_table_size > 262144u) {
        return err("shield.rate_limit_table_size must be in [256, 262144]");
    }
    if (cfg.shield.rules.size() > 128u) {
        return err("shield.rules exceeds max 128 entries");
    }
    std::set<std::string_view> shield_rule_names;
    for (size_t i = 0; i < cfg.shield.rules.size(); ++i) {
        const auto& rule = cfg.shield.rules[i];
        if (rule.name.empty() || rule.name.size() > 128u || has_ctl_or_nul(rule.name)) {
            return err(std::format(
                "shield.rules[{}].name must be non-empty (<= 128 chars) with no control characters",
                i));
        }
        if (!shield_rule_names.insert(rule.name).second) {
            return err(std::format("duplicate shield rule name '{}'", rule.name));
        }
        if (rule.status != 403u && rule.status != 405u && rule.status != 429u) {
            return err(std::format(
                "shield rule '{}' invalid status {} (expected 403|405|429)", rule.name,
                rule.status));
        }
        if (!rule.route_prefix.empty() &&
            (rule.route_prefix.front() != '/' || has_ctl_or_nul(rule.route_prefix))) {
            return err(std::format(
                "shield rule '{}' route_prefix must start with '/' and contain no control characters",
                rule.name));
        }
        auto validate_methods = [&](const std::vector<std::string>& methods,
                                    std::string_view field) -> VoidResult {
            for (const auto& m : methods) {
                if (m.empty()) {
                    return err(std::format("shield rule '{}' {} cannot contain empty method",
                                           rule.name, field));
                }
                for (char c : m) {
                    if (!is_tchar(c)) {
                        return err(std::format(
                            "shield rule '{}' {} contains invalid HTTP method token '{}'",
                            rule.name, field, m));
                    }
                }
            }
            return {};
        };
        if (auto r = validate_methods(rule.deny_methods, "deny_methods"); !r) return r;
        if (auto r = validate_methods(rule.allow_methods, "allow_methods"); !r) return r;

        for (const auto& p : rule.path_prefixes) {
            if (p.empty() || p.front() != '/' || has_ctl_or_nul(p)) {
                return err(std::format(
                    "shield rule '{}' path_prefixes entry '{}' must start with '/' with no CTL",
                    rule.name, p));
            }
        }
        for (const auto& s : rule.path_contains) {
            if (s.empty() || has_ctl_or_nul(s)) {
                return err(std::format(
                    "shield rule '{}' path_contains entries must be non-empty with no CTL",
                    rule.name));
            }
        }
        if (!rule.header_name.empty()) {
            for (char c : rule.header_name) {
                if (!is_tchar(c)) {
                    return err(std::format(
                        "shield rule '{}' header_name '{}' contains invalid HTTP token char",
                        rule.name, rule.header_name));
                }
            }
        }
        if ((rule.header_missing || !rule.header_contains.empty()) && rule.header_name.empty()) {
            return err(std::format(
                "shield rule '{}' header_missing/header_contains requires non-empty header_name",
                rule.name));
        }
        if (rule.header_missing && !rule.header_contains.empty()) {
            return err(std::format(
                "shield rule '{}' cannot set both header_missing=true and header_contains",
                rule.name));
        }
        for (const auto& s : rule.header_contains) {
            if (s.empty() || has_ctl_or_nul(s)) {
                return err(std::format(
                    "shield rule '{}' header_contains entries must be non-empty with no CTL",
                    rule.name));
            }
        }
        for (const auto& s : rule.user_agent_contains) {
            if (s.empty() || has_ctl_or_nul(s)) {
                return err(std::format(
                    "shield rule '{}' user_agent_contains entries must be non-empty with no CTL",
                    rule.name));
            }
        }
        const bool has_any_matcher =
            !rule.route_prefix.empty() || !rule.deny_methods.empty() ||
            !rule.allow_methods.empty() || !rule.path_prefixes.empty() ||
            !rule.path_contains.empty() || !rule.header_name.empty() ||
            !rule.user_agent_contains.empty() || rule.max_query_bytes > 0u ||
            rule.max_content_length > 0u;
        if (!has_any_matcher) {
            return err(std::format(
                "shield rule '{}' must specify at least one match condition", rule.name));
        }
    }

    return {};
}

Result<Config> build_config(const TomlTable& root) {
    if (auto r = check_allowed_keys(
            root, "root", {}, {"server", "admin", "limits", "cache", "shield"},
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
    if (const auto* shield = root.find_table("shield")) {
        if (auto r = parse_shield_section(*shield, cfg.shield); !r) {
            return std::unexpected(r.error());
        }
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
