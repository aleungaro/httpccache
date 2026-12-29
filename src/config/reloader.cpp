#include "config/reloader.hpp"
#include "util/secure_zero.hpp"

namespace httpccache::config {

ConfigDiff diff_configs(const Config& active, const Config& candidate) {
    ConfigDiff diff;

    // Restart-required fields (bound at startup: sockets, thread counts, shard/disk layouts)
    if (active.server.listen != candidate.server.listen) {
        diff.restart_required.emplace_back("server.listen");
    }
    if (active.server.workers != candidate.server.workers) {
        diff.restart_required.emplace_back("server.workers");
    }
    if (active.server.reuseport != candidate.server.reuseport) {
        diff.restart_required.emplace_back("server.reuseport");
    }
    if (active.server.cpu_affinity != candidate.server.cpu_affinity) {
        diff.restart_required.emplace_back("server.cpu_affinity");
    }
    if (active.server.backlog != candidate.server.backlog) {
        diff.restart_required.emplace_back("server.backlog");
    }
    if (active.server.disable_core_dumps != candidate.server.disable_core_dumps) {
        diff.restart_required.emplace_back("server.disable_core_dumps");
    }
    if (active.server.strict_edge != candidate.server.strict_edge) {
        diff.restart_required.emplace_back("server.strict_edge");
    }
    if (active.server.tls.enabled != candidate.server.tls.enabled) {
        diff.restart_required.emplace_back("server.tls.enabled");
    }
    if (active.admin.enabled != candidate.admin.enabled) {
        diff.restart_required.emplace_back("admin.enabled");
    }
    if (active.admin.listen != candidate.admin.listen) {
        diff.restart_required.emplace_back("admin.listen");
    }
    if (active.admin.auth_token_file != candidate.admin.auth_token_file) {
        diff.restart_required.emplace_back("admin.auth_token_file");
    }
    if (active.admin.require_metrics_auth != candidate.admin.require_metrics_auth) {
        diff.restart_required.emplace_back("admin.require_metrics_auth");
    }
    if (active.admin.purge_rate_limit_per_sec != candidate.admin.purge_rate_limit_per_sec) {
        diff.restart_required.emplace_back("admin.purge_rate_limit_per_sec");
    }
    if (active.admin.tls_enabled != candidate.admin.tls_enabled ||
        active.admin.tls_cert_file != candidate.admin.tls_cert_file ||
        active.admin.tls_key_file != candidate.admin.tls_key_file ||
        active.admin.tls_client_ca_file != candidate.admin.tls_client_ca_file) {
        diff.restart_required.emplace_back("admin.tls");
    }
    if (active.cache.l0 != candidate.cache.l0) {
        diff.restart_required.emplace_back("cache.l0");
    }
    if (active.cache.l1.shards != candidate.cache.l1.shards) {
        diff.restart_required.emplace_back("cache.l1.shards");
    }
    if (active.cache.l2 != candidate.cache.l2) {
        diff.restart_required.emplace_back("cache.l2");
    }

    // Live-reloadable fields
    if (active.server.shutdown_grace != candidate.server.shutdown_grace) {
        diff.live_changes.emplace_back("server.shutdown_grace");
    }
    if (active.server.via_pseudonym != candidate.server.via_pseudonym) {
        diff.live_changes.emplace_back("server.via_pseudonym");
    }
    if (active.server.max_via_hops != candidate.server.max_via_hops) {
        diff.live_changes.emplace_back("server.max_via_hops");
    }
    if (active.server.default_scheme != candidate.server.default_scheme) {
        diff.live_changes.emplace_back("server.default_scheme");
    }
    if (active.server.trusted_proxies != candidate.server.trusted_proxies) {
        diff.live_changes.emplace_back("server.trusted_proxies");
    }
    if (active.server.allowed_hosts != candidate.server.allowed_hosts) {
        diff.live_changes.emplace_back("server.allowed_hosts");
    }
    if (active.server.log_level != candidate.server.log_level) {
        diff.live_changes.emplace_back("server.log_level");
    }
    if (active.server.max_total_h2_streams != candidate.server.max_total_h2_streams) {
        diff.live_changes.emplace_back("server.max_total_h2_streams");
    }
    if (active.server.max_connections_per_ip != candidate.server.max_connections_per_ip) {
        diff.live_changes.emplace_back("server.max_connections_per_ip");
    }
    if (active.server.access_log != candidate.server.access_log) {
        diff.live_changes.emplace_back("server.access_log");
    }
    if (active.server.emit_request_id_header != candidate.server.emit_request_id_header) {
        diff.live_changes.emplace_back("server.emit_request_id_header");
    }
    if (active.server.tls.cert_file != candidate.server.tls.cert_file ||
        active.server.tls.key_file != candidate.server.tls.key_file ||
        active.server.tls.min_version != candidate.server.tls.min_version ||
        active.server.tls.client_ca_file != candidate.server.tls.client_ca_file ||
        active.server.tls.require_client_cert != candidate.server.tls.require_client_cert ||
        active.server.tls.http2 != candidate.server.tls.http2 ||
        active.server.tls.max_concurrent_streams != candidate.server.tls.max_concurrent_streams ||
        active.server.tls.session_tickets != candidate.server.tls.session_tickets ||
        active.server.tls.auto_reload_interval_ms != candidate.server.tls.auto_reload_interval_ms ||
        active.server.tls.ocsp_staple_file != candidate.server.tls.ocsp_staple_file ||
        active.server.tls.crl_file != candidate.server.tls.crl_file ||
        active.server.tls.certificates != candidate.server.tls.certificates) {
        diff.live_changes.emplace_back("server.tls");
    }
    if (active.admin.auth_token_file == candidate.admin.auth_token_file &&
        active.admin.auth_token != candidate.admin.auth_token) {
        diff.live_changes.emplace_back("admin.auth_token");
    }
    if (active.admin.tls_crl_file != candidate.admin.tls_crl_file) {
        diff.live_changes.emplace_back("admin.tls_crl_file");
    }
    if (active.admin.readiness_policy != candidate.admin.readiness_policy) {
        diff.live_changes.emplace_back("admin.readiness_policy");
    }
    if (active.limits != candidate.limits) {
        diff.live_changes.emplace_back("limits");
    }
    if (active.cache.enabled != candidate.cache.enabled ||
        active.cache.max_object_bytes != candidate.cache.max_object_bytes ||
        active.cache.heuristic_freshness_enabled != candidate.cache.heuristic_freshness_enabled ||
        active.cache.heuristic_max_ttl != candidate.cache.heuristic_max_ttl ||
        active.cache.set_cookie_policy != candidate.cache.set_cookie_policy ||
        active.cache.respect_client_cache_control != candidate.cache.respect_client_cache_control ||
        active.cache.cache_5xx != candidate.cache.cache_5xx ||
        active.cache.reject_dot_segments != candidate.cache.reject_dot_segments ||
        active.cache.cache_status_header != candidate.cache.cache_status_header ||
        active.cache.max_vary_fields != candidate.cache.max_vary_fields ||
        active.cache.max_variants_per_key != candidate.cache.max_variants_per_key ||
        active.cache.singleflight_wait_timeout != candidate.cache.singleflight_wait_timeout ||
        active.cache.orphan_fetch_timeout != candidate.cache.orphan_fetch_timeout ||
        active.cache.max_waiters_per_flight != candidate.cache.max_waiters_per_flight ||
        active.cache.max_inflight_fetch_bytes != candidate.cache.max_inflight_fetch_bytes ||
        active.cache.stale_while_revalidate_enabled != candidate.cache.stale_while_revalidate_enabled ||
        active.cache.stale_if_error_enabled != candidate.cache.stale_if_error_enabled ||
        active.cache.max_tags_per_object != candidate.cache.max_tags_per_object ||
        active.cache.max_tag_length != candidate.cache.max_tag_length ||
        active.cache.serve_range_from_cache != candidate.cache.serve_range_from_cache) {
        diff.live_changes.emplace_back("cache.policy");
    }
    if (active.cache.l1.max_bytes != candidate.cache.l1.max_bytes) {
        diff.live_changes.emplace_back("cache.l1.max_bytes");
    }
    if (active.shield != candidate.shield) {
        diff.live_changes.emplace_back("shield");
    }
    if (active.upstreams != candidate.upstreams) {
        diff.live_changes.emplace_back("upstreams");
    }
    if (active.routes != candidate.routes) {
        diff.live_changes.emplace_back("routes");
    }

    return diff;
}

Result<ReloadPlan> merge_for_hot_reload(const Config& active, const Config& candidate) {
    ConfigDiff diff = diff_configs(active, candidate);

    auto merged = std::make_shared<Config>(candidate);
    // Preserve restart-only fields from the active configuration.
    merged->server.listen = active.server.listen;
    merged->server.workers = active.server.workers;
    merged->server.reuseport = active.server.reuseport;
    merged->server.cpu_affinity = active.server.cpu_affinity;
    merged->server.backlog = active.server.backlog;
    merged->server.disable_core_dumps = active.server.disable_core_dumps;
    merged->server.strict_edge = active.server.strict_edge;
    merged->server.tls.enabled = active.server.tls.enabled;
    merged->admin.enabled = active.admin.enabled;
    merged->admin.listen = active.admin.listen;
    if (active.admin.auth_token_file != candidate.admin.auth_token_file) {
        merged->admin.auth_token_file = active.admin.auth_token_file;
        merged->admin.auth_token_loaded_from_file = active.admin.auth_token_loaded_from_file;
        util::secure_zero_string(merged->admin.auth_token);
        merged->admin.auth_token = active.admin.auth_token;
    }
    merged->admin.require_metrics_auth = active.admin.require_metrics_auth;
    merged->admin.purge_rate_limit_per_sec = active.admin.purge_rate_limit_per_sec;
    merged->admin.tls_enabled = active.admin.tls_enabled;
    merged->admin.tls_cert_file = active.admin.tls_cert_file;
    merged->admin.tls_key_file = active.admin.tls_key_file;
    merged->admin.tls_client_ca_file = active.admin.tls_client_ca_file;
    merged->cache.l0 = active.cache.l0;
    merged->cache.l1.shards = active.cache.l1.shards;
    merged->cache.l2 = active.cache.l2;

    if (auto v = validate_config(*merged); !v) {
        return std::unexpected(v.error());
    }

    return ReloadPlan{
        .effective = std::move(merged),
        .diff = std::move(diff),
    };
}

} // namespace httpccache::config
