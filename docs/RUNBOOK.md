# httpccache Production Operations Runbook (`v3.0.1`)

Concise on-call procedures for operating `httpccache` in Kubernetes, Docker, and `systemd` environments.

## Quick Diagnostic Reference

| Surface | Command / Endpoint | Expected Healthy State |
| :--- | :--- | :--- |
| Liveness | `GET http://<admin>/healthz` | `200 ok` |
| Readiness | `GET http://<admin>/readyz` | `200 ready` (`503 draining`, `503 unhealthy workers`, or policy-governed upstream failure per `admin.readiness_policy`) |
| Metrics | `GET http://<admin>/metrics` | `200` Prometheus text `0.0.4` |
| Live stats dump | `kill -USR1 <pid>` | Single `comp=stats` logfmt summary line |
| Config / TLS reload | `kill -HUP <pid>` | `httpccache_config_reload_success 1` |
| Graceful drain | `kill -TERM <pid>` | `/readyz` flips to `503`, active requests drain up to `server.shutdown_grace`, L2 flushes |
| Offline config check | `httpccache --check-config /etc/httpccache/httpccache.toml` | Exit `0` (`Configuration OK`) |

Key structured log components (`comp=`): `access`, `cache`, `l2`, `tls`, `h2`, `upstream`, `health`, `dns`, `reload`, `admin`, `security`, `stats`.

---

## 1. L2 Disk ENOSPC, CRC Corruption & Tombstone Drop Recovery

**Triggering Alerts:** `HttpccacheL2IoErrors`, `HttpccacheL2CrcErrors`, `HttpccacheL2TombstoneDrops`, `HttpccacheL2SheddingHigh`

### Triage
1. Check L2 counters on `/metrics`:
   ```bash
   curl -s http://127.0.0.1:9090/metrics | grep -E '^httpccache_l2_'
   ```
2. Inspect disk space, inodes, permissions, and kernel I/O errors:
   ```bash
   df -h /var/cache/httpccache
   df -i /var/cache/httpccache
   ls -ld /var/cache/httpccache
   dmesg -T | grep -iE 'nvme|ext4|xfs|io error|enospc' | tail -n 20
   ```
   - Verify `cache.l2.max_bytes` leaves at least **15–20% filesystem headroom** (pre-allocated ring segments use `posix_fallocate()`).
   - In Kubernetes PVCs, verify `cache.l2.dir_mode = "0770"` matches `podSecurityContext.fsGroup` (world-accessible `0777`/`0755` is rejected at startup).

### Mitigation & Cold-Wipe Procedure
- **Transient `ENOSPC` / write drops (`httpccache_l2_write_drops_total`):** Expand the PVC/volume or lower `cache.l2.max_bytes` (requires restart). L1 RAM continues serving traffic while L2 sheds writes.
- **CRC corruption (`httpccache_l2_crc_errors_total`) or dropped purge tombstones (`httpccache_l2_tombstone_drops_total`):**
  > **Important:** Dropped tombstones mean a purged/invalidated object could resurrect from an older L2 segment after a process restart. Always wipe L2 segments before restarting the affected node.
  1. Drain the node cleanly (or scale/cordon the StatefulSet pod):
     ```bash
     # systemd
     sudo systemctl stop httpccache
     # Kubernetes (StatefulSet pod)
     kubectl delete pod <pod-name> --wait=false   # or scale/maintenance-wipe via exec before restart
     ```
  2. Remove ring-log segments while preserving directory ownership and mode (`0700` on bare metal, `0770` with `fsGroup` on K8s):
     ```bash
     sudo rm -f /var/cache/httpccache/seg_*.dat /var/cache/httpccache/*.tmp
     ```
  3. Start `httpccache` and confirm `/readyz` returns `200` and `httpccache_l2_io_errors_total` stays `0`:
     ```bash
     sudo systemctl start httpccache
     curl -sf http://127.0.0.1:9090/readyz
     ```

---

## 2. Emergency Cache Invalidation (URI & Surrogate-Key Purge)

`POST /purge` on the `[admin]` listener is **fail-closed** (`403 Forbidden`) until `admin.auth_token_file` (recommended, mode `0600`/`0440`) or `admin.auth_token` is configured. Requests are rate-limited per client IP (SipHash-keyed, bounded at 1024 IPs with LRU eviction) by `admin.purge_rate_limit_per_sec` (default `100/s`, returning `429 Too Many Requests` when exceeded; unauthenticated auth failures use a separate per-IP bucket so noisy clients cannot starve operators).

### Exact URI Purge (All Vary Variants, L0 + L1 + L2)
Omitting `X-Purge-Scheme` / `scheme=` purges **both** `http` and `https` cache keys atomically. Target URIs are canonicalized and normalized against the matching route's `query_key_mode` automatically:
```bash
TOKEN="$(cat /etc/httpccache/secrets/auth_token)"

# Header form (recommended for URIs with query strings)
curl -fsS -X POST http://127.0.0.1:9090/purge \
  -H "Authorization: Bearer ${TOKEN}" \
  -H "X-Purge-Host: api.example.com" \
  -H "X-Purge-URI: /v1/catalog?page=1"
# -> {"purged":2}

# Explicit scheme form
curl -fsS -X POST "http://127.0.0.1:9090/purge?host=api.example.com&uri=%2Fv1%2Fcatalog&scheme=https" \
  -H "Authorization: Bearer ${TOKEN}"
```

### Soft Purge (SWR/SIE-Compatible, `v2.2+`)
Pass `X-Purge-Mode: soft` (or `?mode=soft`) on any URI, prefix, tag, or JSON batch purge to expire freshness immediately while retaining cached bodies and validators so RFC 5861 `stale-while-revalidate` and `stale-if-error` can serve stale content during background refresh (persisted via durable L2 v4 soft tombstones):
```bash
curl -fsS -X POST http://127.0.0.1:9090/purge \
  -H "Authorization: Bearer ${TOKEN}" \
  -H "X-Purge-Mode: soft" \
  -H "X-Purge-Host: api.example.com" \
  -H "X-Purge-URI: /v1/catalog"
```

### Host-Scoped Prefix Purge (`v2.2+`)
Invalidate all cached entries matching a host and origin-form URI prefix (`X-Purge-Prefix` or `?prefix=`; supports `X-Purge-Mode: soft`):
```bash
curl -fsS -X POST http://127.0.0.1:9090/purge \
  -H "Authorization: Bearer ${TOKEN}" \
  -H "X-Purge-Host: api.example.com" \
  -H "X-Purge-Prefix: /v1/catalog/"
```

### Batch `Surrogate-Key` Tag Purge (O(K), up to 128 Tags per Request)
```bash
curl -fsS -X POST http://127.0.0.1:9090/purge \
  -H "Authorization: Bearer ${TOKEN}" \
  -H "Surrogate-Key: product-42 category-shoes homepage"
# -> {"purged":17}
```

### JSON Batch Purge (`v2.2+`, up to 256 Ops / 64 KiB Body)
Combine exact URLs, prefixes (up to 16 unique prefixes), and `Surrogate-Key` tags in one authenticated request (`mode`: `"hard"` or `"soft"`):
```bash
curl -fsS -X POST http://127.0.0.1:9090/purge \
  -H "Authorization: Bearer ${TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"mode":"soft","host":"api.example.com","urls":["/v1/home"],"prefixes":["/v1/catalog/"],"tags":["product-42"]}'
```

### Verification & Fleet-Wide / Full-Flush Fallback
1. Confirm eviction via `{"purged": N}`, `httpccache_purge_evictions_total`, and a live probe showing `Cache-Status: httpccache; fwd=miss`.
2. In multi-replica deployments, fan out `POST /purge` to every pod IP (via headless Service DNS).
3. If an emergency **full cache wipe** is required across all keys:
   - **Stateless (L0+L1 only):** Rolling restart (`kubectl rollout restart deployment/httpccache`).
   - **With persistent L2:** Follow the cold-wipe procedure in Section 1 per replica.

---

## 3. Zero-Downtime SIGHUP Config & TLS Certificate Rotation

**Triggering Alerts:** `HttpccacheTlsCertExpiringSoon`, `HttpccacheTlsCertExpiringCritical`, `HttpccacheConfigReloadFailed`

### Live-Reloadable vs Restart-Required Fields
- **Reloaded live via `SIGHUP` (zero dropped connections):** `[[routes]]` (including `query_key_mode`/`query_*`, `max_stream_duration_ms`, and `allow_websocket`), `[[upstreams]]` (including `required_for_readyz`, `retry_on_5xx`, `max_retries`, `retry_budget_percent`, `happy_eyeballs`, and `http2`), `admin.readiness_policy`, `server.tls.cert_file`, `server.tls.key_file`, `server.tls.client_ca_file`, `server.tls.min_version`, `server.tls.session_tickets`, `server.tls.auto_reload_interval_ms`, `admin.tls_*` (cert/key/CA hot-reloaded on `SIGHUP` and watcher ticks), `server.max_total_h2_streams`, `server.max_connections_per_ip`, `server.access_log`, `server.emit_request_id_header`, `server.allowed_hosts`, `server.trusted_proxies`, `server.log_level`, `upstream.tls_*`, `cache.*` live policies (`reject_dot_segments`, `max_object_bytes`, `serve_range_from_cache`, etc.).
- **Requires process restart:** `server.listen`, `server.workers`, `server.reuseport`, `server.tls.enabled`, `server.disable_core_dumps`, `[admin].listen`/`enabled`/`tls_enabled`/`require_metrics_auth`/`purge_rate_limit_per_sec`, `[cache.l0].*`, `[cache.l2].*` (including `sync_mode`).

### Automatic TLS File Watcher (`v2.2+`)
Set `[server.tls].auto_reload_interval_ms` (e.g., `30000` for 30 s; `0` disables automatic polling in favor of manual `SIGHUP`) to periodically fingerprint configured server, upstream, and admin TLS cert/key/CA files and trigger zero-downtime reloads automatically on Kubernetes Secret or ACME rotations. Transiently mismatched cert/key pairs during swaps log `Warn`, set `httpccache_config_reload_success 0`, preserve the active snapshot, and retry on the next tick. `httpccache_tls_cert_not_after_seconds` reports both the aggregate `min(ingress, admin)` expiry and split `{plane="ingress"}` / `{plane="admin"}` gauges.

### Rotation Procedure
1. Atomically replace certificate/key files (or wait for Kubernetes Secret projection symlink update) and verify strict private-key permissions (must be regular file, no world bits `0007`, no group-write `0020`, i.e., `0600`, `0640`, or K8s `0440`):
   ```bash
   stat -L -c '%a %U:%G %n' /etc/httpccache/tls/tls.key
   ```
2. Validate config syntax & TLS files offline before signaling:
   ```bash
   httpccache --check-config /etc/httpccache/httpccache.toml
   ```
3. Trigger zero-downtime reload:
   ```bash
   # systemd
   sudo systemctl reload httpccache
   # Kubernetes / container
   kubectl exec <pod> -- kill -HUP 1
   ```
4. Verify reload succeeded and leaf certificate expiration moved forward:
   ```bash
   curl -s http://127.0.0.1:9090/metrics | grep -E 'httpccache_(config_reload_success|tls_cert_not_after_seconds)'
   ```
   - `httpccache_config_reload_success 1` confirms the new `RuntimeSnapshot` is active across all workers.
   - Upstream CA or client-cert rotations automatically change the SHA-256 TLS profile fingerprint and purge stale idle upstream pool sockets.

### If Reload Fails (`httpccache_config_reload_success 0`)
The running daemon **stays healthy on its previous `RuntimeSnapshot`**. Inspect `comp=reload` logs (`journalctl -u httpccache -n 50` or `kubectl logs <pod>`), fix the invalid field or key permission (`0600`/`0640`/`0440`), re-run `--check-config`, and re-send `SIGHUP`.

---

## 4. HTTP/2, TLS & Overload Shedding Triage

**Triggering Alerts:** `HttpccacheH2StreamCapRejects`, `HttpccachePerIpConnRejects`, `HttpccacheLoggerQueueDrops`, `HttpccacheShieldBlocksSpike`

### Diagnostic Snapshot
```bash
curl -s http://127.0.0.1:9090/metrics | grep -E \
  'httpccache_(active_connections|active_h2_streams|h2_stream_cap_rejects_total|h2_goaway_sent_total|h2_rst_streams_total|per_ip_conn_rejects_total|tls_handshake_errors_total|inflight_fetch_bytes|logger_dropped_total|shield_)'
```

### Playbook by Signal
- **H2 Stream Cap Rejections (`httpccache_h2_stream_cap_rejects_total`):**
  - Workers enforce `server.max_total_h2_streams` (default `4096` per worker) to bound virtual-stream RSS.
  - Check whether a few clients are saturating `server.tls.max_concurrent_streams` (default `128`) or whether legitimate concurrency grew.
  - **Memory sizing budget:** Plan ~`384 KiB` worst-case buffer headroom per simultaneously active buffered H2 stream (plus `cache.l1.max_bytes` + `workers * cache.l0.max_bytes_per_worker` + `cache.l2.max_tag_index_bytes` + `cache.max_inflight_fetch_bytes`).
  - Raise or lower `server.max_total_h2_streams` and reload via `SIGHUP` (or scale replicas horizontally).
- **H2 Reset / Control Floods (`httpccache_h2_rst_streams_total`, `httpccache_h2_goaway_sent_total`):**
  - Rapid Reset (CVE-2023-44487), MadeYouReset (CVE-2025-8671), CONTINUATION, and PING/SETTINGS floods automatically trigger `GOAWAY(ENHANCE_YOUR_CALM)` per connection.
  - Pair with `server.max_connections_per_ip` (live-reloadable via `SIGHUP`) and upstream edge WAF/rate-limiting if distributed across many connections.
- **Per-IP Connection Rejections (`httpccache_per_ip_conn_rejects_total`):**
  - Note: Native IPv6 clients are bucketed by `shield.ipv6_prefix_len` (default `/64`) to prevent `/128` bypasses. Verify whether traffic arrives behind a NAT/LB whose IP is hitting `server.max_connections_per_ip`. Ensure upstream LB pools stay below the per-IP threshold or tune `server.max_connections_per_ip` live via `SIGHUP`.
- **L7 Shield Block Spikes (`HttpccacheShieldBlocksSpike`, `httpccache_shield_*_total`):**
  - Inspect `comp=shield` `info` logs (`action=deny|rate_limit|block|shadow`) to distinguish genuine abuse from false positives.
  - To investigate a false positive without dropping traffic, flip `[shield].mode = "detect"` (or set `mode = "detect"` on an individual `[[shield.rules]]` entry) or add trusted caller CIDRs to `shield.ip_allowlist`, validate with `--check-config`, and reload live via `SIGHUP` (rate-limit buckets are preserved when `rate_limit_table_size` is unchanged).
- **Logger Queue Drops (`httpccache_logger_dropped_total`):**
  - Slow stdout/stderr log collectors never block epoll workers; the bounded async queue drops excess `Info`/`Debug` lines first while preserving 512 priority slots for `Warn`/`Error`.
  - Check if `--log-level debug` or `server.access_log = true` was left enabled under extreme RPS. Revert `log_level = "info"` / `access_log = false` and send `SIGHUP`.

---

## 5. Upstream Outage, Backend Failover & High 5xx / Latency Triage

**Triggering Alerts:** `HttpccacheHigh5xxRate`, `HttpccacheOriginMissLatencyHigh`, `HttpccacheUpstreamBackendDown`, `HttpccacheUpstreamClusterAllBackendsDown`

1. Identify failing clusters/backends and error split (`502` vs `504` vs `SIE` hits):
   ```bash
   curl -s http://127.0.0.1:9090/metrics | grep -E \
     'httpccache_(upstream_backend_up|upstream_errors_total|upstream_timeouts_total|stale_if_error_hits_total|responses_total|idle_pool_connections)'
   ```
2. Interpret status codes:
   - **`504 Gateway Timeout` (`httpccache_upstream_timeouts_total`):** Origin exceeded `connect_timeout`, `header_timeout`, or `body_timeout`, or singleflight waiters exceeded `cache.singleflight_wait_timeout`.
   - **`502 Bad Gateway` (`httpccache_upstream_errors_total`):** TCP reset, TLS handshake/SAN verification failure (`comp=tls`), or malformed upstream HTTP/1.1 framing.
   - **All backends down:** `/readyz` returns `503 no healthy backends`; cached responses with `stale-if-error` continue serving stale content (`httpccache_stale_if_error_hits_total`) while `HealthChecker` probes recovery.
3. Verify DNS refresh: `DnsRefresher` retains last-known-good IPs on transient resolver errors (`comp=dns`). If an upstream service IP changed and `dns_refresh_interval` is disabled (`0s`), send `SIGHUP` to force re-resolution.

---

## 6. Production Hardening Checklist

| Control | Internal Origin Shield | Zero-Trust Service Mesh | Behind Edge LB / WAF |
| :--- | :--- | :--- | :--- |
| Binary variant | Default zero-dep (`ENABLE_TLS=OFF`) | `+tls` or `+tls+h2` | `+tls+h2` |
| `server.allowed_hosts` | Explicit internal hostnames | Explicit mesh hostnames | **Mandatory** exact allowlist |
| `server.trusted_proxies` | Exact upstream LB/proxy CIDRs | Mesh ingress gateway CIDRs | Exact edge LB/WAF CIDRs |
| `server.disable_core_dumps` | `true` (default, `PR_SET_DUMPABLE=0`) | `true` | `true` |
| `server.strict_edge` | `false` | `true` (recommended) | **`true`** (fail-closed edge guard) |
| `[shield]` L7 shield | Optional | Optional (`ip_allowlist` / `detect`) | Enabled (CIDR ACL + GCRA RPS/4xx/TLS + rules) |
| `server.tls.min_version` | N/A | `"1.3"` + `require_client_cert = true` + `crl_file` | `"1.3"` (SNI multi-cert + `ocsp_staple_file`) |
| `server.tls.session_tickets` | N/A | `false` (default, strict PFS) | `false` (default) |
| `server.max_total_h2_streams` | N/A | Tuned to pod memory limit | Tuned + `max_connections_per_ip > 0` |
| `upstream.tls_verify` | `true` (if HTTPS origin) | `true` (strict CA + SAN + mTLS) | `true` (never disable) |
| `admin.listen` | `127.0.0.1:9090` or private net | Pod net + NetworkPolicy + `admin.tls_enabled` | Loopback/private + `admin.tls_enabled` + `require_metrics_auth` |
| `admin.auth_token_file` | Secret file (`0600`/`0440`) or unset (`403`) | Secret file (`0440`, K8s Secret) | Secret file (`0440` + `purge_rate_limit_per_sec`) |
| `route.allow_ttl_synthesis_with_cookie` | `false` (default, WCD protection) | `false` | `false` |
| `cache.set_cookie_policy` | `"no_store"` (default) | `"no_store"` | `"no_store"` |
| Runtime sandbox | Non-root `10001`, `readOnlyRootFilesystem`, `cap-drop=ALL`, `RuntimeDefault` seccomp | Same + K8s NetworkPolicy | Same + dedicated Edge WAF / DDoS layer |
