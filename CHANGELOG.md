# Changelog

All notable changes to `httpccache` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [2.1.0] - 2026-12-09

### Added
- **Production Operations & Deployment Kit**:
  - `Dockerfile`: opt-in `ENABLE_TLS` and `ENABLE_H2` build arguments (`ENABLE_H2=ON` automatically enables TLS), conditionally installing `libssl-dev`/`libnghttp2-dev`/`pkg-config` in builder and `libssl3t64`/`libssl3` + `libnghttp2-14` + `ca-certificates` in runtime while preserving the zero-dependency default image; updated OCI version label to `2.1.0` and documented `/readyz` probes alongside TCP `--healthcheck`.
  - `docker/httpccache.docker.toml` & `docker/docker-compose.yml`: enabled loopback `[admin]` with fail-closed empty `auth_token` (so `/healthz`, `/readyz`, `/metrics` work out of the box while `/purge` stays `403`) and wired `ENABLE_TLS`/`ENABLE_H2` compose build args.
  - Helm chart (`deploy/helm/httpccache/`): Deployment and StatefulSet support (L2 PVC with `fsGroup: 10001` and `dir_mode = "0770"`), hardened non-root `securityContext` (`readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities: {drop: [ALL]}`), `/healthz` + `/readyz` probes, `terminationGracePeriodSeconds: 35`, `PodDisruptionBudget`, `ServiceMonitor`, and optional TLS/mTLS + `auth_token_file` (`0440`) Secret mounts.
  - Hardened `systemd` unit (`deploy/systemd/httpccache.service`) with `LimitNOFILE=1048576`, `ExecReload=/bin/kill -HUP $MAINPID`, `ProtectSystem=strict`, `NoNewPrivileges=true`, `MemoryDenyWriteExecute=true`, and `ReadWritePaths=/var/cache/httpccache`.
  - Prometheus alert rules (`deploy/monitoring/prometheus-rules.yaml`) covering 5xx ratio, origin-miss p99 latency, backend/cluster outages, L2 I/O/CRC/tombstone/shedding errors, H2 stream cap & per-IP rejections, logger drops, TLS cert expiration (`<14d` / `<3d`), and SIGHUP reload failures.
  - SRE Operations Runbook (`docs/RUNBOOK.md`) covering L2 `ENOSPC`/CRC/tombstone recovery, emergency URI/tag purge, zero-downtime `SIGHUP` config & TLS cert rotation, H2/overload triage, upstream failover, and production hardening checklists.
- **Security & Resource-Bounding Controls**:
  - Per-worker hard HTTP/2 virtual-stream cap (`server.max_total_h2_streams`, default `4096`) and per-IP active connection cap (`server.max_connections_per_ip`, default `0`).
  - `server.disable_core_dumps` (`prctl(PR_SET_DUMPABLE, 0)`), `server.tls.session_tickets` (default `false` -> `SSL_OP_NO_TICKET`), private-key permission checks (`0600`/`0640`/`0440`, rejecting world/group-write bits), and `OPENSSL_cleanse()` zeroization of key material in `hash_file_contents()`.
  - Web Cache Deception guard blocking `route.default_ttl`/`min_ttl` synthesis on `Cookie`-bearing requests unless `route.allow_ttl_synthesis_with_cookie = true`.
  - Secret-file bearer auth (`admin.auth_token_file`), optional `/metrics` auth (`admin.require_metrics_auth`), `POST /purge` rate limiting (`admin.purge_rate_limit_per_sec`), and optional Admin TLS/mTLS (`admin.tls_*`).
- **Expanded Production Observability & L2 Durability Telemetry**:
  - Split hit/miss latency histograms (`httpccache_request_duration_by_outcome_seconds`), status-class counters (`httpccache_responses_total{status_class=...}`), per-route/per-upstream counters, H2/TLS/abuse metrics (`httpccache_active_h2_streams`, `httpccache_h2_stream_cap_rejects_total`, `httpccache_per_ip_conn_rejects_total`, `httpccache_tls_cert_not_after_seconds`, `httpccache_config_reload_success`, `httpccache_logger_dropped_total`).
  - L2 I/O, CRC32C, and tombstone-drop counters + rate-limited error logging, plus `cache.l2.max_tag_index_bytes` memory bounding.
  - Configurable `info`-level structured access logs (`server.access_log`).

### Fixed
- Propagate `cache.reject_dot_segments` during live `SIGHUP` `CacheManager::apply_live_config()`.

---

## [2.0.1] - 2026-12-09

### Security & Reliability Fixes
- **HTTP/2 Hardening (`h2_session`, `worker`)**: Eliminated synchronous `writev()` -> `pump_writes()` re-entrancy via coalesced deferred flushes; capped per-`writev` body buffering; enforced pre-ACK `MAX_CONCURRENT_STREAMS` and 5s `SETTINGS ACK` timeout; separated virtual H2 streams from physical connection limits; enabled manual flow control (`no_auto_window_update`) with bounded `IoBuffer`s; hardened against MadeYouReset (CVE-2025-8671), CONTINUATION floods, and PING/SETTINGS floods; added H2 request trailer validation, `100 Continue`, strict `:scheme` validation, and clean half-closed teardown.
- **TLS & Upstream Pool Isolation (`runtime_snapshot`, `tls_context`, `tls_transport`, `pool`)**: Isolated `UpstreamPool` keys by canonical TLS profile suffix and compared SHA-256 `TlsClientContext` content fingerprints on reload so in-place CA/client-cert rotations purge stale pooled sockets; deduplicated health probe targets by `(endpoint_key, health_check_path)`; fixed TLS `SSL_pending()`/`SSL_has_pending()` epoll deadlocks and cross-interest `EPOLLHUP`/`EPOLLERR`/`EPOLLRDHUP` CPU spins; enforced TLS 1.2 AEAD+PFS ciphers, `SSL_OP_NO_RENEGOTIATION`, and `OPENSSL_INIT_NO_ATEXIT`.
- **Cache, SWR/SIE, L2 & Admin (`l1_s3fifo`, `l2_disk`, `cache_handler`, `background_reval`, `coalesce`, `cache_control`, `admin_server`)**: Fixed `BackgroundReval` `HEAD`-on-`GET` SWR flight-key mismatch; protected `stale-if-error` entries from 5xx eviction and propagated SIE/504 to coalesced waiters; upgraded L2 format to v4 with persisted SWR/SIE/CDN metadata and O(1) tag index; emitted trailing `VariantTombstone`s on concurrent epoch-bump rejection (preventing restart resurrection); hardened RFC 8941 `CDN-Cache-Control` parsing and `304` header preservation; wired dual-scheme `/purge`, path canonicalization, and zero-alloc `/readyz` backend checks.
- **Lifecycle & CLI (`server`, `dns_refresher`, `main`)**: Non-blocking `DnsRefresher` shutdown, seeded DNS baselines with `ResolvedMap` fallback, `cancel_flag` check before reload `SSL_CTX` creation, and multi-address `--healthcheck` resolution.

### Performance & Build Hygiene
- Lock-free L1 byte/entry counters, O(1) swap-pop L1/L2 tag unlinking, fixed L2 active-batch arrays (clearing GCC 16 `-fanalyzer` warnings), 16 KiB H2 `pump_writes` and TLS `writev` coalescing, multi-record TLS write loops, and batched body-chunk flushes.
- Verified 136/136 CTest across 10 presets and 243/243 conformance checks across 3 presets (`release`, `asan-ubsan`, `tsan`).

---

## [2.0.0] - 2026-12-09

### Added
- **Modular `ClientConn` & `net::Transport` Seam**: Decomposed `ClientConn` into modular translation units, unified `PlainTcpTransport`, `TlsTransport`, and `H2StreamTransport` behind `net::Transport`, pooled generic transports in `UpstreamPool`, and added `ClientSink`/`ClientSession` + ALPN handoff hooks (preserving zero-dep default and L0 hot-path speed).
- **Opt-In Native OpenSSL TLS 1.3 & mTLS (`-DHTTPCCACHE_ENABLE_TLS=ON`, default `OFF`)**: TLS 1.3 ingress (`[server.tls]`) with optional client-CA mTLS, zero-downtime `SIGHUP` certificate hot-reload with atomic rollback, upstream HTTPS/mTLS with SNI & strict SAN verification, and HTTPS/mTLS active health probes (OpenSSL 3.x & 4.x compatible).
- **Opt-In HTTP/2 Ingress (`-DHTTPCCACHE_ENABLE_H2=ON`, requires TLS, default `OFF`)**: ALPN `h2`/`http/1.1` negotiation via `libnghttp2`, multiplexed streams sharing the L0/L1/L2/Singleflight/invalidation pipeline, RFC 9113 header enforcement, CVE-2023-44487 rapid `RST_STREAM` `GOAWAY(ENHANCE_YOUR_CALM)` hardening, and graceful `GOAWAY` drain.
- Added `test_tls`, `test_h2`, and CI `release-h2`/`asan-h2` matrix jobs.

---

## [1.7.0] - 2026-12-09

### Added
- **Admin HTTP Server & Prometheus Exporter (`[admin]`)**: Dedicated single-threaded epoll server serving `/healthz`, drain/health-aware `/readyz`, Prometheus `0.0.4` `/metrics` (counters, 12-bucket cumulative latency histogram, live connection/pool/L1/L2/backend gauges), and fail-closed Bearer-authenticated `POST /purge` (URI & `Surrogate-Key`) with live `SIGHUP` token rotation.
- **RFC 5861 SWR/SIE & RFC 9213 / `Surrogate-Key` Tag Purge**: `CDN-Cache-Control` > `Surrogate-Control` > `Cache-Control` > `Expires` > route `default_ttl` > heuristic precedence; per-route `default_ttl`/`min_ttl`/`max_ttl`; singleflight-deduped background SWR revalidation; SIE stale fallback on upstream 5xx/error/timeout; O(K) `Surrogate-Key` tag index across L0/L1/L2.
- **Async Logging, Multi-IP DNS Refresh & K8s L2 Permissions**: Bounded non-blocking async logger with priority headroom for `Warn`/`Error`, multi-IP `resolve_endpoint_all()` expansion, background `DnsRefresher` with last-known-good retention, `504 Gateway Timeout` on upstream timeouts, and Kubernetes `fsGroup`-compatible `cache.l2.dir_mode` (`0700`/`0750`/`0770`).
- Extended black-box conformance suite to 81 cases (`T01`–`T81`).

---

## [1.6.13] - 2026-12-09

### Security & Hardening
- Expanded `is_protected_end_to_end_header()` with `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-{Opener,Embedder,Resource}-Policy`, and `Access-Control-Allow-{Credentials,Methods,Headers}`.
- Conditionally enabled `-ftrivial-auto-var-init=zero` and architecture-specific CFI (`-fcf-protection=full` on `x86_64`, `-mbranch-protection=standard` on `aarch64`) under `HTTPCCACHE_HARDENING=ON`.
- Added startup `comp=security` warning when `server.allowed_hosts` is empty with a wildcard `host = "*"` route.

### Operations & CI
- Added GitHub Actions CI workflow (`.github/workflows/ci.yml`) covering 6 GCC presets, Clang C++23, release CLI/config checks, and 3-preset conformance runs.
- Updated `Dockerfile` with configurable `ARG BASE_IMAGE` and digest-pinning guidance; fixed `bench/run_bench.py` stats parsing.

---

## [1.6.12] - 2026-12-09

### Fixed
- Atomic `304` `Vary`-change eviction without absorbing concurrent unsafe-method invalidations (`V1611-MED-01`) and atomic stale eviction when `304` store returns `StoreStatus::Rejected` (`V1611-MED-02`).
- Scoped `L1S3FifoCache::invalidate_variant()` with `expected_epoch` guard and scoped L2/HEAD-5xx invalidations to target variants; fixed L0/L1 capacity accounting on stored key copies; normalized `Host` for HTTP/1.0 absolute-form requests omitting `Host`; isolated per-cluster Round-Robin counters; indexed port-qualified routes under both `http` and `https` when `trusted_proxies` is set.

### Performance
- Zero-allocation `VaryRule::matches()`, stack-backed `SmallSvVec` in policy evaluation, zero-alloc `X-Forwarded-Proto` scan, stack `EpochBumpMask` in L1 eviction, L2 `writes_completed_` cache-line isolation, eliminated redundant `EAGAIN` `timerfd` reads, O(1) `Location` bitmask invalidation, and O(N) `UpstreamPool::sweep_expired()` compaction.
- Added RFC 9111 policy/`304` state-space fuzzer and L0/L1/L2 randomized linearizability property suite (`test_cache_properties`).
