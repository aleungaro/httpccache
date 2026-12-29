# Changelog

All notable changes to `httpccache` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [3.0.2] - 2026-12-29

### Security & Reliability Fixes
- **HTTP/2 Ingress & Upstream Pool Hardening (`h2_session`, `h2_upstream`, `client_conn`)**:
  - Fixed `H2UpstreamConn::on_stream_close_cb` fabricating a clean EOF when an H2 origin aborts a lengthless response with `RST_STREAM(NGHTTP2_NO_ERROR)` before `END_STREAM`, preventing truncated responses and cache poisoning.
  - Fixed ingress H2 half-closed (local) stream lifecycle leaks: on `413` body-limit rejection, `on_data_chunk_recv_cb` now reclaims `st.req_unconsumed_h2_data + len` on the connection window, clears `req_body_buf`, and resets (`NGHTTP2_CANCEL`) if response headers were already submitted; registered `on_frame_send_cb` to emit `RST_STREAM(NGHTTP2_NO_ERROR)` (RFC 9113 §8.1) whenever a response finishes (`END_STREAM`) while `!st.req_eof`, immediately reclaiming `streams_`, `active_h2_streams_`, and connection flow-control window.
  - Enforced tighter Shield `max_content_length` status/counters ahead of global `max_request_body_bytes` `413` on lengthless H2 `DATA` frames (including single-frame jumps in the same read as `HEADERS`), and synthesized `"host"` into `StructuredRequest::head.headers` for 100% H1/H2 parity on both Shield `Host` rules and `Vary: Host` cache keys.
  - Hardened `H2UpstreamConn::schedule_deferred_failure()` / `schedule_deferred_alpn_fallback()` with `deferred_fail_scheduled_` and immediate `retiring_ = true` + `on_conn_retiring()` detachment so dead connections cannot be re-selected in the same tick; immediately retired connections upon reaching stream ID `2^31 - 1`.
- **WebSocket `101`, Balancer, TLS Watcher & `--healthcheck-https` (`client_conn`, `upstream_exchange`, `upstream_response`, `health`, `server`, `main`)**:
  - Added `ClientConn::schedule_deferred_tunnel_drain()` for `State::Tunneling` `EPOLLHUP` tail drains (>64 KiB unread bytes after detaching hung-up upstream FD) and cleared `want_write_for_read` on `EPOLLHUP` in `on_tunnel_upstream_event()`, eliminating tunnel stalls and tail-frame truncation.
  - Checked `up_->stream_deadline_ns` before `abort_client_stall(0)` in `TimerKind::ClientWrite` so backpressured `max_stream_duration_ms` expirations are not misattributed to `client_errors`.
  - Passed request-scoped `SharedBackendHealth*` (`expected_health`) from `ClientConn` into `WorkerBalancer::{on_request_done,on_request_cancelled}()` so stale pre-reset half-open probes never clear a newly allocated `SharedBackendHealth::passive_half_open_inflight`.
  - Hardened `Server` TLS file watcher (`validate_tls_stat` / `hash_single_tls_file` / `compute_tls_files_fingerprint`) to reject `>16 MiB` files, verify EOF at the cap, and check every `EVP_DigestUpdate()` return value.
  - Fixed `--healthcheck-https` to ignore `SIGPIPE` (preventing exit `141` and preserving multi-address failover), send dynamic `Host:` derived from target `host[:port]` instead of hardcoded `localhost`, and strictly validate CRLF + delimiter after the 3-digit HTTP status code.
- **Cache Engine, Native L7 Shield, Admin Plane & Secret Zeroization (`l1_s3fifo`, `l2_disk`, `manager`, `entry`, `shield`, `admin_server`, `secure_zero`, `reloader`)**:
  - Restricted `L2DiskCache::has_newer_key_in_index()` tombstone suppression to single non-Vary slots so multi-Vary tag/soft purges cannot be skipped and resurrect purged sibling variants on restart.
  - Added min-active `BulkPurgeFence` watermark tracking (`begin_bulk_purge` / `finish_bulk_purge`) so long-lived L1 entries continue demoting cleanly to L2 after >64 unrelated bulk purges.
  - Added explicit `StoredResponse::from_l2` flag so `max-stale` L2 soft-purged hits promoted to L1 never collide with the `l2_generation == 0` fresh-upstream sentinel or hard-tombstone L2 SWR/SIE entries.
  - Updated `CompiledShieldPolicy::rule_matches_head_predicates()` to evaluate `req.host` for `Host` rules alongside `req.headers`.
  - Made `AdminServer::on_accept()` fail-closed when `cfg_.tls_enabled` has a null TLS context, rejected `update_tls_context(nullptr)` while running, pre-reserved `AdminConn::raw_head_buf` to prevent unzeroed bearer-token heap reallocations, and wiped full `capacity()` in `secure_zero_string()` (covering moved-from SSO tokens and `reloader.cpp`).
- **Containers, Helm, Release Supply Chain & Fuzzing (`Dockerfile`, `deploy/helm`, `.github/workflows`, `CMakeLists.txt`, `worker`, `tests/fuzz`)**:
  - Set `ENV SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt` and preserved `0700` (`65532:65532`) permissions on `/var/cache/httpccache` in `runtime-distroless`, with an offline distroless TLS trust-store & L2 smoke check in CI.
  - Emitted `server.tls.auto_reload_interval_ms` in Helm `configmap.yaml` even when only admin/upstream TLS is enabled; pinned `BASE_IMAGE` to an immutable `@sha256` digest across Trivy scan and multi-arch push in `release.yml` and switched `core` `flavor_latest` to `"auto"`.
  - Added `Worker::init_reactor_inline()` wiring `reap_pending_closes()` into `fuzz_h2`, split `fuzz_admin_h2` into dedicated `fuzz_admin` and `fuzz_h2` libFuzzer targets covering `PerIpRateLimiter`, `classify_json_content_type`, and `verify_bearer_auth_headers`, and expanded `fuzz_l2_recovery` with live v4 records + `try_enqueue_read()`.

### Performance Improvements
- Removed early short-TLS-record breaks in `Http2ClientSession::read_from_client()` and `H2UpstreamConn::read_from_origin()`, draining buffered TLS records up to the 256 KiB per-tick cap without extra `epoll_wait` round trips.
- Aligned `WorkerStats::entity_stats` to 64 bytes (`alignas(64)`) so `entity_stats[0]` fits cleanly in a single cache line, and removed dead hot-path stores to `WorkerRateLimiter::Slot::ref_bit`.

---

## [3.0.1] - 2026-12-27

### Security & Hardening Fixes
- **TLS Partial-Record Livelock & HTTP/2 Lifecycle Hardening (`tls_transport`, `h2_session`, `h2_upstream`, `client_conn`, `upstream_exchange`)**:
  - Eliminated a 100% CPU worker livelock on incomplete TLS records by checking `SSL_pending() > 0` in `TlsTransport::has_pending_read_bytes()` and tracking `hit_want_read` across `Http2ClientSession`, `H2UpstreamConn`, and `ClientConn` read loops so deferred reads are never scheduled after `WantRead`/`WouldBlock`.
  - Fixed heap use-after-free in `Http2ClientSession::force_abort_now()` when `pending_closed_streams_` held unnotified virtual `ClientConn` pointers, and replaced uncancellable raw deferred `on_error` lambdas in `H2UpstreamPool` (`purge_profile` / `redispatch_queued_streams`) with cancellable weak-guarded tasks.
  - Enforced manual HTTP/2 upstream flow-control backpressure (`H2UpstreamRequest::manual_flow_control = true` + `H2UpstreamPool::consume_data()` driven on client write drains) plus a 2 MiB defense-in-depth cap on `pending_body_buf`.
  - Fixed `H2UpstreamConn` stream-ID exhaustion (`2^31 - 1`) null-deref/spillover, added `NGHTTP2_SETTINGS_MAX_HEADER_LIST_SIZE`, `max_continuations = 8`, 1xx cap (`8`), trailer header limits, `sni` inclusion in `BucketKey`, delimiter-bounded `purge_profile()`, padded empty `DATA` flood detection (`frame->hd.length <= frame->data.padlen`), and non-`END_STREAM` `CL:0`/`HEAD` handling without spurious `RST_STREAM(CANCEL)`.
  - Wired explicit `before_request_sent` error reporting (`H2UpstreamCallbacks::on_error_detail`) so already-transmitted non-idempotent `POST`/`PATCH` requests on H2 upstreams are never replayed (RFC 9110 §9.2.2).
- **L7 Shield, CRL / PKI & Admin Plane Hardening (`shield`, `tls_context`, `admin_server`, `config`, `server`, `worker`, `client_conn`, `main`)**:
  - Introduced unmasked `shield::ClientIpAddr` for exact IPv6 `/0`–`/128` `ip_allowlist`/`ip_denylist` matching while keeping prefix-masked `ClientNetKey` for `WorkerRateLimiter` and `ip_conn_counts_` bucketing.
  - Hardened `load_crl_into_ctx()` to parse every PEM block directly from the bounded memory `BIO` via `PEM_read_bio()` + `d2i_X509_CRL()` + `X509_STORE_add_crl()`, rejecting non-CRL `CERTIFICATE` blocks and eliminating the TOCTOU `X509_STORE_load_file()` re-open.
  - Enforced `shield.rules.max_content_length` on lengthless chunked HTTP/1.1 and HTTP/2 streaming bodies, added segment-boundary checking to `route_prefix`, ran Shield before `404 No Route`, added saturating GCRA reload clamps and oldest-TAT eviction in `WorkerRateLimiter`, and guarded `strict_edge` off-loopback `/metrics` auth + CRL-without-CA / duplicate-SNI config validation.
  - Canonicalized `AdminServer::PerIpRateLimiter` IPs to IPv4 `/32` and IPv6 `/64`, fixed `handle_readyz()` fallback policy gating, split per-plane cert expiry into `httpccache_tls_plane_cert_not_after_seconds{plane=...}` (fixing duplicate Prometheus alerts), unified TLS watcher private-key validation onto `util::validate_secret_file_stat()`, raised watcher/fingerprint hash caps to `16 MiB`, and added native `--healthcheck-https <host:port> <path> [--cert --key] [--ca]` for curl-free mTLS Kubernetes probes.
- **WebSocket `101`, `206 Range`, Timing Wheel, Balancer & L2 Durability (`parser`, `range`, `l2_disk`, `health`, `dns_refresher`, `runtime_snapshot`, `worker`, `client_conn`, `upstream_response`, `response_delivery`, `cache_handler`)**:
  - Added strict RFC 6455 `Sec-WebSocket-Key` / `Sec-WebSocket-Accept` verification (pure zero-dep SHA-1 + Base64) and `Connection`-nominated header stripping on `101`, and drained unread upstream bytes before detaching hung-up FDs on `EPOLLHUP` in `State::Tunneling` (eliminating tail data loss and 100% CPU spin).
  - Enforced RFC 9110 §13.1.5 strong `Date - Last-Modified >= 1s` validation on `If-Range` HTTP-dates and `only-if-cached` `504` on `DiskRead` timeout; refreshed `TimerKind::ClientWrite` on H2 passthrough drains; saturated `max_stream_duration_ms` arithmetic without penalizing healthy backends on intentional cap hits.
  - Fixed O(1) timing wheel re-entrancy (`in_wheel_sweep_`) and overflow-safe ceil division, `unwheeled_conns_` OOM ordering, `BackgroundReval` cluster lookup by name + RAII singleflight abort guard, Happy Eyeballs multi-exclude retry & `passive_half_open_inflight` reload isolation, `ClusterRetryBudget` reload preservation & backwards-epoch protection, and `DnsRefresher` OOM/re-add safety.
  - Fixed L2 `seg_keys_` geometric growth (eliminating O(N²) reallocations), post-purge stale tombstone fencing, soft/prefix tombstone queue reservation, `record_seg_key()` ordering before `index_slot_tags()`, and `fsync(dir_fd)` on segment creation; hardened Helm `NetworkPolicy`, `ConfigMap`, distroless `DT_RPATH`, CI/Release supply-chain gates, and H2 fuzzer lifetime safety.

### Performance Improvements
- Added 16 KiB write coalescing in `H2UpstreamConn::pump_writes()`, 60s negative H2 ALPN fallback caching (`is_alpn_negatively_cached()`), stack-backed zero-allocation header assembly in `H2StreamSink::send_cached_response()`, 3-iovec L0 inline fast path with `X-Request-Id` in `serve_l0_fast_hit()`, and skipped duplicate allowlist scans in `ClientConn::handle_parsed_request()`.

---

## [3.0.0] - 2026-12-27

### Added
- **Native Zero-Copy HTTP/2 `ClientSink` (`client_sink`, `h2_session`, `client_conn`, `response_delivery`, `upstream_response`)**:
  - Retired `H2StreamTransport` and its duplicate HTTP/1.1 text serialization / re-parsing path from `Http2ClientSession`.
  - Incoming HTTP/2 streams feed structured `ClientRequestMeta` + headers + body chunks directly into `ClientConn` (`start_h2_request` / `feed_h2_request_body`) and write responses through native `H2StreamSink : public ClientSink`.
  - Cached hits (`200`, `304`, and `206` sub-ranges) stream **zero-copy** directly from pinned `std::shared_ptr<const cache::StoredResponse>` / `LocalResponse` buffers inside libnghttp2's `data_source_read_cb`, while HTTP/1.1 (`sink_ == nullptr`) keeps its direct non-virtual single-`send()` L0 fast path with zero regression.
- **Unified `BackgroundReval` Exchange (`background_reval`, `client_conn`)**:
  - Eliminated the duplicated upstream connect/TLS/pool/balancer/1xx/304/storability/retry state machine in `BackgroundReval` by driving RFC 5861 background revalidation directly through `ClientConn` (`start_background_reval()`), preserving 100% of SWR/SIE/304/coalescing and flight-key invariants.
- **Zero-Copy `206 Partial Content`, `416 Range Not Satisfiable` & `If-Range` Serving (`http/range`, `cache/policy`, `cache_handler`, `response_delivery`, `config`)**:
  - Added live-reloadable `cache.serve_range_from_cache` (default `true`): single byte-range requests (`bytes=start-end`, `bytes=start-`, `bytes=-suffix`) hitting a fresh complete cached `200` serve `206 Partial Content` + `Content-Range` + `Accept-Ranges: bytes` + zero-copy sub-span body `iovec` (across both HTTP/1.1 and native HTTP/2).
  - Evaluates RFC 9110 §13.1.5 `If-Range` (strong ETag or exact HTTP-date -> `206`; weak/mismatched -> full `200`), returns `416 Range Not Satisfiable` (`Content-Range: bytes */total`) on unsatisfiable ranges, serves `206`/`416` on `Range` + `only-if-cached` cache hits, and falls back cleanly to origin on multi-range or cache misses.
- **Opt-In WebSocket `101 Switching Protocols` Bidirectional Tunneling (`http/parser`, `http/serializer`, `router`, `client_conn`, `upstream_exchange`, `upstream_response`)**:
  - Added live-reloadable per-route `route.allow_websocket` (default `false`): when disabled, `Upgrade` is stripped and upstream `101` is rejected as `502` (100% unchanged).
  - When enabled on HTTP/1.1 routes, valid RFC 6455 upgrade requests bypass cache and upstream keep-alive pooling (fresh upstream socket only) and, upon upstream `101 Switching Protocols`, enter a non-blocking backpressured bidirectional byte pipe (`State::Tunneling`) with throttled idle-progress timeouts and optional `route.max_stream_duration_ms`.
- **Opt-In Multiplexed HTTP/2 Upstream Pooling (`upstream/h2_upstream`, `net/tls_context`, `worker`, `runtime_snapshot`, `upstream_exchange`, `upstream_response`)**:
  - Added live-reloadable `upstream.http2` (default `false`, requires `upstream.tls = true` and `-DHTTPCCACHE_ENABLE_H2=ON`): per-worker `H2UpstreamPool` multiplexes concurrent requests over shared TLS+HTTP/2 upstream connections with `SETTINGS MAX_CONCURRENT_STREAMS` spillover, manual flow control, `GOAWAY` graceful retirement, idle sweeping, SIGHUP TLS-profile purging, and automatic ALPN fallback to HTTP/1.1 TLS.
- **Packaging, Docs & 100-Case Conformance Suite (`deploy/*`, `config/*`, `tests/*`, `docs/*`)**:
  - Bumped version to `3.0.0` across `CMakeLists.txt`, `src/main.cpp`, `Dockerfile`, `docker/httpccache.docker.toml`, Helm chart (`3.0.0`, exposing `serveRangeFromCache`, `allowWebsocket`, `upstream.http2`), `config/httpccache.example.toml`, and documentation.
  - Added `test_h2_upstream` unit/integration suite, expanded `test_h2` and `test_proxy_loopback`, and extended the black-box conformance suite to **100 cases (`T01`–`T100`)**.

---

## [2.4.0] - 2026-12-27

### Added
- **Native O(1) L7 Edge Shield (`src/shield/`, `runtime_snapshot`, `worker`, `client_conn`, `h2_session`)**:
  - Added zero-dependency, zero-regex `[shield]` policy engine (`shield::CompiledShieldPolicy`) compiled immutably per `RuntimeSnapshot` and live-reloadable via `SIGHUP` with zero hot-path allocations on L0 hits.
  - Added canonical `shield::ClientNetKey` with configurable IPv6 prefix bucketing (`shield.ipv6_prefix_len`, default `/64`, range `[32, 128]`), shared across both `[shield]` and `server.max_connections_per_ip` to close IPv6 `/128` cap evasion, and propagated cleanly across ALPN `"h2"` handoffs into stream-scoped virtual `ClientConn`s.
  - Added pre-TLS `accept()` IPv4/IPv6 CIDR `ip_denylist` / `ip_allowlist` enforcement (`ip_allowlist` overrides denylist, rate limits, and rules) and per-worker fixed-capacity SipHash-1-3 GCRA rate limiter (`shield::WorkerRateLimiter`, `48 B/slot` = `1.50 MiB` at default `32,768` slots, bounded 16-probe Clock/LRU eviction) supporting `max_tls_handshakes_per_sec`, `max_requests_per_sec` (`429 Too Many Requests` + `Retry-After`), and `max_4xx_per_sec` error-burst feedback throttling.
  - Added up to 128 live-reloadable declarative `[[shield.rules]]` (`route_prefix`, `deny_methods`, `allow_methods`, `path_prefixes`, `path_contains`, case-insensitive `header_name`/`header_contains`/`header_missing`, `user_agent_contains`, `max_query_bytes`, `max_content_length`, returning `403`/`405`/`429`) plus global & per-rule `"detect"` shadow mode (`comp=shield` at `info` level so `Warn`/`Error` priority logger slots are never saturated).
- **Edge TLS PKI — SNI Multi-Cert, File-Backed OCSP Stapling & CRL Revocation (`tls_context`, `runtime_snapshot`, `admin_server`, `server`)**:
  - Added live-reloadable `[[server.tls.certificates]]` SNI multi-cert support with exact and single-label `*.domain` wildcard selection and minimum-expiry reporting across default + SNI certs in `httpccache_tls_cert_not_after_seconds`.
  - Added file-backed DER OCSP stapling (`server.tls.ocsp_staple_file` and per-SNI `ocsp_staple_file`, bounded `<= 64 KiB` and validated via `d2i_OCSP_RESPONSE`).
  - Added PEM CRL revocation checking (`server.tls.crl_file`, `admin.tls_crl_file`, and `upstream.tls_crl_file`) enforcing `X509_V_FLAG_CRL_CHECK | X509_V_FLAG_CRL_CHECK_ALL`, with upstream TLS profile fingerprinting and full auto-watcher coverage (`auto_reload_interval_ms`) across SNI certs, OCSP staples, and CRLs.
- **Fail-Closed Edge Posture (`server.strict_edge`)**:
  - Added startup-only `server.strict_edge = true` invariant validator enforcing `max_connections_per_ip > 0`, non-empty `allowed_hosts` with `"*"` routes, `auto_reload_interval_ms > 0` when TLS is enabled, TLS + auth/mTLS on off-loopback `[admin]`, and `tls_verify = true` on all HTTPS upstreams.
- **Observability, Packaging & Conformance (`admin_server`, `deploy/*`, `tests/*`)**:
  - Exported Prometheus counters `httpccache_shield_ip_denied_total`, `httpccache_shield_rate_limited_total`, `httpccache_shield_tls_rate_limited_total`, `httpccache_shield_rule_blocked_total`, and `httpccache_shield_shadow_matches_total` plus `HttpccacheShieldBlocksSpike` alert rule in `deploy/monitoring/prometheus-rules.yaml`.
  - Synced `Dockerfile`, `docker/httpccache.docker.toml`, Helm chart (`2.4.0`, `values.yaml` + `configmap.yaml`), `config/httpccache.example.toml`, and documentation (`README.md`, `docs/{ARCHITECTURE,HOWTO,RUNBOOK}.md`).
  - Extended unit/integration coverage (`test_shield`, `test_tls`, `test_admin`, `test_proxy_loopback`) and black-box conformance suite to **97 cases (`T01`–`T97`)**.

---

## [2.3.0] - 2026-12-27

### Added
- **Streaming & SSE Resilience (`router`, `client_conn`, `upstream_exchange`, `upstream_response`, `response_delivery`)**:
  - Converted `ClientBody`, `UpstreamBody`, and `ClientWrite` timers into **idle-progress timeouts** refreshed on forward byte progress (throttled at 250ms intervals, zero syscalls, zero overhead on L0/L1 hits) so long-lived chunked/SSE streams and large uploads never time out prematurely while making progress.
  - Added live-reloadable per-route `max_stream_duration_ms` (`0` = unlimited, idle-progress timeout only; `> 0` = hard cap on total stream duration) replacing the hardcoded `body_timeout + client_write_timeout` cap.
  - Bypassed cache buffering automatically for `Content-Type: text/event-stream` responses so Server-Sent Events stream immediately to clients.
- **O(1) Worker Idle Timer Wheel (`worker`, `client_conn`)**:
  - Replaced the 250ms O(N) full scan of `conns_` / `virtual_conns_` in `Worker::run_timeout_sweep()` with an intrusive 2-level hierarchical timing wheel (`64` × 250ms L0 slots + `64` × 16s L1 slots + overflow, `O(1)` arm/re-arm/unlink and `O(expired)` tick, zero list mutations on keep-alive L0 hits) eliminating sweep jitter across 10,000+ idle connections.
- **Upstream Resilience — Shared Circuit Breaker, 5xx Retry Budgets, RFC 8305 Happy Eyeballs & Parallel DNS (`health`, `dns_refresher`, `runtime_snapshot`, `upstream_exchange`, `upstream_response`)**:
  - Shared lock-free passive circuit-breaker state (`SharedBackendHealth` atomics with CAS-claimed single cross-worker half-open probe) across all workers.
  - Added idempotent 5xx retries (`upstream.retry_on_5xx`, `max_retries` in `[0, 3]`, `retry_budget_percent` in `[0, 100]`) backed by lock-free sliding-window `ClusterRetryBudget` (10×1s buckets with low-QPS floor) for bodyless `GET`/`HEAD` requests on `502`/`503`/`504` before client headers are sent.
  - Added RFC 8305 Happy Eyeballs (`upstream.happy_eyeballs`, default `true`): interleaves `IPv6, IPv4, ...` backends in `RuntimeSnapshot` and immediately fails over to the alternate address family on connect failure/timeout.
  - Parallelized `DnsRefresher` (`kMaxConcurrentResolves = 4`) so slow/blackholed DNS zones never head-of-line block other clusters.
- **L2 Crash Durability, O(wrapped_seg) Prune & Priority Tombstone Queue (`l2_disk`, `manager`, `config`)**:
  - Added `cache.l2.sync_mode` (`"none"` | `"tombstones"` default | `"batch"`) issuing `fdatasync()` on segment init/wrap and purge tombstones, per-segment reverse tracking for `O(wrapped_seg)` wrap pruning, and a dedicated `tombstone_queue_` (`4096` jobs) drained before data writes.
- **Decoupled `access_log` L0 Fast Path, Policy-Aware `/readyz`, Split Cert Expiry Metrics & Per-IP Admin Rate Limiter (`response_delivery`, `client_conn`, `admin_server`, `admin_hooks`, `server`)**:
  - Added live-reloadable `server.emit_request_id_header` (default `false`): `server.access_log = true` logs `comp=access` with `req_id` at `info` level while preserving the zero-alloc single-`send()` L0 inline fast path (wire `X-Request-Id` is emitted only when client sent it or `emit_request_id_header = true`).
  - Added live-reloadable `admin.readiness_policy` (`"drain_only"` | `"any_cluster"` | `"all_clusters"` | `"required_clusters"` default) and per-upstream `required_for_readyz`, always including worker-heartbeat health in `/readyz`.
  - Emitted split `httpccache_tls_cert_not_after_seconds{plane="ingress"}` and `{plane="admin"}` gauges alongside the aggregate expiry metric.
  - Replaced global admin token buckets with bounded SipHash-keyed per-IP `PerIpRateLimiter` buckets (capped at 1024 IPs with O(1) LRU eviction).
- **Security, Packaging, Fuzzing & CI/Release Supply Chain (`secret_file`, `tls_context`, `CMakeLists.txt`, `Dockerfile`, `.github/workflows/*`, `deploy/*`, `tests/fuzz/*`)**:
  - Unified secret-file permission validation (`07137` mask) across auth tokens and TLS private keys; restricted TLS 1.2 ciphers to ECDHE-only (`ECDHE+AESGCM:ECDHE+CHACHA20`).
  - Lowered CMake minimum to `3.25`, added Clang `HTTPCCACHE_ENABLE_FUZZER` with 5 libFuzzer targets (including production `Http2ClientSession` fuzzing), optional distroless Docker runtime (`gcr.io/distroless/cc-debian12:nonroot`), SHA-pinned CI/Release/Fuzz workflows (Trivy, Syft SPDX SBOM, Cosign, SLSA, CPack, Helm OCI), hardened Helm chart (`NetworkPolicy`, headless admin Service, `startupProbe`, `preStop`, directory-mounted config for live SIGHUP), and new Prometheus alert rules (`HttpccacheUpstreamTimeoutsHigh`, `HttpccacheL2TagIndexSheds`).
- **Verification & Conformance**:
  - Extended black-box conformance suite to **93 cases (`T01`–`T93`)** covering `drain_only` `/readyz` + SIE (`T90`), idempotent 5xx retries (`T91`), idle-progress SSE streaming (`T92`), and decoupled `access_log` L0 fast path (`T93`).

---

## [2.2.1] - 2026-12-09

### Security & Hardening Fixes
- **HTTP/2 Stream Cap, Flood & Drain Hardening (`h2_session`, `worker`)**:
  - Tracked worker-wide `active_h2_streams_` on `HEADERS` admission (`try_acquire_h2_stream()` / `release_h2_stream()`) and enforced `client_header_timeout` on deferred bodyless `GET`/`HEAD` streams so non-`END_STREAM` requests can neither bypass `max_total_h2_streams` nor hide from `httpccache_active_h2_streams`.
  - Fixed RFC 9113 §6.8 two-phase `GOAWAY` race where streams admitted ahead of `PING(ACK)` in the same read tick were aborted with `REFUSED_STREAM`.
  - Charged unsolicited `PING(ACK)` frames to the 200/s control-frame flood limiter (exempting only the expected Phase-1 drain `PING(ACK)`).
  - Skipped charging server-initiated `NGHTTP2_REFUSED_STREAM` to the rapid-reset window and eliminated `h2_rst_streams` double-counting.
  - Scheduled deferred flush in `Http2ClientSession::mark_force_close()` when `mem_send()` produces pending writable/closed streams.
  - Replaced unkeyed `Worker::IpKeyHash` with keyed SipHash-1-3 (`hash64()`) over canonical 17-byte `(family, bytes)` to prevent IPv6 `/64` hash-flooding DoS.
- **Cross-Client Header Isolation & Observability Hygiene (`serializer`, `upstream_response`, `response_delivery`)**:
  - Stripped origin-echoed `X-Request-Id` from cached L0/L1/L2 static headers and from passthrough responses when `httpccache` emits `X-Request-Id`, preventing cross-client ID leaks and duplicate headers.
  - Gated `Server-Timing` strictly on `cache.cache_status_header` (independent of `server.access_log`).
- **Admin Plane, Secret Hygiene & TLS Auto-Reload (`admin_server`, `server`, `config`, `secure_zero`)**:
  - Added `src/util/secure_zero.hpp` (`explicit_bzero` / volatile barrier) and zeroized `admin.auth_token` on `RuntimeSnapshot::cfg`, `AdminConfig` destructors, `load_admin_auth_token_file()` stack/error buffers, and `AdminConn` request head buffers.
  - Allowed symlinks (`..data/` Kubernetes Secret mounts) and used `O_NONBLOCK` + strict `uid`/`mode` (`07127`) checks in `load_admin_auth_token_file()`.
  - Eliminated TLS watcher TOCTOU baseline poisoning and `SIGHUP` races by computing fingerprints before `build_runtime_snapshot()` and recomputing under `reload_apply_mu_`; included `admin.tls_*` certs in watcher fingerprinting, added `AdminServer::update_tls_context()` hot-reload, reported `min(server, admin)` cert expiry, and set `last_reload_success_ = false` on auto-reload failure.
  - Separated unauthenticated auth-failure rate limiting from authenticated `POST /purge` buckets, capped JSON batch unique prefixes to 16, fixed `AdminServer` `EPOLLHUP` spin and OOM `conns_` reap fallback.
- **Cache Correctness, L2 Durability & Query Normalization (`key`, `l1_s3fifo`, `l2_disk`, `manager`, `policy`, `server`)**:
  - Canonicalized `/purge` target URIs (`canonicalize_purge_target_uri()`) before route matching and query-key normalization so percent-encoded and dot-segment paths match the intended route `QueryKeyPolicy`.
  - Preserved duplicate query-parameter order via `std::stable_sort`, percent-decoded parameter keys for `StripList`/`AllowList`, and fixed `Raw + sort_params` empty-query/fragment consistency.
  - Added bulk-purge generation fencing (`BulkPurgeFence`) between L1 demotions and L2 tag/prefix purges, synchronized `write_seq` reservations in L2 tag purges, bumped L1 epochs under L2 shard lock before mutation, skipped global L2 prefix tombstones when L1 hit `max_entries`, made L1 soft-purge zero-copy (`shared_ptr<const std::byte[]>`) with monotonic age clamping, and fixed `304` eviction & `CDN-Cache-Control` flag handling.
- **Deployment & Build Packaging (`systemd`, `helm`, `CMakeLists`, `ci.yml`, `fuzz`)**:
  - Permitted `sched_setaffinity` (with `SystemCallErrorNumber=EPERM`) in `deploy/systemd/httpccache.service` to prevent `SIGSYS` on multi-core hosts.
  - Updated Helm chart to `2.2.1`, exposed `tls.ingress.autoReloadIntervalMs`, and switched Kubernetes probes to `exec: httpccache --healthcheck` when admin mTLS (`admin.tls.clientCaSecretName`) is enabled.
  - Adopted `GNUInstallDirs` in `CMakeLists.txt`, enabled TLS+H2 in static-analysis/coverage CI jobs, and wired production `AdminServer` batch-purge parser & all L2 v4 flags into fuzz targets.

### Performance Improvements
- Eliminated duplicate route hash-table lookup on multi-route configs by folding `route_idx`, `allow_ttl_synthesis_with_cookie`, and pre-sorted `QueryKeyPolicy` directly into `upstream::RouteMatch`.
- Gated `extract_or_generate_trace_ids()` with `kHdrRequestId | kHdrTraceparent` parser bitflags, deduplicated `HEAD`+`GET` query normalization, guarded `emit_access_log()` with a single `dur_us` calculation, and aligned hot L0-hit `WorkerStats` counters into CL0–CL2.
- Deduplicated TLS watcher paths per tick with `(dev, ino, size, mtime, ctime, mode)` stat-cache fast path; expanded Prometheus latency histograms to 15 buckets (`0.5ms`–`10s` + `+Inf`) aligning with alert rules; eliminated extra `SSL_read` on partial TLS records in `AdminServer`.

---

## [2.2.0] - 2026-12-09

### Added
- **Per-Route Query-String Cache-Key Normalization (`[[routes]]`)**:
  - New live-reloadable per-route options: `query_key_mode` (`"raw"` | `"strip_all"` | `"strip_list"` | `"allow_list"`), `query_strip_params`, `query_allow_params` (up to 128 validated parameter names), and `query_sort_params`.
  - Applied strictly to cache primary keys while forwarding the original client request target URI verbatim upstream; both RFC 9111 §4.4 unsafe-method invalidations and `POST /purge` URI lookups normalize against the matching route's `QueryKeyPolicy` so purges always hit the normalized key.
- **Soft-Purge (SWR/SIE-Compatible) Across L0, L1 & L2**:
  - Added `X-Purge-Mode: soft|hard` and `?mode=soft|hard` on `POST /purge` (URI, `Surrogate-Key` tag, prefix, and JSON batch).
  - Soft-purge expires stored freshness (`stored_freshness_lifetime_s = 0`) while preserving the response body and validators so RFC 5861 `stale-while-revalidate` and `stale-if-error` can serve stale immediately and refresh asynchronously in the background; persisted durably across restarts via L2 Format v4 soft tombstones (`kTombstoneSoftFlag`).
- **Host-Scoped Prefix Purge (`X-Purge-Prefix` / `?prefix=`)**:
  - Added `CacheManager::purge_prefix()` across L0, L1, and L2 (both hard and soft modes, with durable L2 prefix tombstones) scoped strictly to normalized `(scheme, host)` and origin-form URI prefix, wired to `POST /purge` with dual-scheme support when `X-Purge-Scheme` is omitted under `trusted_proxies`.
- **JSON Batch `POST /purge` API (`Content-Type: application/json`)**:
  - Zero-dependency RFC 8259 JSON object parser supporting `{"mode", "scheme", "host", "urls", "prefixes", "tags"}` in a single authenticated, rate-limited, audit-logged request (bounded to 64 KiB body / `413 Payload Too Large` and <= 256 total deduplicated operations / `400 Bad Request`).
- **Automatic TLS Certificate File Watcher (`[server.tls].auto_reload_interval_ms`)**:
  - Opt-in live-reloadable background watcher (`0` = manual `SIGHUP`, else `[1000, 86400000]` ms) that periodically computes bounded SHA-256 fingerprints (`O_RDONLY | O_CLOEXEC | O_NONBLOCK` + `OPENSSL_cleanse()`) across configured server and upstream TLS cert/key/CA files and automatically triggers zero-downtime `RuntimeSnapshot` reloads on change without blocking `SIGTERM` or DNS; transiently unreadable/mismatched files during atomic swaps log `Warn`, retain the active snapshot, and retry on the next tick.
- **Verification & Conformance**:
  - Extended black-box conformance suite to **89 cases (`T01`–`T89`)** covering query-key normalization + purge (`T86`), soft-purge + SWR (`T87`), host-scoped prefix purge (`T88`), and JSON batch purge + validation (`T89`), plus end-to-end integration tests in `test_proxy_loopback` and live automatic TLS rotation tests in `test_tls`.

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
