# httpccache Architecture & Engineering Internals (`v3.0.0`)

Deep technical reference for `httpccache`'s thread-per-core runtime, 3-tier cache engine, singleflight coalescing, RFC compliance, security hardening, build/verification matrix, and repository layout.

For day-to-day setup and walkthroughs see [`docs/HOWTO.md`](HOWTO.md); for on-call SRE procedures see [`docs/RUNBOOK.md`](RUNBOOK.md); for performance measurements see [`docs/BENCHMARKS.md`](BENCHMARKS.md).

---

## System Architecture

```mermaid
flowchart LR
    Client["Clients\nHTTP/1.1 or opt-in TLS 1.3 / mTLS + HTTP/2"] --> Listener["SO_REUSEPORT epoll Workers (1..N)\nPer-IP & H2 Stream Caps"]

    subgraph Worker["Per-Worker Thread (Lock-Free Fast Path)"]
        Listener --> TlsH2["Plaintext or Opt-In OpenSSL TLS 1.3\n+ nghttp2 ALPN h2 Multiplexer"]
        TlsH2 --> Parser["RFC 9112 Parser\n(Smuggling Guard + X-Request-Id)"]
        Parser --> Router["Host + Prefix Router\n(WCD Cookie-TTL Guard)"]
        Router --> L0["L0 Per-Worker Clock\n(Lock-Free, <=64 KiB)"]
        L0 -. "Epoch Check\n(8192-bucket atomic)" .-> Inval["InvalEpochTable"]
        Pool["Per-Worker Keep-Alive UpstreamPool\nHTTP/1.1 or Opt-In HTTPS/mTLS + P2C EWMA"]
    end

    L0 -- "Miss" --> L1["L1 Shared 64-Shard\nS3-FIFO RAM Cache + Tag Index"]
    L1 -- "Miss" --> SF["64-Shard Singleflight\nCoalesceTable"]
    SF -- "Leader" --> L2["Optional L2 NVMe Ring-Log\nFormat v4 + CRC32C + Tombstones"]
    L2 -- "Miss" --> Pool
    Pool --> Origin["Origin Backends\n(HTTP or HTTPS/mTLS)"]

    subgraph Control["Control & Observability Plane"]
        Admin["Admin Plane ([admin] HTTP or HTTPS/mTLS)\n/healthz · /readyz · /metrics · POST /purge"]
        HC["Active HealthChecker + DnsRefresher\n(HTTP & HTTPS/mTLS Probes)"]
        Sig["signalfd Watcher\nSIGHUP (Config/TLS Reload) · SIGUSR1 · SIGTERM"]
    end

    Admin -. "Purge / SLI Scrape / Liveness" .-> L1
    Admin -. "Tag & URI Purge" .-> L2
    HC -. "Probes & Idle Purge" .-> Origin
    HC -. "eventfd" .-> Worker
    Sig -. "Immutable Snapshot / 2-Phase H2 GOAWAY Drain" .-> Worker
```

### Deployment Modes

- **Zero-Dep Internal Shield (default build, `HTTPCCACHE_ENABLE_TLS=OFF`, `HTTPCCACHE_ENABLE_H2=OFF`)**: Zero external library dependencies (strictly C++23 stdlib + Linux/POSIX syscalls). Deploy behind an edge TLS/WAF terminator on a private network or loopback interface.
- **Native Edge TLS 1.3 + HTTP/2 (`-DHTTPCCACHE_ENABLE_TLS=ON -DHTTPCCACHE_ENABLE_H2=ON`)**: Terminates client TLS 1.3 (and optional client-CA mTLS) with ALPN `h2` / `http/1.1` directly on `httpccache`, and optionally connects to HTTPS/mTLS origins.
- **Trust & Host Hardening**: Configure `server.trusted_proxies` with the exact CIDR(s) of upstream reverse proxies (untrusted forwarding headers are stripped automatically), populate `server.allowed_hosts` in production to prevent arbitrary `Host`-header cache-key churn, keep `server.disable_core_dumps = true`, and bind `[admin]` to loopback/private interfaces with `admin.auth_token_file` (mode `0600`/`0440`), `admin.require_metrics_auth = true`, and optional admin TLS/mTLS.

---

## Thread-per-Core Event Loop

- **Worker Pinning & Auto-Sizing**: `SO_REUSEPORT` listeners pinned across `N` independent `epoll` workers. Setting `server.workers = 0` auto-detects effective CPUs via `min(hardware_concurrency, sched_getaffinity, cgroup v2 cpu.max / cgroup v1 cfs_quota_us)`. With `server.cpu_affinity = true`, workers pin to distinct physical cores before SMT siblings.
- **Zero-Lock Hot Path & O(1) Timer Wheel**: Zero-copy `HttpParser` + keep-alive `Host` memoization, worker-local non-atomic `RuntimeSnapshot` pinning, cache-line-isolated `Reactor` wakeups, an intrusive 2-level hierarchical timing wheel (`O(1)` arm/update/unlink, `O(expired)` per 250ms tick with zero O(N) sweep jitter across 10,000+ idle connections), optimistic write-first delivery, pointer-stable `FdSlot`s with generation-tagged `FdToken` handles, and cache-line-aligned `WorkerStats` counters (hot L0 counters packed into CL0–CL2).
- **Modular Transport & Native `ClientSink` Seam**: `PlainTcpTransport` and optional `TlsTransport` share a unified `net::Transport` interface, while `ClientConn` supports an optional native `ClientSink*` (`H2StreamSink` for HTTP/2 streams — zero HTTP/1.1 text re-serialization and zero-copy `data_source_read_cb` reads from pinned `StoredResponse`s) with a direct non-virtual single-`send()` fast path for HTTP/1.1 (`sink_ == nullptr`). `BackgroundReval` shares the exact same `ClientConn` upstream FSM with zero duplicated connect/TLS/304/retry code.

---

## 3-Tier Hierarchical Cache Engine (L0 + L1 + L2)

### L0 Hot Cache (Per-Worker, Lock-Free)

- Flat open-addressed thread-local Clock cache (`<= 64 KiB` bodies by default) using single-slab `LocalResponse` allocations and non-atomic `LocalResponsePtr` reference counting.
- Bounded by both `max_bytes_per_worker` and `max_entries_per_worker` (preventing clone RSS inflation under skewed Zipf workloads) with periodic stale-epoch reaping.
- Per-worker 2-hit local admission filter prevents one-hit tail keys from churning L0.
- Inline 256 B wire-prefix headroom enables direct single-`::send()` zero-copy delivery, with range-checked per-second `Date`/`Age` prefix caching (zero division or heap allocations on hot ticks).
- Synchronized across workers via an **8,192-bucket cache-line-aligned `InvalEpochTable`** providing zero-broadcast linearizable RFC 9111 §4.4 invalidation and admin purges.

### L1 RAM Cache (Shared 64-Shard S3-FIFO)

- Byte-budgeted **S3-FIFO** (`Small` / `Main` / lazy open-addressed `Ghost` queues) across a configurable power-of-2 shard count (default 64, range `[1, 256]`) with zero startup RSS, O(1) ring clear on erase, compact 16 B `PrimaryBucket` for single-variant keys, and an adaptive Small floor.
- Concurrent reads via `std::shared_mutex`, pre-hashed keyed SipHash-1-3 indexing, single-buffer wire headers, per-variant RFC 9111 `Vary` indexing with automatic schema-change eviction, and bounded `HitForMiss` negative markers.
- O(K) `Surrogate-Key` tag index with O(1) swap-pop unlinking and zero-copy soft-purge (`shared_ptr<const std::byte[]>` with monotonic age clamping).
- Immutable response delivery via 16 KiB-coalesced `::send()` / 2-`iovec` `writev`.

### L2 Optional Disk / NVMe Tier (Format v4)

- Pre-allocated (`posix_fallocate`) segmented append-only ring log (`dir_mode` restricted to `0700`/`0750`/`0770`, opened via `O_DIRECTORY | O_NOFOLLOW` + `openat` + uid/mode verification).
- **Integrity, Crash Durability & Recovery**: 3-way parallel hardware SSE4.2 / `consteval` CRC32C checksums on every record, configurable `cache.l2.sync_mode` (`none` | `tombstones` default | `batch`) issuing `fdatasync()` on segment init/wrap and purge tombstones, a dedicated high-priority `tombstone_queue_` drained before data writes, startup torn-tail recovery, durable `TOMB` invalidation tombstones (exact URI, soft-purge `kTombstoneSoftFlag`, prefix, and restart `HEAD`-invalidation hydration), and `BulkPurgeFence` generation fencing between L1 demotions and L2 tag/prefix purges.
- **Indexing & Write-Amplification Control**: `std::shared_mutex` compact `L2Index` with single-schema `Vary` enforcement, byte-capped `Surrogate-Key` tag index (`max_tag_index_bytes`), per-segment reverse tracking for `O(wrapped_seg)` wrap-time pruning, 2-hit L2→L1 promotion filter, and exact `(seg_id, generation)` resident-slot write deduplication (-99.5% write amplification with automatic near-wrap ring rescue).
- **Async Disk I/O Pool**: Bounded 1-writer (batched `pwrite`) + hash-partitioned `K`-reader `DiskIoPool` with inline-key `ReadJob`s, per-reader private Dekker slots, zero-alloc batched inbox posting, `POSIX_FADV_DONTNEED`, I/O/CRC/tombstone observability counters + rate-limited error logs, and C++23 `std::atomic::wait` (`seq_cst`) race-free segment wrap.

---

## Request Coalescing (Singleflight)

- 64-shard flat open-addressed `CoalesceTable` with shard-encoded monotonic `flight_id`, pre-hashed `Vary`-hint keying, and `leader_gen` ABA protection.
- Collapses concurrent cold misses to a single origin fetch; post-invalidation `RetryLookup` re-coalescing prevents origin stampedes on epoch mismatches.
- Zero-alloc batched per-worker wakeups, early uncacheable fan-out, sticky-deadline orphan leader detach (`orphan_fetch_timeout`), race-free `PromotedToLeader` failover if a leader disconnects, bounded `max_waiters_per_flight` and `max_inflight_fetch_bytes`, and safe waiter cancellation.

---

## RFC Semantics, Routing & Protocols

### RFC 9111 / 9112 / 9211 / 5861 / 9213 Caching Semantics

- **Freshness & Targeting Precedence**: RFC 9213 `CDN-Cache-Control` > `Surrogate-Control` > `Cache-Control` (`s-maxage`, `max-age`, `must-understand`, `no-cache`, `no-store`, `private`) > `Expires` > per-route `default_ttl` (clamped by `min_ttl` / `max_ttl`) > optional heuristic freshness, with accurate `Age` tracking.
- **Stale Serving (RFC 5861)**: `stale-while-revalidate` (singleflight-deduped background conditional revalidation) and `stale-if-error` (serve stale on upstream 5xx, connection error, or timeout, protected from 5xx eviction and fanned out to coalesced waiters).
- **Conditional Requests, Zero-Copy `206` Range & Variants**: `Vary` variant selection with `Vary: *` and proxy-rewritten `Vary` safety, `ETag`/`Last-Modified` conditional `304` revalidation (forbidding weak→strong ETag upgrades and multi-ETag spoofing), client `If-None-Match` / `If-Modified-Since` / `If-Match` (`304`/`412`), zero-copy **RFC 9110 `206 Partial Content` / `416 Range Not Satisfiable` / `If-Range`** sub-range serving directly from cached complete `200` objects (`cache.serve_range_from_cache = true`, across both HTTP/1.1 and native HTTP/2), `HEAD`-from-`GET` & large-`Content-Length` `HEAD` caching, `Range` + `only-if-cached` (`206`/`416` on hit, `504` on miss), `Authorization` & `Set-Cookie` safety (`no_store` default), and §4.4 unsafe-method invalidation (`POST`/`PUT`/`PATCH`/`DELETE`, including percent-encoded relative `Location` resolution).
- **Per-Route Query-String Cache-Key Normalization**: Live-reloadable `query_key_mode` (`raw`, `strip_all`, `strip_list`, `allow_list`), `query_strip_params`, `query_allow_params`, and `query_sort_params` (using `std::stable_sort` to preserve duplicate parameter order). Upstream requests still forward the verbatim client target URI, while §4.4 invalidations and `POST /purge` canonicalize and normalize against the matching route policy.
- **Observability Headers & Async Logging**: RFC 9211 `Cache-Status` (`httpccache; hit`, `httpccache; hit; detail="l2-hit"`, `httpccache; fwd=miss; collapsed; stored`, `httpccache; fwd=bypass`, etc.), `Server-Timing` (gated on `cache_status_header`), cross-client isolated `X-Request-Id` (emitted on the wire only when the client sent `X-Request-Id` or `server.emit_request_id_header = true`, keeping `server.access_log = true` on the single-`send()` L0 inline fast path) / W3C `traceparent` correlation, and a non-blocking bounded async structured logger (`server.access_log = true` for `info`-level `comp=access` logs with automatic query-string redaction `?<redacted>` and 512 priority slots reserved for `Warn`/`Error`).

### Multi-Upstream Routing & Resilience

- Exact `Host`, `*.domain` subdomain wildcard, and longest segment-boundary prefix router (`strip_prefix` double-slash collapse) with pre-resolved `route_idx`, WCD guard, `QueryKeyPolicy`, and `max_stream_duration_ms` folded into `RouteMatch` to avoid duplicate lookups.
- Idle-progress streaming & upload timeouts (`ClientBody`, `UpstreamBody`, `ClientWrite`) refreshed on forward byte progress (throttled at 250ms, zero syscalls) with optional per-route `max_stream_duration_ms` hard cap (`0` = unlimited) and direct non-buffered streaming for `text/event-stream` (SSE) responses.
- Per-worker keep-alive `UpstreamPool` (pooling both plaintext and warm TLS 1.3 upstream sockets, isolated by canonical TLS profile SHA-256 fingerprint) with freelist-allocated cold `UpstreamTxn` state.
- Parallel non-blocking multi-IP `DnsRefresher` (`dns_refresh_interval`, bounded concurrent resolves preventing slow zones from head-of-line blocking other clusters, retaining last-known-good IPs on transient resolver failure), dedicated active `HealthChecker` (HTTP and HTTPS/mTLS probes) with idle-pool purging on failure, lock-free cross-worker shared passive circuit breaker (`SharedBackendHealth` with CAS-claimed single half-open probe), idempotent 5xx retries (`retry_on_5xx`, `max_retries`) bounded by lock-free sliding-window `ClusterRetryBudget` (`retry_budget_percent`), RFC 8305 Happy Eyeballs (`happy_eyeballs`) IPv6/IPv4 interleaving & fast alternate-family connect fallback, and **P2C EWMA** or **Round-Robin** load balancing.

### Opt-In Native TLS 1.3, mTLS & HTTP/2

- **TLS 1.3, SNI, OCSP, CRL & mTLS (`-DHTTPCCACHE_ENABLE_TLS=ON`, OpenSSL 3.x / 4.x)**: TLS 1.3 ingress (`[server.tls]`, ECDHE-only TLS 1.2 cipher suite when `min_version = "1.2"`) with `session_tickets = false` forward-secrecy default, multi-cert SNI (`[[server.tls.certificates]]` with exact & single-label `*.domain` lookup), file-backed DER OCSP stapling (`ocsp_staple_file`, bounded `<= 64 KiB` validated with `d2i_OCSP_RESPONSE`), PEM CRL revocation (`crl_file`, `admin.tls_crl_file`, `upstream.tls_crl_file` enforcing `X509_V_FLAG_CRL_CHECK | X509_V_FLAG_CRL_CHECK_ALL`), optional client-CA mTLS, zero-downtime `SIGHUP` hot-reload + automatic TLS/SNI/OCSP/CRL file watcher (`auto_reload_interval_ms`), minimum-expiry `httpccache_tls_cert_not_after_seconds` gauge across default + SNI + admin certs, and upstream HTTPS/mTLS (`tls`, `tls_sni`, `tls_ca_file`, `tls_crl_file`, strict SAN `tls_verify`, `tls_client_cert`/`tls_client_key`).
- **HTTP/2 Ingress & Multiplexed Upstream Pooling (`-DHTTPCCACHE_ENABLE_H2=ON`, requires TLS, links `libnghttp2`)**: ALPN `h2` / `http/1.1` negotiation, native `H2StreamSink` feeding structured requests/responses directly into `ClientConn` (zero HTTP/1.1 translation, zero-copy cached `200`/`206` body reads), RFC 9113 §6.8 two-phase `GOAWAY` graceful drain, plus opt-in per-worker multiplexed `H2UpstreamPool` (`upstream.http2 = true` with `upstream.tls = true`, `SETTINGS` concurrency spillover, manual flow control, `GOAWAY` graceful retirement, SIGHUP TLS-profile purge, and transparent ALPN `http/1.1` fallback).
- **Opt-In WebSocket `101` Tunneling (`route.allow_websocket`)**: Disabled by default (`Upgrade` stripped, upstream `101` rejected as `502`). When `route.allow_websocket = true` on an HTTP/1.1 route, valid RFC 6455 upgrade requests bypass cache and upstream pooling (fresh socket only) and, on upstream `101 Switching Protocols`, transition into a non-blocking backpressured bidirectional byte tunnel (`State::Tunneling`) with idle-progress timeouts and optional `max_stream_duration_ms`.

### Hardened Admin Plane & Operational Signals

- Dedicated `[admin]` HTTP or HTTPS/mTLS server exposing `/healthz` (worker-heartbeat liveness), policy-aware `/readyz` (always checking drain state and worker heartbeats, plus live-reloadable `admin.readiness_policy`: `drain_only`, `any_cluster`, `all_clusters`, or `required_clusters` using per-upstream `required_for_readyz`), Prometheus `0.0.4` `/metrics` (15-bucket split hit/miss latency histograms, status classes, per-route/upstream SLIs, L2/H2/TLS/logger gauges, optional `require_metrics_auth`), and Bearer-authenticated, bounded per-IP SipHash token-bucket rate-limited (capped at 1024 IPs with LRU eviction) `POST /purge` supporting **hard & soft purge** (`X-Purge-Mode: soft`), **prefix purge** (`X-Purge-Prefix`), **`Surrogate-Key` tag purge**, and **JSON batch purge** (up to 256 deduplicated ops / 64 KiB body / 16 unique prefixes).
- **Signals**:
  - `SIGHUP`: Parses & validates config, atomically swaps `RuntimeSnapshot` across all workers (and reloads admin TLS context), logs warnings for restart-only fields, and safely rejects invalid configs with zero traffic disruption.
  - `SIGUSR1`: Emits a single-line logfmt `comp=stats` summary aggregating all per-worker counters.
  - `SIGTERM` / `SIGINT`: Stops accepting new connections, flips `/readyz` to `503`, drains active requests (and sends two-phase H2 `GOAWAY`) up to `server.shutdown_grace`, flushes L2 cleanly, logs final stats, and exits `0`.

---

## Security Hardening

### Compiler, Linker & Memory Hygiene

Built with `HTTPCCACHE_HARDENING=ON` (default):

| Control | Flag / Mechanism |
| :--- | :--- |
| Full RELRO & immediate binding | `-Wl,-z,relro,-z,now` |
| Position-Independent Executable | `-fPIE` + `-pie` |
| Non-executable stack | `-Wl,-z,noexecstack` |
| Stack protection | `-fstack-protector-strong`, `-fstack-clash-protection` |
| Uninitialized variable zeroing | `-ftrivial-auto-var-init=zero` |
| Control-flow integrity | `-fcf-protection=full` (Intel CET on `x86_64`), `-mbranch-protection=standard` (BTI+PAC on `aarch64`) |
| Runtime bounds & libc checks | `-D_FORTIFY_SOURCE=3`, `-D_GLIBCXX_ASSERTIONS` |
| Hash-flooding defense | Keyed SipHash-1-3 (`getrandom`) for cache keys & canonical 17-byte IPv4/IPv6 per-IP maps |
| Secret & core-dump hygiene | `PR_SET_DUMPABLE=0` (`server.disable_core_dumps = true`), `explicit_bzero` (`secure_zero.hpp`) & `OPENSSL_cleanse()` on auth tokens/TLS keys, zero-TOCTOU `O_NONBLOCK` + uid/mode (`<= 0640`) checks |

### HTTP/1.1 Smuggling, WCD & HTTP/2 DoS Controls

- **Smuggling-Resistant RFC 9112 Parser**: SIMD `memchr` line scanning, strict CRLF, RFC 9112 §7.1.1 chunk-extension ABNF validation; rejects `TE + CL`, HTTP/1.0 `TE`, duplicate `Content-Length`, `204`/`1xx` with `CL`/`TE`, `101`, obs-fold, `NUL`/CTL injection, `TRACE`/`CONNECT`, leading/double-dot `Host` (plus trailing FQDN dot canonicalization), and unconditional `%00`/`%2f`/`%5c`/`/..;/` traversal sequences.
- **Header & Forwarding Isolation**: Strips `Connection`-nominated headers safely without allowing stripping of protected end-to-end/`Vary` headers, strips `HTTP2-Settings` hop-by-hop headers, strips untrusted client-IP & forwarding headers (`X-Forwarded-*`, `True-Client-IP`, `CF-Connecting-IP`, `X-Original-*`, etc.) with dual-stack IPv4-mapped IPv6 CIDR normalization, blocks untrusted absolute-form scheme spoofing, strips origin-echoed `X-Request-Id` from cached/passthrough responses, enforces RFC 9112 §9.6 early-response drain & unconsumed-body keep-alive close, and uses `MSG_PEEK` idle-pool liveness checks.
- **Web Cache Deception (WCD) Protection**: Blocks `route.default_ttl` / `min_ttl` synthesis on `Cookie`-bearing requests unless explicitly opted in via `route.allow_ttl_synthesis_with_cookie = true`.
- **Native O(1) L7 Edge Shield (`src/shield/`, `[shield]` & `server.strict_edge`)**:
  - **Pre-TLS Accept Gate & IPv6 `/64` Bucketing**: Canonical `shield::ClientNetKey` normalizes IPv4/IPv4-mapped IPv6 to `/32` and masks native IPv6 to `shield.ipv6_prefix_len` (default `/64`), shared across both `server.max_connections_per_ip` and `[shield]` ACL/rate-limit tables to close IPv6 `/128` cap evasion. Pre-TLS `check_accept()` drops `ip_denylist` peers before TLS handshakes (`ip_allowlist` overrides denylist); `consume_tls_handshake()` caps per-prefix TLS handshakes.
  - **Per-Worker Fixed-Capacity GCRA Rate Limiter**: `shield::WorkerRateLimiter` allocates a single open-addressed SipHash-1-3 table per worker (`48 B/slot`, `1.50 MiB` at default `32,768` slots, zero steady-state allocations, bounded 16-probe Clock/LRU eviction) tracking nanosecond GCRA buckets for TLS handshakes, L7 request RPS (`429 Too Many Requests` + `Retry-After`), and 4xx error-burst feedback (`record_4xx` / `check_4xx_throttle`).
  - **Declarative Zero-Regex L7 Rules & Shadow Mode**: `shield::CompiledShieldPolicy` compiles up to 128 live-reloadable rules per `RuntimeSnapshot` matching `route_prefix`, `deny_methods`/`allow_methods`, `path_prefixes`/`path_contains`, case-insensitive `header_name`/`header_contains`/`header_missing`, `user_agent_contains`, `max_query_bytes`, and `max_content_length` (`403`/`405`/`429`). Global or per-rule `mode = "detect"` logs `comp=shield` at `info` level (never saturating `Warn`/`Error` priority slots) and increments `httpccache_shield_shadow_matches_total` without blocking.
  - **Strict Edge Posture (`server.strict_edge = true`)**: Startup fail-closed config validation requiring `max_connections_per_ip > 0`, non-empty `allowed_hosts` with wildcard `"*"` routes, `auto_reload_interval_ms > 0` when TLS is enabled, TLS + auth/mTLS on off-loopback `[admin]`, and `tls_verify = true` on all HTTPS upstreams.
- **HTTP/2 & Connection Abuse Controls**: Per-worker `max_connections_per_ip` (with IPv6 `/64` prefix bucketing) and `max_total_h2_streams` (`REFUSED_STREAM`), pre-ACK `MAX_CONCURRENT_STREAMS` & 5s `SETTINGS ACK` timeout, manual flow control (`no_auto_window_update`), `client_header_timeout` on deferred bodyless streams, RFC 9113 header/trailer validation, and automatic `GOAWAY(ENHANCE_YOUR_CALM)` protection against Rapid Reset (CVE-2023-44487), MadeYouReset (CVE-2025-8671), CONTINUATION, and PING/SETTINGS control-frame floods.

---

## Build Presets & Verification Matrix

### All 14 CMake Presets (`CMakePresets.json`)

| Preset | Build Type / Flags | TLS (`OpenSSL`) | HTTP/2 (`nghttp2`) | Purpose |
| :--- | :--- | :---: | :---: | :--- |
| `release` | `-O3 -DNDEBUG` + LTO + hardening | OFF | OFF | Default zero-dep production binary |
| `debug` | `-O0 -g3 -D_GLIBCXX_ASSERTIONS` | OFF | OFF | Local debugging |
| `asan-ubsan` | `-O1 -g -fsanitize=address,undefined` | OFF | OFF | Memory & UB safety verification |
| `tsan` | `-O1 -g -fsanitize=thread` | OFF | OFF | Data-race & lock-order verification |
| `gcc-analyzer` | `-O2 -g -fanalyzer` (`-Werror`) | OFF *(CI enables TLS+H2)* | OFF *(CI enables TLS+H2)* | GCC static analysis |
| `coverage` | `-O0 -g --coverage` | OFF *(CI enables TLS+H2)* | OFF *(CI enables TLS+H2)* | `gcov` line coverage |
| `debug-tls` | Inherits `debug` | ON | OFF | TLS debugging |
| `release-tls` | Inherits `release` | ON | OFF | TLS production build |
| `asan-tls` | Inherits `asan-ubsan` | ON | OFF | TLS ASan/UBSan verification |
| `tsan-tls` | Inherits `tsan` | ON | OFF | TLS ThreadSanitizer verification |
| `debug-h2` | Inherits `debug` | ON | ON | TLS + HTTP/2 debugging |
| `release-h2` | Inherits `release` | ON | ON | Edge TLS 1.3 + HTTP/2 production build |
| `asan-h2` | Inherits `asan-ubsan` | ON | ON | TLS + HTTP/2 ASan/UBSan verification |
| `tsan-h2` | Inherits `tsan` | ON | ON | TLS + HTTP/2 ThreadSanitizer verification |

CI (`.github/workflows/ci.yml`) additionally builds and verifies a **Clang C++23 + `clang-tidy`** release lane with TLS + HTTP/2 enabled.

### Test, Fuzz & Conformance Coverage

- **14–17 CTest Targets**:
  - Unit & property suites: `test_util`, `test_config`, `test_shield`, `test_http_parser`, `test_http_smuggling`, `test_cache_policy`, `test_cache_l1_l2`, `test_cache_properties` (randomized S3-FIFO/L0 property tests), `test_singleflight`, `test_net_upstream`, `test_admin`.
  - Fuzz & FSM suites: `test_fuzz_smoke` (5 differential fuzzers — `HttpParser`, `TomlConfig`, `CachePolicy/CDN/Surrogate/WCD`, `L2Recovery v4`, `AdminRequest` + opt-in `H2Frames`) and `test_client_conn_fsm` (deterministic partial-I/O fault-injecting `ClientConn` FSM fuzzer built with `HTTPCCACHE_FAULT_INJECTION`, adding zero production overhead).
  - End-to-end integration suites: `test_proxy_loopback` (including `206`/`416`/`If-Range` and WebSocket `101` tunneling), plus opt-in `test_tls` (TLS 1.3/mTLS, SNI multi-cert, OCSP stapling, CRL revocation, key hygiene, cert expiry, `SIGHUP` & automatic file-watcher rotation), `test_h2` (native `H2StreamSink`, zero-copy `206` over H2, upstream H2 multiplexing & ALPN fallback, stream caps, POST invalidation, RFC 9113 & CVE-2023-44487 hardening, two-phase `GOAWAY` drain), and `test_h2_upstream` (multiplexed `H2UpstreamPool` unit/integration suite).
- **100-Case Black-Box RFC 9111 & Security Conformance Suite (`T01`–`T100`)**:
  - Run against real sockets (`tests/conformance/run_conformance.py`) across `release`, `asan-ubsan`, and `tsan` binaries.
  - Covers freshness, `Vary` & schema-change eviction, `304`/`412` conditionals, `HEAD`-from-`GET` & large `HEAD`, `Range` + `only-if-cached`, `Authorization`/`Set-Cookie`, WCD cookie guard (`T84`), §4.4 invalidation, smuggling/traversal/route-bypass/spoofing defense, `*.domain` wildcard + `strip_prefix`, thundering-herd & `RetryLookup` collapse, L2 persistence & tombstones across restart, Admin SLIs/auth/rate-limiting (`T82`–`T83`), `access_log` correlation (`T85`, `T93`), per-route query-key normalization (`T86`), soft-purge + SWR (`T87`), host-scoped prefix purge (`T88`), JSON batch purge (`T89`), `drain_only` `/readyz` + SIE (`T90`), idempotent 5xx retries (`T91`), idle-progress SSE streaming (`T92`), native `[shield]` IP ACL / shadow mode / metrics (`T94`), per-IP RPS `429` + `Retry-After` & allowlist bypass (`T95`), declarative L7 rules + live `SIGHUP` reload (`T96`), `server.strict_edge` config enforcement (`T97`), zero-copy `206`/`416`/`If-Range` cache serving (`T98`), opt-in WebSocket `101` bidirectional tunneling & default rejection (`T99`), `serve_range_from_cache = false` origin fallback & `--version` (`T100`), `--healthcheck`, `SIGHUP`, `SIGUSR1`, and `SIGTERM` graceful drain.

```bash
# Run core verification presets locally
for preset in debug release asan-ubsan tsan gcc-analyzer; do
    cmake --preset "$preset" && cmake --build --preset "$preset" -j
    ctest --preset "$preset" --output-on-failure
done

# Run 100-case black-box conformance suite
python3 tests/conformance/run_conformance.py --binary build/release/httpccache
python3 tests/conformance/run_conformance.py --binary build/asan-ubsan/httpccache
setarch x86_64 -R python3 tests/conformance/run_conformance.py --binary build/tsan/httpccache
```

---

## Repository Layout

```text
├── .github/workflows/
│   ├── ci.yml            # SHA-pinned GCC 6-preset + gcov, Clang+clang-tidy, TLS+H2, Helm, Docker, 100-case conformance
│   ├── fuzz.yml          # PR & nightly 5-target libFuzzer + corpus caching
│   └── release.yml       # Multi-arch GHCR, Trivy, Syft SBOM, Cosign, SLSA, CPack & Helm OCI
├── CHANGELOG.md          # Release history through v3.0.0
├── CMakeLists.txt        # CMake 3.25+ build, libFuzzer targets, GNUInstallDirs install & CPack (TGZ/DEB/RPM)
├── CMakePresets.json     # 14 presets (core, TLS, H2, ASan/UBSan, TSan, analyzer, coverage)
├── Dockerfile            # Multi-stage Debian Trixie & optional Distroless hardened images (opt-in ENABLE_TLS/ENABLE_H2)
├── config/
│   ├── httpccache.example.toml
│   └── httpccache.local-multi.toml
├── deploy/
│   ├── helm/httpccache/  # Kubernetes Helm chart (Deployment/StatefulSet, PDB, ServiceMonitor, probes)
│   ├── monitoring/       # PrometheusRule alerts (prometheus-rules.yaml)
│   └── systemd/          # Hardened systemd unit (httpccache.service)
├── docker/
│   ├── docker-compose.yml
│   ├── httpccache.docker.toml
│   └── demo_backend.py   # Zero-dep multi-endpoint demo origin
├── docs/
│   ├── ARCHITECTURE.md   # Deep technical internals, hardening, build/test matrix & repo layout
│   ├── BENCHMARKS.md     # Official benchmark results, environment, methodology & reproduction
│   ├── HOWTO.md          # Step-by-step local, Admin, TLS/H2, Helm, Docker, systemd & debug guide
│   └── RUNBOOK.md        # Production SRE incident response & recovery runbook
├── src/
│   ├── main.cpp
│   ├── util/             # Layer 0: Error, UniqueFd, Clock, SipHash, Buffer, Logger, WorkerStats, SecureZero
│   ├── config/           # Layer 1: Hand-parsed TOML, unit parsers, validation, SIGHUP Reloader
│   ├── http/             # Layer 1: RFC 9112 parser/serializer, RFC 9110 Range/If-Range, HTTP-date, Cache-Control
│   ├── shield/           # Layer 1: Zero-dep O(1) L7 shield policy compiler & per-worker GCRA rate limiter
│   ├── cache/            # Layer 2: L0 Clock, L1 64-shard S3-FIFO, L2 v4 ring-log, Singleflight, RFC 9111 policy
│   ├── net/              # Layer 2: Transport seam, optional OpenSSL TLS, Socket, TimerHeap, epoll Reactor, SignalWatcher
│   ├── upstream/         # Layer 3: Host+prefix Router, active/passive HealthChecker, DnsRefresher, UpstreamPool, H2UpstreamPool
│   ├── admin/            # Layer 3: Dedicated Admin HTTP/HTTPS server (/healthz, /readyz, /metrics, /purge)
│   └── proxy/            # Layer 4: RuntimeSnapshot, Worker, ClientConn/Http2ClientSession state machines, Server
├── tools/
│   ├── bench_origin.cpp  # Zero-dep multi-threaded epoll origin server
│   └── loadgen.cpp       # Zero-dep multi-threaded epoll HTTP/1.1 load generator
├── bench/
│   ├── run_bench.py      # Reproducible benchmark orchestrator
│   └── results.json      # Recorded benchmark output
└── tests/
    ├── test_framework.hpp
    ├── unit/
    ├── fuzz/             # Differential & smoke fuzzers (HTTP, TOML, Policy/WCD, L2 v4, Admin, H2)
    ├── integration/
    └── conformance/      # 100-case black-box RFC 9111 + RFC 5861 + Range + WS + security + shield + ops runner (T01-T100)
```
