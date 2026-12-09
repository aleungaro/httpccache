# httpccache

A high-performance **C++23 HTTP/1.1 & opt-in HTTP/2 / TLS 1.3 caching reverse proxy** for Linux (`v2.2.1`).

The default build is **100% zero-dependency** — built strictly on the C++23 standard library and Linux/POSIX syscalls (`epoll`, `SO_REUSEPORT`, `timerfd`, `eventfd`, `signalfd`, `pread`/`pwrite`, `writev`, `getrandom`). Optional compile-time flags add native OpenSSL **TLS 1.3 ingress + upstream HTTPS/mTLS** (`-DHTTPCCACHE_ENABLE_TLS=ON`) and **HTTP/2 ingress multiplexing** via `libnghttp2` (`-DHTTPCCACHE_ENABLE_H2=ON`).

---

## Highlights

- **Thread-per-Core Event Loop**: `SO_REUSEPORT` listeners pinned across `N` independent `epoll` workers (container/cgroup-aware auto worker detection + physical-core-first `cpu_affinity`), zero-copy `HttpParser` + keep-alive `Host` memoization, worker-local non-atomic `RuntimeSnapshot` pinning, cache-line-isolated `Reactor` wakeups, optimistic write-first delivery, pointer-stable `FdSlot`s with generation-tagged `FdToken` handles, and zero cross-worker locks on the hot path.
- **3-Tier Hierarchical Cache Engine (L0 + L1 + L2)**:
  - **L0 Hot Cache (Per-Worker, Lock-Free)**: Flat open-addressed thread-local Clock cache (`<= 64 KiB` bodies, single-slab `LocalResponse` allocations, `max_entries_per_worker` entry cap + periodic stale-epoch reaping, per-worker 2-hit local admission filter preventing tail-key cloning, inline 256 B wire-prefix headroom for direct single-`::send()` zero-copy delivery, range-checked per-second prefix caching with zero division/allocations, non-atomic `LocalResponsePtr`) synchronized across workers by an 8,192-bucket cache-line-aligned `InvalEpochTable` for zero-broadcast linearizable RFC 9111 §4.4 invalidation.
  - **L1 RAM Cache (Shared 64-Shard S3-FIFO)**: Byte-budgeted `Small`/`Main`/lazy open-addressed `Ghost` queues (zero startup RSS, O(1) ring clear on erase, compact 16 B `PrimaryBucket` for single-variant keys, adaptive Small floor) with `std::shared_mutex` concurrent reads, pre-hashed keyed SipHash-1-3 indexing, single-buffer wire headers, per-variant RFC 9111 `Vary` indexing with schema-change eviction, bounded `HitForMiss` markers, and isolated 16 KiB-coalesced `::send()` / 2-`iovec` `writev` immutable delivery.
  - **L2 Optional Disk/NVMe Tier**: Pre-allocated (`posix_fallocate`) segmented append-only ring log (`0700`/`0750`/`0770` + `O_DIRECTORY|O_NOFOLLOW` + `openat` + uid/mode verification, Format v4) with 3-way parallel hardware SSE4.2 / `consteval` CRC32C checksums, `std::shared_mutex` compact `L2Index` with single-schema `Vary` enforcement, byte-capped `Surrogate-Key` tag index (`max_tag_index_bytes`), wrap-time pruning, 2-hit L2→L1 promotion filter, exact `(seg_id, generation)` resident-slot write deduplication (-99.5% write amplification with automatic near-wrap ring rescue), durable `TOMB` invalidation tombstones + restart `HEAD`-invalidation hydration, startup torn-tail recovery, bounded 1-writer (batched `pwrite`) + hash-partitioned `K`-reader `DiskIoPool` with inline-key `ReadJob`s, per-reader private Dekker slots, zero-alloc batched inbox posting, `POSIX_FADV_DONTNEED`, I/O/CRC/tombstone observability counters + rate-limited error logs, and C++23 `std::atomic::wait` (`seq_cst`) race-free segment wrap.
- **Request Coalescing (Singleflight)**: 64-shard flat open-addressed `CoalesceTable` with shard-encoded monotonic `flight_id`, pre-hashed `Vary`-hint keying, `leader_gen` ABA protection, post-invalidation `RetryLookup` re-coalescing (preventing origin stampedes on epoch mismatches), zero-alloc batched per-worker wakeups, early uncacheable fan-out, sticky-deadline orphan leader detach, race-free `PromotedToLeader` failover, and safe waiter cancellation — collapsing thundering herds to a single origin fetch.
- **RFC 9111 / 9112 / 9211 / 5861 / 9213 Compliance & Security Hardening**:
  - Core RFC 9111 freshness (`s-maxage`, `max-age`, `Expires`, `must-understand`, heuristic freshness, `Age`), RFC 9213 `CDN-Cache-Control` / `Surrogate-Control` targeting, per-route TTL overrides (`default_ttl` / `min_ttl` / `max_ttl`) with Web Cache Deception (WCD) protection (blocking TTL synthesis on `Cookie`-bearing requests unless `allow_ttl_synthesis_with_cookie = true`), RFC 5861 `stale-while-revalidate` (singleflight-deduped background conditional revalidation) and `stale-if-error` (serve stale on upstream 5xx/error/timeout), O(K) `Surrogate-Key` tag purge index, `Vary` variant selection & `Vary: *` / proxy-rewritten `Vary` safety, `ETag`/`Last-Modified` conditional `304` revalidation (forbidding weak→strong upgrades and multi-ETag spoofing), client `If-None-Match`/`If-Modified-Since`/`If-Match` handling (`304`/`412`), `HEAD`-from-`GET` & large-`Content-Length` `HEAD` caching, `Range` + `only-if-cached` `504`, `Authorization` & `Set-Cookie` safety (`no_store` default), and §4.4 unsafe-method invalidation (`POST`/`PUT`/`PATCH`/`DELETE`, including percent-encoded relative `Location` resolution).
  - Smuggling-resistant RFC 9112 parser: SIMD `memchr` line scanning, strict CRLF, RFC 9112 §7.1.1 chunk-extension ABNF validation, rejects `TE + CL`, HTTP/1.0 `TE`, duplicate `Content-Length`, `204`/`1xx` with `CL`/`TE`, `101`, obs-fold, `NUL`/CTL injection, `TRACE`/`CONNECT`, leading/double-dot `Host` & trailing FQDN dot canonicalization, `Connection`-nominated stripping of protected end-to-end/Vary headers, `HTTP2-Settings` hop-by-hop stripping, untrusted client-IP & forwarding-header stripping (`X-Forwarded-*`, `True-Client-IP`, `CF-Connecting-IP`, `X-Original-*`, etc.), dual-stack IPv4-mapped IPv6 CIDR normalization, untrusted absolute-form scheme spoofing, RFC 9112 §9.6 early-response drain & unconsumed-body keep-alive close, `MSG_PEEK` idle-pool liveness verification, unconditional `%00`/`%2f`/`%5c`/`/..;/` traversal rejection, per-worker `max_connections_per_ip` & `max_total_h2_streams` abuse caps, and Linux `PR_SET_DUMPABLE=0` core-dump suppression (`server.disable_core_dumps = true`).
  - Built with `HTTPCCACHE_HARDENING=ON`: Full RELRO (`-Wl,-z,relro,-z,now`), explicit PIE (`-pie`), NX stack, `-fstack-protector-strong`, `-fstack-clash-protection`, `-D_FORTIFY_SOURCE=3`, and `-D_GLIBCXX_ASSERTIONS`.
  - Non-blocking bounded async structured logger (`server.access_log = true` for `info`-level `comp=access` logs with `req_id`, `X-Request-Id` / W3C `traceparent` correlation, `Server-Timing`, and automatic query-string redaction `?<redacted>`) plus RFC 9211 `Cache-Status` header (`httpccache; hit`, `httpccache; hit; detail="l2-hit"`, `httpccache; fwd=miss; collapsed; stored`, `httpccache; fwd=bypass`, etc.).
- **Multi-Upstream Routing & Resilience**: Exact `Host`, `*.domain` subdomain wildcard, and longest segment-boundary prefix router (`strip_prefix` double-slash collapse, per-route TTL overrides), per-worker keep-alive `UpstreamPool` (pooling both plaintext and warm TLS 1.3 upstream transports) with freelist-allocated cold `UpstreamTxn` state, periodic multi-IP DNS refresh (`dns_refresh_interval`), dedicated active `HealthChecker` (HTTP and HTTPS/mTLS probes) with idle-pool purging on failure, and dense vector-indexed per-worker passive circuit breaker with P2C EWMA or Round-Robin load balancing.
- **Opt-In Native TLS 1.3, mTLS & HTTP/2 Ingress (`v2.2.1`)**:
  - `-DHTTPCCACHE_ENABLE_TLS=ON` (OpenSSL 3.x / 4.x): TLS 1.3 ingress (`[server.tls]`) with `session_tickets = false` forward secrecy default, zero-TOCTOU private-key permission validation (`<= 0640`, K8s Secret symlink safe) with `OPENSSL_cleanse` memory hygiene, optional client-CA mTLS, zero-downtime `SIGHUP` certificate hot-reload + automatic TLS cert/key/CA file watcher (`auto_reload_interval_ms`, live-reloadable) with atomic rollback, TLS certificate expiry Prometheus gauge (`httpccache_tls_cert_not_after_seconds`), and upstream HTTPS/mTLS (`tls`, `tls_sni`, `tls_ca_file`, strict SAN `tls_verify`, `tls_client_cert`/`tls_client_key`).
  - `-DHTTPCCACHE_ENABLE_H2=ON` (requires TLS, links `libnghttp2`): ALPN `h2` / `http/1.1` negotiation, multiplexed HTTP/2 streams sharing the full L0/L1/L2/Singleflight/invalidation pipeline, per-worker `max_total_h2_streams` virtual stream cap (`REFUSED_STREAM`), RFC 9113 §6.8 two-phase `GOAWAY` graceful drain, RFC 9113 header/hop-by-hop enforcement, and CVE-2023-44487 rapid `RST_STREAM` rate limiting (`GOAWAY ENHANCE_YOUR_CALM`).
- **Hardened Admin Plane, Flexible Purge & Production Packaging**: Optional `[admin]` HTTP or HTTPS/mTLS server (`/healthz` worker-heartbeat liveness, drain- and cluster-aware `/readyz`, expanded Prometheus 0.0.4 `/metrics` with split hit/miss histograms, status classes, per-route/upstream SLIs, L2 error & logger drop counters, and reload/cert gauges, optional `require_metrics_auth`, file-backed `auth_token_file` with strict permission checks, token-bucket rate-limited & audited `POST /purge` supporting **hard & soft purge** (`X-Purge-Mode: soft` / `?mode=soft` marking entries stale for SWR/SIE), **prefix purge** (`X-Purge-Prefix` / `?prefix=`), **Surrogate-Key tag purge**, and **JSON batch purge** up to 256 ops / 64 KiB), strict hand-parsed TOML config with `--check-config`, built-in `--healthcheck <host:port>` TCP probe, non-blocking async `SIGHUP` live hot-reload, `SIGUSR1` logfmt stats dump, `SIGTERM`/`SIGINT` graceful drain, plus Helm chart, hardened `systemd` unit, Prometheus alert rules (`deploy/`), and SRE runbook ([`docs/RUNBOOK.md`](docs/RUNBOOK.md)).

---

## Architecture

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

- **Zero-Dep Internal Shield (default build, `HTTPCCACHE_ENABLE_TLS=OFF`, `HTTPCCACHE_ENABLE_H2=OFF`)**: Zero OpenSSL or nghttp2 linkage; deploy behind an edge TLS/WAF terminator on a private network or loopback interface.
- **Native Edge TLS 1.3 + HTTP/2 (`-DHTTPCCACHE_ENABLE_TLS=ON -DHTTPCCACHE_ENABLE_H2=ON`)**: Terminates client TLS 1.3 (and optional mTLS) with ALPN `h2` / `http/1.1` directly on `httpccache`, and optionally connects to HTTPS/mTLS origins.
- **Trust & Host Hardening**: Configure `server.trusted_proxies` with the exact CIDR(s) of upstream reverse proxies (untrusted forwarding headers are stripped automatically), populate `server.allowed_hosts` in production to prevent arbitrary `Host`-header cache-key churn, keep `server.disable_core_dumps = true`, and bind `[admin]` to loopback/private interfaces with `admin.auth_token_file` (mode `0600`/`0440`), `admin.require_metrics_auth = true`, and optional admin TLS/mTLS.

---

## Benchmark Results (`v1.6`)

Measured locally with the zero-dependency C++23 `bench_origin` + `loadgen` harness (`python3 bench/run_bench.py --build-dir build/release --duration-s 3 --detailed --pin-disjoint`) on a single 12-core Linux host (`x86_64`, `g++ 16.2.1`, `-O3 -flto=auto` + Full RELRO / PIE / `_FORTIFY_SOURCE=3` / stack-protector, pinning `httpccache` and `loadgen` to disjoint cores):

### Core 5-Scenario Benchmarks (`v1.6` vs `v1.5` vs `v1.0`)

| Scenario | v1.0 RPS | v1.5 RPS | **v1.6 RPS** | Throughput | **p50** | **p95** | **p99** | Errors | **Peak RSS** | Origin Reqs | Cache / Disk Breakdown |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| Direct Origin Baseline (1 KiB) | 710,136 | 658,956 | 693,560 | 770.6 MiB/s | 113 µs | 230 µs | 246 µs | 0 | — | 2,767,833 | — |
| Direct Origin Baseline (64 KiB) | 185,018 | 164,664 | 174,743 | 10.7 GiB/s | 515 µs | 970 µs | 1,191 µs | 0 | — | 697,863 | — |
| **httpccache L0 Hot Hit (1 KiB)** | 290,937 | 476,679 | **471,226** *(563k @ 4w)* | **554.6 MiB/s** | **144 µs** | **590 µs** | **1,101 µs** | **0** | **6.5 MiB** | **1** | L0=2,032,113 · L1=13 · coal=26 |
| **httpccache L0 Hot Hit (64 KiB)** | 120,120 | 109,748 | **105,504** | **6,615.2 MiB/s** | **544 µs** | **2,932 µs** | **3,772 µs** | **0** | **6.9 MiB** | **1** | L0=458,696 · L1=13 · coal=89 |
| **httpccache L1+L2 Hybrid Disk (8 KiB × 800)** | 178,914 | 259,208 | **294,260 (+13.5%)** | **2,358.9 MiB/s** | **129 µs** | **361 µs (-21%)** | **876 µs** | **0** | **11.4 MiB** | **1,523** | L1=1,343,802 · L2=380,477 · **`l2_writes=855`** |
| **Thundering Herd Collapse (200×5, 50ms origin)** | 3,403 | 3,425 | **3,366** | **4.0 MiB/s** | **51.2 ms** | **52.8 ms** | **54.2 ms** | **0** | **7.5 MiB** | **5** | 1,000 reqs → **5** origin reqs (**200× collapse**) |
| **Mixed 95/5 Zipf GET+POST Invalidation (2k keys)** | 214,983 | 355,526 | **334,774** | **377.2 MiB/s** | **169 µs** | **915 µs** | **2,057 µs** | **0** | **15.9 MiB (-46%)** | **135,742 (-31%)** | L0=524,246 · L1=564,533 · **coal=191,609 (+43%)** |

### Detailed Scaling Sweeps (`v1.6` vs `v1.5`)

| Sweep Scenario | v1.5 RPS | **v1.6 RPS** | Throughput | **p50** | **p95** | **p99** | Errors | **Peak RSS** |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Payload Sweep: **256 B** (L0 Hit, 6 workers / 96 conns) | 448,663 | **492,027 (+9.7%)** | **218.2 MiB/s** | 150 µs | 605 µs | **1,008 µs (-40%)** | 0 | **6.6 MiB** |
| Payload Sweep: **4 KiB** (L0 Hit, 6 workers / 96 conns) | 375,916 | **484,872 (+29.0%)** | **1,991.1 MiB/s** | **135 µs** | **366 µs (-57%)** | **1,069 µs** | 0 | **6.6 MiB** |
| Payload Sweep: **16 KiB** (L0 Hit, 6 workers / 96 conns) | 352,341 | **346,146** | **5,478.2 MiB/s** | **176 µs** | 720 µs | **1,497 µs** | 0 | **6.6 MiB** |
| Payload Sweep: **256 KiB** (L1 Hit, 6 workers / 96 conns) | 24,596 | **24,516** | **6,134.0 MiB/s** | **2,941 µs** | **6,847 µs (-14%)** | 12,446 µs | 0 | **6.8 MiB** |
| Concurrency Sweep: **24 conns** (1 KiB L0, 6 workers) | 423,636 | **461,435 (+8.9%)** | **543.0 MiB/s** | **39 µs** | 120 µs | **224 µs (-17%)** | 0 | **6.0 MiB** |
| Concurrency Sweep: **256 conns** (1 KiB L0, 6 workers) | 512,483 | **541,677 (+5.7%)** | **637.5 MiB/s** | **338 µs** | **723 µs (-35%)** | **2,183 µs (-21%)** | 0 | **7.7 MiB** |
| Concurrency Sweep: **512 conns** (1 KiB L0, 6 workers) | 503,930 | **523,954 (+4.0%)** | **616.6 MiB/s** | **833 µs** | **2,373 µs (-13%)** | **4,666 µs (-10%)** | 0 | **8.7 MiB** |
| Worker Scaling: **1 worker** (1 KiB L0, 96 conns) | 197,172 | **204,621 (+3.8%)** | **240.8 MiB/s** | **463 µs** | **486 µs (-22%)** | **883 µs** | 0 | **6.3 MiB** |
| Worker Scaling: **2 workers** (1 KiB L0, 96 conns) | 272,850 | **308,399 (+13.0%)** | **362.9 MiB/s** | 315 µs | **509 µs** | **691 µs (-21%)** | 0 | **6.3 MiB** |
| Worker Scaling: **4 workers** (1 KiB L0, 96 conns) | 409,872 | **563,172 (+37.4%)** | **662.8 MiB/s** | **146 µs** | **294 µs (-57%)** | **521 µs (-58%)** | 0 | **6.3 MiB** |

Reproduce on your machine:

```bash
cmake --preset release && cmake --build --preset release
python3 bench/run_bench.py --build-dir build/release --duration-s 4 --pin-disjoint
python3 bench/run_bench.py --build-dir build/release --duration-s 3 --detailed
```

---

## Quick Start

### Prerequisites

- Linux kernel `>= 5.10` (`epoll`, `SO_REUSEPORT`, `timerfd`, `eventfd`, `signalfd`, `getrandom`)
- C++23 compiler (`g++ >= 13` or `clang++ >= 17`)
- `cmake >= 3.30` and `make`
- Python 3 (stdlib only, optional — for demo backend, black-box conformance, and benchmark scripts)
- Docker & Docker Compose (optional — for the multi-endpoint container stack in [`docker/`](docker/))

> **Full Step-by-Step Guide & Production Runbook**: See [`docs/HOWTO.md`](docs/HOWTO.md) for local, multi-endpoint, Admin `/metrics`+`/purge`, TLS 1.3/mTLS/H2, Helm, Docker Compose, and `systemd` walkthroughs, and [`docs/RUNBOOK.md`](docs/RUNBOOK.md) for on-call SRE recovery procedures.

### Build

Fourteen CMake presets are provided in [`CMakePresets.json`](CMakePresets.json):
- **Zero-dep core**: `release`, `debug`, `asan-ubsan`, `tsan`, `gcc-analyzer`, `coverage`
- **Opt-in OpenSSL TLS**: `release-tls`, `debug-tls`, `asan-tls`, `tsan-tls` (`-DHTTPCCACHE_ENABLE_TLS=ON`)
- **Opt-in OpenSSL TLS + nghttp2 HTTP/2**: `release-h2`, `debug-h2`, `asan-h2`, `tsan-h2` (`-DHTTPCCACHE_ENABLE_TLS=ON -DHTTPCCACHE_ENABLE_H2=ON`)

```bash
# Default zero-dependency build
cmake --preset release && cmake --build --preset release

# Optional TLS 1.3 + HTTP/2 build (requires OpenSSL >= 3.0 & libnghttp2)
cmake --preset release-h2 && cmake --build --preset release-h2

# Install binary + example config or package a tarball via CPack
cmake --install build/release --prefix /usr/local
cpack --config build/release/CPackConfig.cmake -G TGZ
```

### Validate Configuration & Run

```bash
# Inspect version
./build/release/httpccache --version

# Validate configuration before starting or reloading
./build/release/httpccache --check-config config/httpccache.example.toml

# Run proxy (add --log-level debug to trace every request, cache hit/miss, promotion, invalidation & failover)
./build/release/httpccache --config config/httpccache.example.toml
./build/release/httpccache --config config/httpccache.local-multi.toml --log-level debug

# Or launch the multi-endpoint Docker Compose stack (httpccache + api-1 + api-2 + static-app)
docker compose -f docker/docker-compose.yml up --build
```

### Operational Signals

| Signal | Behavior |
| :--- | :--- |
| `SIGHUP` | Parses & validates config file; atomically swaps `RuntimeSnapshot` across all workers for live-reloadable settings (routes, upstreams, timeouts, cache policy, log level) and logs warnings for restart-only fields (`listen`, `workers`, `l1.shards`, `l2.dir`). Invalid configs are rejected safely with zero disruption. |
| `SIGUSR1` | Emits a single-line logfmt `comp=stats` summary aggregating all cache-line-aligned per-worker counters (`requests`, `l0_hits`, `l1_hits`, `l2_hits`, `misses`, `reval_304`, `coalesced`, `bypasses`, `invalidations`, `upstream_err`, `client_err`, `evict_small`, `evict_main`, `l2_writes`, `l2_drops`, `l2_sheds`). |
| `SIGTERM` / `SIGINT` | Stops accepting new connections, drains active requests up to `server.shutdown_grace`, shuts down the L2 disk pool cleanly, logs final stats, and exits `0`. |

---

## Configuration Reference

See [`config/httpccache.example.toml`](config/httpccache.example.toml) for a fully documented configuration covering:

- `[server]` & `[server.tls]` — `listen`, `workers` (`0` = auto-detect effective CPUs via `min(hardware_concurrency, sched_getaffinity, cgroup v2 cpu.max / cgroup v1 cfs_quota_us)`), `reuseport`, `cpu_affinity`, `backlog`, `shutdown_grace`, `log_level`, `max_total_h2_streams`, `max_connections_per_ip`, `access_log`, `disable_core_dumps`, plus opt-in TLS/H2 (`enabled`, `cert_file`, `key_file`, `min_version`, `client_ca_file`, `require_client_cert`, `http2`, `max_concurrent_streams`, `session_tickets`, `auto_reload_interval_ms`)
- `[admin]` — `enabled`, `listen`, `auth_token` or `auth_token_file`, `require_metrics_auth`, `purge_rate_limit_per_sec`, `tls_enabled`, `tls_cert_file`, `tls_key_file`, `tls_client_ca_file` (`/healthz`, `/readyz`, `/metrics`, Bearer-authenticated & rate-limited `POST /purge`)
- `[limits]` — request line/header/body caps, per-worker connection limits, client header/body/write/idle timeouts
- `[cache]`, `[cache.l0]`, `[cache.l1]`, `[cache.l2]` — budgets, S3-FIFO shard count, L0 object & entry caps (`max_entries_per_worker`), SWR/SIE (`stale_while_revalidate_enabled`, `stale_if_error_enabled`), `Surrogate-Key` bounds (`max_tags_per_object`, `max_tag_length`), optional L2 segmented ring log settings including `max_tag_index_bytes` and `dir_mode` (`0700`/`0750`/`0770`), `set_cookie_policy`, `Vary` bounds, singleflight limits
- `[[upstreams]]` — backend pools, `p2c_ewma` / `round_robin` balancing, active HTTP/HTTPS health probes, passive failure ejection, `dns_refresh_interval`, and opt-in upstream HTTPS/mTLS (`tls`, `tls_sni`, `tls_ca_file`, `tls_verify`, `tls_client_cert`, `tls_client_key`)
- `[[routes]]` — `host` (`exact`, `*.domain` subdomain wildcard, `*`) and segment-boundary `prefix` routing with `strip_prefix`, per-route `cache_enabled`, per-route TTL overrides (`default_ttl`, `min_ttl`, `max_ttl`), WCD cookie guard (`allow_ttl_synthesis_with_cookie`), and per-route cache-key query normalization (`query_key_mode`, `query_strip_params`, `query_allow_params`, `query_sort_params`)

Unknown TOML keys and invalid invariants (such as `cache.max_object_bytes > shard_budget / 4`) are rejected at startup and during `SIGHUP` reload.

---

## Testing & Verification

### 1. C++23 Unit, Fuzz, FSM & Integration Suites (All 5 Verification Presets)

```bash
for preset in debug release asan-ubsan tsan gcc-analyzer; do
    cmake --preset "$preset"
    cmake --build --preset "$preset"
    ctest --preset "$preset" --output-on-failure
done
```

Covers 13 zero-dep test targets (14 with `HTTPCCACHE_ENABLE_TLS=ON`, 15 with `HTTPCCACHE_ENABLE_H2=ON`): Layer 0 utilities, TOML config/hot-reload, RFC 9112 parser & dual-path (`consume_head` + `consume_head_zero_copy`) smuggling rejection, RFC 9111/5861/9213 caching policy & WCD cookie guard, 64-shard S3-FIFO + L0 epoch invalidation + `Surrogate-Key` tag index + L2 v4 CRC32C disk recovery + multi-threaded TSan L2 wrap stress, randomized S3-FIFO/L0 property-based tests, Singleflight coalescing/failover, `Reactor`/`TimerHeap`/`RouteTable`/`UpstreamPool`/`WorkerBalancer`/`HealthChecker` unit tests, Admin HTTP/HTTPS `/healthz`/`/readyz`/`/metrics`/`/purge` (auth, rate-limit, expanded SLIs) tests, 5 differential fuzzers (`HttpParser`, `TomlConfig`, `CachePolicy/CDN/Surrogate/WCD`, `L2Recovery v4`, `AdminRequest` + opt-in `H2Frames`), deterministic partial-I/O fault-injecting `ClientConn` FSM fuzzer (zero production overhead), live loopback proxy integration, plus opt-in `test_tls` (OpenSSL TLS 1.3/mTLS/key hygiene/cert expiry/hot-reload) and `test_h2` (nghttp2 multiplexed streams, stream caps, POST invalidation, ALPN fallback, RFC 9113 & CVE-2023-44487 hardening, two-phase `GOAWAY` graceful drain).

### 2. 89-Case Black-Box RFC 9111 & Security Conformance Suite (`T01`–`T89`)

```bash
python3 tests/conformance/run_conformance.py --binary build/release/httpccache
python3 tests/conformance/run_conformance.py --binary build/asan-ubsan/httpccache
python3 tests/conformance/run_conformance.py --binary build/tsan/httpccache
```

Exercises real sockets against a programmable mock origin across freshness (`s-maxage`, `max-age`, `Expires`, `Age`, `no-cache`, `no-store`, `private`, `max-age=0`), `Vary` matching, schema-change eviction & `Vary: *` / `Vary: X-Forwarded-For` / hop-by-hop `Vary` safety, `ETag`/`Last-Modified` `304` revalidation (including weak→strong ETag upgrade rejection), client conditional `304`/`412` on cached hits, uncacheable misses, and oversized chunked passthrough switches, `HEAD`-from-`GET`, large-`Content-Length` `HEAD` caching, keep-alive `HEAD` local error framing, & non-`200` `HEAD` revalidation, `Range` + `only-if-cached` `504`, `Authorization`/`Set-Cookie` safety, WCD Cookie-vs-route-TTL protection (`T84`), §4.4 unsafe-method invalidation (including percent-encoded relative `Location` resolution and L2-restart `HEAD` invalidation), smuggling & poisoning rejection (`TE+CL`, duplicate `CL`, obs-fold, single-packet oversized `431`, raw & unconditional encoded `%00`/`%2f`/`%5c`/`/..;/` traversal, leading/double-dot `Host` rejection & FQDN dot canonicalization, `//admin?` & `/%61dmin?` route-bypass defense, `TRACE`, `Expect: 100-continue` on bodyless & `CL:0` requests, pipelined `SHUT_WR` preservation, unconsumed-body keep-alive close & early upstream `401` pool isolation, `Connection`-nominated protected end-to-end/`Vary` protection, untrusted client-IP/`HTTP2-Settings`/forwarding-header & absolute-form scheme spoofing, slow-client L0 prefix tick isolation, full-buffer `EPOLLRDHUP` spin prevention, >160 KiB half-closed & streaming POST uploads, oversized >128 KiB chunked passthrough), `*.domain` wildcard routing + `strip_prefix` double-slash collapse, thundering-herd & post-invalidation `RetryLookup` collapse, L2 disk persistence, resident-slot write deduplication & tombstones across process restart, Admin `/healthz`/`/readyz`/`/metrics` expanded SLIs (`T82`), `require_metrics_auth` + `auth_token_file` + `429` purge rate-limiting (`T83`), `server.access_log=true` with `req_id`/`X-Request-Id` correlation (`T85`), per-route query-string cache-key normalization + normalized `POST /purge` (`T86`), soft-purge + SWR background revalidation (`T87`), host-scoped prefix purge (`T88`), JSON batch `POST /purge` + `413`/`400` validation (`T89`), `--healthcheck` live/closed TCP probing, `SIGHUP` live reload & invalid-config rejection, `SIGUSR1` stats, and `SIGTERM` graceful drain.

---

## Project Layout

```text
├── .github/workflows/
│   └── ci.yml            # GCC 6-preset + gcov summary, Clang+clang-tidy, TLS+H2 (incl. tsan-h2), 85-case conformance
├── CHANGELOG.md          # Release history through v2.2.1
├── CMakeLists.txt        # CMake 3.30+ build, install & CPack (TGZ/DEB/RPM)
├── CMakePresets.json     # 14 presets (core, TLS, H2, ASan/UBSan, TSan, analyzer, coverage)
├── Dockerfile            # Multi-stage Debian Trixie C++23 hardened image (opt-in ENABLE_TLS/ENABLE_H2)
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
│   ├── HOWTO.md          # Step-by-step local, Admin, TLS/H2, Helm, Docker, systemd & debug guide
│   └── RUNBOOK.md        # Production SRE incident response & recovery runbook
├── src/
│   ├── main.cpp
│   ├── util/       # Layer 0: Error, UniqueFd, Clock, SipHash, Buffer, Logger, WorkerStats
│   ├── config/     # Layer 1: Hand-parsed TOML, unit parsers, validation, SIGHUP Reloader
│   ├── http/       # Layer 1: RFC 9112 parser/serializer, HTTP-date, Cache-Control
│   ├── cache/      # Layer 2: L0 Clock, L1 64-shard S3-FIFO, L2 v4 ring-log, Singleflight, RFC 9111 policy
│   ├── net/        # Layer 2: Transport seam, optional OpenSSL TLS, Socket, TimerHeap, epoll Reactor, SignalWatcher
│   ├── upstream/   # Layer 3: Host+prefix Router, active/passive HealthChecker, DnsRefresher, UpstreamPool
│   ├── admin/      # Layer 3: Dedicated Admin HTTP/HTTPS server (/healthz, /readyz, /metrics, /purge)
│   └── proxy/      # Layer 4: RuntimeSnapshot, Worker, ClientConn/Http2ClientSession state machines, Server
├── tools/
│   ├── bench_origin.cpp  # Zero-dep multi-threaded epoll origin server
│   └── loadgen.cpp       # Zero-dep multi-threaded epoll HTTP/1.1 load generator
├── bench/
│   └── run_bench.py      # Reproducible 5-scenario benchmark orchestrator
└── tests/
    ├── test_framework.hpp
    ├── unit/
    ├── fuzz/             # Differential & smoke fuzzers (HTTP, TOML, Policy/WCD, L2 v4, Admin, H2)
    ├── integration/
    └── conformance/      # 89-case black-box RFC 9111 + RFC 5861 + security + ops runner (T01-T89)
```

---

## Roadmap (v2.2+)

- Upstream HTTP/2 connection multiplexing
- Optional `io_uring` reactor backend for Linux kernels supporting SQPOLL/registered buffers
- HTTP/3 (QUIC) edge ingress
- Cache range slicing & partial object caching (RFC 9111 §3.3)

---

## License

Licensed under the [Apache License 2.0](LICENSE).
