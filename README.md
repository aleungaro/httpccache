# httpccache

An ultra-lean **C++23 HTTP/1.1 caching reverse proxy & origin shield** for Linux (`v3.0.2`), with native **O(1) L7 edge shield**, **zero-copy `206` Range serving**, opt-in **WebSocket `101` tunneling**, **OpenSSL TLS 1.3 / SNI / OCSP / CRL / mTLS**, and native **HTTP/2** ingress & multiplexed upstream pooling.

`httpccache` is built for teams that want predictable, single-digit-to-low-tens-of-MiB RAM footprints (`~7–17 MiB` RSS under load), lock-free hot-key serving, and strict RFC 9111 caching & smuggling defenses without dragging in a heavy runtime. The default build is **100% zero-dependency** (C++23 standard library + Linux/POSIX syscalls only); optional compile flags enable native TLS 1.3/mTLS (`-DHTTPCCACHE_ENABLE_TLS=ON`) and HTTP/2 multiplexing (`-DHTTPCCACHE_ENABLE_H2=ON`).

---

## Highlights

### Caching & Purge
- **3-Tier Cache Engine (L0 + L1 + L2)**: Per-worker lock-free Clock hot cache (**L0**, `<= 64 KiB`), shared 64-shard **S3-FIFO** RAM cache (**L1**), and optional pre-allocated NVMe/disk segmented ring log (**L2**, Format v4 with hardware CRC32C, durable tombstones, and resident-slot write deduplication).
- **Singleflight Coalescing**: 64-shard `CoalesceTable` collapses cold thundering herds to a single origin fetch, with `PromotedToLeader` failover and post-invalidation `RetryLookup` stampede protection.
- **Standards-Based Policy, Zero-Copy `206` Range & Flexible Purge**: RFC 9111/9213/9211/5861 freshness (`CDN-Cache-Control`, `Surrogate-Control`, `Cache-Control`, `Expires`, per-route TTLs, `Vary`, `304`/`412` conditionals, `stale-while-revalidate`, `stale-if-error`, `Cache-Status`), zero-copy **RFC 9110 `206 Partial Content` / `416` / `If-Range`** sub-range serving from cached `200` objects (`cache.serve_range_from_cache = true`), per-route query-string cache-key normalization, §4.4 unsafe-method invalidation, and authenticated `POST /purge` supporting **hard & soft purge**, **host-scoped prefix purge**, **`Surrogate-Key` tags**, and **JSON batch purge** (up to 256 ops).

### Security & Protocols
- **Native O(1) L7 Edge Shield (`[shield]`)**: Zero-regex, zero-allocation pre-TLS IPv4/IPv6 CIDR allow/denylist (`ip_allowlist` overrides `ip_denylist`), configurable IPv6 `/64` prefix bucketing (shared with `server.max_connections_per_ip`), per-worker fixed-capacity GCRA token buckets for TLS handshakes, request RPS (`429` + `Retry-After`), and 4xx error-burst throttling (`48 B/slot`), declarative L7 rules (`deny_methods`, `allow_methods`, `path_prefixes`, `path_contains`, `header_name`/`header_contains`/`header_missing`, `user_agent_contains`, `max_query_bytes`, `max_content_length`), canary `"detect"` shadow mode, live `SIGHUP` reload, and fail-closed `server.strict_edge` startup guard.
- **Smuggling & WCD Defenses**: Strict RFC 9112 parser (`TE+CL`, duplicate `CL`, obs-fold, `NUL`/CTL, traversal `%00`/`%2f`/`%5c`/`/..;/`, and `TRACE`/`CONNECT` rejection), untrusted forwarding-header stripping, Web Cache Deception cookie-TTL guard, and cross-client `X-Request-Id` isolation.
- **Opt-In TLS 1.3, SNI, OCSP, CRL, mTLS, HTTP/2 & WebSocket `101`**: OpenSSL 3.x/4.x ingress & upstream HTTPS/mTLS with multi-cert SNI (`[[server.tls.certificates]]`, exact + single-label `*.domain`), file-backed DER OCSP stapling (`ocsp_staple_file`), PEM CRL revocation (`crl_file`, `admin.tls_crl_file`, `upstream.tls_crl_file`), `session_tickets = false`, strict private-key permissions, automatic file watcher (`auto_reload_interval_ms`), native zero-copy `ClientSink` `libnghttp2` HTTP/2 ingress (per-worker `max_total_h2_streams` caps, two-phase `GOAWAY` drain, Rapid Reset / control-flood protection), opt-in multiplexed **HTTP/2 upstream pooling** (`upstream.http2 = true` with automatic ALPN `http/1.1` fallback), and opt-in **WebSocket `101 Switching Protocols`** bidirectional tunneling (`route.allow_websocket = true`).
- **Hardened Binary & Memory Hygiene**: Full RELRO, PIE, Intel CET / ARM BTI, `_FORTIFY_SOURCE=3`, `-fstack-protector-strong`, keyed SipHash-1-3, `PR_SET_DUMPABLE=0`, and `explicit_bzero` / `OPENSSL_cleanse` secret zeroization.

### Operations
- **Multi-Upstream Resilience**: Exact `Host`, `*.domain` wildcard, and segment-boundary prefix routing, per-worker keep-alive pools, active HTTP/HTTPS health probes, parallel non-blocking multi-IP DNS refresh, cross-worker shared passive circuit breaker, idempotent 5xx retries with sliding-window retry budgets, RFC 8305 Happy Eyeballs family interleaving & fast connect fallback, idle-progress SSE/streaming timeouts, and P2C EWMA / Round-Robin load balancing.
- **Zero-Downtime Control Plane**: Dedicated `[admin]` HTTP/HTTPS/mTLS server (`/healthz`, policy-aware `/readyz`, Prometheus `/metrics` with split ingress/admin cert expiry, per-IP rate-limited `/purge`), non-blocking async structured logs (decoupled from L0 inline fast path), `SIGHUP` live config/TLS reload, `SIGUSR1` stats dump, `SIGTERM` graceful drain, plus distroless/slim Dockerfiles, hardened Helm chart (`NetworkPolicy`, headless admin Service, `startupProbe`, `preStop`), `systemd` unit, and Prometheus alert rules (`deploy/`).

---

## Architecture

```mermaid
flowchart LR
    Client["Clients\nHTTP/1.1 · opt-in TLS 1.3 / H2"] --> Ingress["SO_REUSEPORT epoll Workers\nRFC 9112 Parser · Router · WCD Guard"]
    Ingress --> Cache["L0 Lock-Free · L1 64-Shard S3-FIFO\nSingleflight · Optional L2 NVMe Log"]
    Cache -- "Miss / Reval" --> Origin["Upstream Pool + P2C EWMA\nHTTP/1.1 or HTTPS/mTLS Origins"]
    Admin["Control & Admin Plane\n/healthz · /readyz · /metrics · /purge · SIGHUP"] -. "Purge · Reload · Probes" .-> Cache
    Admin -. "Health & DNS" .-> Origin
```

> Deep technical internals (L0/L1/L2 design, `InvalEpochTable`, Singleflight, compiler hardening, all 14 CMake presets, and repository layout) live in **[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)**.

---

## Quick Start

Requires Linux `>= 5.10`, a C++23 compiler (`g++ >= 13` or `clang++ >= 17`), and `cmake >= 3.25`.

### Build or Run with Docker

```bash
# Default zero-dependency build
cmake --preset release && cmake --build --preset release -j

# Optional TLS 1.3 + HTTP/2 build (requires OpenSSL >= 3.0 & libnghttp2)
cmake --preset release-h2 && cmake --build --preset release-h2 -j

# Or launch the ready-made multi-endpoint Docker Compose stack
docker compose -f docker/docker-compose.yml up --build
```

### Minimal Configuration (`httpccache.toml`)

```toml
[server]
listen = "127.0.0.1:8080"
workers = 0                      # auto-detect CPUs (cgroup-aware)

[admin]
enabled = true
listen = "127.0.0.1:9090"        # /healthz, /readyz, /metrics; /purge fail-closed until auth_token_file is set

[cache]
enabled = true
max_object_bytes = "2MiB"

[cache.l0]
enabled = true
max_bytes_per_worker = "4MiB"

[cache.l1]
max_bytes = "256MiB"
shards = 64

[[upstreams]]
name = "origin"
servers = ["127.0.0.1:9001"]
health_check_path = "/healthz"

[[routes]]
host = "*"
prefix = "/"
upstream = "origin"
```

### Validate & Run

```bash
./build/release/httpccache --version
./build/release/httpccache --check-config httpccache.toml
./build/release/httpccache --config httpccache.toml
```

---

## Benchmark Summary (`v2.2.1`)

Measured with `python3 bench/run_bench.py --build-dir build/release --duration-s 5 --pin-disjoint` on a 12-CPU Linux `x86_64` host (`GCC 16.2.1`, `-O3` + LTO + full hardening, **0 errors** across all 7 scenarios):

| Scenario | RPS | Throughput | p50 | p99 | Peak RSS | Origin Reqs |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| Direct Origin Baseline (1 KiB) | 573,685 | 637.4 MiB/s | 132 µs | 321 µs | — | 3,445,796 |
| Direct Origin Baseline (64 KiB) | 151,731 | 9,503.8 MiB/s | 608 µs | 1,316 µs | — | 908,237 |
| **L0/L1 Hot Hit (1 KiB)** | **347,950** | **422.4 MiB/s** | **178 µs** | **1,536 µs** | **7.0 MiB** | **1** |
| **L0/L1 Hot Hit (64 KiB)** | **108,415** | **6,801.8 MiB/s** | **567 µs** | **4,105 µs** | **7.6 MiB** | **1** |
| **L1+L2 Hybrid Disk (8 KiB × 800)** | **230,881** | **1,859.4 MiB/s** | **165 µs** | **1,077 µs** | **12.4 MiB** | **1,523** |
| **Thundering Herd Collapse (200×5, 50ms)** | **3,452** | **4.3 MiB/s** | **51.3 ms** | **54.6 ms** | **8.1 MiB** | **5** *(200× collapse)* |
| **Mixed 95/5 Zipf GET+POST (2k keys)** | **259,287** | **301.8 MiB/s** | **208 µs** | **2,549 µs** | **17.3 MiB** | **161,415** |

> Full results, cache/disk counters, methodology, and reproduction steps: **[`docs/BENCHMARKS.md`](docs/BENCHMARKS.md)** & **[`bench/results.json`](bench/results.json)**.

---

## Documentation

| Document | Contents |
| :--- | :--- |
| [`docs/HOWTO.md`](docs/HOWTO.md) | Step-by-step local, multi-host, L2 persistence, Admin `/metrics`+`/purge`, TLS 1.3/mTLS/H2, Docker, Helm, `systemd`, and debugging walkthroughs |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | L0/L1/L2 internals, S3-FIFO, Singleflight, RFC semantics, security hardening, 14-preset build/verification matrix, and repository layout |
| [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) | Full `v2.2.1` 7-scenario benchmark report, hardware/compiler details, methodology, and reproduction commands |
| [`docs/RUNBOOK.md`](docs/RUNBOOK.md) | Production SRE incident response: L2 recovery, emergency URI/soft/prefix/tag/batch purge, zero-downtime `SIGHUP` & auto TLS rotation, H2/overload triage |
| [`config/httpccache.example.toml`](config/httpccache.example.toml) | Complete annotated TOML configuration reference (all live-reloadable and restart-only keys) |
| [`CHANGELOG.md`](CHANGELOG.md) | Release history through `v3.0.2` |

---

## Verification & License

Verified across **14 CMake presets** (`release`, `debug`, `asan-ubsan`, `tsan`, `gcc-analyzer`, `coverage`, plus `-tls` and `-h2` variants), **Clang C++23 + `clang-tidy` + libFuzzer** (`6` continuous fuzz targets including dedicated `fuzz_admin` and production `Http2ClientSession` `fuzz_h2`), **CTest matrix executions** (unit, `test_shield`, property, differential fuzzers, fault-injecting `ClientConn` FSM, loopback/TLS/H2 integration), and a **100-case black-box RFC 9111 & security conformance suite (`T01`–`T100`)** — see [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md#build-presets--verification-matrix).

Licensed under the [Apache License 2.0](LICENSE).
