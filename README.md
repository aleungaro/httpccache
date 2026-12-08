# httpccache

A zero-dependency, high-performance **C++23 HTTP/1.1 caching reverse proxy** for Linux, engineered to sit behind a TLS terminator (nginx, HAProxy, Envoy, or a cloud load balancer) in front of real applications.

Built strictly on the C++23 standard library and Linux/POSIX syscalls (`epoll`, `SO_REUSEPORT`, `timerfd`, `eventfd`, `signalfd`, `pread`/`pwrite`, `writev`, `getrandom`) — **no external runtime, build, or test dependencies**.

---

## Highlights

- **Thread-per-Core Event Loop**: `SO_REUSEPORT` listeners pinned across `N` independent `epoll` workers (physical-core-first `cpu_affinity`), zero-copy `HttpParser` + keep-alive `Host` memoization, worker-local non-atomic `RuntimeSnapshot` pinning, cache-line-isolated `Reactor` wakeups, optimistic write-first delivery, pointer-stable `FdSlot`s with generation-tagged `FdToken` handles, and zero cross-worker locks on the hot path.
- **3-Tier Hierarchical Cache Engine (L0 + L1 + L2)**:
  - **L0 Hot Cache (Per-Worker, Lock-Free)**: Flat open-addressed thread-local Clock cache (`<= 64 KiB` bodies, inline 256 B wire-prefix headroom for direct single-`::send()` zero-copy delivery even under concurrent 64 KiB flushes, range-checked per-second prefix caching with zero division/allocations, non-atomic `LocalResponsePtr`) synchronized across workers by an 8,192-bucket cache-line-aligned `InvalEpochTable` for zero-broadcast linearizable RFC 9111 §4.4 invalidation.
  - **L1 RAM Cache (Shared 64-Shard S3-FIFO)**: Byte-budgeted `Small`/`Main`/lazy open-addressed `Ghost` queues (zero startup RSS, O(1) ring clear on erase) with `std::shared_mutex` concurrent reads, pre-hashed keyed SipHash-1-3 indexing, per-variant RFC 9111 `Vary` indexing with schema-change eviction, bounded `HitForMiss` markers, and 16 KiB-coalesced `::send()` / 2-`iovec` `writev` immutable delivery.
  - **L2 Optional Disk/NVMe Tier**: Pre-allocated (`posix_fallocate`) segmented append-only ring log (`0700`/`0600` + `O_DIRECTORY|O_NOFOLLOW` + `openat` + uid/mode verification) with 3-way parallel hardware SSE4.2 / `consteval` CRC32C checksums, persisted `TOMB` invalidation tombstones + restart `HEAD`-invalidation hydration, startup torn-tail recovery, process-salted `L2Index` with wrap-time pruning, bounded 1-writer (batched `pwrite`) + hash-partitioned `K`-reader `DiskIoPool` with fused index+enqueue, per-reader private Dekker slots (zero cross-reader bouncing), batched completion posting, `POSIX_FADV_DONTNEED`, and C++23 `std::atomic::wait` (`seq_cst`) race-free segment wrap.
- **Request Coalescing (Singleflight)**: 64-shard `CoalesceTable` with pre-hashed `Vary`-hint keying, monotonic `leader_gen` ABA protection, batched per-worker wakeups, early uncacheable fan-out, sticky-deadline orphan leader detach, race-free `PromotedToLeader` failover, and safe waiter cancellation — collapsing thundering herds to a single origin fetch.
- **RFC 9111 / 9112 / 9211 Compliance & Security Hardening**:
  - Core RFC 9111 freshness (`s-maxage`, `max-age`, `Expires`, heuristic freshness, `Age`), `Vary` variant selection & `Vary: *` / proxy-rewritten `Vary` safety, `ETag`/`Last-Modified` conditional `304` revalidation, client `If-None-Match`/`If-Modified-Since`/`If-Match` handling (`304`/`412`), `HEAD`-from-`GET`, `Authorization` & `Set-Cookie` safety (`no_store` default), and §4.4 unsafe-method invalidation (`POST`/`PUT`/`PATCH`/`DELETE`, including percent-encoded relative `Location` resolution).
  - Smuggling-resistant RFC 9112 parser: SIMD `memchr` line scanning, strict CRLF, rejects `TE + CL`, HTTP/1.0 `TE`, duplicate `Content-Length`, `204`/`1xx` with `CL`/`TE`, `101`, obs-fold, `NUL`/CTL injection, `TRACE`/`CONNECT`, `Connection`-nominated stripping of end-to-end/Vary headers, untrusted forwarding-header stripping (`X-Forwarded-*`, `X-Original-*`, `Front-End-Https`, etc.), dual-stack IPv4-mapped IPv6 CIDR normalization, untrusted absolute-form scheme spoofing, unconsumed-body keep-alive close & `MSG_PEEK` idle-pool liveness verification, and raw/percent-encoded dot-segment traversal (`/../`, `/%2e%2e/`, `/..;/`).
  - Built with `HTTPCCACHE_HARDENING=ON`: Full RELRO (`-Wl,-z,relro,-z,now`), explicit PIE (`-pie`), NX stack, `-fstack-protector-strong`, `-fstack-clash-protection`, `-D_FORTIFY_SOURCE=3`, and `-D_GLIBCXX_ASSERTIONS`.
  - Non-blocking bounded async debug logger with automatic query-string redaction (`?<redacted>`) and RFC 9211 `Cache-Status` header (`httpccache; hit`, `httpccache; hit; detail="l2-hit"`, `httpccache; fwd=miss; collapsed; stored`, `httpccache; fwd=bypass`, etc.).
- **Multi-Upstream Routing & Resilience**: `Host` + longest segment-boundary prefix router, per-worker keep-alive `UpstreamPool` with freelist-allocated cold `UpstreamTxn` state, dedicated active `HealthChecker` with idle-pool purging on failure, and dense vector-indexed per-worker passive circuit breaker with P2C EWMA or Round-Robin load balancing.
- **Zero-Downtime Operations**: Strict hand-parsed TOML config with `--check-config`, non-blocking async `SIGHUP` live hot-reload (off-thread DNS resolution + DNS-change idle-pool purge + immutable `RuntimeSnapshot` swap), `SIGUSR1` logfmt stats dump, and `SIGTERM`/`SIGINT` graceful connection drain.

---

## Architecture

```mermaid
flowchart LR
    Client["HTTP/1.1 Clients\n(behind TLS terminator)"] --> Listener["SO_REUSEPORT\nepoll Workers (1..N)"]

    subgraph Worker["Per-Worker Thread (Lock-Free Fast Path)"]
        Listener --> Parser["RFC 9112 Parser\n(Smuggling Guard)"]
        Parser --> Router["Host + Prefix Router"]
        Router --> L0["L0 Per-Worker Clock\n(Lock-Free, <=64 KiB)"]
        L0 -. "Epoch Check\n(8192-bucket atomic)" .-> Inval["InvalEpochTable"]
        Pool["Per-Worker Keep-Alive\nUpstreamPool + P2C EWMA"]
    end

    L0 -- "Miss" --> L1["L1 Shared 64-Shard\nS3-FIFO RAM Cache"]
    L1 -- "Miss" --> SF["64-Shard Singleflight\nCoalesceTable"]
    SF -- "Leader" --> L2["Optional L2 NVMe\nRing-Log + CRC32C"]
    L2 -- "Miss" --> Pool
    Pool --> Origin["Origin Backends"]

    HC["Active HealthChecker\n(Dedicated Thread)"] -. "Probes & Idle Purge" .-> Origin
    HC -. "eventfd" .-> Worker
    Sig["signalfd Watcher\nSIGHUP / SIGUSR1 / SIGTERM"] -. "Immutable Snapshot / Drain" .-> Worker
```

---

## Benchmark Results (`v1.4`)

Measured locally with the zero-dependency C++23 `bench_origin` + `loadgen` harness (`python3 bench/run_bench.py --build-dir build/release --duration-s 3 --detailed` and `--duration-s 4`) on a single 12-core Linux host (`x86_64`, `g++ 16.2.1`, `-O3 -flto=auto` + Full RELRO / PIE / `_FORTIFY_SOURCE=3` / stack-protector, sharing all 12 cores across `loadgen`, `httpccache`, and `bench_origin`):

### Core 5-Scenario Benchmarks (`v1.4` vs `v1.3` vs `v1.0`)

| Scenario | v1.0 RPS | v1.3 RPS | **v1.4 RPS** | Throughput | **p50** | **p95** | **p99** | Errors | **Peak RSS** | Origin Reqs | Cache Breakdown |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| Direct Origin Baseline (1 KiB) | 710,136 | 668,979 | 507,721–703,824 | 564–782 MiB/s | 107 µs | 216 µs | 261 µs | 0 | — | 3,518,977 | — |
| Direct Origin Baseline (64 KiB) | 185,018 | 171,457 | 110,879–169,120 | 6.9–10.6 GiB/s | 551 µs | 1,078 µs | 1,285 µs | 0 | — | 845,919 | — |
| **httpccache L0 Hot Hit (1 KiB)** | 290,937 | 594,517 | **502,228** *(98.9% of paired origin)* | **591.0 MiB/s** | **136 µs** | **447 µs** | **1,017 µs** | **0** | **6.5 MiB (-33%)** | **1** | L0=2,080,066 · L1=7 · coal=35 |
| **httpccache L0 Hot Hit (64 KiB)** | 120,120 | 115,078 | **115,345** *(100.2% of paired origin)* | **7,232.3 MiB/s** | **533 µs** | **2,013 µs** | **3,764 µs** | **0** | **7.0 MiB (-32%)** | **1** | L0=603,635 · L1=7 · coal=64 |
| **httpccache L1+L2 Hybrid Disk (8 KiB × 800)** | 178,914 | 243,998 | **301,714 (+23.7% / +69%)** | **2,418.8 MiB/s** | **134 µs** | **351 µs** | **445 µs (-60%)** | **0** | **12.6 MiB** | **2,807** | L1=1,298,116 · L2=362,929 (0 drops) |
| **Thundering Herd Collapse (200×5, 50ms origin)** | 3,403 | 3,620 | **3,366** | **4.0 MiB/s** | **51.5 ms** | **53.5 ms** | **54.5 ms** | **0** | **7.3 MiB (-39%)** | **5** | 1,000 reqs → **5** origin reqs (**200× collapse**) |
| **Mixed 95/5 Zipf GET+POST Invalidation (2k keys)** | 214,983 | 328,637 | **373,124 (+13.5% / +74%)** | **420.4 MiB/s** | **179 µs** | **645 µs** | **1,227 µs (-32%)** | **0** | **36.5 MiB (-12%)** | **196,998** | L0=839,969 · L1=361,171 · coal=130,267 |

### Detailed Scaling Sweeps (`v1.4` vs `v1.3`)

| Sweep Scenario | v1.3 RPS | **v1.4 RPS** | Throughput | **p50** | **p95** | **p99** | Errors | **Peak RSS** |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Payload Sweep: **256 B** (L0 Hit, 6 workers / 96 conns) | 420,010 | **494,609 (+17.8%)** | 219.3 MiB/s | **137 µs** | **493 µs** | **1,023 µs** | 0 | **6.5 MiB** |
| Payload Sweep: **4 KiB** (L0 Hit, 6 workers / 96 conns) | 363,414 | **441,576 (+21.5%)** | **1,813.3 MiB/s** | **155 µs** | **525 µs** | **1,108 µs** | 0 | **6.5 MiB** |
| Payload Sweep: **16 KiB** (L0 Hit, 6 workers / 96 conns) | 308,474 | **325,043 (+5.4%)** | **5,144.2 MiB/s** | **191 µs** | **811 µs** | **1,572 µs** | 0 | **6.6 MiB** |
| Payload Sweep: **256 KiB** (L1 Hit, 6 workers / 96 conns) | 24,680 | **23,544** | **5,890.8 MiB/s** | **2,973 µs** | **6,860 µs** | **12,234 µs** | 0 | **6.9 MiB** |
| Concurrency Sweep: **24 conns** (1 KiB L0, 6 workers) | 427,319 | **455,944 (+6.7%)** | 536.6 MiB/s | **41 µs** | **97 µs (-27%)** | **242 µs** | 0 | **6.0 MiB** |
| Concurrency Sweep: **256 conns** (1 KiB L0, 6 workers) | 485,788 | **495,951 (+2.1%)** | 583.6 MiB/s | **336 µs** | **1,372 µs** | **2,764 µs** | 0 | **7.5 MiB (-41%)** |
| Concurrency Sweep: **512 conns** (1 KiB L0, 6 workers) | 471,935 | **520,163 (+10.2%)** | **612.1 MiB/s** | 797 µs | **2,689 µs (-22%)** | **4,675 µs (-23%)** | 0 | **8.7 MiB (-51%)** |
| Worker Scaling: **1 worker** (1 KiB L0, 96 conns) | 198,673 | **198,599** | 233.7 MiB/s | 459 µs | **621 µs** | **914 µs** | 0 | **6.3 MiB** |
| Worker Scaling: **2 workers** (1 KiB L0, 96 conns) | 258,859 | **311,799 (+20.5%)** | **366.9 MiB/s** | 235 µs | **481 µs (-57%)** | **1,528 µs** | 0 | **6.3 MiB** |
| Worker Scaling: **4 workers** (1 KiB L0, 96 conns) | 364,573 | **345,477** | 406.6 MiB/s | 197 µs | 934 µs | 1,377 µs | 0 | **6.4 MiB** |

Reproduce on your machine:

```bash
cmake --preset release && cmake --build --preset release
python3 bench/run_bench.py --build-dir build/release --duration-s 4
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

> **Full Step-by-Step Guide**: See [`docs/HOWTO.md`](docs/HOWTO.md) for complete local, multi-endpoint, L2 disk-persistence, Docker Compose, debug-logging, and failover walkthroughs.

### Build

Four CMake presets are provided in [`CMakePresets.json`](CMakePresets.json): `release`, `debug`, `asan-ubsan`, and `tsan`.

```bash
cmake --preset release
cmake --build --preset release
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

- `[server]` — `listen`, `workers` (`0` = auto hardware concurrency), `reuseport`, `cpu_affinity`, `backlog`, `shutdown_grace`, `log_level`
- `[limits]` — request line/header/body caps, per-worker connection limits, client header/body/write/idle timeouts
- `[cache]`, `[cache.l0]`, `[cache.l1]`, `[cache.l2]` — budgets, S3-FIFO shard count, L0 object cap, optional L2 segmented ring log settings, `set_cookie_policy`, `Vary` bounds, singleflight limits
- `[[upstreams]]` — backend pools, `p2c_ewma` / `round_robin` balancing, active health probes, passive failure ejection
- `[[routes]]` — `host` (`exact`, `*.wildcard`, `*`) and segment-boundary `prefix` routing with per-route cache overrides

Unknown TOML keys and invalid invariants (such as `cache.max_object_bytes > shard_budget / 4`) are rejected at startup and during `SIGHUP` reload.

---

## Testing & Verification

### 1. C++23 Unit & Integration Suites (All 4 Presets)

```bash
for preset in debug release asan-ubsan tsan; do
    cmake --preset "$preset"
    cmake --build --preset "$preset"
    ctest --preset "$preset" --output-on-failure
done
```

Covers Layer 0 utilities, TOML config/hot-reload, RFC 9112 parser & smuggling rejection, RFC 9111 caching policy, 64-shard S3-FIFO + L0 epoch invalidation + L2 CRC32C disk recovery under 12-thread stress, Singleflight coalescing/failover, and live loopback proxy integration.

### 2. 59-Case Black-Box RFC 9111 & Security Conformance Suite

```bash
python3 tests/conformance/run_conformance.py --binary build/release/httpccache
python3 tests/conformance/run_conformance.py --binary build/asan-ubsan/httpccache
python3 tests/conformance/run_conformance.py --binary build/tsan/httpccache
```

Exercises real sockets against a programmable mock origin across freshness (`s-maxage`, `max-age`, `Expires`, `Age`, `no-cache`, `no-store`, `private`, `max-age=0`), `Vary` matching, schema-change eviction & `Vary: *` / `Vary: X-Forwarded-For` / hop-by-hop `Vary` safety, `ETag`/`Last-Modified` `304` revalidation, client conditional `304`/`412` on both cached hits and uncacheable misses, `HEAD`-from-`GET` & non-`200` `HEAD` revalidation, `Authorization`/`Set-Cookie` safety, §4.4 unsafe-method invalidation (including percent-encoded relative `Location` resolution and L2-restart `HEAD` invalidation), smuggling & poisoning rejection (`TE+CL`, duplicate `CL`, obs-fold, raw & percent-encoded dot-segments, `//admin?` & `/%61dmin?` route-bypass defense, `TRACE`, `Expect: 100-continue` on bodyless requests, unconsumed-body keep-alive close & early upstream `401` pool isolation, `Connection`-nominated `Vary` protection, untrusted forwarding-header & absolute-form scheme spoofing, slow-client L0 prefix tick isolation, full-buffer `EPOLLRDHUP` spin prevention, >160 KiB half-closed & streaming POST uploads, oversized >128 KiB chunked passthrough), thundering-herd collapse, L2 disk persistence & tombstones across process restart, `SIGHUP` live reload & invalid-config rejection, `SIGUSR1` stats, and `SIGTERM` graceful drain.

---

## Project Layout

```text
├── CMakeLists.txt
├── CMakePresets.json
├── Dockerfile            # Multi-stage Debian Trixie C++23 hardened image
├── config/
│   ├── httpccache.example.toml
│   └── httpccache.local-multi.toml
├── docker/
│   ├── docker-compose.yml
│   ├── httpccache.docker.toml
│   └── demo_backend.py   # Zero-dep multi-endpoint demo origin
├── docs/
│   └── HOWTO.md          # Step-by-step local, multi-endpoint, Docker & debug guide
├── src/
│   ├── main.cpp
│   ├── util/       # Layer 0: Error, UniqueFd, Clock, SipHash, Buffer, Logger, WorkerStats
│   ├── config/     # Layer 1: Hand-parsed TOML, unit parsers, validation, SIGHUP Reloader
│   ├── http/       # Layer 1: RFC 9112 parser/serializer, HTTP-date, Cache-Control
│   ├── cache/      # Layer 2: L0 Clock, L1 64-shard S3-FIFO, L2 ring-log, Singleflight, RFC 9111 policy
│   ├── net/        # Layer 2: Transport seam, Socket, TimerHeap, epoll Reactor, SignalWatcher
│   ├── upstream/   # Layer 3: Host+prefix Router, active/passive HealthChecker, UpstreamPool
│   └── proxy/      # Layer 4: RuntimeSnapshot, Worker, ClientConn state machine, Server
├── tools/
│   ├── bench_origin.cpp  # Zero-dep multi-threaded epoll origin server
│   └── loadgen.cpp       # Zero-dep multi-threaded epoll HTTP/1.1 load generator
├── bench/
│   └── run_bench.py      # Reproducible 5-scenario benchmark orchestrator
└── tests/
    ├── test_framework.hpp
    ├── unit/
    ├── integration/
    └── conformance/      # 59-case black-box RFC 9111 + security + ops runner
```

---

## Roadmap (v2+)

- Native TLS termination via the existing `net::Transport` seam (optional OpenSSL/BoringSSL backend)
- HTTP/2 client & upstream multiplexing
- `stale-while-revalidate` and `stale-if-error` (RFC 5861)
- Optional `io_uring` reactor backend for Linux kernels supporting SQPOLL/registered buffers
- Optional Prometheus `/metrics` & active `PURGE` / `Surrogate-Key` admin listener

---

## License

Licensed under the [Apache License 2.0](LICENSE).
