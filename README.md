# httpccache

A zero-dependency, high-performance **C++23 HTTP/1.1 caching reverse proxy** for Linux, engineered to sit behind a TLS terminator (nginx, HAProxy, Envoy, or a cloud load balancer) in front of real applications.

Built strictly on the C++23 standard library and Linux/POSIX syscalls (`epoll`, `SO_REUSEPORT`, `timerfd`, `eventfd`, `signalfd`, `pread`/`pwrite`, `writev`, `getrandom`) — **no external runtime, build, or test dependencies**.

---

## Highlights

- **Thread-per-Core Event Loop**: `SO_REUSEPORT` listeners pinned across `N` independent `epoll` workers with level-triggered I/O, optimistic write-first delivery, pointer-stable `FdSlot`s with generation-tagged `FdToken` handles, per-tick cached monotonic clock, O(1) periodic connection timeout sweeps, and zero cross-worker locks on the hot path.
- **3-Tier Hierarchical Cache Engine (L0 + L1 + L2)**:
  - **L0 Hot Cache (Per-Worker, Lock-Free)**: Pre-hashed thread-local Clock cache (`<= 64 KiB` bodies, per-second cached HTTP/1.1 keep-alive prefix, zero per-request `malloc`/`std::format`, non-atomic `LocalResponsePtr`) synchronized across workers by a 4,096-bucket cache-line-aligned `InvalEpochTable` for zero-broadcast linearizable RFC 9111 §4.4 invalidation.
  - **L1 RAM Cache (Shared 64-Shard S3-FIFO)**: Byte-budgeted `Small`/`Main`/`Ghost` queues with pre-hashed SipHash-2-4 indexing, per-variant RFC 9111 `Vary` indexing, bounded `HitForMiss` markers, and 2-`iovec` `writev` / coalesced `send` immutable delivery.
  - **L2 Optional Disk/NVMe Tier**: Pre-allocated segmented append-only ring log (`0700`/`0600` + `O_NOFOLLOW` + `S_ISREG`) with hardware SSE4.2 / `consteval` CRC32C checksums, startup torn-tail recovery, process-salted SipHash-2-4 `L2Index` with wrap-time pruning, bounded 1-writer + `K`-reader `DiskIoPool` with overload shedding, `POSIX_FADV_DONTNEED`, and C++23 `std::atomic::wait` (`seq_cst`) race-free segment wrap.
- **Request Coalescing (Singleflight)**: 64-shard `CoalesceTable` with `Vary`-hint keying, early uncacheable fan-out, orphan leader detach, race-free `PromotedToLeader` failover, and safe waiter cancellation — collapsing thundering herds to a single origin fetch.
- **RFC 9111 / 9112 / 9211 Compliance & Security Hardening**:
  - Core RFC 9111 freshness (`s-maxage`, `max-age`, `Expires`, heuristic freshness, `Age`), `Vary` variant selection & `Vary: *` bypass, `ETag`/`Last-Modified` conditional `304` revalidation, client `If-None-Match`/`If-Modified-Since`/`If-Match` handling (`304`/`412`), `HEAD`-from-`GET`, `Authorization` & `Set-Cookie` safety (`no_store` default), and §4.4 unsafe-method invalidation (`POST`/`PUT`/`PATCH`/`DELETE`).
  - Smuggling-resistant RFC 9112 parser: SIMD `memchr` line scanning, strict CRLF, rejects `TE + CL`, HTTP/1.0 `TE`, duplicate `Content-Length`, `204`/`1xx` with `CL`/`TE`, `101`, obs-fold, `NUL`/CTL injection, `TRACE`/`CONNECT`, `Connection`-nominated stripping of end-to-end/Vary headers, untrusted absolute-form scheme spoofing, unconsumed-body keep-alive reuse, and raw/percent-encoded dot-segment traversal (`/../`, `/%2e%2e/`, `/..;/`).
  - Built with `HTTPCCACHE_HARDENING=ON`: Full RELRO (`-Wl,-z,relro,-z,now`), PIE, NX stack, `-fstack-protector-strong`, `-fstack-clash-protection`, `-D_FORTIFY_SOURCE=3`, and `-D_GLIBCXX_ASSERTIONS`.
  - RFC 9211 `Cache-Status` header (`httpccache; hit`, `httpccache; hit; detail="l2-hit"`, `httpccache; fwd=miss; collapsed; stored`, `httpccache; fwd=bypass`, etc.).
- **Multi-Upstream Routing & Resilience**: `Host` + longest segment-boundary prefix router, per-worker keep-alive `UpstreamPool`, dedicated active `HealthChecker` with idle-pool purging on failure, and per-worker lock-free passive circuit breaker with P2C EWMA or Round-Robin load balancing.
- **Zero-Downtime Operations**: Strict hand-parsed TOML config with `--check-config`, `SIGHUP` live hot-reload (immutable `RuntimeSnapshot` swap), `SIGUSR1` logfmt stats dump, and `SIGTERM`/`SIGINT` graceful connection drain.

---

## Architecture

```mermaid
flowchart LR
    Client["HTTP/1.1 Clients\n(behind TLS terminator)"] --> Listener["SO_REUSEPORT\nepoll Workers (1..N)"]

    subgraph Worker["Per-Worker Thread (Lock-Free Fast Path)"]
        Listener --> Parser["RFC 9112 Parser\n(Smuggling Guard)"]
        Parser --> Router["Host + Prefix Router"]
        Router --> L0["L0 Per-Worker Clock\n(Lock-Free, <=64 KiB)"]
        L0 -. "Epoch Check\n(256-bucket atomic)" .-> Inval["InvalEpochTable"]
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

## Benchmark Results (`v1.2`)

Measured locally with the zero-dependency C++23 `bench_origin` + `loadgen` harness (`python3 bench/run_bench.py --build-dir build/release --duration-s 3 --detailed`) on a single 12-core Linux host (`x86_64`, `g++ 16.2.1`, `-O3 -flto=auto` + Full RELRO / `_FORTIFY_SOURCE=3` / stack-protector, sharing all 12 cores across `loadgen`, `httpccache`, and `bench_origin`):

### Core 5-Scenario Benchmarks (`v1.2` vs `v1.0`)

| Scenario | v1.0 RPS | **v1.2 RPS** | Throughput | **p50** | **p95** | **p99** | Errors | Peak RSS | Origin Reqs | Cache Breakdown |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| Direct Origin Baseline (1 KiB) | 710,136 | 694,182 | 771.3 MiB/s | 108 µs | 217 µs | 270 µs | 0 | — | 2,764,354 | — |
| Direct Origin Baseline (64 KiB) | 185,018 | 170,510 | 10,679.9 MiB/s | 512 µs | 1,025 µs | 1,297 µs | 0 | — | 676,337 | — |
| **httpccache L0 Hot Hit (1 KiB)** | 290,937 | **604,044 (+108%)** | **710.9 MiB/s** | **140 µs** | **277 µs** | **349 µs (-80%)** | **0** | **8.1 MiB** | **1** | L0=2,413,221 · L1=7 · coal=51 |
| **httpccache L0 Hot Hit (64 KiB)** | 120,120 | **111,632** *(99.4% of baseline)* | **6,999.4 MiB/s** | **609 µs** | 2,115 µs | 4,004 µs | **0** | **8.7 MiB** | **1** | L0=607,800 · L1=7 · coal=81 |
| **httpccache L1+L2 Hybrid Disk (8 KiB × 800)** | 178,914 | **241,200 (+35%)** | **1,933.6 MiB/s** | **155 µs** | **442 µs** | **985 µs (-37%)** | **0** | **12.2 MiB** | **2,623** | L1=1,065,679 · L2=289,311 (0 drops) |
| **Thundering Herd Collapse (200×5, 50ms origin)** | 3,403 | **3,398** | **4.0 MiB/s** | **51.4 ms** | **53.0 ms** | **54.5 ms** | **0** | **10.3 MiB** | **5** | 1,000 reqs → **5** origin reqs (**200× collapse**) |
| **Mixed 95/5 Zipf GET+POST Invalidation (2k keys)** | 214,983 | **299,693 (+39%)** | **337.6 MiB/s** | **215 µs** | **853 µs** | **1,900 µs (-33%)** | **0** | **39.1 MiB** | **162,087** | L0=656,435 · L1=330,058 · coal=111,771 |

### Detailed Scaling Sweeps (`v1.2`)

| Sweep Scenario | RPS | Throughput | p50 | p95 | p99 | Errors | Peak RSS |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Payload Sweep: **256 B** (L0 Hit, 6 workers / 96 conns) | **447,244** | 198.3 MiB/s | 153 µs | 621 µs | 1,114 µs | 0 | 8.2 MiB |
| Payload Sweep: **4 KiB** (L0 Hit, 6 workers / 96 conns) | **422,221** | 1,733.9 MiB/s | 181 µs | 518 µs | 1,115 µs | 0 | 8.2 MiB |
| Payload Sweep: **16 KiB** (L0 Hit, 6 workers / 96 conns) | **290,883** | 4,603.6 MiB/s | 201 µs | 877 µs | 1,652 µs | 0 | 8.3 MiB |
| Payload Sweep: **256 KiB** (L1 Hit, 6 workers / 96 conns) | **25,087** | **6,276.9 MiB/s** | 2,903 µs | 7,103 µs | 12,335 µs | 0 | 8.5 MiB |
| Concurrency Sweep: **24 conns** (1 KiB L0, 6 workers) | **401,702** | 472.7 MiB/s | **44 µs** | **138 µs** | **278 µs** | 0 | **6.9 MiB** |
| Concurrency Sweep: **256 conns** (1 KiB L0, 6 workers) | **482,723** | 568.1 MiB/s | 403 µs | 1,325 µs | 2,472 µs | 0 | 11.1 MiB |
| Concurrency Sweep: **512 conns** (1 KiB L0, 6 workers) | **473,089** | 556.8 MiB/s | 843 µs | 2,778 µs | 5,261 µs | 0 | 16.0 MiB |
| Worker Scaling: **1 worker** (1 KiB L0, 96 conns) | **188,615** | 222.0 MiB/s | 488 µs | 657 µs | 968 µs | 0 | 8.1 MiB |
| Worker Scaling: **2 workers** (1 KiB L0, 96 conns) | **286,266** | 336.9 MiB/s | 280 µs | 882 µs | 1,928 µs | 0 | 8.1 MiB |
| Worker Scaling: **4 workers** (1 KiB L0, 96 conns) | **417,185** | 491.0 MiB/s | 188 µs | 550 µs | 1,160 µs | 0 | 8.2 MiB |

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

- `[server]` — `listen`, `workers` (`0` = auto hardware concurrency), `reuseport`, `backlog`, `shutdown_grace`, `log_level`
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

### 2. 44-Case Black-Box RFC 9111 & Security Conformance Suite

```bash
python3 tests/conformance/run_conformance.py --binary build/release/httpccache
python3 tests/conformance/run_conformance.py --binary build/asan-ubsan/httpccache
```

Exercises real sockets against a programmable mock origin across freshness (`s-maxage`, `max-age`, `Expires`, `Age`, `no-cache`, `no-store`, `private`, `max-age=0`), `Vary` matching & `Vary: *`, `ETag`/`Last-Modified` `304` revalidation, client conditional `304`/`412`, `HEAD`-from-`GET`, `Authorization`/`Set-Cookie` safety, §4.4 unsafe-method invalidation, smuggling & poisoning rejection (`TE+CL`, duplicate `CL`, obs-fold, raw & percent-encoded dot-segments, `TRACE`, `Expect`, unconsumed-body keep-alive close, `Connection`-nominated `Vary` protection, untrusted absolute-form scheme spoofing, oversized >128 KiB chunked passthrough), thundering-herd collapse, L2 disk persistence across process restart, `SIGHUP` live reload & invalid-config rejection, `SIGUSR1` stats, and `SIGTERM` graceful drain.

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
    └── conformance/      # 44-case black-box RFC 9111 + security + ops runner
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
