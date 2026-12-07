# httpccache

A zero-dependency, high-performance **C++23 HTTP/1.1 caching reverse proxy** for Linux, engineered to sit behind a TLS terminator (nginx, HAProxy, Envoy, or a cloud load balancer) in front of real applications.

Built strictly on the C++23 standard library and Linux/POSIX syscalls (`epoll`, `SO_REUSEPORT`, `timerfd`, `eventfd`, `signalfd`, `pread`/`pwrite`, `writev`, `getrandom`) — **no external runtime, build, or test dependencies**.

---

## Highlights

- **Thread-per-Core Event Loop**: `SO_REUSEPORT` listeners pinned across `N` independent `epoll` workers with level-triggered I/O, optimistic write-first delivery, generation-tagged `FdToken` handles, and zero cross-worker locks on the hot path.
- **3-Tier Hierarchical Cache Engine (L0 + L1 + L2)**:
  - **L0 Hot Cache (Per-Worker, Lock-Free)**: Bounded thread-local Clock cache (`<= 64 KiB` objects, `Main`/frequency admission filter, non-atomic `LocalResponsePtr`) synchronized across workers by a 256-bucket cache-line-aligned `InvalEpochTable` for zero-broadcast linearizable RFC 9111 §4.4 invalidation.
  - **L1 RAM Cache (Shared 64-Shard S3-FIFO)**: Byte-budgeted `Small`/`Main`/`Ghost` queues with per-variant RFC 9111 `Vary` indexing, bounded `HitForMiss` markers, and 2-`iovec` `writev` immutable delivery.
  - **L2 Optional Disk/NVMe Tier**: Pre-allocated segmented append-only ring log with `consteval` CRC32C checksums, startup torn-tail recovery, process-salted SipHash-2-4 `L2Index`, bounded 1-writer + `K`-reader `DiskIoPool` with overload shedding, `POSIX_FADV_DONTNEED`, and C++23 `std::atomic::wait` race-free segment wrap.
- **Request Coalescing (Singleflight)**: 64-shard `CoalesceTable` with `Vary`-hint keying, early uncacheable fan-out, orphan leader detach, `PromotedToLeader` failover, and safe waiter cancellation — collapsing thundering herds to a single origin fetch.
- **RFC 9111 / 9112 / 9211 Compliance & Security Hardening**:
  - Core RFC 9111 freshness (`s-maxage`, `max-age`, `Expires`, heuristic freshness, `Age`), `Vary` variant selection & `Vary: *` bypass, `ETag`/`Last-Modified` conditional `304` revalidation, client `If-None-Match`/`If-Modified-Since`/`If-Match` handling (`304`/`412`), `HEAD`-from-`GET`, `Authorization` & `Set-Cookie` safety (`no_store` default), and §4.4 unsafe-method invalidation (`POST`/`PUT`/`PATCH`/`DELETE`).
  - Smuggling-resistant RFC 9112 parser: rejects `TE + CL`, duplicate conflicting `Content-Length`, obsolete line folding, bare `LF`, `NUL`/`CR`/`LF` header injection, `TRACE`, `CONNECT`, `Expect`, `Upgrade`, and dot-segment traversal (`/../`).
  - RFC 9211 `Cache-Status` header (`httpccache; hit`, `httpccache; hit; detail=l2`, `httpccache; fwd=miss; collapsed; stored`, `httpccache; fwd=bypass`, etc.).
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

## Benchmark Results

Measured locally with the zero-dependency C++23 `bench_origin` + `loadgen` harness (`bench/run_bench.py --build-dir build/release --duration-s 4`) on a single 12-core Linux host (`x86_64`, `g++ 16.2.1`, `-O3`, sharing all 12 cores across `loadgen`, `httpccache`, and `bench_origin`):

| Scenario | RPS | Throughput | p50 | p95 | p99 | Errors | Peak RSS | Origin Reqs | Cache Breakdown |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| Direct Origin Baseline (1 KiB) | 710,136 | 789.0 MiB/s | 107 µs | 213 µs | 243 µs | 0 | — | 3,555,814 | — |
| Direct Origin Baseline (64 KiB) | 185,018 | 11,588.7 MiB/s | 484 µs | 953 µs | 1,121 µs | 0 | — | 916,540 | — |
| **httpccache L0/L1 Hot Hit (1 KiB)** | **290,937** | **342.4 MiB/s** | **222 µs** | 1,083 µs | 1,707 µs | **0** | **7.8 MiB** | **1** | L0=1,580,440 · L1=7 · coal=55 |
| **httpccache L0/L1 Hot Hit (64 KiB)** | **120,120** | **7,531.7 MiB/s** | **527 µs** | 2,426 µs | 3,998 µs | **0** | **8.0 MiB** | **1** | L0=0 · L1=586,759 · coal=75 |
| **httpccache L1+L2 Hybrid Disk (8 KiB × 800)** | **178,914** | **1,434.3 MiB/s** | **185 µs** | 791 µs | 1,552 µs | **0** | **12.0 MiB** | **2,180** | L1=1,046,201 · L2=276,137 · L2 writes=97,766 (0 drops) |
| **Thundering Herd Collapse (200×5, 50ms origin)** | **3,403** | **4.0 MiB/s** | **52.1 ms** | 55.0 ms | 55.5 ms | **0** | **9.9 MiB** | **5** | 1,000 client reqs → **5** origin reqs (**200× collapse**) |
| **Mixed 95/5 Zipf GET+POST Invalidation (2k keys)** | **214,983** | **242.2 MiB/s** | **281 µs** | 1,255 µs | 2,845 µs | **0** | **35.9 MiB** | **152,873** | L0=380,677 · L1=506,294 · coal=106,958 · inval=110,440 |

Reproduce on your machine:

```bash
cmake --preset release && cmake --build --preset release
python3 bench/run_bench.py --build-dir build/release --duration-s 4
```

---

## Quick Start

### Prerequisites

- Linux kernel `>= 5.10` (`epoll`, `SO_REUSEPORT`, `timerfd`, `eventfd`, `signalfd`, `getrandom`)
- C++23 compiler (`g++ >= 13` or `clang++ >= 17`)
- `cmake >= 3.28` and `make`
- Python 3 (stdlib only, optional — for black-box conformance and benchmark scripts)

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

# Run proxy
./build/release/httpccache --config config/httpccache.example.toml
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

### 2. 39-Case Black-Box RFC 9111 & Operations Conformance Suite

```bash
python3 tests/conformance/run_conformance.py --binary build/release/httpccache
python3 tests/conformance/run_conformance.py --binary build/asan-ubsan/httpccache
```

Exercises real sockets against a programmable mock origin across freshness (`s-maxage`, `max-age`, `Expires`, `Age`, `no-cache`, `no-store`, `private`, `max-age=0`), `Vary` matching & `Vary: *`, `ETag`/`Last-Modified` `304` revalidation, client conditional `304`/`412`, `HEAD`-from-`GET`, `Authorization`/`Set-Cookie` safety, §4.4 unsafe-method invalidation, smuggling rejection (`TE+CL`, duplicate `CL`, obs-fold, dot-segments, `TRACE`, `Expect`), thundering-herd collapse, L2 disk persistence across process restart, `SIGHUP` live reload & invalid-config rejection, `SIGUSR1` stats, and `SIGTERM` graceful drain.

---

## Project Layout

```text
├── CMakeLists.txt
├── CMakePresets.json
├── config/
│   └── httpccache.example.toml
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
    └── conformance/      # 39-case black-box RFC 9111 + security + ops runner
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
