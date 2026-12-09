# httpccache Benchmarks (`v2.2.1`)

Official release benchmark results for `httpccache v2.2.1`, recorded in [`bench/results.json`](../bench/results.json) using the zero-dependency C++23 `bench_origin` + `loadgen` harness orchestrated by [`bench/run_bench.py`](../bench/run_bench.py).

---

## Test Environment

| Property | Value |
| :--- | :--- |
| **Release** | `httpccache 2.2.1` (default zero-dep Linux `epoll` build) |
| **Host** | 12 logical CPUs (6 physical cores / 12 threads), `x86_64` |
| **OS / Kernel** | Linux 7.3.4 (`x86_64`) |
| **Compiler** | `g++ (GCC) 16.2.1 20260810` |
| **Build Flags** | `release` preset: `-O3 -DNDEBUG` + LTO (`-flto=auto`) + Full RELRO / PIE / Intel CET (`-fcf-protection=full`) / `_FORTIFY_SOURCE=3` / `-fstack-protector-strong` |
| **Run Parameters** | `--build-dir build/release --duration-s 5 --pin-disjoint` (1 s warmup + 5 s measured per scenario, `loadgen` pinned via `taskset` to CPUs disjoint from `httpccache`'s physical-core-first pinned workers) |

---

## Official `v2.2.1` Results (All 7 Scenarios)

All 7 scenarios completed with **0 errors** (`upstream_err=0`, `client_err=0`, `l2_drops=0`, `l2_sheds=0`) and **7.0–17.3 MiB Peak RSS**.

| Scenario | RPS | Throughput | p50 | p95 | p99 | p99.9 | Errors | Peak RSS | Origin Reqs |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Direct Origin Baseline (1 KiB) | 573,685 | 637.4 MiB/s | 132 µs | 268 µs | 321 µs | 1,147 µs | 0 | — | 3,445,796 |
| Direct Origin Baseline (64 KiB) | 151,731 | 9,503.8 MiB/s | 608 µs | 1,171 µs | 1,316 µs | 1,811 µs | 0 | — | 908,237 |
| **httpccache L0/L1 Hot Hit (1 KiB)** | **347,950** | **422.4 MiB/s** | **178 µs** | **932 µs** | **1,536 µs** | **3,338 µs** | **0** | **7.0 MiB** | **1** |
| **httpccache L0/L1 Hot Hit (64 KiB)** | **108,415** | **6,801.8 MiB/s** | **567 µs** | **2,423 µs** | **4,105 µs** | **6,624 µs** | **0** | **7.6 MiB** | **1** |
| **httpccache L1+L2 Hybrid Disk (8 KiB × 800)** | **230,881** | **1,859.4 MiB/s** | **165 µs** | **489 µs** | **1,077 µs** | **1,592 µs** | **0** | **12.4 MiB** | **1,523** |
| **Thundering Herd Collapse (200×5, 50ms origin)** | **3,452** | **4.3 MiB/s** | **51.3 ms** | **53.2 ms** | **54.6 ms** | **55.6 ms** | **0** | **8.1 MiB** | **5** |
| **Mixed 95/5 Zipf GET+POST Invalidation (2k keys)** | **259,287** | **301.8 MiB/s** | **208 µs** | **1,300 µs** | **2,549 µs** | **4,384 µs** | **0** | **17.3 MiB** | **161,415** |

---

## Cache, Disk & Singleflight Breakdown

Aggregated `comp=stats` counters emitted by `httpccache` at shutdown (covers both warmup and measured windows):

| Scenario | Total Proxy Reqs | L0 Hits | L1 Hits | L2 Hits | Misses | Coalesced | Invalidations | L2 Writes (Drops/Sheds) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| L0/L1 Hot Hit (1 KiB) | 1,842,731 | 1,842,670 | 13 | 0 | 48 | 47 | 0 | 0 (0/0) |
| L0/L1 Hot Hit (64 KiB) | 673,020 | 672,911 | 13 | 0 | 96 | 95 | 0 | 0 (0/0) |
| L1+L2 Hybrid Disk (8 KiB × 800) | 1,820,439 | 0 | 1,405,665 | 408,887 | 414,774 | 4,364 | 0 | **858** (0/0) |
| Thundering Herd Collapse (200×5) | 1,000 | 0 | 0 | 0 | 1,000 | **995** | 0 | 0 (0/0) |
| Mixed 95/5 Zipf GET+POST (2k keys) | 1,597,794 | 634,849 | 661,733 | 0 | 311,519 | **236,069** | 79,886 | 0 (0/0) |

### Key Takeaways

- **Lock-Free L0 Hot Path**: Serves **348k RPS (1 KiB)** and **6.64 GiB/s (6,801.8 MiB/s, 64 KiB)** from **7.0–7.6 MiB Peak RSS** with just **1 origin fetch** total (47–95 initial cold concurrent requests collapsed by singleflight during warmup).
- **L2 Write-Amplification Deduplication**: In the L1+L2 Hybrid Disk scenario (6.4 MiB working set over a 2 MiB L1 budget with L0 disabled), L1 processed **342,212 evictions** (`154,768` Small + `187,444` Main) and **408,887 L2 hits**, yet resident-slot `(seg_id, generation)` deduplication kept actual disk writes to just **858** — achieving **231k RPS** and **165 µs p50** at **12.4 MiB RSS**.
- **200× Thundering Herd Collapse**: 200 concurrent connections hitting 5 cold keys behind a 50 ms origin (`1,000` total requests) produced exactly **5 origin requests** (`995` coalesced) with **51.3 ms p50** (barely above the 50 ms origin floor).
- **Zero-Broadcast Cross-Worker Invalidation**: Under a 95% GET / 5% POST Zipf workload across 2,000 keys, `InvalEpochTable` + post-invalidation `RetryLookup` coalescing sustained **259k RPS** with **79,886** linearizable §4.4 invalidations, **236,069** coalesced requests, **0 errors**, and **17.3 MiB Peak RSS**.

---

## Methodology

Each scenario spawns fresh `bench_origin` and `httpccache` processes over loopback (`127.0.0.1`) with `cache.cache_status_header = true`:

1. **Direct Origin Baselines (1 KiB & 64 KiB)**: `loadgen` (6 threads, 96 keep-alive conns) directly against `bench_origin` (6 workers). Establishes the loopback TCP/kernel ceiling on the same machine.
2. **L0/L1 Hot Hit (1 KiB & 64 KiB)**: `httpccache` (6 workers, 256 MiB L1 / 64 shards, 4 MiB/worker L0) shielding `bench_origin` (2 workers) under 6 `loadgen` threads / 96 conns.
3. **L1+L2 Hybrid Disk (8 KiB × 800)**: `httpccache` (4 workers, L0 disabled, 2 MiB L1 / 16 shards, 128 MiB L2 with 4 reader threads) warmed for 2 s with Zipf traffic across 800 × 8 KiB objects (~6.4 MiB > 2 MiB L1), then measured under 4 `loadgen` threads / 48 conns.
4. **Thundering Herd Collapse (200×5, 50ms origin)**: 200 simultaneous connections across 5 cold-key rounds against a 50 ms delayed origin (`1,000` requests total).
5. **Mixed 95/5 Zipf GET+POST Invalidation (2k keys)**: 6 proxy workers, 6 `loadgen` threads / 96 conns issuing 95% Zipf GETs and 5% POST invalidations across 2,000 keys (1 KiB body).

> **Note on Single-Host Loopback**: Because `loadgen`, `httpccache`, `bench_origin`, and the kernel loopback TCP stack all share one host, `--pin-disjoint` assigns `httpccache` workers to physical cores first and pins `loadgen` to the remaining CPUs to minimize scheduler interference.

---

## Reproducing Locally

```bash
# 1. Build the optimized hardened release binary + benchmark tools
cmake --preset release && cmake --build --preset release -j

# 2. Run the official 7-scenario suite (5s measured per scenario, disjoint CPU pinning)
python3 bench/run_bench.py \
  --build-dir build/release \
  --duration-s 5 \
  --pin-disjoint \
  --out bench/results.json

# 3. Optional: include payload-size, concurrency, and worker-scaling sweeps
python3 bench/run_bench.py \
  --build-dir build/release \
  --duration-s 3 \
  --detailed \
  --pin-disjoint

# 4. Target any running httpccache instance directly with loadgen
./build/release/loadgen --host 127.0.0.1 --port 8080 --path /api/items --threads 4 --conns 64 --duration-s 5
```

See [`docs/ARCHITECTURE.md`](ARCHITECTURE.md) for the internal mechanics behind L0/L1/L2, S3-FIFO, and Singleflight.
