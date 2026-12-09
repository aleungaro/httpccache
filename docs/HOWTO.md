# httpccache — Step-by-Step Usage, Testing & Debugging Guide

This guide walks through building, running, testing, and debugging **httpccache** across:

1. [Prerequisites & Building Locally](#1-prerequisites--building-locally)
2. [Local Quick Start (Single Endpoint)](#2-local-quick-start-single-endpoint)
3. [Multi-Endpoint, Multi-Host Routing, Load Balancing & Failover (Local)](#3-multi-endpoint-multi-host-routing-load-balancing--failover-local)
4. [Testing L2 Disk Persistence Across Restarts](#4-testing-l2-disk-persistence-across-restarts)
5. [Docker & Docker Compose Environment](#5-docker--docker-compose-environment)
6. [Debug Logging, Observability & Live Operations](#6-debug-logging-observability--live-operations)
7. [Automated Test, Conformance & Benchmark Suites](#7-automated-test-conformance--benchmark-suites)

---

## 1. Prerequisites & Building Locally

### Requirements

- **OS**: Linux kernel `>= 5.10` (`epoll`, `SO_REUSEPORT`, `timerfd`, `eventfd`, `signalfd`, `getrandom`)
- **Compiler**: C++23 compiler (`g++ >= 13` or `clang++ >= 17`)
- **Build tools**: `cmake >= 3.30` and `make`
- **Optional**: Python 3 (stdlib only — for `docker/demo_backend.py`, conformance tests, and benchmarks), `curl`, and Docker / Docker Compose (for Section 5)

### Build the Release Binary

```bash
cmake --preset release
cmake --build --preset release -j
```

Verify the binary and CLI flags:

```bash
./build/release/httpccache --version
./build/release/httpccache --help
```

Expected output:

```text
httpccache 2.0.0 (C++23, zero-dep Linux epoll)
# Or when built with -DHTTPCCACHE_ENABLE_TLS=ON / -DHTTPCCACHE_ENABLE_H2=ON:
# httpccache 2.0.0+tls (C++23, Linux epoll, OpenSSL TLS)
# httpccache 2.0.0+tls+h2 (C++23, Linux epoll, OpenSSL TLS, nghttp2 HTTP/2)
Usage: httpccache [options]
  -c, --config <path>         Path to TOML configuration file
      --check-config <path>   Validate configuration file and exit
      --healthcheck <h:p>     TCP connect probe to <host:port> and exit (0=ok, 1=fail)
      --log-level <level>     Override log level (debug|info|warn|error)
      --version               Print version and exit
  -h, --help                  Show this help
```

Always validate a config file before starting or reloading:

```bash
./build/release/httpccache --check-config config/httpccache.example.toml
# Configuration OK: config/httpccache.example.toml
```

---

## 2. Local Quick Start (Single Endpoint)

This walkthrough uses the included zero-dependency demo origin ([`docker/demo_backend.py`](../docker/demo_backend.py)) so you can see real origin hits, cache hits, promotions, and debug logs immediately.

### Step 2.1 — Start a Local Demo Origin (Terminal 1)

```bash
python3 docker/demo_backend.py --host 127.0.0.1 --port 9001 --name origin-1
```

### Step 2.2 — Create a Minimal Single-Endpoint Config

```bash
cat > /tmp/httpccache-single.toml <<'EOF'
[server]
listen = "127.0.0.1:8080"
workers = 1
log_level = "info"

[cache]
enabled = true
max_object_bytes = "1MiB"

[cache.l0]
enabled = true
max_bytes_per_worker = "4MiB"
max_object_bytes = "64KiB"

[cache.l1]
max_bytes = "32MiB"
shards = 8

[[upstreams]]
name = "app"
servers = ["127.0.0.1:9001"]
health_check_path = "/healthz"
health_check_interval = "5s"

[[routes]]
host = "*"
prefix = "/"
upstream = "app"
cache_enabled = true
EOF

./build/release/httpccache --check-config /tmp/httpccache-single.toml
```

### Step 2.3 — Start `httpccache` with Debug Logging (Terminal 2)

Pass `--log-level debug` on the command line (overrides `server.log_level` in the TOML file):

```bash
./build/release/httpccache --config /tmp/httpccache-single.toml --log-level debug
```

At startup you will see structured logfmt output on `stderr`, including the active route table:

```text
ts=... level=info comp=server msg="started listen=127.0.0.1:8080 workers=1 routes=1 upstreams=1 l0=on l1_mib=32 l2=off log_level=debug"
ts=... level=debug comp=server msg="route host=* prefix=/ upstream=app cache=on strip_prefix=off"
```

### Step 2.4 — Observe Cold Miss → L1 Hit → L0 Promotion → L0 Hit (Terminal 3)

Run the same `curl` request **four times** and inspect `Cache-Status`, `Age`, `Via`, and `origin_hits`:

```bash
# Request 1: Cold MISS (fetches from origin-1, stores in L1)
curl -i http://127.0.0.1:8080/api/items

# Request 2: L1 HIT (served from shared L1 RAM; S3-FIFO freq -> 1)
curl -i http://127.0.0.1:8080/api/items

# Request 3: L1 HIT + L0 PROMOTE (freq reaches 2 -> promoted into worker L0)
curl -i http://127.0.0.1:8080/api/items

# Request 4: L0 HIT (served from lock-free per-worker L0 hot cache)
curl -i http://127.0.0.1:8080/api/items
```

What you should observe:

1. **In `curl` headers & body**:
   - Request 1: `Cache-Status: httpccache; fwd=miss; fwd-status=200; stored` and `"origin_hits": 1`.
   - Requests 2–4: `Cache-Status: httpccache; hit; ttl=...`, `Age: 0` (increments each second), `Via: 1.1 httpccache`, and `"origin_hits": 1` (origin was **not** hit again!).
2. **In Terminal 2 (`httpccache --log-level debug`)**:
   - Request 1:
     - `comp=upstream msg="worker=0 event=fetch upstream=app backend=127.0.0.1:9001 reused=0 retry=0 uri=/api/items"`
     - `comp=access msg="worker=0 peer=127.0.0.1 method=GET host=127.0.0.1:8080 uri=/api/items status=200 cache=miss_stored upstream=app backend=127.0.0.1:9001 age_s=0 ttl_s=30 dur_us=..."`
   - Request 2:
     - `comp=access msg="... status=200 cache=l1_hit ..."`
   - Request 3:
     - `comp=cache msg="worker=0 event=l0_promote host=127.0.0.1:8080 uri=/api/items"`
     - `comp=access msg="... status=200 cache=l1_hit ..."`
   - Request 4:
     - `comp=access msg="... status=200 cache=l0_hit ..."`

> **Tip**: With `workers = 2` (or `0` for container-aware auto-detection: `min(hardware_concurrency, sched_getaffinity, cgroup v2 cpu.max / cgroup v1 cpu.cfs_quota_us)` across nested cgroups), `SO_REUSEPORT` distributes new TCP connections across workers. Each worker promotes a hot key into its own thread-local L0 on its first L1 hit, and subsequent requests on that worker serve as `cache=l0_hit`.

---

## 3. Multi-Endpoint, Multi-Host Routing, Load Balancing & Failover (Local)

Use the ready-made [`config/httpccache.local-multi.toml`](../config/httpccache.local-multi.toml) configuration, which defines:

| Route Rule | Target Upstream | Backends | Cache |
| :--- | :--- | :--- | :---: |
| `Host: static.local`, prefix `/` | `static_pool` (Round-Robin) | `127.0.0.1:9003` (`static-app`) | ON |
| `Host: *`, prefix `/admin` | `api_pool` (P2C EWMA) | `127.0.0.1:9001`, `127.0.0.1:9002` | **OFF** |
| `Host: *`, prefix `/static` | `static_pool` (Round-Robin) | `127.0.0.1:9003` (`static-app`) | ON |
| `Host: *`, prefix `/api` | `api_pool` (P2C EWMA) | `127.0.0.1:9001`, `127.0.0.1:9002` | ON |
| `Host: *`, prefix `/` (fallback) | `api_pool` (P2C EWMA) | `127.0.0.1:9001`, `127.0.0.1:9002` | ON |

### Step 3.1 — Launch 3 Demo Backends

Open 3 terminals (or launch in background in one shell):

```bash
python3 docker/demo_backend.py --host 127.0.0.1 --port 9001 --name api-1 &
python3 docker/demo_backend.py --host 127.0.0.1 --port 9002 --name api-2 &
python3 docker/demo_backend.py --host 127.0.0.1 --port 9003 --name static-app &
```

### Step 3.2 — Start `httpccache` in Debug Mode

```bash
./build/release/httpccache \
  --config config/httpccache.local-multi.toml \
  --log-level debug
```

### Step 3.3 — Verify Prefix & Host Routing

```bash
# 1. /api/* -> routed to api_pool (api-1 or api-2), cached
curl -i http://127.0.0.1:8080/api/items
curl -i http://127.0.0.1:8080/api/items      # Cache-Status: httpccache; hit

# 2. /static/* -> routed to static_pool (X-Backend: static-app), cached for 300s
curl -i http://127.0.0.1:8080/static/app.js
curl -i http://127.0.0.1:8080/static/app.js  # Cache-Status: httpccache; hit

# 3. Host-based routing: Host: static.local -> static_pool even on "/"
curl -i -H "Host: static.local" http://127.0.0.1:8080/hello

# 4. /admin/* -> cache_enabled = false (always bypasses cache; origin_hits increments!)
curl -i http://127.0.0.1:8080/admin/dashboard
curl -i http://127.0.0.1:8080/admin/dashboard
# Notice: Cache-Status: httpccache; fwd=bypass; fwd-status=200
# Debug log: comp=access ... cache=bypass upstream=api_pool ...
```

### Step 3.4 — Verify Core RFC 9111 Caching Behaviors

Run each snippet and watch the debug logs:

#### A. `Vary: Accept-Encoding` Variant Isolation
```bash
# Stores gzip variant
curl -s -i -H "Accept-Encoding: gzip" http://127.0.0.1:8080/api/vary
# Misses & stores br variant separately (does NOT serve gzip variant!)
curl -s -i -H "Accept-Encoding: br"   http://127.0.0.1:8080/api/vary
# Hits gzip variant
curl -s -i -H "Accept-Encoding: gzip" http://127.0.0.1:8080/api/vary
```

#### B. `ETag` Conditional `304 Not Modified` Revalidation
```bash
# /api/short has max-age=2 and ETag: "short-v1"
curl -s -i http://127.0.0.1:8080/api/short          # miss_stored (origin_hits=1)
sleep 3                                              # let 2s TTL expire
curl -s -i http://127.0.0.1:8080/api/short          # revalidated with If-None-Match -> 304!
# Cache-Status: httpccache; fwd=stale; fwd-status=304; stored
# Debug log: comp=access ... status=200 cache=reval_304 ...
```

#### C. `HEAD` Satisfied from Cached `GET`
```bash
curl -s -i http://127.0.0.1:8080/api/items/42       # miss_stored
curl -s -I http://127.0.0.1:8080/api/items/42       # 200 OK, Cache-Status: httpccache; hit (0 origin hits!)
```

#### D. Unsafe-Method Cache Invalidation (RFC 9111 §4.4)
```bash
curl -s http://127.0.0.1:8080/api/items             # warm cache (version=1)
curl -s -X POST http://127.0.0.1:8080/api/items     # bumps version=2 & invalidates /api/items
# Debug log: comp=cache msg="... event=invalidate method=POST status=201 ... uri=/api/items keys=2"
curl -s -i http://127.0.0.1:8080/api/items          # miss_stored (fresh version=2!)
```

#### E. `Cache-Control: private` & `Set-Cookie` Safety
```bash
# Both bypass/skip storage (origin_hits increments every time):
curl -s -i http://127.0.0.1:8080/api/private
curl -s -i http://127.0.0.1:8080/api/private
curl -s -i http://127.0.0.1:8080/api/cookie
curl -s -i http://127.0.0.1:8080/api/cookie
```

#### F. Thundering-Herd Request Coalescing (Singleflight)
Fire 10 concurrent requests to a slow uncached endpoint (`250ms` origin latency):

```bash
seq 1 10 | xargs -I{} -P10 curl -s -i "http://127.0.0.1:8080/api/slow?delay_ms=250" \
  | grep -E "Cache-Status|origin_hits"
```

Expected result:
- Every response reports `"origin_hits": 1` (10 concurrent clients collapsed into **1** origin request!).
- One client sees `fwd=miss; ...; stored`; the other 9 see `fwd=miss; collapsed; stored` and `cache=coalesced` in the debug logs.

### Step 3.5 — Test Active Health Checks & Automatic Failover

1. Send a few uncached requests across `/admin/check` to confirm both `api-1` and `api-2` are serving traffic:
   ```bash
   for i in 1 2 3 4 5 6; do
     curl -s http://127.0.0.1:8080/admin/check
   done
   ```
2. Stop `api-1` (`pkill -f "name api-1"`).
3. Within ~4 seconds (`health_check_interval = 2s`, `health_fall = 2`), `httpccache` logs:
   ```text
   comp=health msg="backend=127.0.0.1:9001 status=unhealthy"
   ```
   Even **before** the health check fires, any in-flight `GET` that hits `api-1` immediately fails over to `api-2` (`comp=upstream msg="... event=retry backend=127.0.0.1:9001 ..."`).
4. Re-run the loop — 100% of responses succeed from `api-2` with zero client errors!
5. Restart `api-1`:
   ```bash
   python3 docker/demo_backend.py --host 127.0.0.1 --port 9001 --name api-1 &
   ```
   Within ~2 seconds (`health_rise = 1`), `httpccache` logs `backend=127.0.0.1:9001 status=healthy` and brings `api-1` back into rotation.

Clean up the background backends when done:

```bash
pkill -f "docker/demo_backend.py"
```

---

## 4. Testing L2 Disk Persistence Across Restarts

`httpccache` supports an optional pre-allocated, CRC32C-verified NVMe/disk ring-log tier (`[cache.l2]`) that survives process restarts.

### Step 4.1 — Enable L2 in a Test Config

```bash
mkdir -p /tmp/httpccache-l2-test && chmod 0700 /tmp/httpccache-l2-test
sed -e 's/enabled = false/enabled = true/' \
    -e 's|dir = "./.httpccache-l2"|dir = "/tmp/httpccache-l2-test"|' \
    config/httpccache.local-multi.toml > /tmp/httpccache-l2.toml
```

*(Note: `cache.l2.min_ttl = "10s"`, so entries with TTL `>= 10s` — like `/static/persist.txt` with `max-age=300` — are persisted to L2.)*

### Step 4.2 — Warm the Cache, Restart `httpccache`, and Verify an L2 Hit

1. Start a backend on `9003`:
   ```bash
   python3 docker/demo_backend.py --host 127.0.0.1 --port 9003 --name static-app &
   ```
2. Start `httpccache`:
   ```bash
   ./build/release/httpccache --config /tmp/httpccache-l2.toml --log-level debug &
   PROXY_PID=$!
   sleep 1
   ```
3. Populate `/static/persist.txt`:
   ```bash
   curl -i http://127.0.0.1:8080/static/persist.txt
   # Cache-Status: httpccache; fwd=miss; fwd-status=200; stored
   # Body: static asset /static/persist.txt served by static-app (origin_hits=1, total=1)
   ```
4. Gracefully stop `httpccache` (flushes L2 ring-log cleanly) and **also stop `static-app`** (to prove the response comes from disk, not origin!):
   ```bash
   kill -TERM "$PROXY_PID" && wait "$PROXY_PID"
   pkill -f "docker/demo_backend.py"
   ```
5. Restart `httpccache` (with `static-app` still stopped!) and request the same URL:
   ```bash
   ./build/release/httpccache --config /tmp/httpccache-l2.toml --log-level debug &
   PROXY_PID=$!
   sleep 1
   curl -i http://127.0.0.1:8080/static/persist.txt
   ```
   Expected result:
   - `HTTP/1.1 200 OK`
   - `Cache-Status: httpccache; hit; detail="l2-hit"; ttl=...`
   - Debug log shows: `comp=access ... status=200 cache=l2_hit ...`
   - Next request serves from L1/L0 RAM (`cache=l1_hit` → `cache=l0_hit`)!
6. Clean up:
   ```bash
   kill -TERM "$PROXY_PID" && wait "$PROXY_PID"
   rm -rf /tmp/httpccache-l2-test /tmp/httpccache-l2.toml
   ```

---

## 5. Docker & Docker Compose Environment

The repository includes:
- [`Dockerfile`](../Dockerfile) — multi-stage `debian:trixie-slim` build (C++23 + Full RELRO / explicit PIE / `_FORTIFY_SOURCE=3` hardening, non-root `uid=10001` minimal runtime image shipping only `/usr/local/bin/httpccache`; optional `--target tools` stage adds `bench_origin` and `loadgen`).
- [`docker/docker-compose.yml`](../docker/docker-compose.yml) — launches `httpccache` bound to `127.0.0.1:8080` in front of 3 hardened non-root, read-only container backends (`api-1`, `api-2`, `static-app`, `cap_drop: ALL`, memory/PID limits) with a persistent `l2-cache` volume.
- [`docker/httpccache.docker.toml`](../docker/httpccache.docker.toml) — multi-endpoint Docker Compose config using container DNS names (`api-1:9001`, `api-2:9002`, `static-app:9003`), explicit `allowed_hosts`, and production-safe `log_level = "info"` (pass `--log-level debug` or edit TOML + `SIGHUP` to trace requests live).

### Option A — Full Multi-Endpoint Docker Compose Stack (Recommended)

#### 1. Build & Start the Stack

```bash
docker compose -f docker/docker-compose.yml up --build -d
```

Check container health:

```bash
docker compose -f docker/docker-compose.yml ps
```

#### 2. Stream Live Debug Logs (Separate Terminal)

```bash
docker compose -f docker/docker-compose.yml logs -f httpccache
```

#### 3. Test Multi-Endpoint Caching, Routing & Invalidation

```bash
# Cold miss -> L1 hit -> L0 promote -> L0 hit on /api/items (load balanced across api-1 & api-2)
for i in 1 2 3 4; do curl -i http://127.0.0.1:8080/api/items; done

# Dedicated static backend (/static/* -> static-app)
curl -i http://127.0.0.1:8080/static/bundle.css
curl -i http://127.0.0.1:8080/static/bundle.css

# Host-based routing (Host: static.local -> static-app)
curl -i -H "Host: static.local" http://127.0.0.1:8080/welcome

# Uncached route (/admin/* -> cache_enabled = false)
curl -i http://127.0.0.1:8080/admin/status
curl -i http://127.0.0.1:8080/admin/status

# POST invalidation
curl -i -X POST http://127.0.0.1:8080/api/items
curl -i http://127.0.0.1:8080/api/items
```

#### 4. Test Container Failover & Recovery

```bash
# Stop one API replica
docker compose -f docker/docker-compose.yml stop api-1

# Requests automatically fail over to api-2 with zero errors
for i in 1 2 3 4; do curl -s http://127.0.0.1:8080/admin/check; done

# Restart api-1 and trigger SIGHUP if Docker assigned it a new container IP
docker compose -f docker/docker-compose.yml start api-1
docker compose -f docker/docker-compose.yml kill -s HUP httpccache
```

> **Note on Docker DNS Resolution**: `httpccache` resolves upstream hostnames (`api-1`, `api-2`, `static-app`) via `getaddrinfo()` when loading or reloading its `RuntimeSnapshot`. If a stopped container restarts with a new Docker bridge IP, sending `SIGHUP` (`docker compose ... kill -s HUP httpccache`) refreshes DNS resolution with zero downtime.

#### 5. Test L2 Persistence Across Container Restarts

```bash
# Warm a long-TTL static object (persisted in named volume `l2-cache`)
curl -i http://127.0.0.1:8080/static/docker-l2.txt

# Restart only httpccache
docker compose -f docker/docker-compose.yml restart httpccache

# Observe Cache-Status: httpccache; hit; detail="l2-hit"
curl -i http://127.0.0.1:8080/static/docker-l2.txt
```

#### 6. Dump Live Counters (`SIGUSR1`) & Tear Down

```bash
# Emit live stats summary to container logs
docker compose -f docker/docker-compose.yml kill -s USR1 httpccache
docker compose -f docker/docker-compose.yml logs --tail=5 httpccache

# Stop and remove containers + persistent L2 volume
docker compose -f docker/docker-compose.yml down -v
```

### Option B — Standalone Docker Container

Build the image once and mount your own TOML config:

```bash
docker build -t httpccache:latest .

# Validate your config inside the container
docker run --rm \
  -v "$PWD/config/httpccache.example.toml:/etc/httpccache/httpccache.toml:ro" \
  httpccache:latest --check-config /etc/httpccache/httpccache.toml

# Run with host networking (useful for proxying localhost origins on Linux)
docker run --rm --network host \
  -v "$PWD/config/httpccache.local-multi.toml:/etc/httpccache/httpccache.toml:ro" \
  httpccache:latest --config /etc/httpccache/httpccache.toml --log-level debug
```

---

## 6. Debug Logging, Observability & Live Operations

### Enabling Debug Logging Without Rebuilding

You have two ways to turn on per-request debug tracing:

1. **At startup via CLI** (highest precedence, overrides TOML):
   ```bash
   ./build/release/httpccache --config my.toml --log-level debug
   ```
2. **At runtime with zero downtime via `SIGHUP`**:
   Edit `log_level = "debug"` (or back to `"info"`) under `[server]` in your TOML file, then send `SIGHUP`:
   ```bash
   kill -HUP "$(pidof httpccache)"
   ```
   `httpccache` validates the file, updates the log level atomically, and logs:
   ```text
   level=info comp=reload msg="applied live_changes=1 restart_ignored=0 log_level=debug"
   ```

> **Performance & Privacy Notes**:
> - At `log_level = "info"` (the production default), every hot-path debug call is guarded by a single cache-line-isolated relaxed atomic load (`[[unlikely]]`) — zero allocations and zero formatting overhead.
> - At `log_level = "debug"`, debug records are handed off to a bounded non-blocking background writer thread (so slow `stderr` or Docker log pipes never stall `epoll` workers; lines drop under extreme saturation rather than blocking traffic), and query strings are automatically redacted as `uri=/path?<redacted>` to prevent secrets/tokens from leaking into logs. Always switch back to `info` (or `warn`) before running throughput benchmarks.

### Structured Logfmt Reference

All logs are written to `stderr` as single-line logfmt records (`ts=... level=... comp=... msg="..."`):

| Component (`comp=`) | Level | What It Shows |
| :--- | :---: | :--- |
| `server` | `info` / `debug` | Startup summary (`listen`, `workers`, `routes`, `upstreams`, `l0`, `l1_mib`, `l2`, `log_level`) and full route table (`debug`) |
| `access` | `debug` | Per-request trace: `worker`, `peer`, `method`, `host`, `uri`, `status`, `cache`, `upstream`, `backend`, `age_s`, `ttl_s`, `dur_us` |
| `cache` | `debug` | `event=l0_promote` (L1 → L0 hot promotion) and `event=invalidate` (RFC 9111 §4.4 unsafe-method invalidations + key count) |
| `upstream` | `debug` | `event=fetch` (`reused=0\|1`, `retry=0\|1`), `event=retry` (stale keep-alive / backend failover), `event=error` |
| `health` | `info` / `warn` | Active probe state transitions (`backend=<endpoint_key> status=healthy\|unhealthy`) + idle-pool purges |
| `reload` | `info` / `warn` | `SIGHUP` hot-reload summary (`live_changes`, `restart_ignored`, `log_level`) and warnings for restart-only fields |
| `stats` | `info` | `SIGUSR1` and shutdown aggregated counter snapshot across all workers |
| `l2` | `info` / `warn` | L2 disk ring-log startup recovery, segment initialization, or I/O warnings |

### `comp=access` `cache=` Field Values

| Value | Meaning |
| :--- | :--- |
| `l0_hit` | Served from lock-free per-worker L0 hot cache (fastest path) |
| `l1_hit` | Served from shared 64-shard S3-FIFO L1 RAM cache |
| `l2_hit` | Served from persistent L2 disk ring-log (and promoted into L1) |
| `coalesced` | Waiter collapsed onto an in-flight singleflight leader fetch |
| `reval_304` | Stale entry refreshed via conditional `If-None-Match` / `If-Modified-Since` `304` |
| `miss_stored` | Cache miss fetched from origin and stored in cache |
| `miss` | Cache miss fetched from origin but not stored (e.g. `no-store`, `private`, `Set-Cookie`, > `max_object_bytes`) |
| `bypass` | Bypassed cache completely (unsafe method, `cache_enabled = false`, `Authorization`, `Cache-Control: no-store`) |
| `local_error` | Locally generated response (`400`, `404`, `413`, `502`, `504`, `508`, etc.) |

### Checking Live Counters (`SIGUSR1`) & Graceful Shutdown (`SIGTERM`)

```bash
# Print live aggregate metrics without interrupting traffic
kill -USR1 "$(pidof httpccache)"
# Example output:
# comp=stats msg="requests=142 l0_hits=98 l1_hits=24 l2_hits=2 misses=12 reval_304=1 coalesced=9 bypasses=5 invalidations=2 upstream_err=0 client_err=0 evict_small=0 evict_main=0 l2_writes=10 l2_drops=0 l2_sheds=0"

# Graceful drain (stops accepting, drains active requests up to server.shutdown_grace, flushes L2, logs final stats)
kill -TERM "$(pidof httpccache)"
```

### Common Troubleshooting

| Symptom | Cause | Fix |
| :--- | :--- | :--- |
| Startup error: `max_object_bytes exceeds L1 shard_budget / 4` | `cache.max_object_bytes > (cache.l1.max_bytes / cache.l1.shards) / 4` | Increase `cache.l1.max_bytes`, decrease `cache.l1.shards`, or reduce `cache.max_object_bytes` |
| Startup error: `unknown key` in TOML | Strict parser rejects typos or unsupported keys | Run `--check-config <path>` and compare with [`config/httpccache.example.toml`](../config/httpccache.example.toml) |
| `400 Bad Request` on valid-looking URL | Dot-segment (`/../`, `/%2e%2e/`) rejected by `reject_dot_segments = true`, or `Host` not in `server.allowed_hosts` | Check `comp=access` debug logs and `server.allowed_hosts` |
| `404 Not Found` (`cache=local_error`) | No `[[routes]]` entry matched `Host` + segment-boundary `prefix` | Verify startup `comp=server msg="route ..."` lines in debug mode |
| `508 Loop Detected` | `Via` header already contains `server.via_pseudonym` or exceeds `max_via_hops` | Check proxy chaining or adjust `server.via_pseudonym` |
| `502 Bad Gateway` / `504 Gateway Timeout` | All upstream backends unreachable, unhealthy, or timed out | Check `comp=health` & `comp=upstream` logs, verify backend `/healthz` responds `200` |
| `Cache-Status` always shows `fwd=bypass` or `fwd=miss` without `stored` | Origin sent `Set-Cookie`, `Cache-Control: private` / `no-store`, `Vary: *`, missing `max-age`/`Expires`, or route has `cache_enabled = false` | Inspect origin response headers with `curl -i` directly against the backend |

---

## 7. Automated Test, Conformance & Benchmark Suites

### C++23 Unit, Fuzz, FSM & Integration Tests (All 5 Verification Presets)

```bash
for preset in debug release asan-ubsan tsan gcc-analyzer; do
    cmake --preset "$preset"
    cmake --build --preset "$preset" -j
    ctest --preset "$preset" --output-on-failure
done
```

### Optional TLS 1.3, mTLS, HTTP/2 & Admin Listener (`v1.7` / `v2.0`)

- **Admin Server (`[admin]`)**: Enable `admin.enabled = true` to expose `GET /healthz`, drain-aware `GET /readyz` (`503` during `SIGTERM` drain or when all backends are down), Prometheus `GET /metrics` (counters, request latency histogram, live connection/cache gauges), and Bearer-authenticated `POST /purge` (fail-closed `403` when `admin.auth_token` is empty; supports URI purge via `host`+`uri` or O(K) `Surrogate-Key` tag purge).
- **Modern Caching Controls**: Supports RFC 5861 `stale-while-revalidate` & `stale-if-error`, RFC 9213 `CDN-Cache-Control` / `Surrogate-Control`, per-route TTL overrides (`default_ttl`, `min_ttl`, `max_ttl`), periodic multi-IP DNS refresh (`dns_refresh_interval`), and L2 `dir_mode` (`"0700"`, `"0750"`, `"0770"`).
- **Opt-In TLS 1.3 & HTTP/2 Builds**:
  ```bash
  # TLS 1.3 ingress + upstream HTTPS/mTLS (requires OpenSSL >= 3.0)
  cmake --preset release-tls && cmake --build --preset release-tls -j
  ctest --preset release-tls --output-on-failure

  # TLS 1.3 + HTTP/2 ingress (requires OpenSSL >= 3.0 & libnghttp2)
  cmake --preset release-h2 && cmake --build --preset release-h2 -j
  ctest --preset release-h2 --output-on-failure
  ```
  Configure `[server.tls]` (`enabled = true`, `cert_file`, `key_file`, `http2 = true`, `max_concurrent_streams = 128`, optional `client_ca_file` + `require_client_cert = true`) and `[[upstreams]]` (`tls = true`, `tls_sni`, `tls_ca_file`, `tls_verify = true`, optional `tls_client_cert`/`tls_client_key`). Certificates hot-reload atomically on `SIGHUP`.

### 81-Case Black-Box RFC 9111 & Security Conformance Suite (`T01`–`T81`)

```bash
python3 tests/conformance/run_conformance.py --binary build/release/httpccache
python3 tests/conformance/run_conformance.py --binary build/asan-ubsan/httpccache
python3 tests/conformance/run_conformance.py --binary build/tsan/httpccache
```

### Built-in TCP Health Check Probe

```bash
# Exits 0 if 127.0.0.1:8080 accepts a TCP connection, 1 otherwise (used by Dockerfile HEALTHCHECK)
./build/release/httpccache --healthcheck 127.0.0.1:8080
```

### Performance Benchmarks (`bench_origin` + `loadgen`)

```bash
# Core 5-scenario suite (Direct Origin, L0 1KiB, L0 64KiB, L1+L2 Hybrid, Thundering Herd, Mixed 95/5 Zipf)
python3 bench/run_bench.py --build-dir build/release --duration-s 4

# Core + payload/concurrency/worker scaling sweeps (use --pin-disjoint on single-host loopback
# to keep loadgen off httpccache's pinned physical cores, or --no-proxy-affinity to compare unpinned)
python3 bench/run_bench.py --build-dir build/release --duration-s 3 --detailed --pin-disjoint
```

You can also aim the zero-dependency `loadgen` binary directly at any running `httpccache` instance (remember to set `log_level = "info"` first!):

```bash
./build/release/loadgen \
  --host 127.0.0.1 --port 8080 \
  --path /api/items \
  --threads 4 --conns 64 --duration-s 5
```
