#!/usr/bin/env python3
"""Reproducible 5-scenario benchmark orchestrator for httpccache."""

import argparse
import json
import os
import platform
import re
import shutil
import signal
import socket
import subprocess
import tempfile
import time


def pick_free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port_ready(port, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def read_peak_rss_mib(pid):
    try:
        with open(f"/proc/{pid}/status", "r", encoding="utf-8") as f:
            for ln in f:
                if ln.startswith("VmHWM:"):
                    kb = int(ln.split()[1])
                    return round(kb / 1024.0, 2)
    except OSError:
        pass
    return 0.0


def parse_stats_line(stderr_text):
    out = {}
    for ln in stderr_text.splitlines():
        if "comp=stats" in ln:
            parsed = {}
            ts_match = re.search(r"(?:^|\s)ts=(\S+)", ln)
            if ts_match:
                parsed["ts"] = ts_match.group(1)
            msg_match = re.search(r'msg="([^"]*)"', ln)
            payload = msg_match.group(1) if msg_match else ln
            for k, v in re.findall(r"(?:^|\s)([a-z0-9_]+)=(\d+)(?=\s|$)", payload):
                parsed[k] = int(v)
            out = parsed
    return out


def assert_ready(proc, port, name):
    if not wait_port_ready(port):
        try:
            proc.terminate()
            out, err = proc.communicate(timeout=2)
        except Exception:
            out, err = "", ""
        raise RuntimeError(f"{name} failed to bind port {port}:\nSTDOUT:\n{out}\nSTDERR:\n{err}")


def write_proxy_cfg(path, listen_port, origin_port, workers=8, l1_bytes="256MiB",
                    shards=64, l0_enabled=True, l2_enabled=False, l2_dir="/tmp/unused_l2",
                    max_obj="1MiB", cpu_affinity=True):
    toml = f"""
[server]
listen = "127.0.0.1:{listen_port}"
workers = {workers}
reuseport = true
cpu_affinity = {"true" if cpu_affinity else "false"}
shutdown_grace = "3s"
log_level = "info"

[limits]
max_connections_per_worker = 4096
max_requests_per_connection = 1000000

[cache]
enabled = true
max_object_bytes = "{max_obj}"
cache_status_header = true

[cache.l0]
enabled = {"true" if l0_enabled else "false"}
max_bytes_per_worker = "4MiB"
max_object_bytes = "64KiB"

[cache.l1]
max_bytes = "{l1_bytes}"
shards = {shards}

[cache.l2]
enabled = {"true" if l2_enabled else "false"}
dir = "{l2_dir}"
max_bytes = "128MiB"
segment_size = "32MiB"
min_ttl = "10s"
reader_threads = 4
max_pending_write_bytes = "32MiB"

[[upstreams]]
name = "origin"
servers = ["127.0.0.1:{origin_port}"]
balancer = "round_robin"
connect_timeout = "2s"
header_timeout = "10s"
body_timeout = "10s"
pool_max_idle_per_worker = 64
health_check_path = "/healthz"
health_check_interval = "30s"

[[routes]]
host = "*"
prefix = "/"
upstream = "origin"
"""
    with open(path, "w", encoding="utf-8") as f:
        f.write(toml)


def discover_disjoint_cpus(proxy_workers):
    """Return a taskset CPU list for loadgen disjoint from proxy's physical-first workers."""
    total = os.cpu_count() or 1
    if total < 2:
        return None
    primaries = []
    siblings = []
    seen = set()
    for cpu in range(total):
        rep = cpu
        p = f"/sys/devices/system/cpu/cpu{cpu}/topology/thread_siblings_list"
        try:
            with open(p, "r", encoding="utf-8") as f:
                tok = re.split(r"[,\-\s]+", f.read().strip())[0]
                if tok.isdigit():
                    rep = int(tok)
        except OSError:
            pass
        if rep not in seen:
            seen.add(rep)
            primaries.append(cpu)
        else:
            siblings.append(cpu)
    ordered = primaries + siblings
    # Proxy pins workers to ordered[:proxy_workers]; give loadgen the remaining CPUs.
    remaining = ordered[proxy_workers:]
    if not remaining:
        remaining = siblings if siblings else ordered[total // 2 :]
    return ",".join(str(c) for c in remaining) if remaining else None


def run_loadgen(loadgen_bin, port, threads, conns, duration_s, warmup_s, mode,
                keys=1000, herd_rounds=5, taskset_cpus=None):
    cmd = []
    if taskset_cpus and shutil.which("taskset"):
        cmd = ["taskset", "-c", taskset_cpus]
    cmd += [
        loadgen_bin,
        "--host", "127.0.0.1",
        "--port", str(port),
        "--threads", str(threads),
        "--conns", str(conns),
        "--duration-s", str(duration_s),
        "--warmup-s", str(warmup_s),
        "--mode", mode,
        "--keys", str(keys),
        "--herd-rounds", str(herd_rounds),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=True)
    return json.loads(proc.stdout.strip())


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--build-dir", default="build/release")
    parser.add_argument("--duration-s", type=int, default=4)
    parser.add_argument("--detailed", action="store_true",
                        help="Also run payload-size, concurrency, and worker scaling sweeps")
    parser.add_argument("--pin-disjoint", action="store_true",
                        help="Pin loadgen to CPUs disjoint from httpccache workers via taskset")
    parser.add_argument("--no-proxy-affinity", action="store_true",
                        help="Disable proxy server.cpu_affinity in generated benchmark configs")
    parser.add_argument("--out", default="bench/results.json")
    args = parser.parse_args()
    proxy_affinity = not args.no_proxy_affinity

    def lg_cpus(proxy_workers):
        return discover_disjoint_cpus(proxy_workers) if args.pin_disjoint else None

    proxy_bin = os.path.join(args.build_dir, "httpccache")
    origin_bin = os.path.join(args.build_dir, "bench_origin")
    loadgen_bin = os.path.join(args.build_dir, "loadgen")

    tmpdir = tempfile.mkdtemp(prefix="httpccache_bench_")
    scenarios = []

    def stop_origin(p):
        p.send_signal(signal.SIGTERM)
        out, _ = p.communicate(timeout=5)
        try:
            return json.loads(out.strip()).get("origin_requests", 0)
        except Exception:
            return 0

    def stop_proxy(p):
        peak_rss = read_peak_rss_mib(p.pid)
        p.send_signal(signal.SIGTERM)
        _, err = p.communicate(timeout=10)
        return peak_rss, parse_stats_line(err)

    try:
        # Scenario 1a & 1b: Direct Baseline (1 KiB & 64 KiB)
        for label, payload in [("Direct Origin Baseline (1 KiB)", 1024),
                               ("Direct Origin Baseline (64 KiB)", 65536)]:
            oport = pick_free_port()
            orig = subprocess.Popen(
                [origin_bin, "--port", str(oport), "--workers", "6", "--payload-bytes", str(payload)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            assert_ready(orig, oport, label)
            res = run_loadgen(loadgen_bin, oport, threads=6, conns=96,
                              duration_s=args.duration_s, warmup_s=1, mode="fixed")
            orig_reqs = stop_origin(orig)
            scenarios.append({
                "name": label, **res, "peak_rss_mib": 0.0, "origin_requests": orig_reqs, "proxy_stats": {}
            })

        # Scenario 2a & 2b: L0/L1 Hot RAM Cache Hit (1 KiB & 64 KiB)
        for label, payload in [("httpccache L0/L1 Hot Hit (1 KiB)", 1024),
                               ("httpccache L0/L1 Hot Hit (64 KiB)", 65536)]:
            oport = pick_free_port()
            pport = pick_free_port()
            cfg = os.path.join(tmpdir, f"hot_{payload}.toml")
            write_proxy_cfg(cfg, pport, oport, workers=6, cpu_affinity=proxy_affinity)
            orig = subprocess.Popen(
                [origin_bin, "--port", str(oport), "--workers", "2", "--payload-bytes", str(payload)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            proxy = subprocess.Popen([proxy_bin, "--config", cfg],
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            assert_ready(orig, oport, f"{label} origin")
            assert_ready(proxy, pport, f"{label} proxy")
            res = run_loadgen(loadgen_bin, pport, threads=6, conns=96,
                              duration_s=args.duration_s, warmup_s=1, mode="fixed",
                              taskset_cpus=lg_cpus(6))
            rss, stats = stop_proxy(proxy)
            orig_reqs = stop_origin(orig)
            scenarios.append({
                "name": label, **res, "peak_rss_mib": rss, "origin_requests": orig_reqs, "proxy_stats": stats
            })

        # Scenario 3: L2 Disk Cache Hit (800 x 8 KiB = 6.4 MiB set, L1 = 2 MiB, L2 = 128 MiB)
        oport = pick_free_port()
        pport = pick_free_port()
        l2_dir = os.path.join(tmpdir, "l2_bench")
        cfg = os.path.join(tmpdir, "l2.toml")
        write_proxy_cfg(cfg, pport, oport, workers=4, l1_bytes="2MiB", shards=16, l0_enabled=False,
                        l2_enabled=True, l2_dir=l2_dir, max_obj="16KiB", cpu_affinity=proxy_affinity)
        orig = subprocess.Popen(
            [origin_bin, "--port", str(oport), "--workers", "2", "--payload-bytes", "8192"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        proxy = subprocess.Popen([proxy_bin, "--config", cfg],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        assert_ready(orig, oport, "L2 origin")
        assert_ready(proxy, pport, "L2 proxy")
        # Warm 800 keys x 8 KiB (~6.4 MiB > 2 MiB L1) so hot Main keys spill into L2
        run_loadgen(loadgen_bin, pport, threads=4, conns=32, duration_s=2, warmup_s=0,
                    mode="zipf", keys=800, taskset_cpus=lg_cpus(4))
        time.sleep(0.2)
        res = run_loadgen(loadgen_bin, pport, threads=4, conns=48,
                          duration_s=args.duration_s, warmup_s=1, mode="zipf", keys=800,
                          taskset_cpus=lg_cpus(4))
        rss, stats = stop_proxy(proxy)
        orig_reqs = stop_origin(orig)
        scenarios.append({
            "name": "httpccache L1+L2 Hybrid Disk (8 KiB x 800)", **res,
            "peak_rss_mib": rss, "origin_requests": orig_reqs, "proxy_stats": stats,
        })

        # Scenario 4: Thundering Herd / Singleflight Collapse (200 conns x 5 cold keys, 50ms origin delay)
        oport = pick_free_port()
        pport = pick_free_port()
        cfg = os.path.join(tmpdir, "herd.toml")
        write_proxy_cfg(cfg, pport, oport, workers=6)
        orig = subprocess.Popen(
            [origin_bin, "--port", str(oport), "--workers", "4", "--payload-bytes", "1024", "--delay-ms", "50"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        proxy = subprocess.Popen([proxy_bin, "--config", cfg],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        assert_ready(orig, oport, "Herd origin")
        assert_ready(proxy, pport, "Herd proxy")
        res = run_loadgen(loadgen_bin, pport, threads=1, conns=200,
                          duration_s=1, warmup_s=0, mode="herd", herd_rounds=5)
        rss, stats = stop_proxy(proxy)
        orig_reqs = stop_origin(orig)
        scenarios.append({
            "name": "Thundering Herd Collapse (200x5, 50ms origin)", **res,
            "peak_rss_mib": rss, "origin_requests": orig_reqs, "proxy_stats": stats,
        })

        # Scenario 5: Mixed 95% GET / 5% POST Zipf Invalidation (2,000 keys, 1 KiB)
        oport = pick_free_port()
        pport = pick_free_port()
        cfg = os.path.join(tmpdir, "mixed.toml")
        write_proxy_cfg(cfg, pport, oport, workers=6, cpu_affinity=proxy_affinity)
        orig = subprocess.Popen(
            [origin_bin, "--port", str(oport), "--workers", "4", "--payload-bytes", "1024"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        proxy = subprocess.Popen([proxy_bin, "--config", cfg],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        assert_ready(orig, oport, "Mixed origin")
        assert_ready(proxy, pport, "Mixed proxy")
        res = run_loadgen(loadgen_bin, pport, threads=6, conns=96,
                          duration_s=args.duration_s, warmup_s=1, mode="mixed", keys=2000,
                          taskset_cpus=lg_cpus(6))
        rss, stats = stop_proxy(proxy)
        orig_reqs = stop_origin(orig)
        scenarios.append({
            "name": "Mixed 95/5 Zipf GET+POST Invalidation (2k keys)", **res,
            "peak_rss_mib": rss, "origin_requests": orig_reqs, "proxy_stats": stats,
        })

        if args.detailed:
            # Sweep A: Payload size scaling (256 B, 4 KiB, 16 KiB L0; 256 KiB L1)
            for label, payload in [
                ("Payload Sweep: 256 B (L0 Hit)", 256),
                ("Payload Sweep: 4 KiB (L0 Hit)", 4096),
                ("Payload Sweep: 16 KiB (L0 Hit)", 16384),
                ("Payload Sweep: 256 KiB (L1 Hit)", 262144),
            ]:
                oport = pick_free_port()
                pport = pick_free_port()
                cfg = os.path.join(tmpdir, f"sweep_p_{payload}.toml")
                write_proxy_cfg(cfg, pport, oport, workers=6, cpu_affinity=proxy_affinity)
                orig = subprocess.Popen(
                    [origin_bin, "--port", str(oport), "--workers", "2", "--payload-bytes", str(payload)],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                )
                proxy = subprocess.Popen([proxy_bin, "--config", cfg],
                                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                assert_ready(orig, oport, f"{label} origin")
                assert_ready(proxy, pport, f"{label} proxy")
                res = run_loadgen(loadgen_bin, pport, threads=6, conns=96,
                                  duration_s=args.duration_s, warmup_s=1, mode="fixed",
                                  taskset_cpus=lg_cpus(6))
                rss, stats = stop_proxy(proxy)
                orig_reqs = stop_origin(orig)
                scenarios.append({
                    "name": label, **res, "peak_rss_mib": rss,
                    "origin_requests": orig_reqs, "proxy_stats": stats,
                })

            # Sweep B: Concurrency scaling (24, 256, 512 concurrent keep-alive conns on 1 KiB L0)
            for conns in [24, 256, 512]:
                label = f"Concurrency Sweep: {conns} conns (1 KiB L0)"
                oport = pick_free_port()
                pport = pick_free_port()
                cfg = os.path.join(tmpdir, f"sweep_c_{conns}.toml")
                write_proxy_cfg(cfg, pport, oport, workers=6, cpu_affinity=proxy_affinity)
                orig = subprocess.Popen(
                    [origin_bin, "--port", str(oport), "--workers", "2", "--payload-bytes", "1024"],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                )
                proxy = subprocess.Popen([proxy_bin, "--config", cfg],
                                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                assert_ready(orig, oport, f"{label} origin")
                assert_ready(proxy, pport, f"{label} proxy")
                res = run_loadgen(loadgen_bin, pport, threads=6, conns=conns,
                                  duration_s=args.duration_s, warmup_s=1, mode="fixed",
                                  taskset_cpus=lg_cpus(6))
                rss, stats = stop_proxy(proxy)
                orig_reqs = stop_origin(orig)
                scenarios.append({
                    "name": label, **res, "peak_rss_mib": rss,
                    "origin_requests": orig_reqs, "proxy_stats": stats,
                })

            # Sweep C: Worker scaling (1, 2, 4 workers on 1 KiB L0)
            for workers in [1, 2, 4]:
                label = f"Worker Scaling: {workers} worker(s) (1 KiB L0)"
                oport = pick_free_port()
                pport = pick_free_port()
                cfg = os.path.join(tmpdir, f"sweep_w_{workers}.toml")
                write_proxy_cfg(cfg, pport, oport, workers=workers, cpu_affinity=proxy_affinity)
                orig = subprocess.Popen(
                    [origin_bin, "--port", str(oport), "--workers", "2", "--payload-bytes", "1024"],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                )
                proxy = subprocess.Popen([proxy_bin, "--config", cfg],
                                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                assert_ready(orig, oport, f"{label} origin")
                assert_ready(proxy, pport, f"{label} proxy")
                res = run_loadgen(loadgen_bin, pport, threads=6, conns=96,
                                  duration_s=args.duration_s, warmup_s=1, mode="fixed",
                                  taskset_cpus=lg_cpus(workers))
                rss, stats = stop_proxy(proxy)
                orig_reqs = stop_origin(orig)
                scenarios.append({
                    "name": label, **res, "peak_rss_mib": rss,
                    "origin_requests": orig_reqs, "proxy_stats": stats,
                })
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)

    meta = {
        "kernel": platform.release(),
        "arch": platform.machine(),
        "cpu_count": os.cpu_count(),
        "gcc": subprocess.check_output(["g++", "--version"], text=True).splitlines()[0],
    }

    report = {"meta": meta, "scenarios": scenarios}
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    print(f"\nHost: {meta['cpu_count']} cores | Linux {meta['kernel']} | {meta['gcc']}\n")
    print("| Scenario | RPS | Throughput | p50 | p95 | p99 | Errors | Peak RSS | Origin Reqs | Cache Stats |")
    print("| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |")
    for s in scenarios:
        rss_s = f"{s['peak_rss_mib']:.1f} MiB" if s["peak_rss_mib"] > 0 else "—"
        st = s.get("proxy_stats", {})
        c_summary = (
            f"L0={st.get('l0_hits', 0):,} L1={st.get('l1_hits', 0):,} "
            f"L2={st.get('l2_hits', 0):,} miss={st.get('misses', 0):,} "
            f"coal={st.get('coalesced', 0):,}"
            if st else "—"
        )
        print(
            f"| {s['name']} | {s['rps']:,.0f} | {s['mb_s']:,.1f} MiB/s | "
            f"{s['p50_us']} µs | {s['p95_us']} µs | {s['p99_us']} µs | "
            f"{s['errors']:,} | {rss_s} | {s['origin_requests']:,} | {c_summary} |"
        )


if __name__ == "__main__":
    main()
