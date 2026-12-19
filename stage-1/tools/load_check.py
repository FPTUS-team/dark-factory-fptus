#!/usr/bin/env python3
"""Load, concurrency, export/import, and Docker kill -9 restart benchmark for Exposure Stage 1.

Uses Python 3.12 standard library only.
"""

from __future__ import annotations

import argparse
from collections import defaultdict
import http.client
import json
import os
import random
import subprocess
import sys
import threading
import time
import urllib.parse


def percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    idx = (len(sorted_vals) - 1) * pct
    lo = int(idx)
    hi = min(lo + 1, len(sorted_vals) - 1)
    frac = idx - lo
    return sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac


class ClientPool:
    """Thread-local persistent HTTP/1.1 connections to a single base URL."""

    def __init__(self, base_url: str, timeout: float = 15.0):
        parsed = urllib.parse.urlsplit(base_url)
        if parsed.scheme not in ("http",):
            raise ValueError(f"Unsupported URL scheme: {base_url}")
        self.host = parsed.hostname or "127.0.0.1"
        self.port = parsed.port or 80
        self.base_path = parsed.path.rstrip("/")
        self.timeout = timeout
        self._local = threading.local()

    def _conn(self) -> http.client.HTTPConnection:
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
            self._local.conn = conn
        return conn

    def close_thread_conn(self) -> None:
        conn = getattr(self._local, "conn", None)
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
            self._local.conn = None

    def request(
        self,
        method: str,
        path: str,
        headers: dict[str, str] | None = None,
        body_obj: dict | None = None,
        raw_body: bytes | None = None,
    ) -> tuple[int, bytes, float]:
        full_path = f"{self.base_path}{path}"
        req_headers = dict(headers or {})
        if raw_body is not None:
            payload = raw_body
            req_headers.setdefault("Content-Type", "application/json")
        elif body_obj is not None:
            payload = json.dumps(body_obj, separators=(",", ":")).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/json")
        else:
            payload = b""

        t0 = time.perf_counter()
        for attempt in range(2):
            conn = self._conn()
            try:
                if payload:
                    conn.request(method, full_path, body=payload, headers=req_headers)
                else:
                    conn.request(method, full_path, headers=req_headers)
                resp = conn.getresponse()
                data = resp.read()
                dt = time.perf_counter() - t0
                return resp.status, data, dt
            except (http.client.RemoteDisconnected, http.client.BadStatusLine, ConnectionResetError, BrokenPipeError):
                self.close_thread_conn()
                if attempt == 1:
                    raise
        raise RuntimeError("unreachable")


class Metrics:
    """Thread-safe per-route latency and status recorder."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.latencies: dict[str, list[float]] = defaultdict(list)
        self.unexpected: list[str] = []

    def record(self, route: str, status: int, expected: tuple[int, ...], dt: float) -> None:
        with self._lock:
            self.latencies[route].append(dt)
            if status not in expected:
                self.unexpected.append(f"{route}: status={status} expected={expected} dt={dt:.4f}s")

    def summary_rows(self) -> list[dict]:
        rows = []
        with self._lock:
            for route in sorted(self.latencies):
                vals = sorted(self.latencies[route])
                rows.append({
                    "route": route,
                    "count": len(vals),
                    "p99_ms": percentile(vals, 0.99) * 1000.0,
                    "max_ms": vals[-1] * 1000.0,
                    "avg_ms": (sum(vals) / len(vals)) * 1000.0,
                })
        return rows


def build_fleet(rng: random.Random) -> tuple[dict, list[str], list[str], list[str]]:
    teams = [{"team_id": f"team-{i:02d}", "token": f"team-tok-{i:02d}"} for i in range(20)]
    team_ids = [t["team_id"] for t in teams]
    deployments = []
    dep_ids = []
    for i in range(300):
        did = f"dep-{i:03d}"
        dep_ids.append(did)
        win_count = rng.randint(1, 4)
        windows = sorted(rng.sample(range(7), win_count))
        deployments.append({
            "deployment_id": did,
            "team_id": team_ids[i % len(team_ids)],
            "criticality": rng.randint(1, 5),
            "windows": windows,
        })
    packages = [f"pkg-{i:02d}" for i in range(100)]
    reset_body = {
        "teams": teams,
        "deployments": deployments,
        "feed_token": "feed-tok-0",
        "scanner_token": "scanner-tok-0",
        "ops_token": "ops-tok-0",
    }
    return reset_body, team_ids, dep_ids, packages


def run_load(
    base_url: str,
    seed: int = 42,
    skip_plans: bool = False,
) -> dict:
    rng = random.Random(seed)
    pool = ClientPool(base_url, timeout=15.0)
    metrics = Metrics()

    feed_headers = {"Authorization": "Bearer feed-tok-0"}
    scanner_headers = {"Authorization": "Bearer scanner-tok-0"}
    ops_headers = {"Authorization": "Bearer ops-tok-0"}
    team_headers = {"Authorization": "Bearer team-tok-00"}

    # 1. Health check
    status, data, dt = pool.request("GET", "/health")
    metrics.record("GET /health", status, (200,), dt)
    if status != 200:
        raise RuntimeError(f"Initial health failed: {status} {data!r}")

    # 2. Reset with 20 teams / 300 deployments
    reset_body, _team_ids, dep_ids, packages = build_fleet(rng)
    status, data, dt = pool.request("POST", "/_test/reset", body_obj=reset_body)
    metrics.record("POST /_test/reset", status, (204,), dt)
    if status != 204:
        raise RuntimeError(f"Reset failed: {status} {data!r}")

    # Build 3,000 releases (30 versions per package across 100 packages).
    # Release versions 1.0.0 and 1.1.0 for every package on day 0 (200 releases),
    # then spread the remaining 2,800 releases across days 0..179.
    pkg_all_versions = {pkg: [f"1.{v}.0" for v in range(30)] for pkg in packages}
    releases_by_day: dict[int, list[tuple[str, str]]] = defaultdict(list)
    for pkg in packages:
        releases_by_day[0].append((pkg, "1.0.0"))
        releases_by_day[0].append((pkg, "1.1.0"))
        for v in range(2, 30):
            day = rng.randint(0, 179)
            releases_by_day[day].append((pkg, f"1.{v}.0"))

    # Pre-build 600 advisories spread across 180 days (days 0..179)
    advisories_by_day: dict[int, list[dict]] = defaultdict(list)
    exploit_by_day: dict[int, list[str]] = defaultdict(list)
    all_adv_ids: list[str] = []
    for idx in range(600):
        aid = f"adv-{idx:03d}"
        all_adv_ids.append(aid)
        pkg = rng.choice(packages)
        pub_day = rng.randint(0, 179)
        lo_idx = rng.randint(0, 20)
        hi_idx = rng.randint(lo_idx + 1, 29)
        intro = None if rng.random() < 0.15 else f"1.{lo_idx}.0"
        fixed = None if (intro is not None and rng.random() < 0.15) else f"1.{hi_idx}.0"
        if intro is not None and fixed is not None and lo_idx >= hi_idx:
            fixed = f"1.{lo_idx + 1}.0"
        adv_body = {
            "advisory_id": aid,
            "package": pkg,
            "ranges": [{"introduced": intro, "fixed": fixed}],
            "severity": rng.randint(10, 100),
            "likelihood": rng.randint(0, 1000),
            "day": pub_day,
        }
        advisories_by_day[pub_day].append(adv_body)
        if idx < 60:
            exp_day = rng.randint(pub_day, 179)
            exploit_by_day[exp_day].append(aid)

    # Track released versions and deployment package rosters
    released_by_pkg: dict[str, list[str]] = defaultdict(list)
    dep_packages: dict[str, dict[str, str]] = {}
    for did in dep_ids:
        chosen = rng.sample(packages, 30)
        dep_packages[did] = {p: "1.0.0" for p in chosen}

    # Keep a history of keyed requests for exact retries in concurrent bursts and post-kill verification
    # Each tuple: (route_label, method, path, headers, body_obj, expected_status, expected_raw_json)
    earlier_keyed: list[tuple[str, str, str, dict[str, str], dict, int, bytes]] = []
    earlier_route_counts: dict[str, int] = defaultdict(int)
    key_counter = 0

    def next_key(prefix: str) -> str:
        nonlocal key_counter
        key_counter += 1
        return f"{prefix}-{key_counter}"

    def do_keyed(
        route_label: str,
        method: str,
        path: str,
        base_headers: dict[str, str],
        body_obj: dict,
        expected: tuple[int, ...],
        key_prefix: str = "k",
    ) -> tuple[int, bytes]:
        k = next_key(key_prefix)
        hdrs = dict(base_headers)
        hdrs["Idempotency-Key"] = k
        st, raw, dt = pool.request(method, path, headers=hdrs, body_obj=body_obj)
        metrics.record(route_label, st, expected, dt)
        if st in expected and earlier_route_counts[route_label] < 100:
            earlier_keyed.append((route_label, method, path, hdrs, body_obj, st, raw))
            earlier_route_counts[route_label] += 1
        return st, raw

    # Keep deployment windows/criticality for burst changes without affecting day
    burst_days = {45, 90, 135, 179}
    last_summary_raw: bytes = b""
    last_summary_status: int = 0

    for day in range(180):
        # Releases for this day
        for pkg, ver in releases_by_day.get(day, ()):
            do_keyed(
                "POST /releases",
                "POST",
                "/releases",
                feed_headers,
                {"package": pkg, "version": ver, "day": day},
                (201,),
                "rel",
            )
            released_by_pkg[pkg].append(ver)

        # Advisories for this day
        for adv_body in advisories_by_day.get(day, ()):
            do_keyed(
                "POST /advisories",
                "POST",
                "/advisories",
                feed_headers,
                adv_body,
                (201,),
                "adv",
            )

        # Flag ~10% of advisories exploited
        for aid in exploit_by_day.get(day, ()):
            do_keyed(
                "POST /advisories/{id}/exploited",
                "POST",
                f"/advisories/{aid}/exploited",
                feed_headers,
                {"day": day},
                (200,),
                "exp",
            )

        # Scans: all 300 deployments on day 0, ~10% (30 deployments) on days 1..179
        if day == 0:
            scan_deps = dep_ids
        else:
            scan_deps = rng.sample(dep_ids, 30)
            for did in scan_deps:
                cur_map = dep_packages[did]
                # Upgrade ~5 packages per scanned deployment to newer released versions
                for pkg in rng.sample(list(cur_map.keys()), 5):
                    avail = released_by_pkg[pkg]
                    cur_map[pkg] = avail[-1] if rng.random() < 0.5 else rng.choice(avail)

        for did in scan_deps:
            pkgs_payload = [{"package": p, "version": v} for p, v in dep_packages[did].items()]
            do_keyed(
                "POST /deployments/{id}/scans",
                "POST",
                f"/deployments/{did}/scans",
                scanner_headers,
                {"day": day, "packages": pkgs_payload},
                (200,),
                "scan",
            )

        # Ask for a plan every day with slots 20-60
        if not skip_plans:
            slots = rng.randint(20, 60)
            st, raw = do_keyed(
                "POST /plans",
                "POST",
                "/plans",
                ops_headers,
                {"day": day, "slots": slots},
                (201,),
                "plan",
            )
            if st == 201:
                plan_data = json.loads(raw.decode("utf-8"))["plan"]
                # Reflect applied upgrades in local tracker so subsequent scans stay realistic
                for upg in plan_data.get("upgrades", []):
                    d_id = upg["deployment_id"]
                    if d_id in dep_packages and upg["package"] in dep_packages[d_id]:
                        dep_packages[d_id][upg["package"]] = upg["version"]

        # Page through GET /exposures (limit 500)
        after = None
        while True:
            q = "?limit=500" if after is None else f"?limit=500&after={urllib.parse.quote(after, safe='')}"
            st, raw, dt = pool.request("GET", f"/exposures{q}", headers=ops_headers)
            metrics.record("GET /exposures", st, (200,), dt)
            if st != 200:
                break
            body = json.loads(raw.decode("utf-8"))
            exps = body["exposures"]
            if not body["has_more"] or not exps:
                break
            last = exps[-1]
            after = f"{last['deployment_id']}/{last['advisory_id']}"

        # GET /summary each day
        st, raw, dt = pool.request("GET", "/summary", headers=ops_headers)
        metrics.record("GET /summary", st, (200,), dt)
        last_summary_status = st
        last_summary_raw = raw

        # Bursts of 50 concurrent requests (mixed reads, keyed writes, and exact retries)
        if day in burst_days:
            burst_tasks: list[tuple[str, str, str, dict[str, str], dict | None, int, bytes | None]] = []
            # 20 mixed reads
            for b_i in range(20):
                kind = b_i % 5
                if kind == 0:
                    burst_tasks.append(("GET /summary [burst]", "GET", "/summary", ops_headers, None, 200, None))
                elif kind == 1:
                    burst_tasks.append(("GET /exposures [burst]", "GET", "/exposures?limit=500", ops_headers, None, 200, None))
                elif kind == 2:
                    did = dep_ids[(day + b_i) % len(dep_ids)]
                    burst_tasks.append(("GET /deployments/{id} [burst]", "GET", f"/deployments/{did}", ops_headers, None, 200, None))
                elif kind == 3:
                    did = dep_ids[b_i % 15]  # owned by team-00..team-14; team-00 owns multiples of 20
                    burst_tasks.append(("GET /deployments/{id} [burst]", "GET", "/deployments/dep-000", team_headers, None, 200, None))
                else:
                    aid = all_adv_ids[(day + b_i) % len(all_adv_ids)]
                    # advisory may not be published yet; pick from published days <= day
                    published_aid = None
                    for pd in range(day + 1):
                        if advisories_by_day.get(pd):
                            published_aid = advisories_by_day[pd][0]["advisory_id"]
                            break
                    if published_aid:
                        burst_tasks.append(("GET /advisories/{id} [burst]", "GET", f"/advisories/{published_aid}", ops_headers, None, 200, None))
                    else:
                        burst_tasks.append(("GET /health [burst]", "GET", "/health", {}, None, 200, None))

            # 15 new keyed writes on day (deployment changes on distinct deployments)
            for b_i in range(15):
                did = dep_ids[(day * 7 + b_i) % len(dep_ids)]
                k = next_key("burst-chg")
                hdrs = dict(ops_headers)
                hdrs["Idempotency-Key"] = k
                chg_body = {"day": day, "criticality": rng.randint(1, 5)}
                burst_tasks.append((
                    "POST /deployments/{id}/changes [burst]",
                    "POST",
                    f"/deployments/{did}/changes",
                    hdrs,
                    chg_body,
                    200,
                    None,
                ))

            # 15 exact retries of earlier keyed writes (including older days < day!)
            retry_pool = [item for item in earlier_keyed if item[4].get("day", day) < day] or earlier_keyed
            for b_i in range(15):
                r_label, r_method, r_path, r_hdrs, r_body, r_exp_st, r_exp_raw = retry_pool[b_i % len(retry_pool)]
                burst_tasks.append((
                    f"{r_label} [retry-burst]",
                    r_method,
                    r_path,
                    r_hdrs,
                    r_body,
                    r_exp_st,
                    r_exp_raw,
                ))

            assert len(burst_tasks) == 50
            barrier = threading.Barrier(50)
            retry_mismatches: list[str] = []
            mm_lock = threading.Lock()

            def _burst_worker(task):
                r_label, r_method, r_path, r_hdrs, r_body, r_exp_st, r_exp_raw = task
                barrier.wait(timeout=10.0)
                st_b, raw_b, dt_b = pool.request(r_method, r_path, headers=r_hdrs, body_obj=r_body)
                metrics.record(r_label, st_b, (r_exp_st,), dt_b)
                if r_exp_raw is not None and raw_b != r_exp_raw:
                    with mm_lock:
                        retry_mismatches.append(f"{r_label} retry body mismatch")
                pool.close_thread_conn()

            threads = [threading.Thread(target=_burst_worker, args=(t,)) for t in burst_tasks]
            for th in threads:
                th.start()
            for th in threads:
                th.join(timeout=30.0)
            if retry_mismatches:
                metrics.unexpected.extend(retry_mismatches)

    # Fetch final pre-export / pre-kill summary after all day loops and bursts complete
    st, raw, dt = pool.request("GET", "/summary", headers=ops_headers)
    metrics.record("GET /summary", st, (200,), dt)
    last_summary_status = st
    last_summary_raw = raw

    # Export snapshot check (read-only: does not truncate journal before kill -9 test)
    exp_st, exp_raw, exp_dt = pool.request("GET", "/_test/export")
    metrics.record("GET /_test/export", exp_st, (200,), exp_dt)

    pool.close_thread_conn()

    # Pick a representative sample of earlier keyed requests across route types to verify idempotency after restart
    sample_retries = []
    if earlier_keyed:
        by_route: dict[str, tuple] = {}
        for item in earlier_keyed:
            by_route.setdefault(item[0], item)
        for item in by_route.values():
            r_label, r_method, r_path, r_hdrs, r_body, r_exp_st, r_exp_raw = item
            sample_retries.append({
                "route": r_label,
                "method": r_method,
                "path": r_path,
                "headers": r_hdrs,
                "body": r_body,
                "expected_status": r_exp_st,
                "expected_body": r_exp_raw.decode("utf-8"),
            })

    return {
        "rows": metrics.summary_rows(),
        "unexpected": metrics.unexpected,
        "export_size_bytes": len(exp_raw),
        "export_raw": exp_raw,
        "last_summary_status": last_summary_status,
        "last_summary_body": last_summary_raw.decode("utf-8"),
        "sample_retries": sample_retries,
    }


def measure_import(base_url: str, export_raw: bytes, expected_summary_body: str) -> dict:
    pool = ClientPool(base_url, timeout=30.0)
    empty_reset = {
        "teams": [],
        "deployments": [],
        "feed_token": "tmp-feed",
        "scanner_token": "tmp-scan",
        "ops_token": "tmp-ops",
    }
    rst_st, rst_raw, rst_dt = pool.request("POST", "/_test/reset", body_obj=empty_reset)
    imp_st, imp_raw, imp_dt = pool.request("POST", "/_test/import", raw_body=export_raw)
    sum_st, sum_raw, sum_dt = pool.request(
        "GET", "/summary", headers={"Authorization": "Bearer ops-tok-0"}
    )
    pool.close_thread_conn()
    return {
        "reset_empty_status": rst_st,
        "reset_empty_ms": rst_dt * 1000.0,
        "import_status": imp_st,
        "import_ms": imp_dt * 1000.0,
        "import_error": imp_raw.decode("utf-8", errors="replace") if imp_st != 204 else "",
        "post_import_summary_status": sum_st,
        "post_import_summary_matches": (sum_st == 200 and sum_raw.decode("utf-8") == expected_summary_body),
        "post_import_summary_ms": sum_dt * 1000.0,
    }


def wait_for_health(base_url: str, timeout_s: float = 65.0) -> float:
    parsed = urllib.parse.urlsplit(base_url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or 80
    t0 = time.perf_counter()
    deadline = t0 + timeout_s
    while time.perf_counter() < deadline:
        conn = None
        try:
            conn = http.client.HTTPConnection(host, port, timeout=2.0)
            conn.request("GET", "/health")
            resp = conn.getresponse()
            resp.read()
            if resp.status == 200:
                return time.perf_counter() - t0
        except OSError:
            pass
        except http.client.HTTPException:
            pass
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
        time.sleep(0.05)
    raise TimeoutError(f"Service did not become healthy within {timeout_s}s")


def verify_post_restart(
    base_url: str,
    expected_summary_body: str,
    sample_retries: list[dict],
) -> dict:
    pool = ClientPool(base_url, timeout=15.0)
    sum_st, sum_raw, sum_dt = pool.request(
        "GET", "/summary", headers={"Authorization": "Bearer ops-tok-0"}
    )
    summary_match = sum_st == 200 and sum_raw.decode("utf-8") == expected_summary_body

    retry_results = []
    all_retries_match = True
    for item in sample_retries:
        st, raw, dt = pool.request(
            item["method"],
            item["path"],
            headers=item["headers"],
            body_obj=item["body"],
        )
        matched = st == item["expected_status"] and raw.decode("utf-8") == item["expected_body"]
        if not matched:
            all_retries_match = False
        retry_results.append({
            "route": item["route"],
            "status": st,
            "expected_status": item["expected_status"],
            "matched": matched,
            "latency_ms": dt * 1000.0,
        })

    pool.close_thread_conn()
    return {
        "summary_status": sum_st,
        "summary_matched": summary_match,
        "summary_body": sum_raw.decode("utf-8", errors="replace"),
        "expected_summary_body": expected_summary_body,
        "summary_ms": sum_dt * 1000.0,
        "retries_matched": all_retries_match,
        "retry_details": retry_results,
    }


def run_docker_benchmark(args: argparse.Namespace) -> int:
    stage_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    volume_name = f"exposure-load-vol-{os.getpid()}"
    container_name = f"exposure-load-{os.getpid()}"
    port = args.port
    base_url = f"http://127.0.0.1:{port}"

    try:
        if not args.no_build:
            print(f"[docker] building image {args.image} from {stage_dir} ...", flush=True)
            subprocess.run(
                ["docker", "build", "-t", args.image, stage_dir],
                check=True,
            )

        subprocess.run(["docker", "volume", "create", volume_name], check=True, stdout=subprocess.DEVNULL)

        print(f"[docker] starting {container_name} (cpus=2, memory=3g, port={port}) ...", flush=True)
        subprocess.run(
            [
                "docker", "run", "-d",
                "--name", container_name,
                "--cpus=2",
                "--memory=3g",
                "-e", f"PORT={port}",
                "-p", f"{port}:{port}",
                "-v", f"{volume_name}:/data",
                args.image,
            ],
            check=True,
            stdout=subprocess.DEVNULL,
        )

        cold_boot_s = wait_for_health(base_url, timeout_s=60.0)
        print(f"[docker] cold start to healthy: {cold_boot_s * 1000.0:.1f} ms", flush=True)

        load_res = run_load(base_url, seed=args.seed, skip_plans=args.skip_plans)

        # Inspect /data/snapshot.json and /data/journal.jsonl inside the container before kill -9
        stat_out = subprocess.check_output(
            [
                "docker", "exec", container_name, "sh", "-c",
                "stat -c '%s' /data/snapshot.json 2>/dev/null || echo 0; "
                "stat -c '%s' /data/journal.jsonl 2>/dev/null || echo 0; "
                "wc -l < /data/journal.jsonl 2>/dev/null || echo 0",
            ],
            text=True,
        ).strip().splitlines()
        snapshot_bytes = int(stat_out[0].strip()) if len(stat_out) > 0 else 0
        journal_bytes = int(stat_out[1].strip()) if len(stat_out) > 1 else 0
        journal_lines = int(stat_out[2].strip()) if len(stat_out) > 2 else 0

        print("[docker] issuing docker kill (SIGKILL) ...", flush=True)
        subprocess.run(["docker", "kill", container_name], check=True, stdout=subprocess.DEVNULL)

        t_restart = time.perf_counter()
        subprocess.run(["docker", "start", container_name], check=True, stdout=subprocess.DEVNULL)
        restart_healthy_s = wait_for_health(base_url, timeout_s=65.0)
        total_restart_s = time.perf_counter() - t_restart

        post_kill = verify_post_restart(
            base_url,
            load_res["last_summary_body"],
            load_res["sample_retries"],
        )

        imp_res = measure_import(
            base_url,
            load_res["export_raw"],
            load_res["last_summary_body"],
        )

        return report_and_check(
            load_res=load_res,
            imp_res=imp_res,
            restart_info={
                "cold_boot_ms": cold_boot_s * 1000.0,
                "restart_poll_ms": restart_healthy_s * 1000.0,
                "docker_start_to_healthy_ms": total_restart_s * 1000.0,
                "pre_kill_snapshot_bytes": snapshot_bytes,
                "pre_kill_journal_bytes": journal_bytes,
                "pre_kill_journal_lines": journal_lines,
                "post_kill": post_kill,
            },
        )
    finally:
        subprocess.run(["docker", "rm", "-f", container_name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["docker", "volume", "rm", "-f", volume_name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def report_and_check(
    load_res: dict,
    imp_res: dict | None = None,
    restart_info: dict | None = None,
) -> int:
    print("\n=== Per-Route Latency Report ===")
    print(f"{'Route':<42} {'Count':>7} {'Avg(ms)':>10} {'p99(ms)':>10} {'Max(ms)':>10}")
    print("-" * 83)
    failed = False
    for row in load_res["rows"]:
        print(
            f"{row['route']:<42} {row['count']:>7} {row['avg_ms']:>10.2f} "
            f"{row['p99_ms']:>10.2f} {row['max_ms']:>10.2f}"
        )
        limit_ms = 10000.0 if row["route"] in ("POST /_test/reset", "POST /_test/import") else 1000.0
        if row["max_ms"] >= limit_ms:
            print(f"  FAIL: {row['route']} max_ms {row['max_ms']:.2f} >= {limit_ms:.1f}", flush=True)
            failed = True

    print(f"\nUnexpected responses: {len(load_res['unexpected'])}")
    for u in load_res["unexpected"][:20]:
        print(f"  {u}")
        failed = True

    print(f"Export document size: {load_res['export_size_bytes']} bytes ({load_res['export_size_bytes'] / (1024 * 1024):.2f} MiB)")

    if imp_res is not None:
        print(
            f"Import check: status={imp_res['import_status']} time={imp_res['import_ms']:.2f} ms "
            f"summary_matches={imp_res['post_import_summary_matches']}"
        )
        if imp_res["import_status"] != 204 or imp_res["import_ms"] >= 10000.0 or not imp_res["post_import_summary_matches"]:
            print(f"  FAIL: import check failed: {imp_res}", flush=True)
            failed = True

    if restart_info is not None:
        pk = restart_info["post_kill"]
        print("\n=== Docker kill -9 Restart Report ===")
        print(f"Pre-kill snapshot.json: {restart_info['pre_kill_snapshot_bytes']} bytes")
        print(
            f"Pre-kill journal.jsonl: {restart_info['pre_kill_journal_bytes']} bytes "
            f"({restart_info['pre_kill_journal_lines']} lines)"
        )
        print(f"Cold boot to healthy: {restart_info['cold_boot_ms']:.1f} ms")
        print(f"docker start -> GET /health 200: {restart_info['docker_start_to_healthy_ms']:.1f} ms")
        print(f"Post-kill GET /summary matches: {pk['summary_matched']} (status={pk['summary_status']})")
        print(f"Post-kill keyed retries match: {pk['retries_matched']}")
        if restart_info["docker_start_to_healthy_ms"] > 60000.0:
            print("  FAIL: restart to healthy exceeded 60s", flush=True)
            failed = True
        if not pk["summary_matched"] or not pk["retries_matched"]:
            print(f"  FAIL: post-kill verification failed: {pk}", flush=True)
            failed = True

    print(f"\nOVERALL RESULT: {'PASS' if not failed else 'FAIL'}")
    return 1 if failed else 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Exposure Stage 1 load and restart benchmark.")
    parser.add_argument(
        "--base-url",
        default=os.environ.get("BASE_URL", "http://127.0.0.1:8080"),
        help="Target service base URL (default: $BASE_URL or http://127.0.0.1:8080)",
    )
    parser.add_argument("--seed", type=int, default=42, help="RNG seed for reproducible workload")
    parser.add_argument(
        "--skip-plans",
        action="store_true",
        help="Skip POST /plans (only for interim testing before planner.py is present)",
    )
    parser.add_argument(
        "--docker",
        action="store_true",
        help="Run full load + docker kill -9 + docker start restart check using Docker",
    )
    parser.add_argument("--image", default="exposure-s1", help="Docker image tag for --docker mode")
    parser.add_argument("--no-build", action="store_true", help="Skip docker build in --docker mode")
    parser.add_argument("--port", type=int, default=18080, help="Host/container port in --docker mode")
    args = parser.parse_args()

    if args.docker:
        return run_docker_benchmark(args)

    load_res = run_load(args.base_url, seed=args.seed, skip_plans=args.skip_plans)
    imp_res = measure_import(args.base_url, load_res["export_raw"], load_res["last_summary_body"])
    return report_and_check(load_res=load_res, imp_res=imp_res, restart_info=None)


if __name__ == "__main__":
    raise SystemExit(main())
