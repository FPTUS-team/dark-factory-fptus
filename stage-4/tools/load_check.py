#!/usr/bin/env python3
"""Load, concurrency, export/import, and Docker kill -9 restart benchmark for Exposure Stage 4.

Loads the Stage 1 max volume (20 teams, 300 deployments, 100 packages, 3,000 releases,
600 advisories, 180 days) spread across all four ecosystems (plain, wren, heron, crane),
with same-version alternate texts, yanks, freezes, late scans, amendments, withdrawals,
acceptances, as_of+known reads, ecosystem-filtered reads, and 50-way concurrent bursts.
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

ECOSYSTEMS = ("plain", "wren", "heron", "crane")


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


def ecosystem_versions(eco: str) -> tuple[list[str], dict[str, str]]:
    """Return 30 strictly increasing valid versions for eco and alternate same-version spellings."""
    vers: list[str] = []
    alts: dict[str, str] = {}

    if eco == "plain":
        for v in range(30):
            vers.append(f"1.{v}.0")
        return vers, alts

    if eco == "wren":
        vers.append("1.0.0-alpha.1")
        vers.append("1.0.0-alpha.2+build.1")
        alts["1.0.0-alpha.2+build.1"] = "1.0.0-alpha.2+alt.9"
        vers.append("1.0.0-rc.1")
        for v in range(3, 26):
            if v % 2 == 0:
                base = f"1.{v - 2}.0+exp.{v}"
                vers.append(base)
                alts[base] = f"1.{v - 2}.0+alt.{v}"
            else:
                vers.append(f"1.{v - 2}.0")
        vers.append("2.0.0-rc.1")
        for v in range(27, 30):
            vers.append(f"2.{v - 26}.0")
        return vers, alts

    if eco == "heron":
        vers.extend(["1.0.dev0", "1.0a1", "1.0b1", "1.0rc1", "1.0", "1.0.post1"])
        alts["1.0.dev0"] = "0!1.0.dev0"
        alts["1.0"] = "1.0.0"
        alts["1.0.post1"] = "0!1.0.0.post1"
        for v in range(6, 25):
            base = f"1.{v - 5}"
            vers.append(base)
            alts[base] = f"1.{v - 5}.0" if v % 2 == 0 else f"0!1.{v - 5}"
        for v in range(25, 30):
            base = f"1!0.{v - 25}"
            vers.append(base)
            alts[base] = f"1!0.{v - 25}.0"
        return vers, alts

    if eco == "crane":
        vers.extend(["1.0~rc1-1", "1.0~rc2-1", "1.0", "1.0-1"])
        alts["1.0~rc1-1"] = "0:1.0~rc1-01"
        alts["1.0"] = "1.0-0"
        alts["1.0-1"] = "0:1.0-01"
        for v in range(4, 25):
            base = f"1.{v - 3}-1"
            vers.append(base)
            alts[base] = f"1.{v - 3}-01" if v % 2 == 0 else f"0:1.{v - 3}-1"
        for v in range(25, 30):
            base = f"1:0.{v - 25}-1"
            vers.append(base)
            alts[base] = f"1:0.{v - 25}-01"
        return vers, alts

    raise ValueError(f"Unknown ecosystem: {eco}")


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


def build_fleet(rng: random.Random) -> tuple[dict, list[dict], list[dict], list[tuple[str, str]]]:
    teams = [{"team_id": f"team-{i:02d}", "token": f"team-tok-{i:02d}"} for i in range(20)]
    team_ids = [t["team_id"] for t in teams]
    deployments = []
    for i in range(300):
        did = f"dep-{i:03d}"
        win_count = rng.randint(1, 4)
        windows = sorted(rng.sample(range(7), win_count))
        deployments.append({
            "deployment_id": did,
            "team_id": team_ids[i % len(team_ids)],
            "criticality": rng.randint(1, 5),
            "windows": windows,
        })
    # 100 packages: 25 per ecosystem
    packages: list[tuple[str, str]] = [
        (ECOSYSTEMS[i % len(ECOSYSTEMS)], f"pkg-{i:02d}")
        for i in range(100)
    ]
    reset_body = {
        "teams": teams,
        "deployments": deployments,
        "feed_token": "feed-tok-0",
        "scanner_token": "scanner-tok-0",
        "ops_token": "ops-tok-0",
    }
    return reset_body, teams, deployments, packages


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

    # 1. Health check
    status, data, dt = pool.request("GET", "/health")
    metrics.record("GET /health", status, (200,), dt)
    if status != 200:
        raise RuntimeError(f"Initial health failed: {status} {data!r}")

    # 2. Reset with 20 teams / 300 deployments
    reset_body, teams, deployments, packages = build_fleet(rng)
    team_token_by_id = {t["team_id"]: t["token"] for t in teams}
    dep_team = {d["deployment_id"]: d["team_id"] for d in deployments}
    dep_ids = [d["deployment_id"] for d in deployments]
    team_headers = {"Authorization": f"Bearer {team_token_by_id['team-00']}"}

    status, data, dt = pool.request("POST", "/_test/reset", body_obj=reset_body)
    metrics.record("POST /_test/reset", status, (204,), dt)
    if status != 204:
        raise RuntimeError(f"Reset failed: {status} {data!r}")

    # Per-ecosystem version ladders and alternate spellings
    eco_ladders: dict[str, tuple[list[str], dict[str, str]]] = {
        eco: ecosystem_versions(eco) for eco in ECOSYSTEMS
    }

    def scan_text(eco: str, released_ver: str) -> str:
        alt = eco_ladders[eco][1].get(released_ver)
        if alt is not None and rng.random() < 0.35:
            return alt
        return released_ver

    # Build 3,000 releases (30 versions per package across 100 packages).
    # Organize depth-3 dependency chains inside each ecosystem's 25 packages:
    # 0->1->2->3, 4->5->6->7, 8->9->10->11, 12->13->14->15, 16->17->18 (14/25 = 56% non-leaf -> ~50%+ releases carry requires).
    req_target_by_pk: dict[tuple[str, str], str] = {}
    for eco in ECOSYSTEMS:
        eco_pkgs = [p for e, p in packages if e == eco]
        for start in (0, 4, 8, 12):
            for offset in (0, 1, 2):
                req_target_by_pk[(eco, eco_pkgs[start + offset])] = eco_pkgs[start + offset + 1]
        req_target_by_pk[(eco, eco_pkgs[16])] = eco_pkgs[17]
        req_target_by_pk[(eco, eco_pkgs[17])] = eco_pkgs[18]

    # Release version indices 0 and 1 on day 0 (200 releases); spread indices 2..29 across days 0..179.
    releases_by_day: dict[int, list[tuple[str, str, str, list[dict]]]] = defaultdict(list)
    releases_with_requires = 0
    for eco, pkg in packages:
        ladder = eco_ladders[eco][0]
        target_pkg = req_target_by_pk.get((eco, pkg))
        for v in range(30):
            day = 0 if v < 2 else rng.randint(0, 179)
            reqs: list[dict] = []
            if target_pkg is not None:
                reqs.append({"package": target_pkg, "range": {"introduced": ladder[0], "fixed": None}})
                releases_with_requires += 1
            releases_by_day[day].append((eco, pkg, ladder[v], reqs))

    # Pre-build 600 advisories spread across 180 days (days 0..179)
    advisories_by_day: dict[int, list[dict]] = defaultdict(list)
    exploit_by_day: dict[int, list[str]] = defaultdict(list)
    all_adv_ids: list[str] = []
    for idx in range(600):
        aid = f"adv-{idx:03d}"
        all_adv_ids.append(aid)
        eco, pkg = rng.choice(packages)
        ladder = eco_ladders[eco][0]
        pub_day = rng.randint(0, 179)
        lo_idx = rng.randint(0, 20)
        hi_idx = rng.randint(lo_idx + 1, 29)
        intro = None if rng.random() < 0.15 else ladder[lo_idx]
        fixed = None if (intro is not None and rng.random() < 0.15) else ladder[hi_idx]
        adv_body = {
            "advisory_id": aid,
            "ecosystem": eco,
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

    # Track released versions, yanked released strings, and deployment package rosters
    released_by_pk: dict[tuple[str, str], list[str]] = defaultdict(list)
    yanked_by_pk: dict[tuple[str, str], set[str]] = defaultdict(set)
    dep_packages: dict[str, dict[tuple[str, str], str]] = {}
    for did in dep_ids:
        chosen = rng.sample(packages, 30)
        dep_packages[did] = {pk: eco_ladders[pk[0]][0][0] for pk in chosen}

    # History of keyed requests for concurrent retry bursts and post-kill verification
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

    # Track active freezes, published advisories, and withdrawn advisories
    frozen_ranges: dict[str, list[tuple[int, int]]] = defaultdict(list)
    yanked_pairs: set[tuple[str, str, str]] = set()
    published_advs: dict[str, dict] = {}
    withdrawn_advs: set[str] = set()
    accepted_pairs: set[tuple[str, str]] = set()
    late_scan_count = 0
    amend_count = 0
    withdraw_count = 0
    acceptance_count = 0
    # Keep track of alternate text versions emitted on yanks for checking canonical matching
    yanked_count = 0
    freeze_count = 0
    burst_days = {45, 90, 135, 179}
    last_summary_raw: bytes = b""
    last_summary_status: int = 0

    for day in range(180):
        # Releases for this day
        for eco, pkg, ver, reqs in releases_by_day.get(day, ()):
            body = {"package": pkg, "version": ver, "day": day}
            if eco != "plain" or rng.random() < 0.7:
                body["ecosystem"] = eco
            if reqs:
                body["requires"] = reqs
            st_rel, raw_rel = do_keyed(
                "POST /releases",
                "POST",
                "/releases",
                feed_headers,
                body,
                (201,),
                "rel",
            )
            if st_rel == 201:
                rel_obj = json.loads(raw_rel.decode("utf-8"))["release"]
                if "requires" not in rel_obj:
                    metrics.unexpected.append(f"POST /releases: missing 'requires' field for {eco} {pkg} {ver}")
            released_by_pk[(eco, pkg)].append(ver)

        # Yanks: every 5th day after day 10, yank one not-yet-yanked release (index >= 1)
        if day >= 10 and day % 5 == 0 and yanked_count < 32:
            eco = ECOSYSTEMS[yanked_count % len(ECOSYSTEMS)]
            candidates = [
                pk for pk in packages
                if pk[0] == eco and len(released_by_pk[pk]) >= 3
            ]
            if candidates:
                pk = candidates[yanked_count % len(candidates)]
                for rel_ver in released_by_pk[pk][1:]:
                    if rel_ver not in yanked_by_pk[pk]:
                        yank_ver = eco_ladders[eco][1].get(rel_ver, rel_ver)
                        y_body = {"ecosystem": eco, "package": pk[1], "version": yank_ver, "day": day}
                        st, raw = do_keyed("POST /yanks", "POST", "/yanks", feed_headers, y_body, (200,), "yank")
                        if st == 200:
                            returned_ver = json.loads(raw.decode("utf-8"))["yank"]["version"]
                            if returned_ver != rel_ver:
                                metrics.unexpected.append(
                                    f"POST /yanks: returned version {returned_ver!r} != released {rel_ver!r}"
                                )
                            yanked_by_pk[pk].add(rel_ver)
                            yanked_pairs.add((eco, pk[1], rel_ver))
                            yanked_count += 1
                        break

        # Freezes: every 4th day, freeze one deployment for 1..3 days (alternate ops and owning team token)
        if day % 4 == 0 and freeze_count < 40:
            did = dep_ids[(day * 3 + freeze_count) % len(dep_ids)]
            frm = day + rng.randint(0, 1)
            until = frm + rng.randint(0, 2)
            use_team = (freeze_count % 2 == 1)
            hdrs = {"Authorization": f"Bearer {team_token_by_id[dep_team[did]]}"} if use_team else ops_headers
            st, _ = do_keyed(
                "POST /freezes",
                "POST",
                "/freezes",
                hdrs,
                {"deployment_id": did, "from": frm, "until": until, "day": day},
                (201,),
                "frz",
            )
            if st == 201:
                frozen_ranges[did].append((frm, until))
                freeze_count += 1

        # Advisories for this day
        for adv_body in advisories_by_day.get(day, ()):
            st_adv, _ = do_keyed(
                "POST /advisories",
                "POST",
                "/advisories",
                feed_headers,
                adv_body,
                (201,),
                "adv",
            )
            if st_adv == 201:
                published_advs[adv_body["advisory_id"]] = dict(adv_body)

        # Flag ~10% of advisories exploited (with `since` on half when day > pub_day)
        for aid in exploit_by_day.get(day, ()):
            if aid in withdrawn_advs:
                continue
            pub_d = published_advs.get(aid, {}).get("day", day)
            exp_body = {"day": day}
            if day > pub_d and rng.random() < 0.5:
                exp_body["since"] = rng.randint(pub_d, day - 1)
            do_keyed(
                "POST /advisories/{id}/exploited",
                "POST",
                f"/advisories/{aid}/exploited",
                feed_headers,
                exp_body,
                (200,),
                "exp",
            )

        # Stage 4: Amendments (~every 3rd day)
        if day >= 2 and day % 3 == 0 and amend_count < 60:
            active_ids = [a for a in published_advs if a not in withdrawn_advs]
            if active_ids:
                aid = active_ids[rng.randrange(len(active_ids))]
                adv_info = published_advs[aid]
                new_sev = max(10, min(100, adv_info["severity"] + rng.choice([-15, -10, 10, 15])))
                amend_body = {"day": day, "severity": new_sev}
                st_am, _ = do_keyed(
                    "POST /advisories/{id}/amendments",
                    "POST",
                    f"/advisories/{aid}/amendments",
                    feed_headers,
                    amend_body,
                    (200,),
                    "amend",
                )
                if st_am == 200:
                    adv_info["severity"] = new_sev
                    amend_count += 1

        # Stage 4: Withdrawals (sparse, ~20 over the quarter)
        if day >= 15 and day % 8 == 0 and withdraw_count < 20:
            active_ids = [a for a in published_advs if a not in withdrawn_advs]
            if active_ids:
                aid = active_ids[rng.randrange(len(active_ids))]
                st_wd, _ = do_keyed(
                    "POST /advisories/{id}/withdrawal",
                    "POST",
                    f"/advisories/{aid}/withdrawal",
                    feed_headers,
                    {"day": day},
                    (200,),
                    "wd",
                )
                if st_wd == 200:
                    withdrawn_advs.add(aid)
                    withdraw_count += 1

        # Scans: all 300 deployments on day 0, ~10% (30 deployments) on days 1..179
        if day == 0:
            scan_deps = dep_ids
        else:
            scan_deps = rng.sample(dep_ids, 30)
            for did in scan_deps:
                cur_map = dep_packages[did]
                for pk in rng.sample(list(cur_map.keys()), 5):
                    avail = released_by_pk[pk]
                    chosen_rel = avail[-1] if rng.random() < 0.5 else rng.choice(avail)
                    cur_map[pk] = scan_text(pk[0], chosen_rel)

        for did in scan_deps:
            pkgs_payload = [
                {"ecosystem": pk[0], "package": pk[1], "version": v}
                for pk, v in dep_packages[did].items()
            ]
            do_keyed(
                "POST /deployments/{id}/scans",
                "POST",
                f"/deployments/{did}/scans",
                scanner_headers,
                {"day": day, "packages": pkgs_payload},
                (200,),
                "scan",
            )

        # Stage 4: Late scans (1..14 days back)
        if day >= 1:
            n_late = 2 if day < 90 else 3
            for did in rng.sample(dep_ids, n_late):
                back = rng.randint(1, min(14, day))
                scan_day = day - back
                pkgs_payload = [
                    {"ecosystem": pk[0], "package": pk[1], "version": v}
                    for pk, v in dep_packages[did].items()
                ]
                st_ls, _ = do_keyed(
                    "POST /deployments/{id}/scans [late]",
                    "POST",
                    f"/deployments/{did}/scans",
                    scanner_headers,
                    {"day": scan_day, "packages": pkgs_payload},
                    (200,),
                    "lscan",
                )
                if st_ls == 200:
                    late_scan_count += 1

        # Stage 4: Acceptances on open exposures
        if day >= 5 and day % 3 == 0 and acceptance_count < 60:
            st_le, raw_le, dt_le = pool.request("GET", "/exposures?limit=25", headers=ops_headers)
            metrics.record("GET /exposures", st_le, (200,), dt_le)
            if st_le == 200:
                for row in json.loads(raw_le.decode("utf-8")).get("exposures", []):
                    pair = (row["deployment_id"], row["advisory_id"])
                    if pair in accepted_pairs or row.get("accepted_until") is not None:
                        continue
                    use_team = (acceptance_count % 2 == 1)
                    hdrs = {"Authorization": f"Bearer {team_token_by_id[dep_team[pair[0]]]}"} if use_team else ops_headers
                    st_ac, _ = do_keyed(
                        "POST /acceptances",
                        "POST",
                        "/acceptances",
                        hdrs,
                        {
                            "deployment_id": pair[0],
                            "advisory_id": pair[1],
                            "until": day + 30,
                            "day": day,
                        },
                        (201,),
                        "acc",
                    )
                    if st_ac == 201:
                        accepted_pairs.add(pair)
                        acceptance_count += 1
                    break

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
                for upg in plan_data.get("upgrades", []):
                    d_id = upg["deployment_id"]
                    eco = upg["ecosystem"]
                    pkg = upg["package"]
                    ver = upg["version"]
                    if any(f <= day <= u for f, u in frozen_ranges.get(d_id, ())):
                        metrics.unexpected.append(f"POST /plans: upgraded frozen deployment {d_id} on day {day}")
                    if (eco, pkg, ver) in yanked_pairs:
                        metrics.unexpected.append(f"POST /plans: upgraded to yanked {eco} {pkg} {ver} on day {day}")
                    pk = (eco, pkg)
                    if d_id in dep_packages and pk in dep_packages[d_id]:
                        dep_packages[d_id][pk] = ver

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

        # Filtered exposure read across ecosystems
        eco_q = ECOSYSTEMS[day % len(ECOSYSTEMS)]
        st, _raw, dt = pool.request("GET", f"/exposures?ecosystem={eco_q}&limit=50", headers=ops_headers)
        metrics.record("GET /exposures?ecosystem", st, (200,), dt)

        # GET /summary each day
        st, raw, dt = pool.request("GET", "/summary", headers=ops_headers)
        metrics.record("GET /summary", st, (200,), dt)
        last_summary_status = st
        last_summary_raw = raw

        # Historical as_of + known reads every day
        ao_day = rng.randint(0, day)
        kn_day = rng.randint(ao_day, day)
        ao_dep = dep_ids[day % len(dep_ids)]
        st, _, dt = pool.request("GET", f"/exposures?as_of={ao_day}&limit=50", headers=ops_headers)
        metrics.record("GET /exposures?as_of", st, (200,), dt)
        st, _, dt = pool.request("GET", f"/exposures?as_of={ao_day}&known={kn_day}&limit=50", headers=ops_headers)
        metrics.record("GET /exposures?as_of&known", st, (200,), dt)
        st, ao_sum_raw, dt = pool.request("GET", f"/summary?as_of={ao_day}", headers=ops_headers)
        metrics.record("GET /summary?as_of", st, (200,), dt)
        if st == 200 and json.loads(ao_sum_raw.decode("utf-8")).get("day") != ao_day:
            metrics.unexpected.append(f"GET /summary?as_of={ao_day}: returned wrong day")
        st, kn_sum_raw, dt = pool.request("GET", f"/summary?as_of={ao_day}&known={kn_day}", headers=ops_headers)
        metrics.record("GET /summary?as_of&known", st, (200,), dt)
        if st == 200 and json.loads(kn_sum_raw.decode("utf-8")).get("day") != ao_day:
            metrics.unexpected.append(f"GET /summary?as_of={ao_day}&known={kn_day}: returned wrong day")
        st, _, dt = pool.request("GET", f"/deployments/{ao_dep}?as_of={ao_day}", headers=ops_headers)
        metrics.record("GET /deployments/{id}?as_of", st, (200,), dt)

        # Bursts of 50 concurrent requests (mixed reads, keyed writes, and exact retries)
        if day in burst_days:
            burst_tasks: list[tuple[str, str, str, dict[str, str], dict | None, int, bytes | None]] = []
            for b_i in range(20):
                kind = b_i % 6
                if kind == 0:
                    burst_tasks.append(("GET /summary [burst]", "GET", "/summary", ops_headers, None, 200, None))
                elif kind == 1:
                    burst_tasks.append(("GET /exposures [burst]", "GET", "/exposures?limit=500", ops_headers, None, 200, None))
                elif kind == 2:
                    did = dep_ids[(day + b_i) % len(dep_ids)]
                    burst_tasks.append(("GET /deployments/{id} [burst]", "GET", f"/deployments/{did}", ops_headers, None, 200, None))
                elif kind == 3:
                    burst_tasks.append(("GET /deployments/{id} [burst]", "GET", "/deployments/dep-000", team_headers, None, 200, None))
                elif kind == 4:
                    eco_b = ECOSYSTEMS[b_i % len(ECOSYSTEMS)]
                    burst_tasks.append(("GET /exposures?ecosystem [burst]", "GET", f"/exposures?ecosystem={eco_b}&limit=50", ops_headers, None, 200, None))
                else:
                    published_aid = None
                    for pd in range(day + 1):
                        if advisories_by_day.get(pd):
                            published_aid = advisories_by_day[pd][0]["advisory_id"]
                            break
                    if published_aid:
                        burst_tasks.append(("GET /advisories/{id} [burst]", "GET", f"/advisories/{published_aid}", ops_headers, None, 200, None))
                    else:
                        burst_tasks.append(("GET /health [burst]", "GET", "/health", {}, None, 200, None))

            # 15 new keyed writes (deployment changes)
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

            # 15 exact retries of earlier keyed writes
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

    # Final pre-export / pre-kill summary
    st, raw, dt = pool.request("GET", "/summary", headers=ops_headers)
    metrics.record("GET /summary", st, (200,), dt)
    last_summary_status = st
    last_summary_raw = raw

    # Explicit end-of-quarter as_of & known reads on day 0, 90, and day 179
    for ao_target in (0, 179):
        st, _, dt = pool.request("GET", f"/exposures?as_of={ao_target}&limit=500", headers=ops_headers)
        metrics.record(f"GET /exposures?as_of={ao_target}", st, (200,), dt)
        st, _, dt = pool.request("GET", f"/summary?as_of={ao_target}", headers=ops_headers)
        metrics.record(f"GET /summary?as_of={ao_target}", st, (200,), dt)
        st, _, dt = pool.request("GET", f"/deployments/{dep_ids[0]}?as_of={ao_target}", headers=ops_headers)
        metrics.record(f"GET /deployments/{{id}}?as_of={ao_target}", st, (200,), dt)
    for ao_target, kn_target in ((0, 179), (90, 179), (179, 179)):
        st, _, dt = pool.request("GET", f"/exposures?as_of={ao_target}&known={kn_target}&limit=500", headers=ops_headers)
        metrics.record("GET /exposures?as_of&known [eoy]", st, (200,), dt)
        st, _, dt = pool.request("GET", f"/summary?as_of={ao_target}&known={kn_target}", headers=ops_headers)
        metrics.record("GET /summary?as_of&known [eoy]", st, (200,), dt)

    # Dashboard check
    dash_st, dash_raw, dash_dt = pool.request("GET", "/dashboard")
    metrics.record("GET /dashboard", dash_st, (200,), dash_dt)
    if dash_st == 200 and b'data-testid="dashboard-token"' not in dash_raw:
        metrics.unexpected.append("GET /dashboard: missing dashboard-token")

    # Export snapshot check (read-only: does not truncate journal before kill -9 test)
    exp_st, exp_raw, exp_dt = pool.request("GET", "/_test/export")
    metrics.record("GET /_test/export", exp_st, (200,), exp_dt)

    pool.close_thread_conn()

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
        "yanked_count": yanked_count,
        "freeze_count": freeze_count,
        "releases_with_requires": releases_with_requires,
        "late_scan_count": late_scan_count,
        "amend_count": amend_count,
        "withdraw_count": withdraw_count,
        "acceptance_count": acceptance_count,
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
    rst_st, _rst_raw, rst_dt = pool.request("POST", "/_test/reset", body_obj=empty_reset)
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
        except (OSError, http.client.HTTPException):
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
    volume_name = f"exposure-s4-load-vol-{os.getpid()}"
    container_name = f"exposure-s4-load-{os.getpid()}"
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

        print("[docker] issuing docker kill -s KILL ...", flush=True)
        subprocess.run(["docker", "kill", "-s", "KILL", container_name], check=True, stdout=subprocess.DEVNULL)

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
    print(
        f"\nWorkload summary: yanks={load_res['yanked_count']} freezes={load_res['freeze_count']} "
        f"releases_with_requires={load_res.get('releases_with_requires', 0)} "
        f"late_scans={load_res.get('late_scan_count', 0)} "
        f"amendments={load_res.get('amend_count', 0)} "
        f"withdrawals={load_res.get('withdraw_count', 0)} "
        f"acceptances={load_res.get('acceptance_count', 0)}"
    )
    print("\n=== Per-Route Latency Report ===")
    print(f"{'Route':<46} {'Count':>7} {'Avg(ms)':>10} {'p99(ms)':>10} {'Max(ms)':>10}")
    print("-" * 87)
    failed = False
    for row in load_res["rows"]:
        print(
            f"{row['route']:<46} {row['count']:>7} {row['avg_ms']:>10.2f} "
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
        print("\n=== Docker kill -s KILL Restart Report ===")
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
    parser = argparse.ArgumentParser(description="Exposure Stage 4 load and restart benchmark.")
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
        help="Run full load + docker kill -s KILL + docker start restart check using Docker",
    )
    parser.add_argument("--image", default="exposure-s4", help="Docker image tag for --docker mode")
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
