#!/usr/bin/env python3
"""Independent oracle for Stage 3 as_of history reads.

Drives a live Stage 3 server through a 30-day quarter mixing wren and heron
packages with dependency chains, a diamond, and a cycle, saves plain current
reads at the end of every day, then verifies as_of=D matches byte-for-byte
across:
  1. The live server after day 29.
  2. After docker kill -s KILL + restart (--docker mode).
  3. After export ("exposure-export/3") and import into a fresh container (--docker mode).

Also probes as_of validation and check-order rules. Uses stdlib only.
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import random
import subprocess
import sys
import time
import urllib.parse


FEED_TOKEN = "asof-feed-tok"
SCANNER_TOKEN = "asof-scan-tok"
OPS_TOKEN = "asof-ops-tok"
TEAM_TOKENS = {"t1": "asof-t1-tok", "t2": "asof-t2-tok"}
DEPLOYMENTS = [
    {"deployment_id": "d0", "team_id": "t1", "criticality": 2, "windows": [0, 2, 4, 6]},
    {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [1, 3, 5]},
    {"deployment_id": "d2", "team_id": "t1", "criticality": 4, "windows": [0, 1, 2, 3, 4, 5, 6]},
    {"deployment_id": "d3", "team_id": "t2", "criticality": 5, "windows": [0, 3, 6]},
    {"deployment_id": "d4", "team_id": "t2", "criticality": 1, "windows": [2, 4]},
    {"deployment_id": "d5", "team_id": "t2", "criticality": 3, "windows": [1, 4, 6]},
]
DEP_IDS = [d["deployment_id"] for d in DEPLOYMENTS]


class HttpClient:
    def __init__(self, base_url: str, timeout: float = 15.0):
        parsed = urllib.parse.urlsplit(base_url)
        self.host = parsed.hostname or "127.0.0.1"
        self.port = parsed.port or 80
        self.timeout = timeout

    def request(
        self,
        method: str,
        path: str,
        *,
        body: dict | None = None,
        raw_body: bytes | None = None,
        token: str | None = None,
        key: str | None = None,
    ) -> tuple[int, bytes]:
        headers: dict[str, str] = {}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        if key is not None:
            headers["Idempotency-Key"] = key
        if raw_body is not None:
            payload = raw_body
            headers["Content-Type"] = "application/json"
        elif body is not None:
            payload = json.dumps(body, separators=(",", ":")).encode("utf-8")
            headers["Content-Type"] = "application/json"
        else:
            payload = None

        conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
        try:
            conn.request(method, path, body=payload, headers=headers)
            resp = conn.getresponse()
            return resp.status, resp.read()
        finally:
            conn.close()


def wait_health(client: HttpClient, timeout_s: float = 30.0) -> float:
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout_s:
        try:
            st, _ = client.request("GET", "/health")
            if st == 200:
                return time.monotonic() - t0
        except OSError:
            pass
        except http.client.HTTPException:
            pass
        time.sleep(0.05)
    raise TimeoutError(f"Service did not become healthy within {timeout_s}s")


def diff_json(a, b, prefix: str = "$") -> list[str]:
    if type(a) is not type(b):
        return [f"{prefix}: type {type(a).__name__}({a!r}) != {type(b).__name__}({b!r})"]
    if isinstance(a, dict):
        diffs: list[str] = []
        all_keys = sorted(set(a.keys()) | set(b.keys()))
        for k in all_keys:
            if k not in a:
                diffs.append(f"{prefix}.{k}: missing in expected (got {b[k]!r})")
            elif k not in b:
                diffs.append(f"{prefix}.{k}: missing in actual (expected {a[k]!r})")
            else:
                diffs.extend(diff_json(a[k], b[k], f"{prefix}.{k}"))
        return diffs
    if isinstance(a, list):
        diffs = []
        if len(a) != len(b):
            diffs.append(f"{prefix}: len {len(a)} != {len(b)}")
        for i in range(min(len(a), len(b))):
            diffs.extend(diff_json(a[i], b[i], f"{prefix}[{i}]"))
        return diffs
    if a != b:
        return [f"{prefix}: expected {a!r} != actual {b!r}"]
    return []


def fetch_all_exposures(
    client: HttpClient,
    *,
    ecosystem: str | None = None,
    as_of: int | None = None,
    limit: int = 2,
) -> list[bytes]:
    pages: list[bytes] = []
    after: str | None = None
    while True:
        params: dict[str, str] = {"limit": str(limit)}
        if ecosystem is not None:
            params["ecosystem"] = ecosystem
        if as_of is not None:
            params["as_of"] = str(as_of)
        if after is not None:
            params["after"] = after
        qs = urllib.parse.urlencode(params)
        st, raw = client.request("GET", f"/exposures?{qs}", token=OPS_TOKEN)
        if st != 200:
            raise RuntimeError(f"GET /exposures?{qs} failed: {st} {raw!r}")
        pages.append(raw)
        data = json.loads(raw.decode("utf-8"))
        exps = data["exposures"]
        if not data["has_more"] or not exps:
            break
        last = exps[-1]
        after = f"{last['deployment_id']}/{last['advisory_id']}"
    return pages


def capture_day(client: HttpClient) -> dict:
    exp_pages = fetch_all_exposures(client, ecosystem=None, as_of=None, limit=2)
    wren_pages = fetch_all_exposures(client, ecosystem="wren", as_of=None, limit=2)
    st_s, sum_raw = client.request("GET", "/summary", token=OPS_TOKEN)
    if st_s != 200:
        raise RuntimeError(f"GET /summary failed: {st_s} {sum_raw!r}")
    deps: dict[str, bytes] = {}
    for did in DEP_IDS:
        st_d, d_raw = client.request("GET", f"/deployments/{did}", token=OPS_TOKEN)
        if st_d != 200:
            raise RuntimeError(f"GET /deployments/{did} failed: {st_d} {d_raw!r}")
        deps[did] = d_raw
    return {
        "exposures": exp_pages,
        "exposures_wren": wren_pages,
        "summary": sum_raw,
        "deployments": deps,
    }


def compare_phase(phase: str, client: HttpClient, snapshots: dict[int, dict]) -> list[str]:
    mismatches: list[str] = []
    for day in sorted(snapshots):
        snap = snapshots[day]

        # All exposures (paginated)
        got_exps = fetch_all_exposures(client, ecosystem=None, as_of=day, limit=2)
        if got_exps != snap["exposures"]:
            exp_full = [item for raw in snap["exposures"] for item in json.loads(raw)["exposures"]]
            got_full = [item for raw in got_exps for item in json.loads(raw)["exposures"]]
            details = diff_json(exp_full, got_full, f"day={day} GET /exposures")
            mismatches.append(f"[{phase}] day={day} GET /exposures byte mismatch: {details[:5]}")

        # Filtered wren exposures (paginated)
        got_wren = fetch_all_exposures(client, ecosystem="wren", as_of=day, limit=2)
        if got_wren != snap["exposures_wren"]:
            exp_full = [item for raw in snap["exposures_wren"] for item in json.loads(raw)["exposures"]]
            got_full = [item for raw in got_wren for item in json.loads(raw)["exposures"]]
            details = diff_json(exp_full, got_full, f"day={day} GET /exposures?ecosystem=wren")
            mismatches.append(f"[{phase}] day={day} GET /exposures?ecosystem=wren byte mismatch: {details[:5]}")

        # Summary
        st_s, got_sum = client.request("GET", f"/summary?as_of={day}", token=OPS_TOKEN)
        if st_s != 200 or got_sum != snap["summary"]:
            details = (
                diff_json(json.loads(snap["summary"]), json.loads(got_sum), f"day={day} GET /summary")
                if st_s == 200
                else [f"status={st_s} body={got_sum!r}"]
            )
            mismatches.append(f"[{phase}] day={day} GET /summary byte mismatch: {details[:5]}")

        # Every deployment
        for did in DEP_IDS:
            st_d, got_d = client.request("GET", f"/deployments/{did}?as_of={day}", token=OPS_TOKEN)
            if st_d != 200 or got_d != snap["deployments"][did]:
                details = (
                    diff_json(json.loads(snap["deployments"][did]), json.loads(got_d), f"day={day} GET /deployments/{did}")
                    if st_d == 200
                    else [f"status={st_d} body={got_d!r}"]
                )
                mismatches.append(f"[{phase}] day={day} GET /deployments/{did} byte mismatch: {details[:5]}")

    return mismatches


def probe_as_of_errors(client: HttpClient, high_day: int) -> list[str]:
    failures: list[str] = []
    bad_vals = ["-1", str(high_day + 1), "1.0", "x", ""]
    for route in ("/exposures", "/summary", "/deployments/d0"):
        for val in bad_vals:
            qs = urllib.parse.urlencode({"as_of": val})
            st, raw = client.request("GET", f"{route}?{qs}", token=OPS_TOKEN)
            if st != 422:
                failures.append(f"[probe] GET {route}?{qs} expected 422 got {st} ({raw!r})")
            else:
                code = json.loads(raw).get("error", {}).get("code")
                if code != "validation_failed":
                    failures.append(f"[probe] GET {route}?{qs} expected validation_failed got {code!r}")

        # No token -> 401 before any as_of check
        st, raw = client.request("GET", f"{route}?as_of=notaday", token=None)
        if st != 401:
            failures.append(f"[probe] GET {route}?as_of=notaday (no token) expected 401 got {st} ({raw!r})")

    # limit checked before as_of
    st, raw = client.request("GET", "/exposures?limit=0&as_of=bad", token=OPS_TOKEN)
    msg = json.loads(raw).get("error", {}).get("message", "").lower() if raw else ""
    if st != 422 or "limit" not in msg:
        failures.append(f"[probe] GET /exposures?limit=0&as_of=bad expected 422 mentioning limit, got {st} ({raw!r})")

    # after checked before as_of
    st, raw = client.request("GET", "/exposures?after=bad&as_of=bad", token=OPS_TOKEN)
    msg = json.loads(raw).get("error", {}).get("message", "").lower() if raw else ""
    if st != 422 or "after" not in msg:
        failures.append(f"[probe] GET /exposures?after=bad&as_of=bad expected 422 mentioning after, got {st} ({raw!r})")

    return failures


def run_quarter(client: HttpClient, seed: int = 7) -> dict[int, dict]:
    rng = random.Random(seed)
    k_seq = 0

    def next_key(prefix: str) -> str:
        nonlocal k_seq
        k_seq += 1
        return f"ao-{prefix}-{k_seq}"

    def must_post(path: str, body: dict, token: str, expected: int, prefix: str) -> None:
        st, raw = client.request("POST", path, body=body, token=token, key=next_key(prefix))
        if st != expected:
            raise RuntimeError(f"POST {path} {body} expected {expected} got {st}: {raw!r}")

    st, raw = client.request(
        "POST",
        "/_test/reset",
        body={
            "teams": [{"team_id": tid, "token": tok} for tid, tok in TEAM_TOKENS.items()],
            "deployments": DEPLOYMENTS,
            "feed_token": FEED_TOKEN,
            "scanner_token": SCANNER_TOKEN,
            "ops_token": OPS_TOKEN,
        },
    )
    if st != 204:
        raise RuntimeError(f"reset failed: {st} {raw!r}")

    # Day 0 releases:
    # - wren chain: app -> mid -> leaf
    # - wren cycle: cyc-a <-> cyc-b, plus entry cyc-entry -> cyc-a
    # - heron diamond: top -> left, top -> right, left -> core, right -> core
    # - heron standalone: solo
    initial_releases = [
        ("wren", "leaf", "1.0.0", []),
        ("wren", "mid", "1.0.0", [{"package": "leaf", "range": {"introduced": "1.0.0", "fixed": None}}]),
        ("wren", "app", "1.0.0", [{"package": "mid", "range": {"introduced": "1.0.0", "fixed": None}}]),
        ("wren", "cyc-a", "1.0.0", [{"package": "cyc-b", "range": {"introduced": "1.0.0", "fixed": None}}]),
        ("wren", "cyc-b", "1.0.0", [{"package": "cyc-a", "range": {"introduced": "1.0.0", "fixed": None}}]),
        ("wren", "cyc-entry", "1.0.0", [{"package": "cyc-a", "range": {"introduced": "1.0.0", "fixed": None}}]),
        ("heron", "core", "1.0", []),
        ("heron", "left", "1.0", [{"package": "core", "range": {"introduced": "1.0", "fixed": None}}]),
        ("heron", "right", "1.0", [{"package": "core", "range": {"introduced": "1.0", "fixed": None}}]),
        ("heron", "top", "1.0", [
            {"package": "left", "range": {"introduced": "1.0", "fixed": None}},
            {"package": "right", "range": {"introduced": "1.0", "fixed": None}},
        ]),
        ("heron", "solo", "1.0", []),
    ]
    for eco, pkg, ver, reqs in initial_releases:
        must_post(
            "/releases",
            {"ecosystem": eco, "package": pkg, "version": ver, "requires": reqs, "day": 0},
            FEED_TOKEN, 201, "rel",
        )

    # Day 0 advisories:
    # - A-LEAF (wren leaf < 2.0.0, sev 95 -> fix_by = 7 so it becomes overdue on day 8!)
    # - A-CORE (heron core < 2.0, sev 80 -> fix_by = 30)
    # - A-CYC (wren cyc-a < 2.0.0, sev 60 -> fix_by = 90)
    # - A-SOLO (heron solo < 2.0, sev 45 -> fix_by = 90)
    advisories = [
        ("A-LEAF", "wren", "leaf", [{"introduced": None, "fixed": "2.0.0"}], 95, 250),
        ("A-CORE", "heron", "core", [{"introduced": None, "fixed": "2.0"}], 80, 150),
        ("A-CYC", "wren", "cyc-a", [{"introduced": None, "fixed": "2.0.0"}], 60, 120),
        ("A-SOLO", "heron", "solo", [{"introduced": None, "fixed": "2.0"}], 45, 90),
    ]
    for aid, eco, pkg, ranges, sev, lik in advisories:
        must_post(
            "/advisories",
            {"advisory_id": aid, "ecosystem": eco, "package": pkg, "ranges": ranges, "severity": sev, "likelihood": lik, "day": 0},
            FEED_TOKEN, 201, "adv",
        )

    # Track current package rosters per deployment
    rosters: dict[str, list[dict]] = {
        "d0": [
            {"ecosystem": "wren", "package": "app", "version": "1.0.0+b1"},
            {"ecosystem": "wren", "package": "mid", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "leaf", "version": "1.0.0"},
        ],
        "d1": [
            {"ecosystem": "heron", "package": "top", "version": "1.0.0"},
            {"ecosystem": "heron", "package": "left", "version": "1.0"},
            {"ecosystem": "heron", "package": "right", "version": "1.0"},
            {"ecosystem": "heron", "package": "core", "version": "1.0.0"},
        ],
        "d2": [
            # Pure cycle with no entry package -> via: [] for A-CYC
            {"ecosystem": "wren", "package": "cyc-a", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "cyc-b", "version": "1.0.0"},
        ],
        "d3": [
            # Cycle with entry package -> via: ["cyc-entry"] for A-CYC
            {"ecosystem": "wren", "package": "cyc-entry", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "cyc-a", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "cyc-b", "version": "1.0.0"},
            {"ecosystem": "heron", "package": "solo", "version": "1.0"},
        ],
        "d4": [
            {"ecosystem": "heron", "package": "solo", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "leaf", "version": "1.0.0"},
        ],
        "d5": [],  # never scanned on day 0 -> last_scan_day null initially
    }

    for did, pkgs in rosters.items():
        if pkgs:
            must_post(f"/deployments/{did}/scans", {"day": 0, "packages": pkgs}, SCANNER_TOKEN, 200, "sc")

    snapshots: dict[int, dict] = {0: capture_day(client)}

    # Days 1..29: mutations exercising every history transition
    for day in range(1, 30):
        did = DEP_IDS[day % len(DEP_IDS)]
        if day == 3:
            # Release wren 1.1.0 & 2.0.0 and heron 1.1 & 2.0
            must_post("/releases", {"ecosystem": "wren", "package": "leaf", "version": "1.1.0", "day": day}, FEED_TOKEN, 201, "rel")
            must_post("/releases", {"ecosystem": "wren", "package": "leaf", "version": "2.0.0", "day": day}, FEED_TOKEN, 201, "rel")
            must_post("/releases", {"ecosystem": "heron", "package": "core", "version": "2.0", "day": day}, FEED_TOKEN, 201, "rel")
            must_post("/releases", {"ecosystem": "heron", "package": "solo", "version": "2.0", "day": day}, FEED_TOKEN, 201, "rel")
        elif day == 5:
            # Criticality change on d0 and d3
            must_post("/deployments/d0/changes", {"day": day, "criticality": 5}, OPS_TOKEN, 200, "chg")
            must_post("/deployments/d3/changes", {"day": day, "criticality": 2, "windows": [2, 5]}, OPS_TOKEN, 200, "chg")
        elif day == 6:
            # Same-day double write: change d1 twice (last write wins)
            must_post("/deployments/d1/changes", {"day": day, "criticality": 1}, OPS_TOKEN, 200, "chg")
            must_post("/deployments/d1/changes", {"day": day, "criticality": 4}, OPS_TOKEN, 200, "chg")
        elif day == 7:
            # New mid release dropping its requirement on leaf -> changes via on d0
            must_post("/releases", {"ecosystem": "wren", "package": "mid", "version": "1.1.0", "requires": [], "day": day}, FEED_TOKEN, 201, "rel")
            rosters["d0"] = [
                {"ecosystem": "wren", "package": "app", "version": "1.0.0"},
                {"ecosystem": "wren", "package": "mid", "version": "1.1.0"},
                {"ecosystem": "wren", "package": "leaf", "version": "1.0.0"},
            ]
            must_post("/deployments/d0/scans", {"day": day, "packages": rosters["d0"]}, SCANNER_TOKEN, 200, "sc")
        elif day == 9:
            # Flag A-CORE exploited (day 9 -> exploited=true for as_of >= 9, false for as_of < 9)
            must_post("/advisories/A-CORE/exploited", {"day": day}, FEED_TOKEN, 200, "exp")
        elif day == 11:
            # Scan d0 updating leaf version to 1.1.0 (still vulnerable, version text changes)
            rosters["d0"][2] = {"ecosystem": "wren", "package": "leaf", "version": "1.1.0+meta"}
            must_post("/deployments/d0/scans", {"day": day, "packages": rosters["d0"]}, SCANNER_TOKEN, 200, "sc")
            # First scan of d5
            rosters["d5"] = [{"ecosystem": "heron", "package": "solo", "version": "1.0"}]
            must_post("/deployments/d5/scans", {"day": day, "packages": rosters["d5"]}, SCANNER_TOKEN, 200, "sc")
        elif day == 14:
            # Close A-LEAF on d4 by upgrading leaf to fixed 2.0.0
            rosters["d4"] = [
                {"ecosystem": "heron", "package": "solo", "version": "1.0.0"},
                {"ecosystem": "wren", "package": "leaf", "version": "2.0.0"},
            ]
            must_post("/deployments/d4/scans", {"day": day, "packages": rosters["d4"]}, SCANNER_TOKEN, 200, "sc")
        elif day == 17:
            # Remove cyc-entry from d3 -> A-CYC via switches from ["cyc-entry"] to []
            rosters["d3"] = [
                {"ecosystem": "wren", "package": "cyc-a", "version": "1.0.0"},
                {"ecosystem": "wren", "package": "cyc-b", "version": "1.0.0"},
                {"ecosystem": "heron", "package": "solo", "version": "1.0"},
            ]
            must_post("/deployments/d3/scans", {"day": day, "packages": rosters["d3"]}, SCANNER_TOKEN, 200, "sc")
        elif day == 20:
            # Close A-SOLO on d5 by removing package from scan
            rosters["d5"] = []
            must_post("/deployments/d5/scans", {"day": day, "packages": []}, SCANNER_TOKEN, 200, "sc")
            # Flag A-LEAF exploited as well
            must_post("/advisories/A-LEAF/exploited", {"day": day}, FEED_TOKEN, 200, "exp")
        elif day == 24:
            # Close A-CORE on d1 by upgrading core to 2.0.0 (canon of released 2.0)
            rosters["d1"][3] = {"ecosystem": "heron", "package": "core", "version": "2.0.0"}
            must_post("/deployments/d1/scans", {"day": day, "packages": rosters["d1"]}, SCANNER_TOKEN, 200, "sc")
        elif day == 26:
            # Re-open A-CORE on d1 by downgrading core back to 1.0
            rosters["d1"][3] = {"ecosystem": "heron", "package": "core", "version": "1.0"}
            must_post("/deployments/d1/scans", {"day": day, "packages": rosters["d1"]}, SCANNER_TOKEN, 200, "sc")
            # Add a new advisory on day 26
            must_post(
                "/advisories",
                {
                    "advisory_id": "A-LATE", "ecosystem": "heron", "package": "core",
                    "ranges": [{"introduced": "1.0", "fixed": "2.0"}],
                    "severity": 92, "likelihood": 300, "day": day,
                },
                FEED_TOKEN, 201, "adv",
            )
        else:
            # Random criticality/window change or same-version rescan advancing high_day to day
            if rng.random() < 0.5:
                must_post(
                    f"/deployments/{did}/changes",
                    {"day": day, "criticality": rng.randint(1, 5)},
                    OPS_TOKEN, 200, "chg",
                )
            else:
                must_post(
                    f"/deployments/{did}/scans",
                    {"day": day, "packages": rosters[did]},
                    SCANNER_TOKEN, 200, "sc",
                )

        snapshots[day] = capture_day(client)

    return snapshots


def run_docker_mode(args: argparse.Namespace) -> int:
    stage_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    pid = os.getpid()
    c1 = f"exposure-s3-asof-1-{pid}"
    v1 = f"exposure-s3-asof-vol1-{pid}"
    c2 = f"exposure-s3-asof-2-{pid}"
    v2 = f"exposure-s3-asof-vol2-{pid}"
    p1 = args.port
    p2 = args.port + 1

    try:
        if not args.no_build:
            print(f"[docker] building image {args.image} from {stage_dir} ...", flush=True)
            subprocess.run(["docker", "build", "-q", "-t", args.image, stage_dir], check=True)

        subprocess.run(["docker", "volume", "create", v1], check=True, stdout=subprocess.DEVNULL)
        subprocess.run(
            ["docker", "run", "-d", "--name", c1, "-e", f"PORT={p1}", "-p", f"{p1}:{p1}", "-v", f"{v1}:/data", args.image],
            check=True, stdout=subprocess.DEVNULL,
        )
        client1 = HttpClient(f"http://127.0.0.1:{p1}")
        boot1 = wait_health(client1)
        print(f"[docker] container 1 healthy in {boot1 * 1000.0:.1f} ms", flush=True)

        snapshots = run_quarter(client1, seed=args.seed)
        high_day = max(snapshots.keys())
        issues: list[str] = []

        # Phase 1: live after day 29
        m1 = compare_phase("live", client1, snapshots)
        print(f"[phase] live: {'PASS' if not m1 else f'FAIL ({len(m1)} mismatches)'}", flush=True)
        issues.extend(m1)

        # Validation & check order probes
        pr = probe_as_of_errors(client1, high_day)
        print(f"[phase] probes: {'PASS' if not pr else f'FAIL ({len(pr)} failures)'}", flush=True)
        issues.extend(pr)

        # Phase 2: docker kill -s KILL + restart
        subprocess.run(["docker", "kill", "-s", "KILL", c1], check=True, stdout=subprocess.DEVNULL)
        subprocess.run(["docker", "start", c1], check=True, stdout=subprocess.DEVNULL)
        rboot = wait_health(client1)
        m2 = compare_phase("post-kill", client1, snapshots)
        print(f"[phase] post-kill (boot {rboot * 1000.0:.1f} ms): {'PASS' if not m2 else f'FAIL ({len(m2)} mismatches)'}", flush=True)
        issues.extend(m2)

        # Phase 3: export /3 -> import into fresh container
        exp_st, exp_raw = client1.request("GET", "/_test/export")
        if exp_st != 200:
            issues.append(f"[export] expected 200 got {exp_st}")
        else:
            exp_doc = json.loads(exp_raw)
            if exp_doc.get("format") != "exposure-export/3":
                issues.append(f"[export] expected format exposure-export/3 got {exp_doc.get('format')!r}")

        subprocess.run(["docker", "volume", "create", v2], check=True, stdout=subprocess.DEVNULL)
        subprocess.run(
            ["docker", "run", "-d", "--name", c2, "-e", f"PORT={p2}", "-p", f"{p2}:{p2}", "-v", f"{v2}:/data", args.image],
            check=True, stdout=subprocess.DEVNULL,
        )
        client2 = HttpClient(f"http://127.0.0.1:{p2}")
        boot2 = wait_health(client2)
        imp_st, imp_raw = client2.request("POST", "/_test/import", raw_body=exp_raw)
        if imp_st != 204:
            issues.append(f"[import] expected 204 got {imp_st} ({imp_raw!r})")
        else:
            m3 = compare_phase("imported-v3", client2, snapshots)
            print(f"[phase] imported-v3 (boot {boot2 * 1000.0:.1f} ms): {'PASS' if not m3 else f'FAIL ({len(m3)} mismatches)'}", flush=True)
            issues.extend(m3)

        if issues:
            print(f"\nFAILURES ({len(issues)}):")
            for item in issues[:50]:
                print(f"  {item}")
            print("\nOVERALL RESULT: FAIL")
            return 1

        print("\nOVERALL RESULT: PASS (30 days x 3 phases + probes, 0 mismatches)")
        return 0
    finally:
        for c in (c1, c2):
            subprocess.run(["docker", "rm", "-f", c], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for v in (v1, v2):
            subprocess.run(["docker", "volume", "rm", "-f", v], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def main() -> int:
    parser = argparse.ArgumentParser(description="Independent oracle for Stage 3 as_of history reads.")
    parser.add_argument("--base-url", default=os.environ.get("BASE_URL", "http://127.0.0.1:8080"))
    parser.add_argument("--seed", type=int, default=7)
    parser.add_argument("--docker", action="store_true", help="Run full live + SIGKILL restart + fresh-container /3 import check")
    parser.add_argument("--image", default="exposure-s3")
    parser.add_argument("--no-build", action="store_true")
    parser.add_argument("--port", type=int, default=18090)
    args = parser.parse_args()

    if args.docker:
        return run_docker_mode(args)

    client = HttpClient(args.base_url)
    wait_health(client)
    snapshots = run_quarter(client, seed=args.seed)
    high_day = max(snapshots.keys())
    issues = compare_phase("live", client, snapshots)
    issues.extend(probe_as_of_errors(client, high_day))
    if issues:
        for item in issues[:50]:
            print(f"  {item}")
        print("\nOVERALL RESULT: FAIL")
        return 1
    print("OVERALL RESULT: PASS (live 30 days + probes, 0 mismatches)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
