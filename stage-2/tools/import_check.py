#!/usr/bin/env python3
"""Cross-stage upgrade check: export exposure-export/1 from Stage 1 and import into Stage 2.

Verifies:
1. GET /summary and GET /exposures match Stage 1 (with "ecosystem": "plain" added).
2. Retrying every earlier keyed POST (including a refusal) returns byte-identical status & body.
3. Importing a tampered exposure-export/1 document returns 422 and changes nothing.
4. Continuing the quarter on Stage 2 (next day's scan and plan, including non-plain packages) works.

Uses Python 3.12 standard library only.
"""

from __future__ import annotations

import argparse
import copy
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import uuid

FEED_TOKEN = "imp-feed-1"
FEED_TOKEN_2 = "imp-feed-2"
SCANNER_TOKEN = "imp-scanner-1"
OPS_TOKEN = "imp-ops-1"
T1_TOKEN = "imp-t1-1"
T2_TOKEN = "imp-t2-1"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _clean_env(port: int, data_dir: str) -> dict[str, str]:
    env = dict(os.environ)
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy"):
        env.pop(k, None)
    env["NO_PROXY"] = "127.0.0.1,localhost"
    env["PORT"] = str(port)
    env["DATA_DIR"] = data_dir
    return env


_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _wait_health(base_url: str, timeout_s: float = 15.0) -> None:
    deadline = time.perf_counter() + timeout_s
    while time.perf_counter() < deadline:
        try:
            with _OPENER.open(f"{base_url}/health", timeout=1.0) as resp:
                if resp.status == 200:
                    return
        except Exception:
            time.sleep(0.05)
    raise TimeoutError(f"{base_url} did not become healthy in {timeout_s}s")


def _req(
    base_url: str,
    method: str,
    path: str,
    *,
    body: dict | bytes | None = None,
    token: str | None = None,
    key: str | None = None,
) -> tuple[int, bytes]:
    headers: dict[str, str] = {}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    if key is not None:
        headers["Idempotency-Key"] = key
    data: bytes | None = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        if isinstance(body, bytes):
            data = body
        else:
            data = json.dumps(body, separators=(",", ":")).encode("utf-8")
    req = urllib.request.Request(f"{base_url}{path}", data=data, headers=headers, method=method)
    try:
        with _OPENER.open(req, timeout=10.0) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def _parse_json(raw: bytes) -> dict:
    return json.loads(raw.decode("utf-8"))


def _reset_payload() -> dict:
    return {
        "teams": [
            {"team_id": "t1", "token": T1_TOKEN},
            {"team_id": "t2", "token": T2_TOKEN},
        ],
        "deployments": [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 4, "windows": [0, 2, 4, 6]},
            {"deployment_id": "d2", "team_id": "t2", "criticality": 3, "windows": [1, 3, 5]},
        ],
        "feed_token": FEED_TOKEN,
        "scanner_token": SCANNER_TOKEN,
        "ops_token": OPS_TOKEN,
    }


def _tamper_export(doc: dict) -> dict:
    tampered = copy.deepcopy(doc)
    raw = json.dumps(tampered)
    if "libz" in raw:
        return json.loads(raw.replace("libz", "libx", 1))
    tampered["tampered"] = True
    return tampered


def run_check(s1_url: str, s2_url: str) -> int:
    failures: list[str] = []

    def check(cond: bool, msg: str) -> None:
        if not cond:
            failures.append(msg)
            print(f"FAIL: {msg}", flush=True)
        else:
            print(f"OK:   {msg}", flush=True)

    # Reset Stage 1 and drive a short quarter with keyed POSTs
    st, raw = _req(s1_url, "POST", "/_test/reset", body=_reset_payload())
    check(st == 204, f"stage-1 reset -> 204 (got {st})")
    if st != 204:
        return 1

    keyed_history: list[tuple[str, str, dict, str, str, int, bytes]] = []

    def s1_keyed(
        method: str,
        path: str,
        body: dict,
        token: str,
        expected_status: int,
        label: str,
        retry_token: str | None = None,
    ) -> tuple[int, bytes]:
        k = f"imp-{uuid.uuid4().hex}"
        r_st, r_raw = _req(s1_url, method, path, body=body, token=token, key=k)
        check(r_st == expected_status, f"stage-1 {label} -> {expected_status} (got {r_st})")
        keyed_history.append((method, path, body, retry_token or token, k, r_st, r_raw))
        return r_st, r_raw

    # Releases (day 0)
    s1_keyed("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 0}, FEED_TOKEN, 201, "release libz 1.0.0", retry_token=FEED_TOKEN_2)
    s1_keyed("POST", "/releases", {"package": "libz", "version": "1.2.0", "day": 0}, FEED_TOKEN, 201, "release libz 1.2.0", retry_token=FEED_TOKEN_2)
    s1_keyed("POST", "/releases", {"package": "liba", "version": "2.0.0", "day": 0}, FEED_TOKEN, 201, "release liba 2.0.0", retry_token=FEED_TOKEN_2)
    s1_keyed("POST", "/releases", {"package": "liba", "version": "2.1.0", "day": 0}, FEED_TOKEN, 201, "release liba 2.1.0", retry_token=FEED_TOKEN_2)

    # Keyed refusal (already_released)
    s1_keyed("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 0}, FEED_TOKEN, 409, "duplicate release refusal", retry_token=FEED_TOKEN_2)

    # Advisories (day 1)
    s1_keyed(
        "POST",
        "/advisories",
        {
            "advisory_id": "A1",
            "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
            "severity": 90,
            "likelihood": 300,
            "day": 1,
        },
        FEED_TOKEN,
        201,
        "advisory A1",
        retry_token=FEED_TOKEN_2,
    )
    s1_keyed(
        "POST",
        "/advisories",
        {
            "advisory_id": "A2",
            "package": "liba",
            "ranges": [{"introduced": "2.0.0", "fixed": "2.1.0"}],
            "severity": 70,
            "likelihood": 200,
            "day": 1,
        },
        FEED_TOKEN,
        201,
        "advisory A2",
        retry_token=FEED_TOKEN_2,
    )

    # Scans (day 2)
    s1_keyed(
        "POST",
        "/deployments/d1/scans",
        {"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}, {"package": "liba", "version": "2.0.0"}]},
        SCANNER_TOKEN,
        200,
        "scan d1 day 2",
    )
    s1_keyed(
        "POST",
        "/deployments/d2/scans",
        {"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]},
        SCANNER_TOKEN,
        200,
        "scan d2 day 2",
    )

    # Exploit A1 (day 3)
    s1_keyed("POST", "/advisories/A1/exploited", {"day": 3}, FEED_TOKEN, 200, "exploit A1 day 3", retry_token=FEED_TOKEN_2)

    # Plan (day 4)
    s1_keyed("POST", "/plans", {"day": 4, "slots": 1}, OPS_TOKEN, 201, "plan day 4 slots 1")

    # Rotate feed token (day 5) to verify token history & idempotency across rotation migrate
    s1_keyed("POST", "/tokens", {"role": "feed", "token": FEED_TOKEN_2, "day": 5}, OPS_TOKEN, 200, "rotate feed token day 5")

    # Snapshot Stage 1 summary, exposures, and export
    s1_sum_st, s1_sum_raw = _req(s1_url, "GET", "/summary", token=OPS_TOKEN)
    s1_exp_st, s1_exp_raw = _req(s1_url, "GET", "/exposures?limit=500", token=OPS_TOKEN)
    export_st, export_raw = _req(s1_url, "GET", "/_test/export")
    check(s1_sum_st == 200 and s1_exp_st == 200 and export_st == 200, "stage-1 summary/exposures/export -> 200")
    if export_st != 200:
        return 1

    export_doc = _parse_json(export_raw)
    check(
        export_doc.get("format") == "exposure-export/1",
        f"export format is exposure-export/1 (got {export_doc.get('format')!r})",
    )

    # Import into Stage 2
    imp_st, imp_raw = _req(s2_url, "POST", "/_test/import", body=export_raw)
    check(imp_st == 204, f"stage-2 import exposure-export/1 -> 204 (got {imp_st}: {imp_raw.decode('utf-8', 'replace')})")
    if imp_st != 204:
        return 1

    # 1. GET /summary and GET /exposures match Stage 1 (with "ecosystem": "plain" added)
    s2_sum_st, s2_sum_raw = _req(s2_url, "GET", "/summary", token=OPS_TOKEN)
    s2_exp_st, s2_exp_raw = _req(s2_url, "GET", "/exposures?limit=500", token=OPS_TOKEN)
    check(s2_sum_st == 200 and s2_sum_raw == s1_sum_raw, "GET /summary matches stage 1")

    s1_exps = _parse_json(s1_exp_raw)
    s2_exps = _parse_json(s2_exp_raw)
    expected_exps = {
        "exposures": [
            {**e, "ecosystem": "plain"}
            for e in s1_exps["exposures"]
        ],
        "has_more": s1_exps["has_more"],
    }
    check(s2_exp_st == 200 and s2_exps == expected_exps, "GET /exposures matches stage 1 with ecosystem='plain'")

    # Verify rotated token still works and old token is 401
    old_st, _ = _req(s2_url, "POST", "/releases", body={"package": "libz", "version": "9.9.9", "day": 5}, token=FEED_TOKEN, key=f"old-{uuid.uuid4().hex}")
    check(old_st == 401, f"old feed token rejected on stage 2 -> 401 (got {old_st})")

    # 2. Retry every earlier keyed POST and confirm byte-identical status & body
    for method, path, body, tok, k, exp_st, exp_raw in keyed_history:
        r_st, r_raw = _req(s2_url, method, path, body=body, token=tok, key=k)
        ok = r_st == exp_st and r_raw == exp_raw
        check(ok, f"idempotent replay {method} {path} (status={r_st}, exp={exp_st}, bytes_match={r_raw == exp_raw})")

    # 3. Tampered /1 document -> 422 and nothing changes
    tampered = _tamper_export(export_doc)
    t_st, _t_raw = _req(s2_url, "POST", "/_test/import", body=tampered)
    check(t_st == 422, f"tampered exposure-export/1 import -> 422 (got {t_st})")
    after_sum_st, after_sum_raw = _req(s2_url, "GET", "/summary", token=OPS_TOKEN)
    after_exp_st, after_exp_raw = _req(s2_url, "GET", "/exposures?limit=500", token=OPS_TOKEN)
    check(
        after_sum_st == 200 and after_sum_raw == s2_sum_raw and after_exp_st == 200 and after_exp_raw == s2_exp_raw,
        "state unchanged after tampered /1 import",
    )

    # 4. Quarter continues: next day's release (heron), scan, and plan work
    h_st, _ = _req(
        s2_url,
        "POST",
        "/releases",
        body={"ecosystem": "heron", "package": "libh", "version": "1.0", "day": 6},
        token=FEED_TOKEN_2,
        key=f"cont-rel-{uuid.uuid4().hex}",
    )
    check(h_st == 201, f"continue quarter: heron release on day 6 -> 201 (got {h_st})")

    scan_st, scan_raw = _req(
        s2_url,
        "POST",
        "/deployments/d1/scans",
        body={
            "day": 6,
            "packages": [
                {"package": "libz", "version": "1.0.0"},
                {"package": "liba", "version": "2.0.0"},
                {"ecosystem": "heron", "package": "libh", "version": "1.0.0"},
            ],
        },
        token=SCANNER_TOKEN,
        key=f"cont-scan-{uuid.uuid4().hex}",
    )
    check(scan_st == 200, f"continue quarter: scan d1 on day 6 -> 200 (got {scan_st})")
    if scan_st == 200:
        pkgs = _parse_json(scan_raw)["deployment"]["packages"]
        check(
            any(p["ecosystem"] == "heron" and p["package"] == "libh" and p["version"] == "1.0.0" for p in pkgs),
            "continue quarter: scan keeps heron libh 1.0.0 text",
        )

    plan_st, plan_raw = _req(
        s2_url,
        "POST",
        "/plans",
        body={"day": 6, "slots": 5},
        token=OPS_TOKEN,
        key=f"cont-plan-{uuid.uuid4().hex}",
    )
    check(plan_st == 201, f"continue quarter: plan day 6 -> 201 (got {plan_st})")
    if plan_st == 201:
        upgrades = _parse_json(plan_raw)["plan"]["upgrades"]
        check(
            len(upgrades) >= 1 and all(u.get("ecosystem") == "plain" for u in upgrades),
            f"continue quarter: plan day 6 upgrades plain exposures ({len(upgrades)} upgrades)",
        )

    print(f"\nOVERALL RESULT: {'PASS' if not failures else f'FAIL ({len(failures)} failures)'}")
    return 1 if failures else 0


def main() -> int:
    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    parser = argparse.ArgumentParser(description="Verify Stage 1 export -> Stage 2 import migration.")
    parser.add_argument("--s1-url", default="", help="Existing Stage 1 base URL (optional)")
    parser.add_argument("--s2-url", default="", help="Existing Stage 2 base URL (optional)")
    parser.add_argument("--stage1-dir", default=os.path.join(repo_root, "stage-1"))
    parser.add_argument("--stage2-dir", default=os.path.join(repo_root, "stage-2"))
    args = parser.parse_args()

    procs: list[subprocess.Popen] = []
    temp_dirs: list[tempfile.TemporaryDirectory] = []
    try:
        s1_url = args.s1_url.rstrip("/")
        s2_url = args.s2_url.rstrip("/")

        if not s1_url:
            p1 = _free_port()
            td1 = tempfile.TemporaryDirectory()
            temp_dirs.append(td1)
            proc1 = subprocess.Popen(
                [sys.executable, "-m", "app.server"],
                cwd=args.stage1_dir,
                env=_clean_env(p1, td1.name),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            procs.append(proc1)
            s1_url = f"http://127.0.0.1:{p1}"
            _wait_health(s1_url)

        if not s2_url:
            p2 = _free_port()
            td2 = tempfile.TemporaryDirectory()
            temp_dirs.append(td2)
            proc2 = subprocess.Popen(
                [sys.executable, "-m", "app.server"],
                cwd=args.stage2_dir,
                env=_clean_env(p2, td2.name),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            procs.append(proc2)
            s2_url = f"http://127.0.0.1:{p2}"
            _wait_health(s2_url)

        return run_check(s1_url, s2_url)
    finally:
        for proc in procs:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except Exception:
                proc.kill()
        for td in temp_dirs:
            td.cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
