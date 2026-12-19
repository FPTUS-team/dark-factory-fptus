#!/usr/bin/env python3
"""Cross-stage upgrade check for Exposure Stage 3.

Verifies:
1. Stage 1 (exposure-export/1) -> Stage 3 import.
2. Stage 2 (exposure-export/2) -> Stage 3 import:
   - GET /summary and GET /exposures match Stage 2 (with "via": [pkg] added).
   - Retrying every earlier keyed POST (including a refusal) returns byte-identical status & body.
   - as_of at the imported floor succeeds; as_of below the floor returns 422.
   - Tampered /2 document returns 422 and changes nothing.
   - Continuing the quarter on Stage 3 (release with requires, scan, plan) works.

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

_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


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


def _run_stage2_to_stage3(s2_url: str, s3_url: str) -> list[str]:
    failures: list[str] = []

    def check(cond: bool, msg: str) -> None:
        if not cond:
            failures.append(msg)
            print(f"FAIL [s2->s3]: {msg}", flush=True)
        else:
            print(f"OK   [s2->s3]: {msg}", flush=True)

    st, _ = _req(s2_url, "POST", "/_test/reset", body=_reset_payload())
    check(st == 204, f"stage-2 reset -> 204 (got {st})")
    if st != 204:
        return failures

    keyed_history: list[tuple[str, str, dict, str, str, int, bytes]] = []

    def s2_keyed(method: str, path: str, body: dict, token: str, expected_status: int, label: str, retry_token: str | None = None):
        k = f"imp2-{uuid.uuid4().hex}"
        r_st, r_raw = _req(s2_url, method, path, body=body, token=token, key=k)
        check(r_st == expected_status, f"{label} -> {expected_status} (got {r_st})")
        keyed_history.append((method, path, body, retry_token or token, k, r_st, r_raw))
        return r_st, r_raw

    s2_keyed("POST", "/releases", {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0}, FEED_TOKEN, 201, "release wren libz 1.0.0", retry_token=FEED_TOKEN_2)
    s2_keyed("POST", "/releases", {"ecosystem": "wren", "package": "libz", "version": "2.0.0", "day": 0}, FEED_TOKEN, 201, "release wren libz 2.0.0", retry_token=FEED_TOKEN_2)
    s2_keyed("POST", "/releases", {"ecosystem": "heron", "package": "libh", "version": "1.0", "day": 0}, FEED_TOKEN, 201, "release heron libh 1.0", retry_token=FEED_TOKEN_2)
    s2_keyed("POST", "/releases", {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0}, FEED_TOKEN, 409, "duplicate release refusal", retry_token=FEED_TOKEN_2)
    s2_keyed(
        "POST",
        "/advisories",
        {
            "advisory_id": "A-w",
            "ecosystem": "wren",
            "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            "severity": 90,
            "likelihood": 300,
            "day": 1,
        },
        FEED_TOKEN,
        201,
        "advisory A-w",
        retry_token=FEED_TOKEN_2,
    )
    s2_keyed(
        "POST",
        "/deployments/d1/scans",
        {"day": 2, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]},
        SCANNER_TOKEN,
        200,
        "scan d1 day 2",
    )
    s2_keyed("POST", "/freezes", {"deployment_id": "d2", "from": 5, "until": 6, "day": 3}, OPS_TOKEN, 201, "freeze d2 day 5-6")
    s2_keyed("POST", "/plans", {"day": 4, "slots": 1}, OPS_TOKEN, 201, "plan day 4")
    s2_keyed("POST", "/tokens", {"role": "feed", "token": FEED_TOKEN_2, "day": 5}, OPS_TOKEN, 200, "rotate feed token day 5")

    s2_sum_st, s2_sum_raw = _req(s2_url, "GET", "/summary", token=OPS_TOKEN)
    s2_exp_st, s2_exp_raw = _req(s2_url, "GET", "/exposures?limit=500", token=OPS_TOKEN)
    export_st, export_raw = _req(s2_url, "GET", "/_test/export")
    check(s2_sum_st == 200 and s2_exp_st == 200 and export_st == 200, "stage-2 summary/exposures/export -> 200")
    if export_st != 200:
        return failures

    export_doc = _parse_json(export_raw)
    check(export_doc.get("format") == "exposure-export/2", f"export format is exposure-export/2 (got {export_doc.get('format')!r})")

    imp_st, imp_raw = _req(s3_url, "POST", "/_test/import", body=export_raw)
    check(imp_st == 204, f"stage-3 import exposure-export/2 -> 204 (got {imp_st}: {imp_raw.decode('utf-8', 'replace')})")
    if imp_st != 204:
        return failures

    # Summary and exposures match (with via=[package])
    s3_sum_st, s3_sum_raw = _req(s3_url, "GET", "/summary", token=OPS_TOKEN)
    s3_exp_st, s3_exp_raw = _req(s3_url, "GET", "/exposures?limit=500", token=OPS_TOKEN)
    check(s3_sum_st == 200 and s3_sum_raw == s2_sum_raw, "GET /summary matches stage 2")
    expected_exps = {
        "exposures": [{**e, "via": [e["package"]]} for e in _parse_json(s2_exp_raw)["exposures"]],
        "has_more": _parse_json(s2_exp_raw)["has_more"],
    }
    check(s3_exp_st == 200 and _parse_json(s3_exp_raw) == expected_exps, "GET /exposures matches stage 2 with via=[package]")

    # as_of at floor (5) OK; below floor (4) -> 422
    st_f, raw_f = _req(s3_url, "GET", "/summary?as_of=5", token=OPS_TOKEN)
    check(st_f == 200 and raw_f == s2_sum_raw, f"GET /summary?as_of=5 (floor) -> 200 matching summary (got {st_f})")
    st_b, _ = _req(s3_url, "GET", "/summary?as_of=4", token=OPS_TOKEN)
    check(st_b == 422, f"GET /summary?as_of=4 (below floor) -> 422 (got {st_b})")
    st_eb, _ = _req(s3_url, "GET", "/exposures?as_of=4", token=OPS_TOKEN)
    check(st_eb == 422, f"GET /exposures?as_of=4 (below floor) -> 422 (got {st_eb})")
    st_db, _ = _req(s3_url, "GET", "/deployments/d1?as_of=4", token=OPS_TOKEN)
    check(st_db == 422, f"GET /deployments/d1?as_of=4 (below floor) -> 422 (got {st_db})")

    # Byte-identical idempotent replay of every earlier keyed POST
    for method, path, body, tok, k, exp_st, exp_raw in keyed_history:
        r_st, r_raw = _req(s3_url, method, path, body=body, token=tok, key=k)
        check(r_st == exp_st and r_raw == exp_raw, f"replay {method} {path} (st={r_st}/{exp_st}, match={r_raw == exp_raw})")

    # Tampered /2 doc -> 422 and nothing changes
    t_st, _ = _req(s3_url, "POST", "/_test/import", body=_tamper_export(export_doc))
    check(t_st == 422, f"tampered exposure-export/2 -> 422 (got {t_st})")
    after_sum_st, after_sum_raw = _req(s3_url, "GET", "/summary", token=OPS_TOKEN)
    check(after_sum_st == 200 and after_sum_raw == s3_sum_raw, "state unchanged after tampered /2 import")

    # Continue quarter on day 6: release wren api requiring libz, scan d1, plan day 6
    rel_st, rel_raw = _req(
        s3_url,
        "POST",
        "/releases",
        body={
            "ecosystem": "wren",
            "package": "api",
            "version": "1.0.0",
            "day": 6,
            "requires": [{"package": "libz", "range": {"introduced": "1.0.0", "fixed": None}}],
        },
        token=FEED_TOKEN_2,
        key=f"s3-rel-{uuid.uuid4().hex}",
    )
    check(rel_st == 201 and len(_parse_json(rel_raw)["release"]["requires"]) == 1, f"continue: release wren api with requires -> 201 (got {rel_st})")
    scan_st, _ = _req(
        s3_url,
        "POST",
        "/deployments/d1/scans",
        body={
            "day": 6,
            "packages": [
                {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
                {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
            ],
        },
        token=SCANNER_TOKEN,
        key=f"s3-scan-{uuid.uuid4().hex}",
    )
    check(scan_st == 200, f"continue: scan d1 day 6 -> 200 (got {scan_st})")
    exp6_st, exp6_raw = _req(s3_url, "GET", "/exposures?ecosystem=wren", token=OPS_TOKEN)
    check(
        exp6_st == 200 and _parse_json(exp6_raw)["exposures"][0]["via"] == ["api"],
        "continue: day 6 exposure via updated to ['api']",
    )
    plan_st, _ = _req(s3_url, "POST", "/plans", body={"day": 6, "slots": 2}, token=OPS_TOKEN, key=f"s3-plan-{uuid.uuid4().hex}")
    check(plan_st == 201, f"continue: plan day 6 -> 201 (got {plan_st})")
    return failures


def _run_stage1_to_stage3(s1_url: str, s3_url: str) -> list[str]:
    failures: list[str] = []

    def check(cond: bool, msg: str) -> None:
        if not cond:
            failures.append(msg)
            print(f"FAIL [s1->s3]: {msg}", flush=True)
        else:
            print(f"OK   [s1->s3]: {msg}", flush=True)

    st, _ = _req(s1_url, "POST", "/_test/reset", body=_reset_payload())
    check(st == 204, f"stage-1 reset -> 204 (got {st})")
    if st != 204:
        return failures
    k = f"imp1-{uuid.uuid4().hex}"
    r_st, r_raw = _req(s1_url, "POST", "/releases", body={"package": "libz", "version": "1.0.0", "day": 0}, token=FEED_TOKEN, key=k)
    check(r_st == 201, f"stage-1 release -> 201 (got {r_st})")
    _req(s1_url, "POST", "/advisories", body={"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}], "severity": 80, "likelihood": 100, "day": 0}, token=FEED_TOKEN, key=f"a-{uuid.uuid4().hex}")
    _req(s1_url, "POST", "/deployments/d1/scans", body={"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]}, token=SCANNER_TOKEN, key=f"s-{uuid.uuid4().hex}")

    s1_sum_raw = _req(s1_url, "GET", "/summary", token=OPS_TOKEN)[1]
    export_st, export_raw = _req(s1_url, "GET", "/_test/export")
    check(export_st == 200 and _parse_json(export_raw).get("format") == "exposure-export/1", "stage-1 export format is exposure-export/1")

    imp_st, imp_raw = _req(s3_url, "POST", "/_test/import", body=export_raw)
    check(imp_st == 204, f"stage-3 import exposure-export/1 -> 204 (got {imp_st}: {imp_raw.decode('utf-8', 'replace')})")
    if imp_st != 204:
        return failures
    check(_req(s3_url, "GET", "/summary", token=OPS_TOKEN)[1] == s1_sum_raw, "GET /summary matches stage 1")
    rep_st, rep_raw = _req(s3_url, "POST", "/releases", body={"package": "libz", "version": "1.0.0", "day": 0}, token=FEED_TOKEN, key=k)
    check(rep_st == r_st and rep_raw == r_raw, "stage-1 keyed POST replay byte-identical on stage 3")
    check(_req(s3_url, "GET", "/summary?as_of=1", token=OPS_TOKEN)[0] == 422, "as_of below stage-1 floor (2) -> 422")
    return failures


def main() -> int:
    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    parser = argparse.ArgumentParser(description="Verify Stage 1/2 export -> Stage 3 import migration.")
    parser.add_argument("--s1-url", default="")
    parser.add_argument("--s2-url", default="")
    parser.add_argument("--s3-url", default="")
    parser.add_argument("--stage1-dir", default=os.path.join(repo_root, "stage-1"))
    parser.add_argument("--stage2-dir", default=os.path.join(repo_root, "stage-2"))
    parser.add_argument("--stage3-dir", default=os.path.join(repo_root, "stage-3"))
    args = parser.parse_args()

    procs: list[subprocess.Popen] = []
    temp_dirs: list[tempfile.TemporaryDirectory] = []

    def spawn(stage_dir: str) -> str:
        port = _free_port()
        td = tempfile.TemporaryDirectory()
        temp_dirs.append(td)
        proc = subprocess.Popen(
            [sys.executable, "-m", "app.server"],
            cwd=stage_dir,
            env=_clean_env(port, td.name),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        procs.append(proc)
        url = f"http://127.0.0.1:{port}"
        _wait_health(url)
        return url

    try:
        s1_url = args.s1_url.rstrip("/") or spawn(args.stage1_dir)
        s2_url = args.s2_url.rstrip("/") or spawn(args.stage2_dir)
        s3_url = args.s3_url.rstrip("/") or spawn(args.stage3_dir)

        failures = []
        failures.extend(_run_stage1_to_stage3(s1_url, s3_url))
        failures.extend(_run_stage2_to_stage3(s2_url, s3_url))
        print(f"\nOVERALL RESULT: {'PASS' if not failures else f'FAIL ({len(failures)} failures)'}")
        return 1 if failures else 0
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
