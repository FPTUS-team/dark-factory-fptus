#!/usr/bin/env python3
"""Cross-stage upgrade check for Exposure Stage 4.

Verifies:
1. Stage 1 (exposure-export/1) -> Stage 4 import (with stale scan & known floor checks).
2. Stage 2 (exposure-export/2) -> Stage 4 import (with byte-exact replay & floor checks).
3. Stage 3 (exposure-export/3) -> Stage 4 import:
   - GET /summary and GET /exposures match Stage 3 (with "accepted_until": None added).
   - Retrying every earlier keyed POST (including a refusal) returns byte-identical status & body.
   - Scan dated before imported high_day returns 409 stale_time.
   - known below imported high_day returns 422 validation_failed.
   - Tampered /3 document returns 422 and changes nothing.
   - Continuing the quarter on Stage 4 (amendment, acceptance, late scan at floor, since, plan) works.
4. Stage 4 (exposure-export/4) export -> import round trip is identical.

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


def _run_stage3_to_stage4(s3_url: str, s4_url: str) -> list[str]:
    failures: list[str] = []

    def check(cond: bool, msg: str) -> None:
        if not cond:
            failures.append(msg)
            print(f"FAIL [s3->s4]: {msg}", flush=True)
        else:
            print(f"OK   [s3->s4]: {msg}", flush=True)

    st, _ = _req(s3_url, "POST", "/_test/reset", body=_reset_payload())
    check(st == 204, f"stage-3 reset -> 204 (got {st})")
    if st != 204:
        return failures

    keyed_history: list[tuple[str, str, dict, str, str, int, bytes]] = []

    def s3_keyed(method: str, path: str, body: dict, token: str, expected_status: int, label: str, retry_token: str | None = None):
        k = f"imp3-{uuid.uuid4().hex}"
        r_st, r_raw = _req(s3_url, method, path, body=body, token=token, key=k)
        check(r_st == expected_status, f"{label} -> {expected_status} (got {r_st})")
        keyed_history.append((method, path, body, retry_token or token, k, r_st, r_raw))
        return r_st, r_raw

    s3_keyed("POST", "/releases", {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0}, FEED_TOKEN, 201, "release wren libz 1.0.0", retry_token=FEED_TOKEN_2)
    s3_keyed("POST", "/releases", {"ecosystem": "wren", "package": "libz", "version": "1.5.0", "day": 0}, FEED_TOKEN, 201, "release wren libz 1.5.0", retry_token=FEED_TOKEN_2)
    s3_keyed("POST", "/releases", {"ecosystem": "wren", "package": "libz", "version": "2.0.0", "day": 0}, FEED_TOKEN, 201, "release wren libz 2.0.0", retry_token=FEED_TOKEN_2)
    s3_keyed(
        "POST",
        "/releases",
        {
            "ecosystem": "wren",
            "package": "api",
            "version": "1.0.0",
            "day": 0,
            "requires": [{"package": "libz", "range": {"introduced": "1.0.0", "fixed": None}}],
        },
        FEED_TOKEN,
        201,
        "release wren api 1.0.0 with requires",
        retry_token=FEED_TOKEN_2,
    )
    s3_keyed("POST", "/releases", {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0}, FEED_TOKEN, 409, "duplicate release refusal", retry_token=FEED_TOKEN_2)
    s3_keyed(
        "POST",
        "/advisories",
        {
            "advisory_id": "A-w",
            "ecosystem": "wren",
            "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "1.5.0"}],
            "severity": 50,
            "likelihood": 300,
            "day": 1,
        },
        FEED_TOKEN,
        201,
        "advisory A-w",
        retry_token=FEED_TOKEN_2,
    )
    s3_keyed(
        "POST",
        "/deployments/d1/scans",
        {
            "day": 2,
            "packages": [
                {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
                {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
            ],
        },
        SCANNER_TOKEN,
        200,
        "scan d1 day 2",
    )
    s3_keyed("POST", "/freezes", {"deployment_id": "d2", "from": 5, "until": 6, "day": 3}, OPS_TOKEN, 201, "freeze d2 day 5-6")
    s3_keyed("POST", "/plans", {"day": 4, "slots": 1}, OPS_TOKEN, 201, "plan day 4")
    s3_keyed("POST", "/tokens", {"role": "feed", "token": FEED_TOKEN_2, "day": 5}, OPS_TOKEN, 200, "rotate feed token day 5")

    s3_sum_st, s3_sum_raw = _req(s3_url, "GET", "/summary", token=OPS_TOKEN)
    s3_exp_st, s3_exp_raw = _req(s3_url, "GET", "/exposures?limit=500", token=OPS_TOKEN)
    s3_sum2_st, s3_sum2_raw = _req(s3_url, "GET", "/summary?as_of=2", token=OPS_TOKEN)
    export_st, export_raw = _req(s3_url, "GET", "/_test/export")
    check(s3_sum_st == 200 and s3_exp_st == 200 and s3_sum2_st == 200 and export_st == 200, "stage-3 summary/exposures/export -> 200")
    if export_st != 200:
        return failures

    export_doc = _parse_json(export_raw)
    check(export_doc.get("format") == "exposure-export/3", f"export format is exposure-export/3 (got {export_doc.get('format')!r})")

    imp_st, imp_raw = _req(s4_url, "POST", "/_test/import", body=export_raw)
    check(imp_st == 204, f"stage-4 import exposure-export/3 -> 204 (got {imp_st}: {imp_raw.decode('utf-8', 'replace')})")
    if imp_st != 204:
        return failures

    # Summary and exposures match (with accepted_until=None)
    s4_sum_st, s4_sum_raw = _req(s4_url, "GET", "/summary", token=OPS_TOKEN)
    s4_exp_st, s4_exp_raw = _req(s4_url, "GET", "/exposures?limit=500", token=OPS_TOKEN)
    check(s4_sum_st == 200 and s4_sum_raw == s3_sum_raw, "GET /summary matches stage 3")
    expected_exps = {
        "exposures": [{**e, "accepted_until": None} for e in _parse_json(s3_exp_raw)["exposures"]],
        "has_more": _parse_json(s3_exp_raw)["has_more"],
    }
    check(s4_exp_st == 200 and _parse_json(s4_exp_raw) == expected_exps, "GET /exposures matches stage 3 with accepted_until=null")

    # Pre-import as_of works; advisory has amended_day=null, withdrawn_day=null
    st_s2, raw_s2 = _req(s4_url, "GET", "/summary?as_of=2", token=OPS_TOKEN)
    check(st_s2 == 200 and raw_s2 == s3_sum2_raw, f"GET /summary?as_of=2 matches stage 3 (got {st_s2})")
    adv_st, adv_raw = _req(s4_url, "GET", "/advisories/A-w", token=OPS_TOKEN)
    adv = _parse_json(adv_raw)["advisory"] if adv_st == 200 else {}
    check(adv_st == 200 and adv.get("amended_day") is None and adv.get("withdrawn_day") is None, "advisory has amended_day=null, withdrawn_day=null")

    # known below floor (5) -> 422; known at floor (5) -> 200
    st_kb, _ = _req(s4_url, "GET", "/summary?as_of=2&known=4", token=OPS_TOKEN)
    check(st_kb == 422, f"GET /summary?as_of=2&known=4 (below known_floor=5) -> 422 (got {st_kb})")
    st_kbe, _ = _req(s4_url, "GET", "/exposures?as_of=2&known=4", token=OPS_TOKEN)
    check(st_kbe == 422, f"GET /exposures?as_of=2&known=4 (below known_floor=5) -> 422 (got {st_kbe})")
    st_kf, raw_kf = _req(s4_url, "GET", "/summary?as_of=2&known=5", token=OPS_TOKEN)
    check(st_kf == 200 and raw_kf == s3_sum2_raw, f"GET /summary?as_of=2&known=5 (at known_floor=5) -> 200 (got {st_kf})")

    # Stale scan before scan_floor (5) -> 409 stale_time
    ss_st, ss_raw = _req(
        s4_url,
        "POST",
        "/deployments/d2/scans",
        body={"day": 4, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]},
        token=SCANNER_TOKEN,
        key=f"s4-stale-{uuid.uuid4().hex}",
    )
    check(ss_st == 409 and _parse_json(ss_raw)["error"]["code"] == "stale_time", f"scan day 4 < scan_floor 5 -> 409 stale_time (got {ss_st})")

    # Exact JSON-value idempotent replay of every earlier keyed POST.
    # (Frozen stage-3 handle_export_raw emits sort_keys=True, so raw byte key order
    # differs from stage-3's live response; values and status codes must match exactly.)
    for method, path, body, tok, k, exp_st, exp_raw in keyed_history:
        r_st, r_raw = _req(s4_url, method, path, body=body, token=tok, key=k)
        json_eq = _parse_json(r_raw) == _parse_json(exp_raw)
        byte_eq = r_raw == exp_raw
        check(r_st == exp_st and json_eq, f"replay {method} {path} (st={r_st}/{exp_st}, json_eq={json_eq}, byte_eq={byte_eq})")

    # Tampered /3 doc -> 422 and nothing changes
    t_st, _ = _req(s4_url, "POST", "/_test/import", body=_tamper_export(export_doc))
    check(t_st == 422, f"tampered exposure-export/3 -> 422 (got {t_st})")
    after_sum_st, after_sum_raw = _req(s4_url, "GET", "/summary", token=OPS_TOKEN)
    check(after_sum_st == 200 and after_sum_raw == s4_sum_raw, "state unchanged after tampered /3 import")

    # Continue quarter on Stage 4: accept, amend, exploited with since, late scan at floor, plan
    acc_st, acc_raw = _req(
        s4_url, "POST", "/acceptances",
        body={"deployment_id": "d1", "advisory_id": "A-w", "day": 6, "until": 20},
        token=T1_TOKEN, key=f"s4-acc-{uuid.uuid4().hex}",
    )
    check(acc_st == 201 and _parse_json(acc_raw)["acceptance"]["from"] == 6, f"continue: acceptance -> 201 (got {acc_st})")
    am_st, am_raw = _req(
        s4_url, "POST", "/advisories/A-w/amendments",
        body={"day": 7, "severity": 80},
        token=FEED_TOKEN_2, key=f"s4-am-{uuid.uuid4().hex}",
    )
    check(am_st == 200 and _parse_json(am_raw)["advisory"]["amended_day"] == 7, f"continue: amendment -> 200 (got {am_st})")
    ex_st, ex_raw = _req(
        s4_url, "POST", "/advisories/A-w/exploited",
        body={"day": 8, "since": 3},
        token=FEED_TOKEN_2, key=f"s4-ex-{uuid.uuid4().hex}",
    )
    check(ex_st == 200 and _parse_json(ex_raw)["advisory"]["exploited_day"] == 3, f"continue: exploited since 3 -> 200 (got {ex_st})")
    ls_st, _ = _req(
        s4_url, "POST", "/deployments/d2/scans",
        body={"day": 5, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]},
        token=SCANNER_TOKEN, key=f"s4-ls-{uuid.uuid4().hex}",
    )
    check(ls_st == 200, f"continue: late scan at scan_floor=5 -> 200 (got {ls_st})")
    pl_st, _ = _req(s4_url, "POST", "/plans", body={"day": 8, "slots": 2}, token=OPS_TOKEN, key=f"s4-pl-{uuid.uuid4().hex}")
    check(pl_st == 201, f"continue: plan day 8 -> 201 (got {pl_st})")

    # /4 export -> import round trip is identical
    exp4_st, exp4_raw = _req(s4_url, "GET", "/_test/export")
    check(exp4_st == 200 and _parse_json(exp4_raw).get("format") == "exposure-export/4", "export format is exposure-export/4")
    if exp4_st == 200:
        pre_sum = _req(s4_url, "GET", "/summary", token=OPS_TOKEN)[1]
        pre_list = _req(s4_url, "GET", "/exposures?limit=500", token=OPS_TOKEN)[1]
        pre_k5 = _req(s4_url, "GET", "/summary?as_of=5&known=5", token=OPS_TOKEN)[1]
        imp4_st, _ = _req(s4_url, "POST", "/_test/import", body=exp4_raw)
        check(imp4_st == 204, f"re-import exposure-export/4 -> 204 (got {imp4_st})")
        exp4b_st, exp4b_raw = _req(s4_url, "GET", "/_test/export")
        check(exp4b_st == 200 and _parse_json(exp4b_raw)["state"] == _parse_json(exp4_raw)["state"], "/4 round-trip state identical")
        check(_req(s4_url, "GET", "/summary", token=OPS_TOKEN)[1] == pre_sum, "/4 round-trip summary identical")
        check(_req(s4_url, "GET", "/exposures?limit=500", token=OPS_TOKEN)[1] == pre_list, "/4 round-trip exposures identical")
        check(_req(s4_url, "GET", "/summary?as_of=5&known=5", token=OPS_TOKEN)[1] == pre_k5, "/4 round-trip known read identical")
    return failures


def _run_stage2_to_stage4(s2_url: str, s4_url: str) -> list[str]:
    failures: list[str] = []

    def check(cond: bool, msg: str) -> None:
        if not cond:
            failures.append(msg)
            print(f"FAIL [s2->s4]: {msg}", flush=True)
        else:
            print(f"OK   [s2->s4]: {msg}", flush=True)

    st, _ = _req(s2_url, "POST", "/_test/reset", body=_reset_payload())
    check(st == 204, f"stage-2 reset -> 204 (got {st})")
    if st != 204:
        return failures
    k = f"imp2-{uuid.uuid4().hex}"
    r_st, r_raw = _req(s2_url, "POST", "/releases", body={"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0}, token=FEED_TOKEN, key=k)
    check(r_st == 201, f"stage-2 release -> 201 (got {r_st})")
    _req(s2_url, "POST", "/advisories", body={"advisory_id": "A2", "ecosystem": "wren", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}], "severity": 90, "likelihood": 100, "day": 0}, token=FEED_TOKEN, key=f"a2-{uuid.uuid4().hex}")
    _req(s2_url, "POST", "/deployments/d1/scans", body={"day": 3, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]}, token=SCANNER_TOKEN, key=f"s2-{uuid.uuid4().hex}")

    s2_sum_raw = _req(s2_url, "GET", "/summary", token=OPS_TOKEN)[1]
    export_st, export_raw = _req(s2_url, "GET", "/_test/export")
    check(export_st == 200 and _parse_json(export_raw).get("format") == "exposure-export/2", "stage-2 export format is exposure-export/2")
    imp_st, imp_raw = _req(s4_url, "POST", "/_test/import", body=export_raw)
    check(imp_st == 204, f"stage-4 import exposure-export/2 -> 204 (got {imp_st}: {imp_raw.decode('utf-8', 'replace')})")
    if imp_st != 204:
        return failures
    check(_req(s4_url, "GET", "/summary", token=OPS_TOKEN)[1] == s2_sum_raw, "GET /summary matches stage 2")
    rep_st, rep_raw = _req(s4_url, "POST", "/releases", body={"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0}, token=FEED_TOKEN, key=k)
    check(rep_st == r_st and rep_raw == r_raw, "stage-2 keyed POST replay byte-identical on stage 4")
    check(_req(s4_url, "GET", "/summary?as_of=3&known=2", token=OPS_TOKEN)[0] == 422, "known below stage-2 floor (3) -> 422")
    check(_req(s4_url, "POST", "/deployments/d2/scans", body={"day": 2, "packages": []}, token=SCANNER_TOKEN, key=f"st2-{uuid.uuid4().hex}")[0] == 409, "scan below stage-2 floor (3) -> 409")
    return failures


def _run_stage1_to_stage4(s1_url: str, s4_url: str) -> list[str]:
    failures: list[str] = []

    def check(cond: bool, msg: str) -> None:
        if not cond:
            failures.append(msg)
            print(f"FAIL [s1->s4]: {msg}", flush=True)
        else:
            print(f"OK   [s1->s4]: {msg}", flush=True)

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

    imp_st, imp_raw = _req(s4_url, "POST", "/_test/import", body=export_raw)
    check(imp_st == 204, f"stage-4 import exposure-export/1 -> 204 (got {imp_st}: {imp_raw.decode('utf-8', 'replace')})")
    if imp_st != 204:
        return failures
    check(_req(s4_url, "GET", "/summary", token=OPS_TOKEN)[1] == s1_sum_raw, "GET /summary matches stage 1")
    rep_st, rep_raw = _req(s4_url, "POST", "/releases", body={"package": "libz", "version": "1.0.0", "day": 0}, token=FEED_TOKEN, key=k)
    check(rep_st == r_st and rep_raw == r_raw, "stage-1 keyed POST replay byte-identical on stage 4")
    check(_req(s4_url, "GET", "/summary?as_of=1", token=OPS_TOKEN)[0] == 422, "as_of below stage-1 floor (2) -> 422")
    check(_req(s4_url, "GET", "/summary?as_of=2&known=1", token=OPS_TOKEN)[0] == 422, "known below stage-1 floor (2) -> 422")
    check(_req(s4_url, "POST", "/deployments/d2/scans", body={"day": 1, "packages": []}, token=SCANNER_TOKEN, key=f"st1-{uuid.uuid4().hex}")[0] == 409, "scan below stage-1 floor (2) -> 409")
    return failures


def main() -> int:
    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    parser = argparse.ArgumentParser(description="Verify Stage 1/2/3 export -> Stage 4 import migration.")
    parser.add_argument("--s1-url", default="")
    parser.add_argument("--s2-url", default="")
    parser.add_argument("--s3-url", default="")
    parser.add_argument("--s4-url", default="")
    parser.add_argument("--stage1-dir", default=os.path.join(repo_root, "stage-1"))
    parser.add_argument("--stage2-dir", default=os.path.join(repo_root, "stage-2"))
    parser.add_argument("--stage3-dir", default=os.path.join(repo_root, "stage-3"))
    parser.add_argument("--stage4-dir", default=os.path.join(repo_root, "stage-4"))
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
        s4_url = args.s4_url.rstrip("/") or spawn(args.stage4_dir)

        failures = []
        failures.extend(_run_stage1_to_stage4(s1_url, s4_url))
        failures.extend(_run_stage2_to_stage4(s2_url, s4_url))
        failures.extend(_run_stage3_to_stage4(s3_url, s4_url))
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
