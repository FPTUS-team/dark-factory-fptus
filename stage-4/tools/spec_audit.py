#!/usr/bin/env python3
"""Live black-box spec-coverage audit for Exposure Stage 4.

Uses Python standard library only. Runs against BASE_URL (env var or --base-url),
resets the service between independent scenarios, and prints PASS/FAIL for each
Stage 4 requirement. Exits 0 iff all checks pass, 1 otherwise.

Usage:
    BASE_URL=http://127.0.0.1:8000 python3 tools/spec_audit.py
    python3 tools/spec_audit.py --base-url http://127.0.0.1:8000
"""

from __future__ import annotations

import argparse
import copy
import http.client
import json
import os
import sys
import urllib.parse

FEED = "audit-feed-tok"
SCANNER = "audit-scanner-tok"
OPS = "audit-ops-tok"
T1 = "audit-t1-tok"
T2 = "audit-t2-tok"


class Client:
    """Keep-alive HTTP/1.1 client using stdlib only."""

    def __init__(self, base_url: str) -> None:
        parsed = urllib.parse.urlparse(base_url)
        if parsed.scheme != "http":
            raise ValueError(f"Only http:// URLs supported: {base_url}")
        self.host = parsed.hostname or "127.0.0.1"
        self.port = parsed.port or 80
        self.prefix = parsed.path.rstrip("/")
        self._conn: http.client.HTTPConnection | None = None
        self._key_seq = 0

    def next_key(self, label: str = "k") -> str:
        self._key_seq += 1
        return f"audit-{label}-{self._key_seq}"

    def _connect(self) -> http.client.HTTPConnection:
        if self._conn is None:
            self._conn = http.client.HTTPConnection(self.host, self.port, timeout=15.0)
        return self._conn

    def close(self) -> None:
        if self._conn is not None:
            try:
                self._conn.close()
            except Exception:
                pass
            self._conn = None

    def req(
        self,
        method: str,
        path: str,
        *,
        body: dict | list | bytes | None = None,
        token: str | None = None,
        key: str | None = None,
    ) -> tuple[int, dict | list | None]:
        headers: dict[str, str] = {"Connection": "keep-alive"}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        if key is not None:
            headers["Idempotency-Key"] = key
        data: bytes | None = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = body if isinstance(body, bytes) else json.dumps(body, separators=(",", ":")).encode("utf-8")
        full_path = f"{self.prefix}{path}"
        for attempt in range(2):
            conn = self._connect()
            try:
                conn.request(method, full_path, body=data, headers=headers)
                resp = conn.getresponse()
                raw = resp.read()
                status = resp.status
                break
            except (http.client.HTTPException, OSError):
                self.close()
                if attempt == 1:
                    raise
        if not raw:
            return status, None
        return status, json.loads(raw.decode("utf-8"))

    def reset(self, deployments: list[dict] | None = None) -> None:
        if deployments is None:
            deployments = [
                {"deployment_id": "d1", "team_id": "t1", "criticality": 4, "windows": [0, 1, 2, 3, 4, 5, 6]},
                {"deployment_id": "d2", "team_id": "t2", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]},
            ]
        payload = {
            "teams": [
                {"team_id": "t1", "token": T1},
                {"team_id": "t2", "token": T2},
            ],
            "deployments": deployments,
            "feed_token": FEED,
            "scanner_token": SCANNER,
            "ops_token": OPS,
        }
        st, body = self.req("POST", "/_test/reset", body=payload)
        assert st == 204, f"reset failed: {st} {body}"

    def release(self, pkg: str, ver: str, day: int, eco: str = "plain", requires: list | None = None, key: str | None = None) -> tuple[int, dict | None]:
        b: dict = {"ecosystem": eco, "package": pkg, "version": ver, "day": day}
        if requires is not None:
            b["requires"] = requires
        return self.req("POST", "/releases", body=b, token=FEED, key=key or self.next_key("rel"))

    def advisory(self, aid: str, pkg: str, ranges: list[dict], sev: int, day: int, likelihood: int = 100, eco: str = "plain", key: str | None = None) -> tuple[int, dict | None]:
        b = {
            "advisory_id": aid,
            "ecosystem": eco,
            "package": pkg,
            "ranges": ranges,
            "severity": sev,
            "likelihood": likelihood,
            "day": day,
        }
        return self.req("POST", "/advisories", body=b, token=FEED, key=key or self.next_key("adv"))

    def scan(self, dep_id: str, packages: list[tuple[str, str, str]], day: int, key: str | None = None) -> tuple[int, dict | None]:
        b = {
            "day": day,
            "packages": [{"ecosystem": e, "package": p, "version": v} for e, p, v in packages],
        }
        return self.req("POST", f"/deployments/{dep_id}/scans", body=b, token=SCANNER, key=key or self.next_key("scn"))

    def amend(self, aid: str, body: dict, token: str | None = FEED, key: str | None = None) -> tuple[int, dict | None]:
        return self.req("POST", f"/advisories/{aid}/amendments", body=body, token=token, key=key or self.next_key("amd"))

    def withdraw(self, aid: str, body: dict, token: str | None = FEED, key: str | None = None) -> tuple[int, dict | None]:
        return self.req("POST", f"/advisories/{aid}/withdrawal", body=body, token=token, key=key or self.next_key("wdw"))

    def exploit(self, aid: str, body: dict, token: str | None = FEED, key: str | None = None) -> tuple[int, dict | None]:
        return self.req("POST", f"/advisories/{aid}/exploited", body=body, token=token, key=key or self.next_key("exp"))

    def accept(self, body: dict, token: str | None = OPS, key: str | None = None) -> tuple[int, dict | None]:
        return self.req("POST", "/acceptances", body=body, token=token, key=key or self.next_key("acc"))

    def change(self, dep_id: str, body: dict, key: str | None = None) -> tuple[int, dict | None]:
        return self.req("POST", f"/deployments/{dep_id}/changes", body=body, token=OPS, key=key or self.next_key("chg"))

    def plan(self, day: int, slots: int, key: str | None = None) -> tuple[int, dict | None]:
        return self.req("POST", "/plans", body={"day": day, "slots": slots}, token=OPS, key=key or self.next_key("pln"))

    def exposures(self, token: str = OPS, query: str = "") -> tuple[int, dict | None]:
        return self.req("GET", f"/exposures{query}", token=token)

    def summary(self, token: str = OPS, query: str = "") -> tuple[int, dict | None]:
        return self.req("GET", f"/summary{query}", token=token)

    def deployment(self, dep_id: str, token: str = OPS, query: str = "") -> tuple[int, dict | None]:
        return self.req("GET", f"/deployments/{dep_id}{query}", token=token)


def _err(body: dict | list | None) -> str | None:
    if isinstance(body, dict) and isinstance(body.get("error"), dict):
        return body["error"].get("code")
    if isinstance(body, dict) and isinstance(body.get("error"), str):
        return body["error"]
    return None


def _all_exposures(c: Client, token: str = OPS, query: str = "") -> list[dict]:
    sep = "&" if "?" in query else "?"
    q = f"{query}{sep}limit=500"
    st, body = c.exposures(token=token, query=q)
    assert st == 200 and isinstance(body, dict), f"GET /exposures{q} failed: {st} {body}"
    return body["exposures"]


def _row_map(rows: list[dict]) -> dict[tuple[str, str], dict]:
    return {(r["deployment_id"], r["advisory_id"]): r for r in rows}


def _check_err(st: int, body: dict | list | None, want_st: int, want_code: str, ctx: str = "") -> None:
    if st != want_st or _err(body) != want_code:
        raise AssertionError(f"{ctx} expected ({want_st}, {want_code}), got ({st}, {_err(body)}) body={body}")


class Audit:
    def __init__(self, c: Client) -> None:
        self.c = c
        self.results: list[tuple[str, str, bool, str]] = []

    def run(self, req_id: str, desc: str, fn) -> None:
        try:
            fn(self.c)
            self.results.append((req_id, desc, True, ""))
            print(f"PASS  {req_id:<6} {desc}")
        except Exception as exc:
            msg = f"{type(exc).__name__}: {exc}"
            if not str(exc):
                import traceback
                tb = traceback.extract_tb(exc.__traceback__)
                if tb:
                    msg += f" @ line {tb[-1].lineno}: {tb[-1].line}"
            self.results.append((req_id, desc, False, msg))
            print(f"FAIL  {req_id:<6} {desc} :: {msg}")

    def summary(self) -> int:
        total = len(self.results)
        passed = sum(1 for r in self.results if r[2])
        failed = total - passed
        print(f"\nSPEC AUDIT SUMMARY: {passed}/{total} passed, {failed} failed")
        return 0 if failed == 0 else 1


def _seed_basic(c: Client) -> None:
    c.reset()
    for v in ("1.0.0", "1.1.0", "1.2.0", "1.3.0"):
        st, _ = c.release("libz", v, 0)
        assert st == 201
    st, _ = c.scan("d1", [("plain", "libz", "1.1.0")], 0)
    assert st == 200
    st, _ = c.advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "1.2.0"}], 50, 0)
    assert st == 201


# --- A. Amendments ---------------------------------------------------------------------

def check_a1_auth_and_roles(c: Client) -> None:
    _seed_basic(c)
    _check_err(*c.amend("A1", {"day": 1, "severity": 80}, token=None), 401, "unauthenticated", "no token")
    _check_err(*c.amend("A1", {"day": 1, "severity": 80}, token="bad"), 401, "unauthenticated", "bad token")
    for tok in (OPS, SCANNER, T1):
        _check_err(*c.amend("A1", {"day": 1, "severity": 80}, token=tok), 403, "forbidden", f"tok={tok}")
    _check_err(*c.amend("NOPE", {"day": 1, "severity": 80}), 404, "not_found", "unknown adv")


def check_a2_validation(c: Client) -> None:
    _seed_basic(c)
    bad_bodies = [
        {"day": 1},  # missing both ranges and severity
        {"severity": 80},  # missing day
        {"day": -1, "severity": 80},
        {"day": True, "severity": 80},
        {"day": 1, "severity": -1},
        {"day": 1, "severity": 101},
        {"day": 1, "severity": True},
        {"day": 1, "severity": 50.0},
        {"day": 1, "ranges": []},
        {"day": 1, "severity": 80, "extra": 1},
    ]
    for b in bad_bodies:
        _check_err(*c.amend("A1", b), 422, "validation_failed", f"body={b}")


def check_a3_a4_shapes_and_initial_nulls(c: Client) -> None:
    c.reset()
    c.release("libz", "1.0.0", 0)
    c.release("libz", "1.1.0", 0)
    c.release("libz", "1.2.0", 0)
    st, body = c.advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "1.1.0"}], 50, 0)
    assert st == 201
    adv = body["advisory"]
    assert "amended_day" in adv and adv["amended_day"] is None, adv
    assert "withdrawn_day" in adv and adv["withdrawn_day"] is None, adv

    st, b1 = c.amend("A1", {"day": 2, "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}]})
    assert st == 200
    a1 = b1["advisory"]
    assert a1["amended_day"] == 2 and a1["withdrawn_day"] is None
    assert a1["ranges"] == [{"introduced": "1.0.0", "fixed": "1.2.0"}] and a1["severity"] == 50

    st, b2 = c.amend("A1", {"day": 3, "severity": 85})
    assert st == 200
    a2 = b2["advisory"]
    assert a2["amended_day"] == 3 and a2["withdrawn_day"] is None
    assert a2["ranges"] == [{"introduced": "1.0.0", "fixed": "1.2.0"}] and a2["severity"] == 85

    st, b3 = c.amend("A1", {"day": 4, "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}], "severity": 20})
    assert st == 200
    a3 = b3["advisory"]
    assert a3["amended_day"] == 4 and a3["withdrawn_day"] is None
    assert a3["ranges"] == [{"introduced": "1.0.0", "fixed": "1.1.0"}] and a3["severity"] == 20


def check_a5_idempotency(c: Client) -> None:
    _seed_basic(c)
    st, body = c.req("POST", "/advisories/A1/amendments", body={"day": 2, "severity": 80}, token=FEED)
    assert st == 422, f"missing Idempotency-Key expected 422, got {st} {body}"
    st1, b1 = c.amend("A1", {"day": 2, "severity": 80}, key="amd-idem-1")
    st2, b2 = c.amend("A1", {"day": 2, "severity": 80}, key="amd-idem-1")
    assert st1 == 200 and st2 == 200 and b1 == b2
    st3, b3 = c.amend("A1", {"day": 2, "severity": 90}, key="amd-idem-1")
    assert st3 == 409, f"reused key with diff body expected 409, got {st3} {b3}"


def check_a6_stale_and_same_day(c: Client) -> None:
    _seed_basic(c)
    assert c.amend("A1", {"day": 5, "severity": 60})[0] == 200
    _check_err(*c.amend("A1", {"day": 4, "severity": 70}), 409, "stale_time", "day < high_day")
    st, b = c.amend("A1", {"day": 5, "severity": 75})
    assert st == 200 and b["advisory"]["severity"] == 75 and b["advisory"]["amended_day"] == 5


def check_a7_a8_widen_narrow_rewiden_and_same_day_order(c: Client) -> None:
    c.reset()
    for v in ("1.0.0", "1.1.0", "1.2.0", "1.3.0"):
        c.release("libz", v, 0)
    c.scan("d1", [("plain", "libz", "1.1.0")], 0)
    c.advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "1.1.0"}], 50, 0)
    # Day 0: not exposed. Day 3: widen to 1.2.0 (opens day 3).
    assert _all_exposures(c) == []
    assert c.amend("A1", {"day": 3, "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}]})[0] == 200
    rows3 = _row_map(_all_exposures(c))
    assert rows3[("d1", "A1")]["opened_day"] == 3
    # Day 5: narrow to 1.1.0 (closes). Same day 5: later amendment widens to 1.3.0 (still exposed!).
    assert c.amend("A1", {"day": 5, "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}]})[0] == 200
    assert c.amend("A1", {"day": 5, "ranges": [{"introduced": "1.0.0", "fixed": "1.3.0"}]})[0] == 200
    rows5 = _row_map(_all_exposures(c))
    assert ("d1", "A1") in rows5
    assert _row_map(_all_exposures(c, query="?as_of=2")) == {}
    assert _row_map(_all_exposures(c, query="?as_of=3"))[("d1", "A1")]["opened_day"] == 3
    # Day 7: narrow to 1.1.0 (closes). Day 9: re-widen to 1.3.0 (new opened_day=9!).
    assert c.amend("A1", {"day": 7, "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}]})[0] == 200
    assert c.amend("A1", {"day": 9, "ranges": [{"introduced": "1.0.0", "fixed": "1.3.0"}]})[0] == 200
    assert _row_map(_all_exposures(c))[("d1", "A1")]["opened_day"] == 9
    # Day 5 close then reopen on same day 5 gives a new opened_day=5.
    assert _row_map(_all_exposures(c, query="?as_of=6"))[("d1", "A1")]["opened_day"] == 5
    assert _row_map(_all_exposures(c, query="?as_of=7")) == {}


def check_a9_severity_moves_fix_by_and_zero_severity(c: Client) -> None:
    _seed_basic(c)
    # Opened day 0, severity 50 -> fix_by 90.
    r0 = _row_map(_all_exposures(c))[("d1", "A1")]
    assert r0["opened_day"] == 0 and r0["fix_by"] == 90 and r0["overdue"] is False
    # Day 10: amend severity to 95 -> fix_by 7, overdue True, risk = 4 * 95 * 5 = 1900.
    assert c.amend("A1", {"day": 10, "severity": 95})[0] == 200
    r10 = _row_map(_all_exposures(c))[("d1", "A1")]
    assert r10["opened_day"] == 0 and r10["fix_by"] == 7 and r10["overdue"] is True
    assert c.summary()[1]["risk"] == 4 * 95 * 5
    # Past day 9 still uses severity 50 (fix_by 90, overdue False, risk = 4 * 50 = 200).
    r9 = _row_map(_all_exposures(c, query="?as_of=9"))[("d1", "A1")]
    assert r9["fix_by"] == 90 and r9["overdue"] is False
    assert c.summary(query="?as_of=9")[1]["risk"] == 4 * 50
    # Day 12: amend severity to 0 -> valid, fix_by 180, overdue False, risk 0, still listed.
    st, b = c.amend("A1", {"day": 12, "severity": 0})
    assert st == 200 and b["advisory"]["severity"] == 0
    r12 = _row_map(_all_exposures(c))[("d1", "A1")]
    assert r12["fix_by"] == 180 and r12["overdue"] is False
    assert c.summary()[1]["risk"] == 0


# --- B. Withdrawals --------------------------------------------------------------------

def check_b1_b2_auth_and_validation(c: Client) -> None:
    _seed_basic(c)
    _check_err(*c.withdraw("A1", {"day": 1}, token=None), 401, "unauthenticated", "no token")
    for tok in (OPS, SCANNER, T1):
        _check_err(*c.withdraw("A1", {"day": 1}, token=tok), 403, "forbidden", f"tok={tok}")
    _check_err(*c.withdraw("NOPE", {"day": 1}), 404, "not_found", "unknown adv")
    for b in ({}, {"day": -1}, {"day": True}, {"day": 1, "severity": 50}, {"day": 1, "ranges": []}):
        _check_err(*c.withdraw("A1", b), 422, "validation_failed", f"body={b}")


def check_b3_b4_b5_b6_b7_withdrawal_semantics(c: Client) -> None:
    _seed_basic(c)
    assert c.amend("A1", {"day": 3, "severity": 70})[0] == 200
    st, body = c.req("POST", "/advisories/A1/withdrawal", body={"day": 5}, token=FEED)
    assert st == 422, f"missing key expected 422, got {st}"
    _check_err(*c.withdraw("A1", {"day": 2}), 409, "stale_time", "day < high_day")
    st1, w1 = c.withdraw("A1", {"day": 5}, key="wdw-1")
    st2, w2 = c.withdraw("A1", {"day": 5}, key="wdw-1")
    assert st1 == 200 and st2 == 200 and w1 == w2
    adv = w1["advisory"]
    assert adv["withdrawn_day"] == 5 and adv["amended_day"] == 3 and adv["severity"] == 70
    assert _all_exposures(c) == []
    assert c.summary()[1]["risk"] == 0
    assert len(_all_exposures(c, query="?as_of=4")) == 1
    assert c.summary(query="?as_of=4")[1]["risk"] == 4 * 70
    assert _all_exposures(c, query="?as_of=5") == []
    # Amending, withdrawing, or flagging a withdrawn advisory -> 409 withdrawn, high_day unchanged.
    _check_err(*c.amend("A1", {"day": 9, "severity": 90}), 409, "withdrawn", "amend after withdraw")
    _check_err(*c.withdraw("A1", {"day": 9}), 409, "withdrawn", "re-withdraw")
    _check_err(*c.exploit("A1", {"day": 9}), 409, "withdrawn", "flag after withdraw")
    assert c.summary()[1]["day"] == 5, "refused requests must not raise high_day"
    # Accepting a withdrawn advisory -> 409 not_exposed.
    _check_err(*c.accept({"deployment_id": "d1", "advisory_id": "A1", "until": 20, "day": 5}), 409, "not_exposed", "accept withdrawn")


def check_b8_late_scan_before_withdrawal(c: Client) -> None:
    c.reset()
    c.release("libz", "1.0.0", 0)
    c.release("libz", "1.1.0", 0)
    c.advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "1.1.0"}], 50, 0)
    c.withdraw("A1", {"day": 14})
    # Late scan dated day 10 arrives on day 14 (within 14-day window).
    st, _ = c.scan("d1", [("plain", "libz", "1.0.0")], 10)
    assert st == 200
    assert _all_exposures(c) == []
    assert _all_exposures(c, query="?as_of=14") == []
    rows10 = _row_map(_all_exposures(c, query="?as_of=10"))
    rows13 = _row_map(_all_exposures(c, query="?as_of=13"))
    assert ("d1", "A1") in rows10 and rows10[("d1", "A1")]["opened_day"] == 10
    assert ("d1", "A1") in rows13 and rows13[("d1", "A1")]["opened_day"] == 10


# --- C. Exploits found late (`since`) --------------------------------------------------

def check_c1_c2_c3_c4_c5_since_validation_and_bounds(c: Client) -> None:
    c.reset()
    c.release("libz", "1.0.0", 0)
    c.release("libz", "1.1.0", 0)
    c.scan("d1", [("plain", "libz", "1.0.0")], 0)
    c.advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "1.1.0"}], 50, 5)
    c.advisory("A2", "libz", [{"introduced": "1.0.0", "fixed": "1.1.0"}], 50, 5)
    c.advisory("A3", "libz", [{"introduced": "1.0.0", "fixed": "1.1.0"}], 50, 5)

    for bad in (-1, 11, True, False, 5.0, "5", None):
        _check_err(*c.exploit("A1", {"day": 10, "since": bad}), 422, "validation_failed", f"since={bad!r}")

    _check_err(*c.exploit("A1", {"day": 10, "since": 4}), 409, "before_publication", "since < published_day")
    st1, b1 = c.exploit("A1", {"day": 10})
    assert st1 == 200 and b1["advisory"]["exploited_day"] == 10
    st2, b2 = c.exploit("A2", {"day": 10, "since": 10})
    assert st2 == 200 and b2["advisory"]["exploited_day"] == 10
    st3, b3 = c.exploit("A3", {"day": 10, "since": 5})
    assert st3 == 200 and b3["advisory"]["exploited_day"] == 5


def check_c6_since_retroactive_and_known(c: Client) -> None:
    c.reset()
    c.release("libz", "1.0.0", 0)
    c.release("libz", "1.1.0", 0)
    c.scan("d1", [("plain", "libz", "1.0.0")], 0)
    c.advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "1.1.0"}], 50, 2)
    c.release("libz", "1.2.0", 10)
    st, b = c.exploit("A1", {"day": 10, "since": 4})
    assert st == 200 and b["advisory"]["exploited_day"] == 4
    assert _row_map(_all_exposures(c, query="?as_of=3"))[("d1", "A1")]["exploited"] is False
    assert c.summary(query="?as_of=3")[1]["risk"] == 4 * 50
    assert _row_map(_all_exposures(c, query="?as_of=4"))[("d1", "A1")]["exploited"] is True
    assert c.summary(query="?as_of=4")[1]["risk"] == 4 * 50 * 10
    # As known at day 9 (before the day-10 flag), day 4 was NOT exploited.
    assert _row_map(_all_exposures(c, query="?as_of=4&known=9"))[("d1", "A1")]["exploited"] is False
    assert c.summary(query="?as_of=4&known=9")[1]["risk"] == 4 * 50
    assert _row_map(_all_exposures(c, query="?as_of=4&known=10"))[("d1", "A1")]["exploited"] is True


# --- D. Exposures over time & moments --------------------------------------------------

def check_d1_d2_d3_d4_moments_and_reopen(c: Client) -> None:
    c.reset()
    c.release("libz", "1.0.0", 0)
    c.release("libz", "1.1.0", 0)
    # Same-day two scans: later-accepted wins.
    c.scan("d1", [("plain", "libz", "1.0.0")], 0)
    c.scan("d1", [("plain", "libz", "1.1.0")], 0)
    c.advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "1.1.0"}], 50, 0)
    assert _all_exposures(c) == []
    # Same-day close then reopen -> opened_day = day 2.
    c.scan("d1", [("plain", "libz", "1.0.0")], 2)
    c.scan("d1", [("plain", "libz", "1.1.0")], 2)
    c.scan("d1", [("plain", "libz", "1.0.0")], 2)
    assert _row_map(_all_exposures(c))[("d1", "A1")]["opened_day"] == 2
    # Publish A2 and immediately scan clean on same day -> closed on day 3.
    c.scan("d1", [("plain", "libz", "1.0.0")], 3)
    c.advisory("A2", "libz", [{"introduced": "1.0.0", "fixed": "1.1.0"}], 50, 3)
    c.scan("d1", [("plain", "libz", "1.1.0")], 3)
    assert _all_exposures(c, query="?as_of=3") == []
    # Reopen on day 7 -> new opened_day=7, fix_by=97.
    c.scan("d1", [("plain", "libz", "1.0.0")], 7)
    rows = _row_map(_all_exposures(c))
    assert rows[("d1", "A1")]["opened_day"] == 7 and rows[("d1", "A1")]["fix_by"] == 97
    assert rows[("d1", "A2")]["opened_day"] == 7 and rows[("d1", "A2")]["fix_by"] == 97


# --- E. Late scans ---------------------------------------------------------------------

def check_e1_e2_e3_e4_late_bounds_and_non_scan_stale(c: Client) -> None:
    _seed_basic(c)
    assert c.release("libz", "1.4.0", 20)[0] == 201
    # Exact 14-day boundary: day 6 -> 200, day 5 -> 409 stale_time.
    _check_err(*c.scan("d2", [("plain", "libz", "1.0.0")], 5), 409, "stale_time", "high-15")
    assert c.scan("d2", [("plain", "libz", "1.0.0")], 6)[0] == 200
    assert c.summary()[1]["day"] == 20
    # Non-scan routes strictly reject day 19.
    _check_err(*c.release("libz", "1.5.0", 19), 409, "stale_time", "release high-1")
    _check_err(*c.amend("A1", {"day": 19, "severity": 60}), 409, "stale_time", "amend high-1")
    _check_err(*c.withdraw("A1", {"day": 19}), 409, "stale_time", "withdraw high-1")
    _check_err(*c.exploit("A1", {"day": 19}), 409, "stale_time", "exploit high-1")
    _check_err(*c.accept({"deployment_id": "d1", "advisory_id": "A1", "until": 25, "day": 19}), 409, "stale_time", "accept high-1")
    _check_err(*c.plan(19, 1), 409, "stale_time", "plan high-1")
    # last_scan_day is max scan day (not lowered by late scan).
    assert c.scan("d1", [("plain", "libz", "1.0.0")], 6)[0] == 200
    st, d1_body = c.deployment("d1")
    assert st == 200 and d1_body["deployment"]["last_scan_day"] == 6, (st, d1_body)
    assert c.scan("d1", [("plain", "libz", "1.2.0")], 20)[0] == 200
    assert c.scan("d1", [("plain", "libz", "1.1.0")], 10)[0] == 200
    st, d1_body = c.deployment("d1")
    assert st == 200 and d1_body["deployment"]["last_scan_day"] == 20, (st, d1_body)
    # high_day < 14: day 0 allowed, day -1 is 422.
    c.reset()
    c.release("libz", "1.0.0", 5)
    assert c.scan("d1", [("plain", "libz", "1.0.0")], 0)[0] == 200
    _check_err(*c.scan("d1", [("plain", "libz", "1.0.0")], -1), 422, "validation_failed", "day=-1")


def check_e5_e6_e7_e8_e9_e10_late_scan_timelines(c: Client) -> None:
    c.reset()
    c.release("libz", "1.0.0", 0)
    c.release("libz", "1.1.0", 0)
    c.release("api", "1.0.0", 0, requires=[{"package": "libz", "range": {"introduced": None, "fixed": None}}])
    c.advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "1.1.0"}], 50, 0)
    # Initial scans at day 10 and day 20 (clean on day 10, exposed on day 20).
    c.scan("d1", [("plain", "libz", "1.1.0")], 10)
    c.scan("d1", [("plain", "libz", "1.0.0")], 20)
    assert _all_exposures(c, query="?as_of=15") == []
    assert _row_map(_all_exposures(c))[("d1", "A1")]["opened_day"] == 20
    # Late scan dated day 6 (before earliest scan!) with api->libz.
    assert c.scan("d1", [("plain", "libz", "1.0.0"), ("plain", "api", "1.0.0")], 6)[0] == 200
    # Only [6, 10) is changed; day 10 scan stays clean; day 20 stays opened_day=20!
    assert ("d1", "A1") in _row_map(_all_exposures(c, query="?as_of=6"))
    r6 = _row_map(_all_exposures(c, query="?as_of=6"))[("d1", "A1")]
    assert r6["opened_day"] == 6 and r6["via"] == ["api"]
    assert _all_exposures(c, query="?as_of=10") == []
    assert _row_map(_all_exposures(c))[("d1", "A1")]["opened_day"] == 20
    # Late scan dated day 6 accepted on day 20 must NOT appear in known=19.
    assert _all_exposures(c, query="?as_of=6&known=19") == []
    assert ("d1", "A1") in _row_map(_all_exposures(c, query="?as_of=6&known=20"))
    # Same-day late scan dated day 10 (later-accepted wins on day 10!):
    # moment (10, clean) closes [6, 10), moment (10, exposed) reopens at opened_day=10 -> continuous with day 20!
    assert c.scan("d1", [("plain", "libz", "1.0.0")], 10)[0] == 200
    assert _row_map(_all_exposures(c))[("d1", "A1")]["opened_day"] == 10
    assert _row_map(_all_exposures(c, query="?as_of=10"))[("d1", "A1")]["opened_day"] == 10
    # Late scan dated day 15 cleans day 15 -> splits interval so day 20 has opened_day=20 again!
    assert c.scan("d1", [("plain", "libz", "1.1.0")], 15)[0] == 200
    assert _row_map(_all_exposures(c, query="?as_of=14"))[("d1", "A1")]["opened_day"] == 10
    assert _all_exposures(c, query="?as_of=15") == []
    assert _row_map(_all_exposures(c))[("d1", "A1")]["opened_day"] == 20


# --- F. Reading what was known (`known`) -----------------------------------------------

def check_f1_f2_f3_f4_f5_known_validation(c: Client) -> None:
    _seed_basic(c)
    c.release("libz", "1.4.0", 10)
    for ep in ("/exposures", "/summary"):
        for q in (
            "?known=5",  # without as_of
            "?as_of=0&known=abc",
            "?as_of=0&known=1.5",
            "?as_of=0&known=",
            "?as_of=0&known=-1",
            "?as_of=5&known=4",  # known < as_of
            "?as_of=5&known=11",  # known > high_day
            "?as_of=999&known=abc",  # as_of checked first
        ):
            st, body = c.req("GET", f"{ep}{q}", token=OPS)
            _check_err(st, body, 422, "validation_failed", f"{ep}{q}")
    # Boundaries: known == as_of and known == high_day.
    assert c.exposures(query="?as_of=5&known=5")[0] == 200
    assert c.summary(query="?as_of=5&known=5")[0] == 200
    st1, b1 = c.exposures(query="?as_of=5&known=10")
    st2, b2 = c.exposures(query="?as_of=5")
    assert st1 == 200 and st2 == 200 and b1 == b2
    assert c.summary(query="?as_of=5&known=10")[1] == c.summary(query="?as_of=5")[1]


def check_f6_f7_f8_f10_known_cuts_visibility_and_changes(c: Client) -> None:
    c.reset()
    c.release("libz", "1.0.0", 0)
    c.release("libz", "1.1.0", 0)
    c.scan("d1", [("plain", "libz", "1.0.0")], 0)
    c.advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "1.1.0"}], 50, 0)
    # Gap days: next request is on day 5 (adds d2 exposure and changes d1 criticality!).
    c.scan("d2", [("plain", "libz", "1.0.0")], 5)
    c.change("d1", {"day": 5, "criticality": 1})
    # Day 10: refuse a stale request (must not affect cut or high_day).
    c.release("libz", "1.2.0", 10)
    _check_err(*c.amend("A1", {"day": 9, "severity": 90}), 409, "stale_time", "refused")
    # known=3 sees end of day 0 (only d1, crit 4).
    rows_k3 = _row_map(_all_exposures(c, query="?as_of=2&known=3"))
    assert set(rows_k3.keys()) == {("d1", "A1")}
    assert c.summary(query="?as_of=2&known=3")[1]["risk"] == 4 * 50
    # known=5 sees d1 (crit 1) and d2 (crit 3) = 200.
    rows_k5 = _row_map(_all_exposures(c, query="?as_of=5&known=5"))
    assert set(rows_k5.keys()) == {("d1", "A1"), ("d2", "A1")}
    assert c.summary(query="?as_of=5&known=5")[1]["risk"] == (1 + 3) * 50
    # Team visibility with known: t1 only sees d1, t2 only sees d2.
    assert set(_row_map(_all_exposures(c, token=T1, query="?as_of=5&known=5")).keys()) == {("d1", "A1")}
    assert set(_row_map(_all_exposures(c, token=T2, query="?as_of=5&known=5")).keys()) == {("d2", "A1")}
    # accepted_until present on every row even under known.
    for r in rows_k5.values():
        assert "accepted_until" in r and r["accepted_until"] is None


# --- G. Accepted risk ------------------------------------------------------------------

def check_g1_g2_g3_g4_g7_g8_acceptance_rules(c: Client) -> None:
    _seed_basic(c)
    acc_body = {"deployment_id": "d1", "advisory_id": "A1", "until": 20, "day": 5}
    _check_err(*c.accept(acc_body, token=None), 401, "unauthenticated", "no token")
    for tok in (FEED, SCANNER):
        _check_err(*c.accept(acc_body, token=tok), 403, "forbidden", f"tok={tok}")
    # Other team's deployment -> 404 even with unknown advisory!
    _check_err(*c.accept({"deployment_id": "d2", "advisory_id": "NOPE", "until": 20, "day": 5}, token=T1), 404, "not_found", "other team + unknown adv")
    _check_err(*c.accept({"deployment_id": "dNO", "advisory_id": "A1", "until": 20, "day": 5}, token=OPS), 404, "not_found", "unknown dep")
    # Unknown advisory or unexposed dep -> 409 not_exposed.
    _check_err(*c.accept({"deployment_id": "d1", "advisory_id": "NOPE", "until": 20, "day": 5}, token=T1), 409, "not_exposed", "unknown adv own dep")
    _check_err(*c.accept({"deployment_id": "d2", "advisory_id": "A1", "until": 20, "day": 5}, token=T2), 409, "not_exposed", "not exposed")
    # Validation.
    for bad in (
        {"deployment_id": "d1", "advisory_id": "A1", "until": 4, "day": 5},
        {"deployment_id": "d1", "advisory_id": "A1", "until": True, "day": 5},
        {"deployment_id": "d1", "advisory_id": "A1", "until": 20, "day": -1},
        {"deployment_id": "d1", "advisory_id": "A1", "until": 20, "day": 5, "extra": 1},
        {"deployment_id": "", "advisory_id": "A1", "until": 20, "day": 5},
    ):
        _check_err(*c.accept(bad, token=OPS), 422, "validation_failed", f"body={bad}")
    # Missing key -> 422.
    st, _ = c.req("POST", "/acceptances", body=acc_body, token=T1)
    assert st == 422
    # Valid create + replay + conflict.
    st1, b1 = c.accept(acc_body, token=T1, key="acc-idem-1")
    st2, b2 = c.accept(acc_body, token=T1, key="acc-idem-1")
    assert st1 == 201 and st2 == 201 and b1 == b2
    assert b1 == {"acceptance": {"deployment_id": "d1", "advisory_id": "A1", "from": 5, "until": 20}}, b1
    assert c.accept({**acc_body, "until": 25}, token=T1, key="acc-idem-1")[0] == 409
    _check_err(*c.accept({**acc_body, "day": 4}, token=OPS), 409, "stale_time", "day < high_day")


def check_g5_g9_g10_g11_acceptance_window_overlap_and_reopen(c: Client) -> None:
    _seed_basic(c)
    # until == day boundary (day 5..5).
    st, b = c.accept({"deployment_id": "d1", "advisory_id": "A1", "until": 5, "day": 5}, token=T1)
    assert st == 201 and b["acceptance"]["from"] == 5 and b["acceptance"]["until"] == 5
    r5 = _row_map(_all_exposures(c))[("d1", "A1")]
    assert r5["accepted_until"] == 5 and r5["overdue"] is False and c.summary()[1]["risk"] == 0
    # Advance to day 6: expired!
    c.release("libz", "1.4.0", 6)
    r6 = _row_map(_all_exposures(c))[("d1", "A1")]
    assert r6["accepted_until"] is None and c.summary()[1]["risk"] == 4 * 50
    # Overlapping acceptances: max until wins.
    assert c.accept({"deployment_id": "d1", "advisory_id": "A1", "until": 15, "day": 6}, token=OPS)[0] == 201
    assert c.accept({"deployment_id": "d1", "advisory_id": "A1", "until": 10, "day": 6}, token=OPS)[0] == 201
    assert _row_map(_all_exposures(c))[("d1", "A1")]["accepted_until"] == 15
    # Close on day 7, reopen on day 8 (still inside [6, 15]).
    c.scan("d1", [("plain", "libz", "1.2.0")], 7)
    c.scan("d1", [("plain", "libz", "1.1.0")], 8)
    r8 = _row_map(_all_exposures(c))[("d1", "A1")]
    assert r8["opened_day"] == 8 and r8["accepted_until"] == 15 and c.summary()[1]["risk"] == 0
    # Advance to day 16: expired again!
    c.release("libz", "1.5.0", 16)
    assert _row_map(_all_exposures(c))[("d1", "A1")]["accepted_until"] is None
    assert _row_map(_all_exposures(c, query="?as_of=15"))[("d1", "A1")]["accepted_until"] == 15


# --- H. Export/Import /4 round-trip ----------------------------------------------------

def check_h1_export_import_roundtrip(c: Client) -> None:
    c.reset()
    c.release("libz", "1.0.0", 0)
    c.release("libz", "1.1.0", 0)
    c.release("libz", "1.2.0", 0)
    c.scan("d1", [("plain", "libz", "1.0.0")], 0)
    c.advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "1.1.0"}], 50, 0)
    c.advisory("A2", "libz", [{"introduced": "1.0.0", "fixed": "1.1.0"}], 40, 0)
    c.amend("A1", {"day": 5, "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}], "severity": 80})
    c.exploit("A1", {"day": 6, "since": 2})
    c.accept({"deployment_id": "d1", "advisory_id": "A1", "until": 20, "day": 6}, token=OPS)
    c.withdraw("A2", {"day": 7})
    c.release("libz", "1.3.0", 20)
    k_late = "late-rt-1"
    st_l, b_l = c.scan("d2", [("plain", "libz", "1.0.0")], 6, key=k_late)
    assert st_l == 200

    snap_now = _all_exposures(c)
    snap_k19 = _all_exposures(c, query="?as_of=6&known=19")
    snap_k20 = _all_exposures(c, query="?as_of=6&known=20")
    snap_sum = c.summary(query="?as_of=6&known=20")[1]

    st, body = c.req("GET", "/_test/export")
    doc = body
    assert st == 200 and doc["format"] == "exposure-export/4", f"unexpected export format: {st} {doc.get('format') if isinstance(doc, dict) else doc}"
    bad = copy.deepcopy(doc)
    bad["state"]["high_day"] = 999
    assert c.req("POST", "/_test/import", body=bad)[0] == 422
    c.reset()
    assert c.req("POST", "/_test/import", body=doc)[0] == 204
    assert _all_exposures(c) == snap_now
    assert _all_exposures(c, query="?as_of=6&known=19") == snap_k19
    assert _all_exposures(c, query="?as_of=6&known=20") == snap_k20
    assert c.summary(query="?as_of=6&known=20")[1] == snap_sum
    # Exact replay after import.
    st_r, b_r = c.scan("d2", [("plain", "libz", "1.0.0")], 6, key=k_late)
    assert st_r == st_l and b_r == b_l


# --- I. Plans & Starting Policy --------------------------------------------------------

def check_i1_plan_accepted_allows_unused_slot(c: Client) -> None:
    _seed_basic(c)
    c.accept({"deployment_id": "d1", "advisory_id": "A1", "until": 20, "day": 0}, token=OPS)
    st, b = c.plan(0, 2)
    assert st == 201 and b["plan"]["upgrades"] == [], b


def check_i2_plan_ignores_withdrawn(c: Client) -> None:
    _seed_basic(c)
    c.withdraw("A1", {"day": 1})
    st, b = c.plan(1, 2)
    assert st == 201 and b["plan"]["upgrades"] == [], b


def check_i3_plan_amended_severity_and_ranges(c: Client) -> None:
    c.reset()
    for v in ("1.0.0", "1.1.0", "1.2.0"):
        c.release("liba", v, 0)
        c.release("libb", v, 0)
    c.scan("d1", [("plain", "liba", "1.0.0")], 0)
    c.scan("d2", [("plain", "libb", "1.0.0")], 0)
    c.advisory("AA", "liba", [{"introduced": "1.0.0", "fixed": "1.1.0"}], 20, 0)
    c.advisory("AB", "libb", [{"introduced": "1.0.0", "fixed": "1.1.0"}], 60, 0)
    c.amend("AA", {"day": 1, "severity": 95, "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}]})
    st, b = c.plan(1, 1)
    assert st == 201
    ups = b["plan"]["upgrades"]
    assert ups == [{"deployment_id": "d1", "ecosystem": "plain", "package": "liba", "version": "1.2.0"}], ups


def check_i4_plan_since_multiplier(c: Client) -> None:
    c.reset()
    c.release("liba", "1.0.0", 0)
    c.release("liba", "1.1.0", 0)
    c.release("libb", "1.0.0", 0)
    c.release("libb", "1.1.0", 0)
    c.scan("d1", [("plain", "liba", "1.0.0")], 0)
    c.scan("d2", [("plain", "libb", "1.0.0")], 0)
    c.advisory("AA", "liba", [{"introduced": "1.0.0", "fixed": "1.1.0"}], 20, 0)
    c.advisory("AB", "libb", [{"introduced": "1.0.0", "fixed": "1.1.0"}], 70, 0)
    c.exploit("AA", {"day": 5, "since": 1})
    # d1: 4*20*10 = 800 > d2: 3*70 = 210 (AB fix_by=30, not yet near overdue).
    st, b = c.plan(5, 1)
    assert st == 201
    ups = b["plan"]["upgrades"]
    assert len(ups) == 1 and ups[0]["deployment_id"] == "d1", ups


def check_i5_plan_failed_upgrade_replans(c: Client) -> None:
    _seed_basic(c)
    st1, b1 = c.plan(0, 1)
    assert st1 == 201 and len(b1["plan"]["upgrades"]) == 1
    # Team fails to carry out upgrade; no new scan arrives. Day 1 must re-plan it!
    st2, b2 = c.plan(1, 1)
    assert st2 == 201 and b2["plan"]["upgrades"] == b1["plan"]["upgrades"], b2


def check_b9_amend_then_withdraw_same_day(c: Client) -> None:
    _seed_basic(c)
    assert c.amend("A1", {"day": 5, "severity": 80})[0] == 200
    st, b = c.withdraw("A1", {"day": 5})
    assert st == 200 and b["advisory"]["amended_day"] == 5 and b["advisory"]["withdrawn_day"] == 5
    assert _all_exposures(c) == []
    assert len(_all_exposures(c, query="?as_of=4")) == 1
    assert _all_exposures(c, query="?as_of=5") == []


def check_c7_reflag_already_exploited(c: Client) -> None:
    _seed_basic(c)
    assert c.exploit("A1", {"day": 5, "since": 2})[0] == 200
    _check_err(*c.exploit("A1", {"day": 6, "since": 1}), 409, "already_exploited", "re-flag")


def check_e12_late_scan_against_amended_advisory(c: Client) -> None:
    c.reset()
    for v in ("1.0.0", "1.1.0", "1.2.0"):
        c.release("libz", v, 0)
    c.advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "1.1.0"}], 50, 0)
    # Day 12: widen range to 1.2.0 and raise severity to 95.
    assert c.amend("A1", {"day": 12, "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}], "severity": 95})[0] == 200
    # Day 14: late scan dated day 10 reports 1.1.0 (NOT exposed on day 10, exposed on day 12!).
    assert c.scan("d1", [("plain", "libz", "1.1.0")], 10)[0] == 200
    assert _all_exposures(c, query="?as_of=10") == [], "1.1.0 was NOT exposed before day 12 amendment"
    rows12 = _row_map(_all_exposures(c, query="?as_of=12"))
    assert ("d1", "A1") in rows12 and rows12[("d1", "A1")]["opened_day"] == 12
    assert rows12[("d1", "A1")]["fix_by"] == 19  # 12 + 7 (sev 95)


def check_e13_two_late_scans_same_day(c: Client) -> None:
    c.reset()
    c.release("libz", "1.0.0", 0)
    c.release("libz", "1.1.0", 0)
    c.advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "1.1.0"}], 50, 0)
    c.release("libz", "1.2.0", 20)
    assert c.scan("d1", [("plain", "libz", "1.1.0")], 6)[0] == 200
    assert c.scan("d1", [("plain", "libz", "1.0.0")], 6)[0] == 200
    rows = _row_map(_all_exposures(c, query="?as_of=6"))
    assert ("d1", "A1") in rows and rows[("d1", "A1")]["opened_day"] == 6


def check_f11_f12_known_acceptance_and_same_day_amend(c: Client) -> None:
    _seed_basic(c)
    assert c.amend("A1", {"day": 10, "severity": 95})[0] == 200
    assert c.accept({"deployment_id": "d1", "advisory_id": "A1", "until": 25, "day": 10}, token=OPS)[0] == 201
    r10 = _row_map(_all_exposures(c, query="?as_of=10&known=10"))[("d1", "A1")]
    assert r10["accepted_until"] == 25 and r10["overdue"] is False and r10["fix_by"] == 7
    assert c.summary(query="?as_of=10&known=10")[1]["risk"] == 0
    c.release("libz", "1.4.0", 15)
    r10_later = _row_map(_all_exposures(c, query="?as_of=10&known=15"))[("d1", "A1")]
    assert r10_later["accepted_until"] == 25 and r10_later["overdue"] is False


def check_g12_accept_after_widen_amendment(c: Client) -> None:
    c.reset()
    for v in ("1.0.0", "1.1.0", "1.2.0"):
        c.release("libz", v, 0)
    c.scan("d1", [("plain", "libz", "1.1.0")], 0)
    c.advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "1.1.0"}], 50, 0)
    _check_err(*c.accept({"deployment_id": "d1", "advisory_id": "A1", "until": 20, "day": 4}, token=T1), 409, "not_exposed", "pre-widen")
    assert c.amend("A1", {"day": 5, "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}]})[0] == 200
    st, b = c.accept({"deployment_id": "d1", "advisory_id": "A1", "until": 20, "day": 5}, token=T1)
    assert st == 201 and b["acceptance"]["from"] == 5 and b["acceptance"]["until"] == 20


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-url", default=os.environ.get("BASE_URL", "http://127.0.0.1:8000"))
    args = parser.parse_args()

    c = Client(args.base_url)
    audit = Audit(c)
    try:
        st, _ = c.req("GET", "/health")
        if st != 200:
            print(f"FAIL  HEALTH /health returned {st}")
            return 1

        audit.run("A1", "amendment auth/roles (401/403/404)", check_a1_auth_and_roles)
        audit.run("A2", "amendment validation (422)", check_a2_validation)
        audit.run("A3-A4", "amendment shapes, initial nulls, ranges/sev/both", check_a3_a4_shapes_and_initial_nulls)
        audit.run("A5", "amendment idempotency (422/replay/409)", check_a5_idempotency)
        audit.run("A6", "amendment stale_time & same-day allowed", check_a6_stale_and_same_day)
        audit.run("A7-A8", "amendment widen/narrow/rewiden & same-day order", check_a7_a8_widen_narrow_rewiden_and_same_day_order)
        audit.run("A9", "amendment severity moves fix_by & severity=0", check_a9_severity_moves_fix_by_and_zero_severity)

        audit.run("B1-B2", "withdrawal auth/roles & day-only validation", check_b1_b2_auth_and_validation)
        audit.run("B3-B7", "withdrawal idempotency, stale, 409 withdrawn & not_exposed", check_b3_b4_b5_b6_b7_withdrawal_semantics)
        audit.run("B8", "late scan dated before withdrawal visible pre-withdrawal only", check_b8_late_scan_before_withdrawal)
        audit.run("B9", "amend then withdraw on same day preserves both days", check_b9_amend_then_withdraw_same_day)

        audit.run("C1-C5", "exploited since bounds, types (incl null), before_publication", check_c1_c2_c3_c4_c5_since_validation_and_bounds)
        audit.run("C6", "exploited since retroactive x10 and hidden before known", check_c6_since_retroactive_and_known)
        audit.run("C7", "re-flagging already exploited advisory returns 409", check_c7_reflag_already_exploited)

        audit.run("D1-D4", "moment ordering (day, seq), same-day close/reopen, new opened_day", check_d1_d2_d3_d4_moments_and_reopen)

        audit.run("E1-E4", "late scan 14-day boundary, non-scan strict stale, last_scan_day", check_e1_e2_e3_e4_late_bounds_and_non_scan_stale)
        audit.run("E5-E10", "late scan intervals, via, same-day winner, split & known isolation", check_e5_e6_e7_e8_e9_e10_late_scan_timelines)
        audit.run("E12", "late scan before range/severity amendment uses historical advisory", check_e12_late_scan_against_amended_advisory)
        audit.run("E13", "two late scans on same day: later-accepted wins", check_e13_two_late_scans_same_day)

        audit.run("F1-F5", "known validation, check order, boundaries as_of/high_day", check_f1_f2_f3_f4_f5_known_validation)
        audit.run("F6-F10", "known gap cuts, refused reqs, team visibility, accepted_until, change", check_f6_f7_f8_f10_known_cuts_visibility_and_changes)
        audit.run("F11-F12", "known preserves same-day amend+accept and future known", check_f11_f12_known_acceptance_and_same_day_amend)

        audit.run("G1-G8", "acceptance auth/roles, check order, not_found vs not_exposed, idem, stale", check_g1_g2_g3_g4_g7_g8_acceptance_rules)
        audit.run("G5-G11", "acceptance until==day, overlap max, expiry, reopen coverage", check_g5_g9_g10_g11_acceptance_window_overlap_and_reopen)
        audit.run("G12", "accept before/after range-widening amendment", check_g12_accept_after_widen_amendment)

        audit.run("H1", "exposure-export/4 round-trip & tamper rejection", check_h1_export_import_roundtrip)

        audit.run("I1", "plan leaves slot unused for accepted exposure (rule 4)", check_i1_plan_accepted_allows_unused_slot)
        audit.run("I2", "plan ignores withdrawn advisory", check_i2_plan_ignores_withdrawn)
        audit.run("I3", "plan reflects amended severity and ranges", check_i3_plan_amended_severity_and_ranges)
        audit.run("I4", "plan applies since x10 multiplier", check_i4_plan_since_multiplier)
        audit.run("I5", "plan replans cleanly after failed upgrade", check_i5_plan_failed_upgrade_replans)

        return audit.summary()
    finally:
        c.close()


if __name__ == "__main__":
    raise SystemExit(main())
