#!/usr/bin/env python3
"""Independent differential oracle for Exposure Stage 4.

Does NOT import app.domain or any module from app/. Implements the Stage 4
shared semantics (moments ordered by (day, seq), late scans, amendments,
withdrawals, exploited `since`, acceptances, failed upgrades, and `known`
cuts) from scratch using Python standard library only.

Plays random multi-day request streams across >= 20 seeds (default 20)
against a live or Dockerized Stage 4 service and compares /exposures and
/summary after every day:
  - now
  - as_of for every earlier day
  - as_of + known for known == 3 (mod 7) and as_of = known - {0, 4, 9}

Compares opened_day, fix_by, overdue, exploited, accepted_until, via,
open_exposures, exploited_open, and risk. Also checks error probes,
docker kill -s KILL restart persistence, and exposure-export/4 round-trip.
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import random
import re
import subprocess
import sys
import time
import urllib.parse


FEED_TOKEN = "ao4-feed-tok"
SCANNER_TOKEN = "ao4-scan-tok"
OPS_TOKEN = "ao4-ops-tok"
TEAM_TOKENS = {"t1": "ao4-t1-tok", "t2": "ao4-t2-tok"}
DEPLOYMENTS = [
    {"deployment_id": "d0", "team_id": "t1", "criticality": 2, "windows": [0, 2, 4, 6]},
    {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [1, 3, 5]},
    {"deployment_id": "d2", "team_id": "t1", "criticality": 4, "windows": [0, 1, 2, 3, 4, 5, 6]},
    {"deployment_id": "d3", "team_id": "t2", "criticality": 5, "windows": [0, 3, 6]},
    {"deployment_id": "d4", "team_id": "t2", "criticality": 1, "windows": [2, 4]},
    {"deployment_id": "d5", "team_id": "t2", "criticality": 3, "windows": [1, 4, 6]},
]
DEP_IDS = [d["deployment_id"] for d in DEPLOYMENTS]

# ---------------------------------------------------------------------------
# Standalone version comparison (zero imports from app/)
# ---------------------------------------------------------------------------

_NUM = r"(?:0|[1-9][0-9]{0,8})"
_PLAIN_RE = re.compile(rf"\A({_NUM})\.({_NUM})\.({_NUM})\Z")
_WREN_RE = re.compile(
    rf"\A({_NUM})\.({_NUM})\.({_NUM})"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?\Z"
)
_DIGITS_ONLY_RE = re.compile(r"\A[0-9]+\Z")
_HERON_RE = re.compile(
    rf"\A(?:({_NUM})!)?({_NUM}(?:\.{_NUM}){{0,4}})(?:(a|b|rc|\.post|\.dev)({_NUM}))?\Z"
)
_HERON_RANK = {".dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, ".post": 5}
_CRANE_RE = re.compile(rf"\A(?:({_NUM}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?\Z")
_CRANE_RUN_RE = re.compile(r"([^0-9]*)([0-9]*)")


def _crane_part_key(part: str) -> tuple:
    pairs = []
    pos = 0
    while pos < len(part):
        m = _CRANE_RUN_RE.match(part, pos)
        nd, dg = m.group(1), m.group(2)
        nd_key = tuple((-1 if c == "~" else 200 if c == "." else 201 if c == "+" else ord(c)) for c in nd) + (0,)
        pairs.append((nd_key, int(dg) if dg else 0))
        pos = m.end()
    pairs.append(((0,), 0))
    return tuple(pairs)


def ver_key(eco: str, text: str) -> tuple:
    if eco == "plain":
        m = _PLAIN_RE.match(text)
        if not m:
            raise ValueError(f"bad plain version: {text!r}")
        return (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    if eco == "wren":
        m = _WREN_RE.match(text)
        if not m:
            raise ValueError(f"bad wren version: {text!r}")
        maj, mn, pt = int(m.group(1)), int(m.group(2)), int(m.group(3))
        pre = m.group(4)
        if pre is None:
            return (maj, mn, pt, 1, ())
        items = tuple((1, int(p)) if _DIGITS_ONLY_RE.match(p) else (0, p) for p in pre.split("."))
        return (maj, mn, pt, 0, items)
    if eco == "heron":
        m = _HERON_RE.match(text)
        if not m:
            raise ValueError(f"bad heron version: {text!r}")
        epoch = int(m.group(1)) if m.group(1) is not None else 0
        rel = [int(p) for p in m.group(2).split(".")]
        while len(rel) < 5:
            rel.append(0)
        return (epoch, tuple(rel), _HERON_RANK[m.group(3)], int(m.group(4)) if m.group(4) is not None else 0)
    if eco == "crane":
        m = _CRANE_RE.match(text)
        if not m:
            raise ValueError(f"bad crane version: {text!r}")
        epoch = int(m.group(1)) if m.group(1) is not None else 0
        return (epoch, _crane_part_key(m.group(2)), _crane_part_key(m.group(3) if m.group(3) is not None else "0"))
    raise ValueError(f"unknown eco: {eco!r}")


def in_ranges(eco: str, version: str, ranges: list[dict]) -> bool:
    vk = ver_key(eco, version)
    for r in ranges:
        intro = r["introduced"]
        fixed = r["fixed"]
        if intro is not None and vk < ver_key(eco, intro):
            continue
        if fixed is not None and vk >= ver_key(eco, fixed):
            continue
        return True
    return False


def fix_window(severity: int) -> int:
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180


# ---------------------------------------------------------------------------
# Independent Stage-4 reference model
# ---------------------------------------------------------------------------

class ReferenceModel:
    """Naive, exact replay model of the 4/4 shared semantics."""

    def __init__(self, deployments: list[dict]):
        self.base_deps = {
            d["deployment_id"]: {
                "team_id": d["team_id"],
                "criticality": d["criticality"],
                "windows": list(d["windows"]),
            }
            for d in deployments
        }
        # Accepted requests in acceptance order: list of (seq, day, kind, payload)
        self.events: list[tuple[int, int, str, dict]] = []
        self.high_day: int = 0

    def record(self, day: int, kind: str, payload: dict) -> int:
        seq = len(self.events)
        self.events.append((seq, day, kind, payload))
        if day > self.high_day:
            self.high_day = day
        return seq

    def _prefix(self, known: int | None) -> list[tuple[int, int, str, dict]]:
        if known is None:
            return self.events
        for seq, day, _kind, _payload in self.events:
            if day > known:
                return self.events[:seq]
        return self.events

    def evaluate(self, as_of: int | None = None, known: int | None = None) -> tuple[dict[tuple[str, str], dict], dict]:
        prefix = self._prefix(known)
        if as_of is not None:
            read_day = as_of
        elif prefix:
            read_day = max(ev[1] for ev in prefix)
        else:
            read_day = 0

        # Gather deployment metadata changes, scans, releases, advisories, flags, acceptances
        dep_crit = {did: info["criticality"] for did, info in self.base_deps.items()}
        dep_wins = {did: list(info["windows"]) for did, info in self.base_deps.items()}

        scans_by_dep: dict[str, list[tuple[int, int, dict[tuple[str, str], str]]]] = {did: [] for did in self.base_deps}
        rel_requires: dict[tuple[str, str, tuple], list[tuple[tuple[str, str], dict]]] = {}
        adv_events: dict[str, list[tuple[int, int, str, dict]]] = {}
        adv_meta: dict[str, tuple[str, str, int, int]] = {}  # aid -> (eco, pkg, pub_day, likelihood)
        exploited_day: dict[str, int] = {}
        acceptances: dict[tuple[str, str], list[tuple[int, int]]] = {}

        # Sort events up to read_day by moment (day, seq)
        ordered_in_window: list[tuple[int, int, str, dict]] = []
        for seq, day, kind, payload in prefix:
            if kind == "exploit":
                aid = payload["advisory_id"]
                exploited_day[aid] = payload["since"] if payload.get("since") is not None else day
            elif kind == "release":
                eco = payload["ecosystem"]
                pkg = payload["package"]
                ck = ver_key(eco, payload["version"])
                rel_requires[(eco, pkg, ck)] = [
                    ((eco, r["package"]), r["range"]) for r in payload.get("requires", [])
                ]
            if day <= read_day:
                ordered_in_window.append((day, seq, kind, payload))
        ordered_in_window.sort(key=lambda x: (x[0], x[1]))

        # Collect active timeline entries
        dep_change_moments: dict[str, list[tuple[int, int, dict]]] = {did: [] for did in self.base_deps}
        for day, seq, kind, payload in ordered_in_window:
            if kind == "scan":
                pkgs = {(p["ecosystem"], p["package"]): p["version"] for p in payload["packages"]}
                scans_by_dep[payload["deployment_id"]].append((day, seq, pkgs))
            elif kind == "change":
                dep_change_moments[payload["deployment_id"]].append((day, seq, payload))
            elif kind == "advisory":
                aid = payload["advisory_id"]
                adv_meta[aid] = (payload["ecosystem"], payload["package"], day, payload["likelihood"])
                adv_events.setdefault(aid, []).append((day, seq, "publish", payload))
            elif kind == "amend":
                adv_events.setdefault(payload["advisory_id"], []).append((day, seq, "amend", payload))
            elif kind == "withdraw":
                adv_events.setdefault(payload["advisory_id"], []).append((day, seq, "withdraw", payload))
            elif kind == "accept":
                key = (payload["deployment_id"], payload["advisory_id"])
                acceptances.setdefault(key, []).append((day, payload["until"]))

        # Final criticality at end of read_day
        for did, chgs in dep_change_moments.items():
            for _d, _s, pl in chgs:
                if "criticality" in pl:
                    dep_crit[did] = pl["criticality"]
                if "windows" in pl:
                    dep_wins[did] = list(pl["windows"])

        # Precompute advisory states at each change moment: aid -> list[(day, seq, active, ranges, severity)]
        adv_states: dict[str, list[tuple[int, int, bool, list[dict] | None, int | None]]] = {}
        for aid, evs in adv_events.items():
            cur_ranges = None
            cur_sev = None
            active = False
            timeline = []
            for d, s, kind, pl in evs:
                if kind == "publish":
                    cur_ranges = pl["ranges"]
                    cur_sev = pl["severity"]
                    active = True
                elif kind == "amend":
                    if "ranges" in pl:
                        cur_ranges = pl["ranges"]
                    if "severity" in pl:
                        cur_sev = pl["severity"]
                elif kind == "withdraw":
                    active = False
                timeline.append((d, s, active, cur_ranges, cur_sev))
            adv_states[aid] = timeline

        def dep_pkgs_at(did: str, md: int, ms: int) -> dict[tuple[str, str], str]:
            best = {}
            for sd, ss, pkgs in scans_by_dep[did]:
                if (sd, ss) <= (md, ms):
                    best = pkgs
                else:
                    break
            return best

        def adv_state_at(aid: str, md: int, ms: int) -> tuple[bool, list[dict] | None, int | None]:
            res = (False, None, None)
            for ad, as_, active, ranges, sev in adv_states[aid]:
                if (ad, as_) <= (md, ms):
                    res = (active, ranges, sev)
                else:
                    break
            return res

        def compute_via_map(pkgs: dict[tuple[str, str], str]) -> dict[tuple[str, str], list[str]]:
            # Exact Stage 3 listed-edges rule (world_3.tops):
            # a package requires another when the running release lists it in `requires`
            # (whether or not the range holds); top-level = running packages not listed
            # by any running package.
            edges: dict[tuple[str, str], list[tuple[str, str]]] = {}
            required: set[tuple[str, str]] = set()
            for pk, pver in pkgs.items():
                pe, pp = pk
                reqs = rel_requires.get((pe, pp, ver_key(pe, pver)), [])
                dsts = [dep_pk for dep_pk, _rng in reqs if dep_pk in pkgs]
                edges[pk] = dsts
                required.update(dsts)
            via_sets: dict[tuple[str, str], set[str]] = {pk: set() for pk in pkgs}
            for top in sorted(set(pkgs.keys()) - required):
                seen: set[tuple[str, str]] = set()
                stack = [top]
                while stack:
                    cur = stack.pop()
                    if cur not in seen:
                        seen.add(cur)
                        via_sets[cur].add(top[1])
                        stack.extend(edges[cur])
            return {pk: sorted(names) for pk, names in via_sets.items()}

        # Evaluate each (did, aid) across the union of moments affecting dep or adv
        exposures: dict[tuple[str, str], dict] = {}
        open_count = 0
        overdue_count = 0
        exploited_open_count = 0
        risk = 0

        for did in sorted(scans_by_dep):
            d_scans = scans_by_dep[did]
            if not d_scans:
                continue
            d_moments = [(sd, ss) for sd, ss, _ in d_scans]
            d_pk_union: set[tuple[str, str]] = set()
            for _sd, _ss, pkgs in d_scans:
                d_pk_union.update(pkgs.keys())
            final_pkgs = d_scans[-1][2]
            final_via = compute_via_map(final_pkgs)

            for aid in sorted(adv_meta):
                eco, pkg, _pub_day, _lik = adv_meta[aid]
                if (eco, pkg) not in d_pk_union:
                    continue
                a_moments = [(ad, as_) for ad, as_, _act, _rng, _sev in adv_states[aid]]
                moments = sorted(set(d_moments) | set(a_moments))

                open_day: int | None = None
                for md, ms in moments:
                    active, ranges, _sev = adv_state_at(aid, md, ms)
                    if active:
                        cur_pkgs = dep_pkgs_at(did, md, ms)
                        ver = cur_pkgs.get((eco, pkg))
                        holds = ver is not None and in_ranges(eco, ver, ranges)
                    else:
                        holds = False
                    if holds and open_day is None:
                        open_day = md
                    elif not holds and open_day is not None:
                        open_day = None

                if open_day is None:
                    continue

                # Final state at end of read_day
                _act, _rng, cur_sev = adv_states[aid][-1][2:]
                exp_day = exploited_day.get(aid)
                is_exploited = (exp_day is not None and exp_day <= read_day)
                fix_by = open_day + fix_window(cur_sev)

                acc_list = acceptances.get((did, aid), [])
                covering = [until for frm, until in acc_list if frm <= read_day <= until]
                accepted_until = max(covering) if covering else None
                is_overdue = (read_day > fix_by) and (accepted_until is None)

                if accepted_until is not None:
                    w = 0
                else:
                    exp_mult = 10 if is_exploited else 1
                    over_mult = 5 if read_day > fix_by else 1
                    w = dep_crit[did] * cur_sev * exp_mult * over_mult

                exposures[(did, aid)] = {
                    "deployment_id": did,
                    "advisory_id": aid,
                    "ecosystem": eco,
                    "package": pkg,
                    "version": final_pkgs[(eco, pkg)],
                    "opened_day": open_day,
                    "fix_by": fix_by,
                    "overdue": is_overdue,
                    "exploited": is_exploited,
                    "via": final_via[(eco, pkg)],
                    "accepted_until": accepted_until,
                }
                open_count += 1
                if is_overdue:
                    overdue_count += 1
                if is_exploited:
                    exploited_open_count += 1
                risk += w

        summary = {
            "day": read_day,
            "open_exposures": open_count,
            "overdue": overdue_count,
            "exploited_open": exploited_open_count,
            "risk": risk,
        }
        return exposures, summary


# ---------------------------------------------------------------------------
# HTTP client & comparison helpers
# ---------------------------------------------------------------------------

class HttpClient:
    def __init__(self, base_url: str, timeout: float = 15.0):
        parsed = urllib.parse.urlsplit(base_url)
        self.host = parsed.hostname or "127.0.0.1"
        self.port = parsed.port or 80
        self.timeout = timeout
        self._conn: http.client.HTTPConnection | None = None

    def close(self) -> None:
        if self._conn is not None:
            try:
                self._conn.close()
            except OSError:
                pass
            self._conn = None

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

        for attempt in range(2):
            if self._conn is None:
                self._conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
            try:
                self._conn.request(method, path, body=payload, headers=headers)
                resp = self._conn.getresponse()
                return resp.status, resp.read()
            except (http.client.HTTPException, OSError):
                self.close()
                if attempt == 1:
                    raise
        raise RuntimeError("unreachable")


def wait_health(client: HttpClient, timeout_s: float = 30.0) -> float:
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout_s:
        try:
            st, _ = client.request("GET", "/health")
            if st == 200:
                return time.monotonic() - t0
        except (OSError, http.client.HTTPException):
            pass
        time.sleep(0.05)
    raise TimeoutError(f"Service did not become healthy within {timeout_s}s")


def fetch_exposures_map(
    client: HttpClient,
    *,
    as_of: int | None = None,
    known: int | None = None,
    limit: int = 200,
) -> dict[tuple[str, str], dict]:
    out: dict[tuple[str, str], dict] = {}
    after: str | None = None
    while True:
        params: dict[str, str] = {"limit": str(limit)}
        if as_of is not None:
            params["as_of"] = str(as_of)
        if known is not None:
            params["known"] = str(known)
        if after is not None:
            params["after"] = after
        qs = urllib.parse.urlencode(params)
        st, raw = client.request("GET", f"/exposures?{qs}", token=OPS_TOKEN)
        if st != 200:
            raise RuntimeError(f"GET /exposures?{qs} failed: {st} {raw!r}")
        data = json.loads(raw.decode("utf-8"))
        exps = data["exposures"]
        for row in exps:
            out[(row["deployment_id"], row["advisory_id"])] = row
        if not data["has_more"] or not exps:
            break
        last = exps[-1]
        after = f"{last['deployment_id']}/{last['advisory_id']}"
    return out


def compare_view(
    label: str,
    client: HttpClient,
    model: ReferenceModel,
    *,
    as_of: int | None = None,
    known: int | None = None,
) -> list[str]:
    expected_exps, expected_sum = model.evaluate(as_of=as_of, known=known)
    params: dict[str, str] = {}
    if as_of is not None:
        params["as_of"] = str(as_of)
    if known is not None:
        params["known"] = str(known)
    qs = f"?{urllib.parse.urlencode(params)}" if params else ""

    got_exps = fetch_exposures_map(client, as_of=as_of, known=known)
    st_s, raw_s = client.request("GET", f"/summary{qs}", token=OPS_TOKEN)
    if st_s != 200:
        return [f"[{label}] GET /summary{qs} returned {st_s}: {raw_s!r}"]
    got_sum = json.loads(raw_s.decode("utf-8"))

    errs: list[str] = []
    for k in ("day", "open_exposures", "overdue", "exploited_open", "risk"):
        if got_sum.get(k) != expected_sum[k]:
            errs.append(f"[{label}] summary{qs}.{k}: expected {expected_sum[k]!r} != got {got_sum.get(k)!r}")

    exp_keys = set(expected_exps.keys())
    got_keys = set(got_exps.keys())
    if exp_keys != got_keys:
        missing = sorted(exp_keys - got_keys)[:5]
        extra = sorted(got_keys - exp_keys)[:5]
        errs.append(f"[{label}] exposures{qs} keys mismatch: missing={missing} extra={extra}")

    fields = ("opened_day", "fix_by", "overdue", "exploited", "via", "accepted_until", "version")
    for pair in sorted(exp_keys & got_keys):
        ev = expected_exps[pair]
        gv = got_exps[pair]
        for f in fields:
            if gv.get(f) != ev[f]:
                errs.append(f"[{label}] exposures{qs} {pair}.{f}: expected {ev[f]!r} != got {gv.get(f)!r}")
    return errs


# ---------------------------------------------------------------------------
# Randomized Stage-4 workload generator
# ---------------------------------------------------------------------------

PACKAGES = [
    # plain chain: papp -> pmid -> pleaf
    ("plain", "pleaf", ["1.0.0", "1.1.0", "1.2.0", "1.3.0", "2.0.0"]),
    ("plain", "pmid", ["1.0.0", "1.1.0", "1.2.0", "2.0.0"]),
    ("plain", "papp", ["1.0.0", "1.1.0", "2.0.0"]),
    # wren cycle with entry: wentry -> wca <-> wcb
    ("wren", "wca", ["1.0.0-alpha.1", "1.0.0", "1.1.0", "2.0.0"]),
    ("wren", "wcb", ["1.0.0", "1.1.0", "2.0.0"]),
    ("wren", "wentry", ["1.0.0", "1.1.0", "2.0.0"]),
    # heron diamond: htop -> hleft -> hcore, htop -> hright -> hcore
    ("heron", "hcore", ["1.0", "1.1", "1.2", "2.0"]),
    ("heron", "hleft", ["1.0", "1.1", "2.0"]),
    ("heron", "hright", ["1.0", "1.1", "2.0"]),
    ("heron", "htop", ["1.0", "1.1", "2.0"]),
    # crane standalone
    ("crane", "cutil", ["1.0~rc1-1", "1.0-1", "1.1-1", "2.0-1"]),
]


def _requires_for(eco: str, pkg: str, version: str) -> list[dict]:
    if (eco, pkg) == ("plain", "pmid"):
        # pmid 1.1.0+ drops its requirement on pleaf so upgrades/late scans flip `via`.
        if version == "1.0.0":
            return [{"package": "pleaf", "range": {"introduced": "1.0.0", "fixed": None}}]
        return []
    if (eco, pkg) == ("plain", "papp"):
        return [{"package": "pmid", "range": {"introduced": "1.0.0", "fixed": None}}]
    if (eco, pkg) == ("wren", "wca"):
        return [{"package": "wcb", "range": {"introduced": "1.0.0", "fixed": None}}]
    if (eco, pkg) == ("wren", "wcb"):
        return [{"package": "wca", "range": {"introduced": "1.0.0-alpha.1", "fixed": None}}]
    if (eco, pkg) == ("wren", "wentry"):
        return [{"package": "wca", "range": {"introduced": "1.0.0-alpha.1", "fixed": None}}]
    if (eco, pkg) == ("heron", "hleft"):
        return [{"package": "hcore", "range": {"introduced": "1.0", "fixed": None}}]
    if (eco, pkg) == ("heron", "hright"):
        return [{"package": "hcore", "range": {"introduced": "1.0", "fixed": None}}]
    if (eco, pkg) == ("heron", "htop"):
        return [
            {"package": "hleft", "range": {"introduced": "1.0", "fixed": None}},
            {"package": "hright", "range": {"introduced": "1.0", "fixed": None}},
        ]
    return []


def run_seed(client: HttpClient, seed: int, days: int = 28, failed_upgrades: bool = False) -> tuple[ReferenceModel, list[str], list[dict]]:
    rng = random.Random(seed)
    model = ReferenceModel(DEPLOYMENTS)
    trace: list[dict] = []
    k_seq = 0

    def next_key(prefix: str) -> str:
        nonlocal k_seq
        k_seq += 1
        return f"s4-s{seed}-{prefix}-{k_seq}"

    def must_post(path: str, body: dict, token: str, expected: int, prefix: str) -> bytes:
        key = next_key(prefix)
        st, raw = client.request("POST", path, body=body, token=token, key=key)
        trace.append({"path": path, "body": body, "status": st})
        if st != expected:
            raise RuntimeError(f"seed={seed} POST {path} {body} expected {expected} got {st}: {raw!r}")
        return raw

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

    # Track released versions, advisories, rosters
    released: dict[tuple[str, str], list[str]] = {}
    adv_state: dict[str, dict] = {}
    rosters: dict[str, dict[tuple[str, str], str]] = {did: {} for did in DEP_IDS}
    adv_counter = 0

    # Day 0: release initial versions (first 2 versions of each package with chain/diamond/cycle requires)
    for eco, pkg, ladder in PACKAGES:
        for v in ladder[:2]:
            reqs = _requires_for(eco, pkg, v)
            body = {"ecosystem": eco, "package": pkg, "version": v, "requires": reqs, "day": 0}
            must_post("/releases", body, FEED_TOKEN, 201, "rel")
            model.record(0, "release", body)
            released.setdefault((eco, pkg), []).append(v)

    # Day 0: initial advisories (mix of severities including < 40 for acceptances)
    for idx in range(6):
        eco, pkg, ladder = PACKAGES[idx % len(PACKAGES)]
        adv_counter += 1
        aid = f"A-{adv_counter}"
        sev = rng.choice([25, 35, 50, 75, 92])
        body = {
            "advisory_id": aid,
            "ecosystem": eco,
            "package": pkg,
            "ranges": [{"introduced": None, "fixed": ladder[2]}],
            "severity": sev,
            "likelihood": rng.randint(50, 300),
            "day": 0,
        }
        must_post("/advisories", body, FEED_TOKEN, 201, "adv")
        model.record(0, "advisory", body)
        adv_state[aid] = {
            "eco": eco, "pkg": pkg, "ladder": ladder, "pub_day": 0,
            "sev": sev, "withdrawn": False, "exploited": False, "fixed_idx": 2,
        }

    # Day 0: initial scans
    for did in DEP_IDS:
        chosen = rng.sample(PACKAGES, rng.randint(4, 7))
        pkgs_map = {(e, p): released[(e, p)][0] for e, p, _ in chosen}
        rosters[did] = pkgs_map
        payload = {"day": 0, "packages": [{"ecosystem": e, "package": p, "version": v} for (e, p), v in pkgs_map.items()]}
        must_post(f"/deployments/{did}/scans", payload, SCANNER_TOKEN, 200, "sc")
        model.record(0, "scan", {"deployment_id": did, **payload})

    issues: list[str] = []

    def check_after_day(day: int) -> None:
        # 1. now
        issues.extend(compare_view(f"seed={seed} d={day} now", client, model))
        # 2. as_of for every earlier day
        for ao in range(day):
            issues.extend(compare_view(f"seed={seed} d={day} as_of={ao}", client, model, as_of=ao))
        # 3. as_of + known for known == 3 (mod 7) with as_of = known - {0, 4, 9}
        for kn in range(day + 1):
            if kn % 7 != 3:
                continue
            for delta in (0, 4, 9):
                ao = kn - delta
                if ao < 0:
                    continue
                issues.extend(compare_view(f"seed={seed} d={day} as_of={ao} known={kn}", client, model, as_of=ao, known=kn))

    check_after_day(0)

    for day in range(1, days):
        # Release new versions gradually
        for eco, pkg, ladder in PACKAGES:
            rel_list = released[(eco, pkg)]
            if len(rel_list) < len(ladder) and rng.random() < 0.2:
                nv = ladder[len(rel_list)]
                reqs = _requires_for(eco, pkg, nv)
                body = {"ecosystem": eco, "package": pkg, "version": nv, "requires": reqs, "day": day}
                must_post("/releases", body, FEED_TOKEN, 201, "rel")
                model.record(day, "release", body)
                rel_list.append(nv)

        # Occasionally publish a new advisory
        if adv_counter < 12 and rng.random() < 0.25:
            eco, pkg, ladder = rng.choice(PACKAGES)
            adv_counter += 1
            aid = f"A-{adv_counter}"
            sev = rng.choice([20, 35, 55, 78, 95])
            fidx = rng.randint(1, len(ladder) - 1)
            body = {
                "advisory_id": aid,
                "ecosystem": eco,
                "package": pkg,
                "ranges": [{"introduced": None, "fixed": ladder[fidx]}],
                "severity": sev,
                "likelihood": rng.randint(50, 300),
                "day": day,
            }
            must_post("/advisories", body, FEED_TOKEN, 201, "adv")
            model.record(day, "advisory", body)
            adv_state[aid] = {
                "eco": eco, "pkg": pkg, "ladder": ladder, "pub_day": day,
                "sev": sev, "withdrawn": False, "exploited": False, "fixed_idx": fidx,
            }

        # Amendments: later fixed version or severity +/- 10..30
        active_aids = [a for a, st_a in adv_state.items() if not st_a["withdrawn"]]
        if active_aids and rng.random() < 0.25:
            aid = rng.choice(active_aids)
            info = adv_state[aid]
            body = {"day": day}
            mode = rng.choice(["fixed", "sev", "both"])
            if mode in ("fixed", "both"):
                new_idx = min(len(info["ladder"]) - 1, info["fixed_idx"] + 1)
                body["ranges"] = [{"introduced": None, "fixed": info["ladder"][new_idx]}]
                info["fixed_idx"] = new_idx
            if mode in ("sev", "both"):
                delta = rng.choice([-30, -20, -10, 10, 20, 30])
                new_sev = max(1, min(100, info["sev"] + delta))
                body["severity"] = new_sev
                info["sev"] = new_sev
            must_post(f"/advisories/{aid}/amendments", body, FEED_TOKEN, 200, "amend")
            model.record(day, "amend", {"advisory_id": aid, **body})

        # Withdrawals (rare, keep plenty active)
        if len(active_aids) > 3 and day >= 4 and rng.random() < 0.08:
            aid = rng.choice(active_aids)
            body = {"day": day}
            must_post(f"/advisories/{aid}/withdrawal", body, FEED_TOKEN, 200, "wd")
            model.record(day, "withdraw", {"advisory_id": aid, **body})
            adv_state[aid]["withdrawn"] = True
            active_aids.remove(aid)

        # Flags with optional `since`
        unexp_aids = [a for a in active_aids if not adv_state[a]["exploited"]]
        if unexp_aids and rng.random() < 0.15:
            aid = rng.choice(unexp_aids)
            pub = adv_state[aid]["pub_day"]
            if day > pub and rng.random() < 0.7:
                since = rng.randint(pub, day - 1)
                body = {"day": day, "since": since}
            else:
                since = None
                body = {"day": day}
            must_post(f"/advisories/{aid}/exploited", body, FEED_TOKEN, 200, "exp")
            model.record(day, "exploit", {"advisory_id": aid, "since": since})
            adv_state[aid]["exploited"] = True

        # Deployment changes
        if rng.random() < 0.3:
            did = rng.choice(DEP_IDS)
            body = {"day": day, "criticality": rng.randint(1, 5)}
            must_post(f"/deployments/{did}/changes", body, OPS_TOKEN, 200, "chg")
            model.record(day, "change", {"deployment_id": did, **body})

        # Plan (with failed-upgrades profile: plans are requested, sometimes NOT carried out)
        if failed_upgrades and rng.random() < 0.5:
            must_post("/plans", {"day": day, "slots": rng.randint(1, 6)}, OPS_TOKEN, 201, "plan")
            # Intentionally do NOT apply plan upgrades to rosters — next scan may show no change.

        # Regular scans (2 deployments per day)
        for did in rng.sample(DEP_IDS, 2):
            cur = dict(rosters[did])
            if not failed_upgrades or rng.random() < 0.6:
                if cur and rng.random() < 0.7:
                    pk = rng.choice(list(cur.keys()))
                    cur[pk] = rng.choice(released[pk])
                elif len(cur) < len(PACKAGES) and rng.random() < 0.4:
                    e, p, _ = rng.choice(PACKAGES)
                    cur[(e, p)] = rng.choice(released[(e, p)])
                elif len(cur) > 1 and rng.random() < 0.25:
                    del cur[rng.choice(list(cur.keys()))]
            rosters[did] = cur
            payload = {"day": day, "packages": [{"ecosystem": e, "package": p, "version": v} for (e, p), v in cur.items()]}
            must_post(f"/deployments/{did}/scans", payload, SCANNER_TOKEN, 200, "sc")
            model.record(day, "scan", {"deployment_id": did, **payload})

        # Late scans (8% chance per day, 1..14 days back)
        if rng.random() < 0.08 or (day in (10, 20) and rng.random() < 0.5):
            back = rng.randint(1, min(14, day))
            scan_day = day - back
            did = rng.choice(DEP_IDS)
            # Pick packages from releases that already exist (accepted earlier)
            chosen = rng.sample(PACKAGES, rng.randint(3, 6))
            pkgs = [{"ecosystem": e, "package": p, "version": rng.choice(released[(e, p)])} for e, p, _ in chosen]
            payload = {"day": scan_day, "packages": pkgs}
            must_post(f"/deployments/{did}/scans", payload, SCANNER_TOKEN, 200, "lsc")
            model.record(scan_day, "scan", {"deployment_id": did, **payload})

        # Acceptances: severity < 40, open >= 7 days, until = day + 30
        cur_exps, _ = model.evaluate()
        for (did, aid), exp in cur_exps.items():
            if adv_state[aid]["sev"] < 40 and (day - exp["opened_day"]) >= 7 and exp["accepted_until"] is None:
                if rng.random() < 0.5:
                    tid = model.base_deps[did]["team_id"]
                    tok = TEAM_TOKENS[tid] if rng.random() < 0.5 else OPS_TOKEN
                    body = {"deployment_id": did, "advisory_id": aid, "until": day + 30, "day": day}
                    must_post("/acceptances", body, tok, 201, "acc")
                    model.record(day, "accept", body)
                    break

        check_after_day(day)
        if issues:
            break

    return model, issues, trace


def probe_stage4_errors(client: HttpClient, high_day: int) -> list[str]:
    failures: list[str] = []
    # known without as_of -> 422
    st, raw = client.request("GET", f"/exposures?known={high_day}", token=OPS_TOKEN)
    if st != 422:
        failures.append(f"[probe] known without as_of expected 422 got {st} ({raw!r})")
    # known < as_of -> 422
    if high_day >= 1:
        st, raw = client.request("GET", f"/summary?as_of={high_day}&known={high_day - 1}", token=OPS_TOKEN)
        if st != 422:
            failures.append(f"[probe] known < as_of expected 422 got {st} ({raw!r})")
    # known > high_day -> 422
    st, raw = client.request("GET", f"/exposures?as_of=0&known={high_day + 1}", token=OPS_TOKEN)
    if st != 422:
        failures.append(f"[probe] known > high_day expected 422 got {st} ({raw!r})")
    # non-integer known -> 422
    st, raw = client.request("GET", "/exposures?as_of=0&known=abc", token=OPS_TOKEN)
    if st != 422:
        failures.append(f"[probe] non-int known expected 422 got {st} ({raw!r})")
    # late scan older than high_day - 14 -> 409 stale_time
    if high_day >= 15:
        st, raw = client.request(
            "POST",
            "/deployments/d0/scans",
            body={"day": high_day - 15, "packages": []},
            token=SCANNER_TOKEN,
            key="probe-stale-scan",
        )
        if st != 409 or json.loads(raw).get("error", {}).get("code") != "stale_time":
            failures.append(f"[probe] scan at high_day-15 expected 409 stale_time got {st} ({raw!r})")
    # acceptance for another team's deployment -> 404
    st, raw = client.request(
        "POST",
        "/acceptances",
        body={"deployment_id": "d3", "advisory_id": "A-1", "until": high_day + 10, "day": high_day},
        token=TEAM_TOKENS["t1"],
        key="probe-other-team-acc",
    )
    if st != 404:
        failures.append(f"[probe] other-team acceptance expected 404 got {st} ({raw!r})")
    # acceptance for unknown advisory -> 409 not_exposed
    st, raw = client.request(
        "POST",
        "/acceptances",
        body={"deployment_id": "d0", "advisory_id": "NO-SUCH", "until": high_day + 10, "day": high_day},
        token=OPS_TOKEN,
        key="probe-no-exp-acc",
    )
    if st != 409 or json.loads(raw).get("error", {}).get("code") != "not_exposed":
        failures.append(f"[probe] unknown-advisory acceptance expected 409 not_exposed got {st} ({raw!r})")
    return failures


def verify_all_views(phase: str, client: HttpClient, model: ReferenceModel, days: int) -> list[str]:
    errs: list[str] = []
    errs.extend(compare_view(f"{phase} now", client, model))
    for ao in range(days):
        errs.extend(compare_view(f"{phase} as_of={ao}", client, model, as_of=ao))
    for kn in range(days):
        if kn % 7 != 3:
            continue
        for delta in (0, 4, 9):
            ao = kn - delta
            if ao >= 0:
                errs.extend(compare_view(f"{phase} as_of={ao} known={kn}", client, model, as_of=ao, known=kn))
    return errs


def run_docker_mode(args: argparse.Namespace) -> int:
    stage_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    pid = os.getpid()
    c1 = f"exposure-s4-oracle-1-{pid}"
    v1 = f"exposure-s4-oracle-vol1-{pid}"
    c2 = f"exposure-s4-oracle-2-{pid}"
    v2 = f"exposure-s4-oracle-vol2-{pid}"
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

        all_issues: list[str] = []
        last_model: ReferenceModel | None = None
        for i in range(args.seeds):
            seed = args.seed + i
            failed_upg = (i % 3 == 2)
            model, issues, _trace = run_seed(client1, seed=seed, days=args.days, failed_upgrades=failed_upg)
            last_model = model
            status = "PASS" if not issues else f"FAIL ({len(issues)} mismatches)"
            print(f"[oracle] seed={seed} (failed_upgrades={failed_upg}): {status}", flush=True)
            if issues:
                all_issues.extend(issues)
                break

        if not all_issues and last_model is not None:
            pr = probe_stage4_errors(client1, last_model.high_day)
            print(f"[phase] probes: {'PASS' if not pr else f'FAIL ({len(pr)} failures)'}", flush=True)
            all_issues.extend(pr)

            # SIGKILL + restart durability check
            client1.close()
            subprocess.run(["docker", "kill", "-s", "KILL", c1], check=True, stdout=subprocess.DEVNULL)
            subprocess.run(["docker", "start", c1], check=True, stdout=subprocess.DEVNULL)
            rboot = wait_health(client1)
            m_pk = verify_all_views("post-kill", client1, last_model, args.days)
            print(f"[phase] post-kill (boot {rboot * 1000.0:.1f} ms): {'PASS' if not m_pk else f'FAIL ({len(m_pk)} mismatches)'}", flush=True)
            all_issues.extend(m_pk)

            # Export /4 -> import into fresh container
            exp_st, exp_raw = client1.request("GET", "/_test/export")
            if exp_st != 200:
                all_issues.append(f"[export] expected 200 got {exp_st}")
            else:
                exp_doc = json.loads(exp_raw)
                if exp_doc.get("format") != "exposure-export/4":
                    all_issues.append(f"[export] expected format exposure-export/4 got {exp_doc.get('format')!r}")

            subprocess.run(["docker", "volume", "create", v2], check=True, stdout=subprocess.DEVNULL)
            subprocess.run(
                ["docker", "run", "-d", "--name", c2, "-e", f"PORT={p2}", "-p", f"{p2}:{p2}", "-v", f"{v2}:/data", args.image],
                check=True, stdout=subprocess.DEVNULL,
            )
            client2 = HttpClient(f"http://127.0.0.1:{p2}")
            boot2 = wait_health(client2)
            imp_st, imp_raw = client2.request("POST", "/_test/import", raw_body=exp_raw)
            if imp_st != 204:
                all_issues.append(f"[import] expected 204 got {imp_st} ({imp_raw!r})")
            else:
                m_imp = verify_all_views("imported-v4", client2, last_model, args.days)
                print(f"[phase] imported-v4 (boot {boot2 * 1000.0:.1f} ms): {'PASS' if not m_imp else f'FAIL ({len(m_imp)} mismatches)'}", flush=True)
                all_issues.extend(m_imp)

        if all_issues:
            print(f"\nFAILURES ({len(all_issues)}):")
            for item in all_issues[:30]:
                print(f"  {item}")
            print("\nOVERALL RESULT: FAIL")
            return 1

        print(f"\nOVERALL RESULT: PASS ({args.seeds} seeds x {args.days} days + probes + kill + export/4, 0 mismatches)")
        return 0
    finally:
        for c in (c1, c2):
            subprocess.run(["docker", "rm", "-f", c], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for v in (v1, v2):
            subprocess.run(["docker", "volume", "rm", "-f", v], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def main() -> int:
    parser = argparse.ArgumentParser(description="Independent differential oracle for Exposure Stage 4.")
    parser.add_argument("--base-url", default=os.environ.get("BASE_URL", "http://127.0.0.1:8080"))
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--seeds", type=int, default=20)
    parser.add_argument("--days", type=int, default=28)
    parser.add_argument("--docker", action="store_true", help="Run seeds + probes + SIGKILL restart + fresh-container /4 import")
    parser.add_argument("--image", default="exposure-s4")
    parser.add_argument("--no-build", action="store_true")
    parser.add_argument("--port", type=int, default=18090)
    args = parser.parse_args()

    if args.docker:
        return run_docker_mode(args)

    client = HttpClient(args.base_url)
    wait_health(client)
    all_issues: list[str] = []
    last_model: ReferenceModel | None = None
    for i in range(args.seeds):
        seed = args.seed + i
        failed_upg = (i % 3 == 2)
        model, issues, _trace = run_seed(client, seed=seed, days=args.days, failed_upgrades=failed_upg)
        last_model = model
        status = "PASS" if not issues else f"FAIL ({len(issues)} mismatches)"
        print(f"[oracle] seed={seed} (failed_upgrades={failed_upg}): {status}", flush=True)
        if issues:
            all_issues.extend(issues)
            break
    if not all_issues and last_model is not None:
        all_issues.extend(probe_stage4_errors(client, last_model.high_day))
    if all_issues:
        for item in all_issues[:30]:
            print(f"  {item}")
        print("\nOVERALL RESULT: FAIL")
        return 1
    print(f"OVERALL RESULT: PASS ({args.seeds} seeds x {args.days} days + probes, 0 mismatches)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
