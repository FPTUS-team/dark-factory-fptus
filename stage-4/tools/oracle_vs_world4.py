#!/usr/bin/env python3
"""Cross-check tools/asof_check.ReferenceModel against the harness world_4 simulator.

Does NOT import app.* anywhere.

Usage (on a host with the harness checkout):
    PYTHONPATH=~/band-work/starfield-buildathon-2026/challenges/exposure/test \
        python3 tools/oracle_vs_world4.py [--seeds 20]
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import sys

# Ensure tools/ is importable for asof_check (zero app.* imports).
TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

# Add harness exposure/test dir if not already on sys.path.
HARNESS_TEST_CANDIDATES = [
    Path.home() / "band-work" / "starfield-buildathon-2026" / "challenges" / "exposure" / "test",
    Path.home() / "band-work" / "starfield-buildathon-2026" / "test",
]
for cand in HARNESS_TEST_CANDIDATES:
    if cand.exists() and str(cand) not in sys.path:
        sys.path.insert(0, str(cand))

import asof_check  # noqa: E402
import world_4  # noqa: E402


class OracleService:
    """In-memory spy service passed to world_4.World.

    Feeds every accepted POST into asof_check.ReferenceModel and answers
    GET /exposures, GET /summary, GET /deployments/{id}, GET /advisories/{id},
    and POST /plans directly from ReferenceModel (plus simple tracking for
    advisories/deployments/releases/freezes/yanks so world_4.World.step runs
    full quarters including failed upgrades and the interrupted profile).
    """

    def __init__(self, reset_body: dict):
        self.reset_body = reset_body
        self.model = asof_check.ReferenceModel(reset_body["deployments"])
        self.releases: dict[tuple[str, str], list[str]] = {}
        self.yanked: dict[tuple[str, str], set[str]] = {}
        self.freezes: dict[str, list[tuple[int, int]]] = {}
        self.requires: dict[tuple[str, str, tuple], list[tuple[tuple[str, str], dict]]] = {}
        self.advisories: dict[str, dict] = {}
        self.dep_pkgs: dict[str, dict[tuple[str, str], str]] = {
            d["deployment_id"]: {} for d in reset_body["deployments"]
        }
        self.dep_meta: dict[str, dict] = {
            d["deployment_id"]: {
                "deployment_id": d["deployment_id"],
                "team_id": d["team_id"],
                "criticality": d["criticality"],
                "windows": list(d["windows"]),
                "last_scan_day": None,
            }
            for d in reset_body["deployments"]
        }
        self.high_day = 0

    def reset(self, body: dict) -> None:
        self.__init__(body)

    def _note_day(self, day: int) -> None:
        if day > self.high_day:
            self.high_day = day

    def _parse_as_of_known(self, params: dict) -> tuple[int | None, int | None]:
        as_of = params.get("as_of")
        known = params.get("known")
        return (int(as_of) if as_of is not None else None,
                int(known) if known is not None else None)

    def _is_frozen(self, dep_id: str, day: int) -> bool:
        return any(f <= day <= u for f, u in self.freezes.get(dep_id, ()))

    def _pick_valid_upgrades(self, day: int, slots: int) -> list[dict]:
        """Simple valid upgrade picker so world_4 exercises real upgrades/failures."""
        if slots <= 0:
            return []
        wd = day % 7
        exps, _ = self.model.evaluate()
        upgrades: list[dict] = []
        done: set[tuple[str, tuple[str, str]]] = set()
        used_shared: set[tuple[str, str, tuple]] = set()
        used_plain = 0

        def cost_with(eco: str, pkg: str, ver: str) -> int:
            if eco == "plain":
                return used_plain + len(used_shared) + 1
            ck = asof_check.ver_key(eco, ver)
            return used_plain + len(used_shared) + (0 if (eco, pkg, ck) in used_shared else 1)

        def conflicts(dep_id: str, new_pk: tuple[str, str], new_ver: str) -> bool:
            running = dict(self.dep_pkgs[dep_id])
            for u in upgrades:
                if u["deployment_id"] == dep_id:
                    running[(u["ecosystem"], u["package"])] = u["version"]
            running[new_pk] = new_ver
            moved = {new_pk}
            for u in upgrades:
                if u["deployment_id"] == dep_id:
                    moved.add((u["ecosystem"], u["package"]))
            for pk, v in running.items():
                reqs = self.requires.get((pk[0], pk[1], asof_check.ver_key(pk[0], v)), [])
                for target_pk, rng in reqs:
                    if pk in moved or target_pk in moved:
                        tv = running.get(target_pk)
                        if tv is None or not asof_check.in_ranges(target_pk[0], tv, [rng]):
                            return True
            return False

        # Sort open exposures by highest weight, skip accepted/frozen/non-windowed
        candidates = []
        for (did, aid), exp in exps.items():
            if exp["accepted_until"] is not None:
                continue
            if wd not in self.dep_meta[did]["windows"]:
                continue
            if self._is_frozen(did, day):
                continue
            adv = self.advisories[aid]
            if adv["withdrawn_day"] is not None:
                continue
            candidates.append((did, aid, exp))
        candidates.sort(key=lambda item: (item[0], item[1]))

        for did, aid, exp in candidates:
            eco, pkg = exp["ecosystem"], exp["package"]
            pk = (eco, pkg)
            if (did, pk) in done:
                continue
            cur_ver = self.dep_pkgs[did].get(pk)
            if cur_ver is None:
                continue
            adv = self.advisories[aid]
            yanked = self.yanked.get(pk, set())
            cur_key = asof_check.ver_key(eco, cur_ver)
            # Pick earliest newer non-yanked release that fixes the advisory and has no conflicts
            picked = None
            for ver in sorted(self.releases.get(pk, ()), key=lambda v: asof_check.ver_key(eco, v)):
                if ver in yanked:
                    continue
                if asof_check.ver_key(eco, ver) <= cur_key:
                    continue
                if asof_check.in_ranges(eco, ver, adv["ranges"]):
                    continue
                if cost_with(eco, pkg, ver) > slots:
                    continue
                if conflicts(did, pk, ver):
                    continue
                picked = ver
                break
            if picked is not None:
                upgrades.append({
                    "deployment_id": did,
                    "ecosystem": eco,
                    "package": pkg,
                    "version": picked,
                })
                done.add((did, pk))
                if eco == "plain":
                    used_plain += 1
                else:
                    used_shared.add((eco, pkg, asof_check.ver_key(eco, picked)))
        return upgrades

    def get(self, path: str, token: str, **params) -> dict:
        as_of, known = self._parse_as_of_known(params)
        if path == "/exposures":
            exps, _ = self.model.evaluate(as_of=as_of, known=known)
            eco_filter = params.get("ecosystem")
            rows = []
            for (did, aid) in sorted(exps):
                e = exps[(did, aid)]
                if eco_filter is not None and e["ecosystem"] != eco_filter:
                    continue
                rows.append({
                    "deployment_id": e["deployment_id"],
                    "advisory_id": e["advisory_id"],
                    "ecosystem": e["ecosystem"],
                    "package": e["package"],
                    "version": e["version"],
                    "opened_day": e["opened_day"],
                    "fix_by": e["fix_by"],
                    "exploited": e["exploited"],
                    "overdue": e["overdue"],
                    "via": e["via"],
                    "accepted_until": e["accepted_until"],
                })
            after = params.get("after")
            if after is not None:
                a_dep, a_adv = after.split("/", 1)
                rows = [r for r in rows if (r["deployment_id"], r["advisory_id"]) > (a_dep, a_adv)]
            limit = int(params.get("limit", 100))
            page = rows[:limit]
            return {"exposures": page, "has_more": len(rows) > limit}
        if path == "/summary":
            _, summary = self.model.evaluate(as_of=as_of, known=known)
            return summary
        if path.startswith("/deployments/"):
            did = path.split("/", 2)[2]
            meta = self.dep_meta[did]
            pkgs = [
                {"ecosystem": e, "package": p, "version": v}
                for (e, p), v in sorted(self.dep_pkgs[did].items())
            ]
            return {"deployment": {**meta, "packages": pkgs}}
        if path.startswith("/advisories/"):
            aid = path.split("/", 2)[2]
            return {"advisory": dict(self.advisories[aid])}
        raise ValueError(f"Unexpected GET {path}")

    def post(self, path: str, token: str, body: dict, key: str) -> tuple[int, dict]:
        day = body["day"]
        if path == "/releases":
            eco = body.get("ecosystem", "plain")
            pkg = body["package"]
            ver = body["version"]
            reqs = body.get("requires", [])
            self.releases.setdefault((eco, pkg), []).append(ver)
            self.requires[(eco, pkg, asof_check.ver_key(eco, ver))] = [
                ((eco, r["package"]), r["range"]) for r in reqs
            ]
            self.model.record(day, "release", {
                "ecosystem": eco, "package": pkg, "version": ver, "requires": reqs,
            })
            self._note_day(day)
            return 201, {"release": {"ecosystem": eco, "package": pkg, "version": ver, "requires": reqs, "day": day}}

        if path == "/yanks":
            eco = body.get("ecosystem", "plain")
            pkg = body["package"]
            ver = body["version"]
            self.yanked.setdefault((eco, pkg), set()).add(ver)
            self._note_day(day)
            return 200, {"yank": {"ecosystem": eco, "package": pkg, "version": ver, "day": day}}

        if path == "/freezes":
            did = body["deployment_id"]
            self.freezes.setdefault(did, []).append((body["from"], body["until"]))
            self._note_day(day)
            return 201, {"freeze": {"deployment_id": did, "from": body["from"], "until": body["until"]}}

        if path == "/tokens":
            self._note_day(day)
            return 200, {"token": {"day": day}}

        if path == "/advisories":
            eco = body.get("ecosystem", "plain")
            adv = {
                "advisory_id": body["advisory_id"],
                "ecosystem": eco,
                "package": body["package"],
                "ranges": list(body["ranges"]),
                "severity": body["severity"],
                "likelihood": body["likelihood"],
                "published_day": day,
                "exploited_day": None,
                "amended_day": None,
                "withdrawn_day": None,
            }
            self.advisories[adv["advisory_id"]] = adv
            self.model.record(day, "advisory", {**adv, "ranges": [dict(r) for r in adv["ranges"]]})
            self._note_day(day)
            return 201, {"advisory": dict(adv)}

        parts = path.split("/")
        if len(parts) == 4 and parts[1] == "advisories":
            aid, action = parts[2], parts[3]
            adv = self.advisories[aid]
            if action == "amendments":
                if "ranges" in body:
                    adv["ranges"] = [dict(r) for r in body["ranges"]]
                if "severity" in body:
                    adv["severity"] = body["severity"]
                adv["amended_day"] = day
                amend_pl = {"advisory_id": aid, **body}
                if "ranges" in body:
                    amend_pl["ranges"] = [dict(r) for r in body["ranges"]]
                self.model.record(day, "amend", amend_pl)
                self._note_day(day)
                return 200, {"advisory": dict(adv)}
            if action == "withdrawal":
                adv["withdrawn_day"] = day
                self.model.record(day, "withdraw", {"advisory_id": aid, **body})
                self._note_day(day)
                return 200, {"advisory": dict(adv)}
            if action == "exploited":
                since = body.get("since")
                adv["exploited_day"] = since if since is not None else day
                self.model.record(day, "exploit", {"advisory_id": aid, "since": since})
                self._note_day(day)
                return 200, {"advisory": dict(adv)}

        if len(parts) == 4 and parts[1] == "deployments":
            did, action = parts[2], parts[3]
            if action == "scans":
                pkgs_map = {
                    (p.get("ecosystem", "plain"), p["package"]): p["version"]
                    for p in body["packages"]
                }
                self.dep_pkgs[did] = pkgs_map
                prev = self.dep_meta[did]["last_scan_day"]
                self.dep_meta[did]["last_scan_day"] = day if prev is None else max(prev, day)
                norm_pkgs = [
                    {"ecosystem": e, "package": p, "version": v}
                    for (e, p), v in sorted(pkgs_map.items())
                ]
                self.model.record(day, "scan", {"deployment_id": did, "packages": norm_pkgs})
                self._note_day(day)
                return 200, {"deployment": {**self.dep_meta[did], "packages": norm_pkgs}}
            if action == "changes":
                if "criticality" in body:
                    self.dep_meta[did]["criticality"] = body["criticality"]
                if "windows" in body:
                    self.dep_meta[did]["windows"] = list(body["windows"])
                self.model.record(day, "change", {"deployment_id": did, **body})
                self._note_day(day)
                return 200, {"deployment": dict(self.dep_meta[did])}

        if path == "/acceptances":
            self.model.record(day, "accept", body)
            self._note_day(day)
            return 201, {
                "acceptance": {
                    "deployment_id": body["deployment_id"],
                    "advisory_id": body["advisory_id"],
                    "from": day,
                    "until": body["until"],
                }
            }

        if path == "/plans":
            upgrades = self._pick_valid_upgrades(day, body["slots"])
            self._note_day(day)
            return 201, {"plan": {"day": day, "slots": body["slots"], "upgrades": upgrades}}

        raise ValueError(f"Unexpected POST {path}")


def _compare_rows_and_summary(
    label: str,
    world: world_4.World,
    model: asof_check.ReferenceModel,
    want_rows: list[dict],
    as_of: int | None,
    known: int | None,
) -> list[str]:
    got_exps, got_sum = model.evaluate(as_of=as_of, known=known)
    day = got_sum["day"]

    want_map = {(r["deployment_id"], r["advisory_id"]): r for r in want_rows}
    want_keys = set(want_map.keys())
    got_keys = set(got_exps.keys())
    errs: list[str] = []
    if want_keys != got_keys:
        errs.append(
            f"[{label}] keys differ: missing={sorted(want_keys - got_keys)[:5]} "
            f"extra={sorted(got_keys - want_keys)[:5]}"
        )
    fields = ("opened_day", "fix_by", "overdue", "accepted_until", "exploited", "via", "version")
    for pair in sorted(want_keys & got_keys):
        wr = want_map[pair]
        gr = got_exps[pair]
        for f in fields:
            if gr.get(f) != wr.get(f):
                errs.append(f"[{label}] {pair}.{f}: world_4={wr.get(f)!r} != oracle={gr.get(f)!r}")

    want_risk = world.risk(
        day,
        [(r["deployment_id"], r["advisory_id"], r["fix_by"]) for r in want_rows],
        flags={r["advisory_id"]: r["exploited"] for r in want_rows},
    )
    want_sum = {
        "day": day,
        "open_exposures": len(want_rows),
        "overdue": sum(r["overdue"] for r in want_rows),
        "exploited_open": sum(r["exploited"] for r in want_rows),
        "risk": want_risk,
    }
    for k, wv in want_sum.items():
        if got_sum.get(k) != wv:
            errs.append(f"[{label}] summary.{k}: world_4={wv!r} != oracle={got_sum.get(k)!r}")
            if k == "risk":
                # Pinpoint which deployment/advisory row(s) contributed the risk delta
                for r in want_rows:
                    did, aid = r["deployment_id"], r["advisory_id"]
                    gr = got_exps.get((did, aid))
                    if gr is None:
                        continue
                    wr = world.risk(day, [(did, aid, r["fix_by"])], flags={aid: r["exploited"]})
                    w_crit = world.criticality(did, day)
                    w_sev = world.severity_on(aid, day)
                    evs = [e for e in model._prefix(known) if e[1] <= day]
                    chgs = [e[3]["criticality"] for e in evs if e[2] == "change" and e[3]["deployment_id"] == did and "criticality" in e[3]]
                    o_crit = chgs[-1] if chgs else model.base_deps[did]["criticality"]
                    sevs = [e[3]["severity"] for e in evs if e[2] in ("advisory", "amend") and e[3]["advisory_id"] == aid and "severity" in e[3]]
                    o_sev = sevs[-1] if sevs else None
                    o_r = 0 if gr["accepted_until"] is not None else o_crit * o_sev * (10 if gr["exploited"] else 1) * (5 if day > gr["fix_by"] else 1)
                    if o_r != wr:
                        errs.append(
                            f"  row {(did, aid)}: w_risk={wr} (crit={w_crit}, sev={w_sev}, exp={r['exploited']}, due={r['fix_by']}, acc={r['accepted_until']}) "
                            f"!= o_risk={o_r} (crit={o_crit}, sev={o_sev}, exp={gr['exploited']}, due={gr['fix_by']}, acc={gr['accepted_until']}) "
                            f"changes={[e for e in model.events if e[2]=='change' and e[3]['deployment_id']==did]}"
                        )
    return errs


def run_case(label: str, quarter: dict) -> list[str]:
    svc = OracleService(quarter["reset"])
    world = world_4.World(quarter, svc, stage=4)
    errs: list[str] = []

    while not world.finished():
        day = world.day
        events = world.quarter["days"][day]
        world.publish(events)
        world.change(events.get("changes", ()))
        world.rotate(events.get("tokens", ()))
        for change in events["deploys"]:
            running = world.truth[change["deployment_id"]]
            for package, v in change["packages"].items():
                if v is None:
                    running.pop(package, None)
                else:
                    running[package] = v
        world.report()
        # Run valid upgrades so FAILED_SHARE and interrupted profile execute
        plan_resp = svc.post("/plans", world.ops, {"day": day, "slots": events["slots"]}, f"plan-{day}")[1]
        for upgrade in plan_resp["plan"]["upgrades"]:
            if world.carried(upgrade):
                world.truth[upgrade["deployment_id"]][world.key_of(upgrade)] = upgrade["version"]

        # Track world's `began` / `day` advance identically to world_1.World.step
        world.day += 1
        world.result.days = world.day

        # 1. Rows now
        errs.extend(_compare_rows_and_summary(
            f"{label} d={day} now", world, svc.model, world.rows_at(world.accepted), as_of=None, known=None
        ))
        # 2. Every as_of 0..world.accepted
        for ao in range(world.accepted + 1):
            errs.extend(_compare_rows_and_summary(
                f"{label} d={day} as_of={ao}", world, svc.model, world.rows_at(ao), as_of=ao, known=None
            ))
        # 3. Every (known, as_of) kept by world_4's audit
        for (known, ao), want_rows in sorted(world.knew.items()):
            errs.extend(_compare_rows_and_summary(
                f"{label} d={day} as_of={ao} known={known}",
                world, svc.model, want_rows, as_of=ao, known=known,
            ))
        if errs:
            break
    return errs


def main() -> int:
    parser = argparse.ArgumentParser(description="Cross-check ReferenceModel vs harness world_4 simulator.")
    parser.add_argument("--seeds", type=int, default=20, help="Number of random seeds (plus shipped sample seed 5)")
    parser.add_argument("--days", type=int, default=28)
    args = parser.parse_args()

    cases: list[tuple[str, dict]] = [
        (
            "sample-seed5-standard",
            world_4.make_quarter(5, deployments=24, teams=3, packages=14, advisories=50, days=28, profile="standard"),
        ),
        (
            "sample-seed5-interrupted",
            world_4.make_quarter(5, deployments=24, teams=3, packages=14, advisories=50, days=28, profile="interrupted"),
        ),
    ]
    profiles = list(world_4.PROFILES)
    for i in range(args.seeds):
        seed = 100 + i
        prof = profiles[i % len(profiles)]
        cases.append((
            f"seed={seed}-{prof}",
            world_4.make_quarter(seed, deployments=18, teams=3, packages=12, advisories=40, days=args.days, profile=prof),
        ))

    total_errs: list[str] = []
    for label, quarter in cases:
        errs = run_case(label, quarter)
        print(f"[world4-xcheck] {label}: {'PASS' if not errs else f'FAIL ({len(errs)} mismatches)'}", flush=True)
        if errs:
            total_errs.extend(errs)
            break

    if total_errs:
        print(f"\nDISAGREEMENTS ({len(total_errs)}):")
        for e in total_errs[:30]:
            print(f"  {e}")
        print("\nOVERALL RESULT: FAIL")
        return 1

    print(f"\nOVERALL RESULT: PASS ({len(cases)} quarters, 0 disagreements)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
