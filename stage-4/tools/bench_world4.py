"""Benchmark Stage 4 planner against make_plan_policy on world_4 quarters.

Mirrors world_4.py mechanics:
  - advisory amendments (ranges and/or severity) and withdrawals,
  - late exploit flags (`since`),
  - late scans (LATE=14, LATE_SHARE=0.08),
  - failed upgrades (FAILED_SHARE=0.1, plus `unavailable_teams` in `interrupted`),
  - accepted risk (ACCEPTED_SHARE=0.15, severity < 40, open >= 7 days, until = day + 30).

Usage (from stage-4/):
    python3 tools/bench_world4.py [--seeds 30] [--profile interrupted] [--largest] [--no-check]
"""
from __future__ import annotations

import argparse
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

WORLD_DIR = Path.home() / "band-work" / "starfield-buildathon-2026" / "challenges" / "exposure" / "test"
if str(WORLD_DIR) not in sys.path:
    sys.path.insert(0, str(WORLD_DIR))

from app import versions  # noqa: E402
from app.planner import make_plan, make_plan_policy  # noqa: E402
import world_4  # noqa: E402


class _MiniState4:
    """Minimal Stage 4 State matching the Stage 4 module contract."""

    def __init__(self) -> None:
        self.high_day = 0
        self.seq = 0
        self.deployments: dict[str, dict] = {}
        self.scans: dict[str, list[tuple[int, int, dict[tuple[str, str], str]]]] = {}
        self.releases: dict[tuple[str, str], list[str]] = {}
        self.requires: dict[tuple[tuple[str, str], object], list[tuple[tuple[str, str], dict]]] = {}
        self.yanked: dict[tuple[str, str], set] = {}
        self.freezes: dict[str, list[tuple[int, int]]] = {}
        self.advisories: dict[str, dict] = {}
        self.advisories_by_package: dict[tuple[str, str], list[str]] = {}
        self.revisions: dict[str, list[tuple[int, int, list[dict], int]]] = {}
        self.gone: dict[str, tuple[int, int]] = {}
        self.acceptances: dict[tuple[str, str], list[tuple[int, int]]] = {}
        self.exposures: dict[tuple[str, str], dict] = {}
        self.plans: dict[int, dict] = {}
        self._live: dict[str, dict] = {}
        self._ran: dict[str, set[tuple[str, str]]] = {}

    def needs(self, pk: tuple[str, str], version_text: str) -> list[tuple[tuple[str, str], dict]]:
        return self.requires.get((pk, versions.canon(pk[0], version_text)), [])

    def holds(self, pk: tuple[str, str], version_text: str | None, range_dict: dict) -> bool:
        if version_text is None:
            return False
        return versions.in_ranges(pk[0], version_text, [range_dict])

    def frozen(self, deployment_id: str, day: int) -> bool:
        for start, until in self.freezes.get(deployment_id, ()):
            if start <= day <= until:
                return True
        return False

    def accepted_on(self, dep_id: str, adv_id: str, day: int) -> int | None:
        best = None
        for start, until in self.acceptances.get((dep_id, adv_id), ()):
            if start <= day <= until:
                if best is None or until > best:
                    best = until
        return best

    def weight(self, exposure: dict, day: int) -> int:
        if self.accepted_on(exposure["deployment_id"], exposure["advisory_id"], day) is not None:
            return 0
        dep = self.deployments[exposure["deployment_id"]]
        adv = self.advisories[exposure["advisory_id"]]
        exp_day = adv["exploited_day"]
        exploited = exp_day is not None and exp_day <= day
        overdue = day > exposure["fix_by"]
        return (
            dep["criticality"]
            * adv["severity"]
            * (10 if exploited else 1)
            * (5 if overdue else 1)
        )

    def _covering(self, adv_id: str, at: tuple[int, int]) -> tuple[list[dict], int] | None:
        if adv_id in self.gone and self.gone[adv_id] <= at:
            return None
        revs = self.revisions.get(adv_id)
        if not revs:
            return None
        last = None
        for r in revs:
            if (r[0], r[1]) <= at:
                last = (r[2], r[3])
            else:
                break
        return last

    def _moment(
        self,
        dep_id: str,
        day: int,
        seq: int,
        running: dict[tuple[str, str], str] | None = None,
        adv_id: str | None = None,
    ) -> None:
        live = self._live.setdefault(dep_id, {"running": {}, "held": {}})
        if running is not None:
            live["running"] = running
            check: set[str] = set()
            for pk in running:
                for aid in self.advisories_by_package.get(pk, ()):
                    check.add(aid)
            check.update(live["held"].keys())
        else:
            check = {adv_id} if adv_id is not None else set()

        for aid in check:
            adv = self.advisories[aid]
            pk = (adv["ecosystem"], adv["package"])
            ver = live["running"].get(pk)
            then = self._covering(aid, (day, seq))
            opened = live["held"].get(aid)
            if ver is None or then is None or not versions.in_ranges(pk[0], ver, then[0]):
                if opened is not None:
                    del live["held"][aid]
                continue
            if opened is None:
                live["held"][aid] = day

    def _rebuild_dep(self, dep_id: str) -> None:
        self._live.pop(dep_id, None)
        moments: list[tuple[int, int, dict[tuple[str, str], str] | None, str | None]] = [
            (d, s, pkgs, None) for d, s, pkgs in self.scans.get(dep_id, ())
        ]
        for pk in self._ran.get(dep_id, ()):
            for aid, revs in self.revisions.items():
                adv = self.advisories[aid]
                if (adv["ecosystem"], adv["package"]) != pk:
                    continue
                for d, s, _, _ in revs:
                    moments.append((d, s, None, aid))
                if aid in self.gone:
                    gd, gs = self.gone[aid]
                    moments.append((gd, gs, None, aid))
        moments.sort(key=lambda m: (m[0], m[1]))
        for d, s, pkgs, aid in moments:
            if pkgs is not None or dep_id in self._live:
                self._moment(dep_id, d, s, pkgs, aid)

    def record_scan(self, dep_id: str, day: int, pkgs: dict[tuple[str, str], str]) -> None:
        self.seq += 1
        seq = self.seq
        prev_latest = max(self.scans.get(dep_id, [(-1, 0, {})]))[:2]
        self.scans.setdefault(dep_id, []).append((day, seq, dict(pkgs)))
        self._ran.setdefault(dep_id, set()).update(pkgs.keys())
        if day < self.high_day:
            self._rebuild_dep(dep_id)
        else:
            self._moment(dep_id, day, seq, dict(pkgs), None)
        if (day, seq) > prev_latest:
            self.deployments[dep_id]["packages"] = dict(pkgs)
        cur_last = self.deployments[dep_id]["last_scan_day"]
        if cur_last is None or day > cur_last:
            self.deployments[dep_id]["last_scan_day"] = day

    def record_advisory_change(self, adv_id: str, day: int) -> None:
        self.seq += 1
        seq = self.seq
        adv = self.advisories[adv_id]
        pk = (adv["ecosystem"], adv["package"])
        if adv.get("withdrawn_day") is not None:
            self.gone[adv_id] = (day, seq)
        else:
            self.revisions.setdefault(adv_id, []).append((day, seq, adv["ranges"], adv["severity"]))
        for dep_id, live in self._live.items():
            if pk in live["running"]:
                self._moment(dep_id, day, seq, None, adv_id)

    def sync_exposures(self) -> None:
        self.exposures.clear()
        for dep_id, live in self._live.items():
            running = live["running"]
            for aid, opened_day in live["held"].items():
                adv = self.advisories[aid]
                if adv.get("withdrawn_day") is not None:
                    continue
                eco = adv["ecosystem"]
                pkg = adv["package"]
                ver = running[(eco, pkg)]
                self.exposures[(dep_id, aid)] = {
                    "deployment_id": dep_id,
                    "advisory_id": aid,
                    "ecosystem": eco,
                    "package": pkg,
                    "version": ver,
                    "opened_day": opened_day,
                    "fix_by": world_4.fix_by(opened_day, adv["severity"]),
                }


def _cost(upgrades: list[dict]) -> int:
    grouped = {
        (u["ecosystem"], u["package"], versions.canon(u["ecosystem"], u["version"]))
        for u in upgrades
        if u["ecosystem"] != "plain"
    }
    return len(grouped) + sum(u["ecosystem"] == "plain" for u in upgrades)


def _broken(state: _MiniState4, dep_id: str, upgrades: list[dict]):
    running = dict(state.deployments[dep_id]["packages"])
    moved = set()
    for u in upgrades:
        if u["deployment_id"] == dep_id:
            pk = (u["ecosystem"], u["package"])
            running[pk] = u["version"]
            moved.add(pk)
    for pk, v in running.items():
        for target_pk, rng in state.needs(pk, v):
            if (pk in moved or target_pk in moved) and not state.holds(target_pk, running.get(target_pk), rng):
                return pk, v, target_pk, rng, running.get(target_pk)
    return None


def _check_rules(state: _MiniState4, day: int, slots: int, upgrades: list[dict]) -> None:
    wd = day % 7
    done: set[tuple[str, tuple[str, str]]] = set()
    for u in upgrades:
        dep_id = u["deployment_id"]
        eco = u["ecosystem"]
        pkg = u["package"]
        ver = u["version"]
        pk = (eco, pkg)
        if dep_id not in state.deployments:
            raise AssertionError(f"day {day}: unknown deployment {dep_id}")
        dep = state.deployments[dep_id]
        if wd not in dep["windows"]:
            raise AssertionError(f"day {day}: {dep_id} outside window")
        if state.frozen(dep_id, day):
            raise AssertionError(f"day {day}: {dep_id} is frozen")
        cur_ver = dep["packages"].get(pk)
        if cur_ver is None:
            raise AssertionError(f"day {day}: {dep_id} does not run {pk}")
        if ver not in state.releases.get(pk, ()):
            raise AssertionError(f"day {day}: {pk} {ver} not exact release text")
        if versions.canon(eco, ver) in state.yanked.get(pk, ()):
            raise AssertionError(f"day {day}: {pk} {ver} is yanked")
        if not versions.older(eco, cur_ver, ver):
            raise AssertionError(f"day {day}: {pk} {ver} not newer than {cur_ver}")
        if (dep_id, pk) in done:
            raise AssertionError(f"day {day}: {dep_id} {pk} upgraded twice")
        done.add((dep_id, pk))

    taken = _cost(upgrades)
    if taken > slots:
        raise AssertionError(f"day {day}: cost {taken} > slots {slots}")

    for dep_id in sorted({u["deployment_id"] for u in upgrades}):
        prob = _broken(state, dep_id, upgrades)
        if prob is not None:
            raise AssertionError(f"day {day}: {dep_id} broken requirement: {prob}")

    if taken < slots:
        for (dep_id, aid), exp in sorted(state.exposures.items()):
            if state.accepted_on(dep_id, aid, day) is not None:
                continue
            adv = state.advisories[aid]
            if adv.get("withdrawn_day") is not None:
                continue
            pk = (exp["ecosystem"], exp["package"])
            if (dep_id, pk) in done:
                continue
            dep = state.deployments[dep_id]
            if wd not in dep["windows"] or state.frozen(dep_id, day):
                continue
            running = dep["packages"]
            if pk not in running:
                continue
            ranges = adv["ranges"]
            yanked = state.yanked.get(pk, ())
            targets = [
                v for v in state.releases.get(pk, ())
                if versions.canon(pk[0], v) not in yanked
                and versions.older(pk[0], running[pk], v)
                and not versions.in_ranges(pk[0], v, ranges)
            ]
            if not targets:
                continue

            seen = set()

            def newer(p):
                yp = state.yanked.get(p, ())
                return [
                    v for v in state.releases.get(p, ())
                    if (dep_id, p) not in done and p in running
                    and versions.canon(p[0], v) not in yp
                    and versions.older(p[0], running[p], v)
                ]

            def search(chosen: dict):
                key = frozenset(chosen.items())
                if key in seen:
                    return None
                seen.add(key)
                if len(seen) > 4000:
                    return None
                extra = [
                    {"deployment_id": dep_id, "ecosystem": p[0], "package": p[1], "version": v}
                    for p, v in chosen.items()
                ]
                if _cost(upgrades + extra) > slots:
                    return None
                prob = _broken(state, dep_id, upgrades + extra)
                if prob is None:
                    return extra
                holder, _, target_pk, wanted, _ = prob
                opts = [
                    (target_pk, v)
                    for v in newer(target_pk)
                    if target_pk not in chosen and state.holds(target_pk, v, wanted)
                ]
                opts += [(holder, v) for v in newer(holder) if holder not in chosen]
                for p, v in opts:
                    found = search({**chosen, p: v})
                    if found:
                        return found
                return None

            for tver in targets:
                found = search({pk: tver})
                if found:
                    raise AssertionError(
                        f"day {day}: Rule 4 violated: {taken}/{slots} used while {found} closes {dep_id}/{aid}"
                    )


def run_quarter(quarter: dict, planner_fn, check_rules: bool = True) -> tuple[int, float, float]:
    key = bytes.fromhex(quarter["play"])
    state = _MiniState4()
    truth: dict[str, dict[tuple[str, str], str]] = {}
    reported: dict[str, dict[tuple[str, str], str]] = {}
    pending: dict[str, tuple[int, dict[tuple[str, str], str], int]] = {}
    truth_held: dict[str, dict[str, int]] = {}
    truly_exploited = {
        f["advisory_id"]: f["since"]
        for ev in quarter["days"]
        for f in ev["exploited"]
        if isinstance(f, dict)
    }

    for d in quarter["reset"]["deployments"]:
        did = d["deployment_id"]
        pk_map = {tuple(k.split("/")): v for k, v in quarter["initial"].get(did, {}).items()}
        state.deployments[did] = {
            "deployment_id": did,
            "team_id": d["team_id"],
            "criticality": d["criticality"],
            "windows": list(d["windows"]),
            "packages": dict(pk_map),
            "last_scan_day": 0,
        }
        truth[did] = dict(pk_map)
        reported[did] = dict(pk_map)
        truth_held[did] = {}
        state.record_scan(did, 0, pk_map)

    last_day = len(quarter["days"]) - 1
    total_loss = 0
    max_ms = 0.0
    total_ms = 0.0

    def sync_truth_held(day: int) -> None:
        for did, running in truth.items():
            held = truth_held[did]
            for aid in list(held.keys()):
                adv = state.advisories[aid]
                pk = (adv["ecosystem"], adv["package"])
                ver = running.get(pk)
                if adv.get("withdrawn_day") is not None or ver is None or not versions.in_ranges(pk[0], ver, adv["ranges"]):
                    del held[aid]
            for pk, ver in running.items():
                for aid in state.advisories_by_package.get(pk, ()):
                    if aid in held:
                        continue
                    adv = state.advisories[aid]
                    if versions.in_ranges(pk[0], ver, adv["ranges"]):
                        held[aid] = day

    for ev in quarter["days"]:
        day = ev["day"]
        state.high_day = day
        for rel in ev["releases"]:
            eco = rel.get("ecosystem", "plain")
            pk = (eco, rel["package"])
            lst = state.releases.setdefault(pk, [])
            lst.append(rel["version"])
            lst.sort(key=lambda v, e=eco: versions.sort_key(e, v))
            reqs = [((eco, r["package"]), r["range"]) for r in rel.get("requires", ())]
            state.requires[(pk, versions.canon(eco, rel["version"]))] = reqs

        for adv in ev["advisories"]:
            eco = adv.get("ecosystem", "plain")
            pk = (eco, adv["package"])
            aid = adv["advisory_id"]
            state.advisories[aid] = {
                "advisory_id": aid,
                "ecosystem": eco,
                "package": adv["package"],
                "ranges": list(adv["ranges"]),
                "severity": adv["severity"],
                "likelihood": adv["likelihood"],
                "published_day": adv["day"],
                "exploited_day": None,
                "amended_day": None,
                "withdrawn_day": None,
            }
            state.advisories_by_package.setdefault(pk, []).append(aid)
            state.record_advisory_change(aid, day)

        for ex in ev["exploited"]:
            if isinstance(ex, dict):
                aid = ex["advisory_id"]
                if state.advisories[aid]["withdrawn_day"] is None:
                    state.advisories[aid]["exploited_day"] = ex["since"]
            else:
                if state.advisories[ex]["withdrawn_day"] is None:
                    state.advisories[ex]["exploited_day"] = day

        for am in ev.get("amendments", ()):
            aid = am["advisory_id"]
            adv = state.advisories[aid]
            if adv["withdrawn_day"] is not None:
                continue
            if "ranges" in am:
                adv["ranges"] = list(am["ranges"])
            if "severity" in am:
                adv["severity"] = am["severity"]
            adv["amended_day"] = day
            state.record_advisory_change(aid, day)

        for aid in ev.get("withdrawals", ()):
            adv = state.advisories[aid]
            if adv["withdrawn_day"] is not None:
                continue
            adv["withdrawn_day"] = day
            pk = (adv["ecosystem"], adv["package"])
            lst = state.advisories_by_package.get(pk)
            if lst and aid in lst:
                lst.remove(aid)
            state.record_advisory_change(aid, day)

        for y in ev.get("yanks", ()):
            eco = y.get("ecosystem", "plain")
            state.yanked.setdefault((eco, y["package"]), set()).add(versions.canon(eco, y["version"]))
        for fr in ev.get("freezes", ()):
            state.freezes.setdefault(fr["deployment_id"], []).append((fr["from"], fr["until"]))
        for ch in ev.get("changes", ()):
            dep = state.deployments[ch["deployment_id"]]
            if "criticality" in ch:
                dep["criticality"] = ch["criticality"]
            if "windows" in ch:
                dep["windows"] = list(ch["windows"])
        for dc in ev["deploys"]:
            did = dc["deployment_id"]
            for k, v in dc["packages"].items():
                pk = tuple(k.split("/"))
                if v is None:
                    truth[did].pop(pk, None)
                else:
                    truth[did][pk] = v

        # Late/on-time scan reporting matching world_4.World.report().
        for did, running in truth.items():
            waiting = pending.get(did)
            if waiting:
                if day >= waiting[2] or day == last_day:
                    del pending[did]
                    state.record_scan(did, waiting[0], waiting[1])
                    reported[did] = dict(waiting[1])
                else:
                    continue
            if running == reported[did]:
                continue
            if day and world_4.draw(key, "late", did, day) < world_4.LATE_SHARE:
                delay = 1 + int(world_4.draw(key, "delay", did, day) * world_4.LATE)
                pending[did] = (day, dict(running), day + delay)
            else:
                state.record_scan(did, day, running)
                reported[did] = dict(running)

        state.sync_exposures()
        sync_truth_held(day)

        # Team acceptances matching world_4.World.accept().
        for (did, aid), exp in sorted(state.exposures.items()):
            adv = state.advisories[aid]
            if (
                adv["severity"] < 40
                and day - exp["opened_day"] >= 7
                and state.accepted_on(did, aid, day) is None
                and world_4.draw(key, "accept", did, aid, day) < world_4.ACCEPTED_SHARE
            ):
                state.acceptances.setdefault((did, aid), []).append((day, day + 30))

        slots = ev["slots"]
        t0 = time.perf_counter()
        upgrades = planner_fn(state, day, slots)
        dt = (time.perf_counter() - t0) * 1000.0
        if dt > max_ms:
            max_ms = dt
        total_ms += dt

        if check_rules:
            _check_rules(state, day, slots, upgrades)

        state.plans[day] = {"day": day, "slots": slots, "upgrades": upgrades}

        # Apply upgrades with failed upgrades & unavailable teams matching world_4.World.carried().
        unavailable = set(ev.get("unavailable_teams", ()))
        for u in upgrades:
            did = u["deployment_id"]
            if state.deployments[did]["team_id"] in unavailable:
                continue
            pk = (u["ecosystem"], u["package"])
            cur = truth[did].get(pk)
            if (
                cur is not None
                and versions.older(pk[0], cur, u["version"])
                and world_4.draw(key, "fail", did, pk, day) >= world_4.FAILED_SHARE
            ):
                truth[did][pk] = u["version"]

        sync_truth_held(day)
        # Score true end-of-day risk (accepted exposures 0, exploited_day with truth).
        for did, held in truth_held.items():
            crit = state.deployments[did]["criticality"]
            for aid, opened_day in held.items():
                if state.accepted_on(did, aid, day) is not None:
                    continue
                adv = state.advisories[aid]
                told = adv["exploited_day"]
                exp_day = truly_exploited.get(aid, told) if told is None else told
                due = world_4.fix_by(opened_day, adv["severity"])
                total_loss += world_4.weight(crit, adv["severity"], exp_day, day, due)

    return total_loss, max_ms, total_ms


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--seeds", type=int, default=30)
    parser.add_argument("--largest", action="store_true")
    parser.add_argument(
        "--profile",
        default="interrupted",
        choices=("standard", "shared", "staggered", "interrupted", "all"),
    )
    parser.add_argument("--no-check", action="store_true")
    args = parser.parse_args()

    profiles = (
        ("standard", "shared", "staggered", "interrupted")
        if args.profile == "all"
        else (args.profile,)
    )
    for prof in profiles:
        cases = [(f"{prof}:s{s}", world_4.make_quarter(s, profile=prof)) for s in range(1, args.seeds + 1)]
        if args.largest:
            base_prof = "shared" if prof == "interrupted" else prof
            for s in (1, 2, 3):
                spec = world_4.largest(base_prof)
                cases.append((f"{prof}:L{s}", world_4.make_quarter(s, profile=prof, **spec)))
        print(f"\n=== profile: {prof} (LATE={world_4.LATE}, FAILED_SHARE={world_4.FAILED_SHARE}, ACCEPTED_SHARE={world_4.ACCEPTED_SHARE}) ===")
        print(f"{'case':<18} {'policy':>12} {'planner':>12} {'reduction%':>11} {'max_ms':>8} {'avg_ms':>8}")
        wins = 0
        reds: list[float] = []
        worst_ms = 0.0
        for label, q in cases:
            p_loss, _, _ = run_quarter(q, make_plan_policy, check_rules=not args.no_check)
            s_loss, max_ms, tot_ms = run_quarter(q, make_plan, check_rules=not args.no_check)
            red = (1.0 - s_loss / p_loss) * 100.0 if p_loss > 0 else 0.0
            reds.append(red)
            if max_ms > worst_ms:
                worst_ms = max_ms
            if s_loss < p_loss:
                wins += 1
            print(f"{label:<18} {p_loss:>12,} {s_loss:>12,} {red:>10.2f}% {max_ms:>8.1f} {tot_ms/len(q['days']):>8.1f}")
        print(
            f"summary ({prof}): wins={wins}/{len(cases)}, "
            f"mean_red={statistics.mean(reds):.2f}%, median_red={statistics.median(reds):.2f}%, "
            f"min_red={min(reds):.2f}%, max_red={max(reds):.2f}%, worst_max_ms={worst_ms:.1f}"
        )


if __name__ == "__main__":
    main()
