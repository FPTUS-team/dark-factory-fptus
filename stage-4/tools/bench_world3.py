"""Benchmark Stage 3 planner against make_plan_policy on world_3 quarters.

Usage (from stage-3/):
    ~/band-work/starfield-buildathon-2026/.venv/bin/python tools/bench_world3.py [--seeds 20] [--largest] [--profile all]
"""
from __future__ import annotations

import argparse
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
import world_3  # noqa: E402


class _MiniState3:
    """Minimal Stage 3 State matching the Stage 3 module contract."""

    def __init__(self) -> None:
        self.high_day = 0
        self.deployments: dict[str, dict] = {}
        self.releases: dict[tuple[str, str], list[str]] = {}
        self.requires: dict[tuple[tuple[str, str], object], list[tuple[tuple[str, str], dict]]] = {}
        self.yanked: dict[tuple[str, str], set] = {}
        self.freezes: dict[str, list[tuple[int, int]]] = {}
        self.advisories: dict[str, dict] = {}
        self.advisories_by_package: dict[tuple[str, str], list[str]] = {}
        self.exposures: dict[tuple[str, str], dict] = {}
        self.plans: dict[int, dict] = {}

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

    def weight(self, exposure: dict, day: int) -> int:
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

    def _refresh_exposures(self, day: int) -> None:
        old = dict(self.exposures)
        self.exposures.clear()
        for dep_id, dep in self.deployments.items():
            for pk, ver in dep["packages"].items():
                eco, pkg = pk
                for aid in self.advisories_by_package.get(pk, ()):
                    adv = self.advisories[aid]
                    if versions.in_ranges(eco, ver, adv["ranges"]):
                        key = (dep_id, aid)
                        if key in old:
                            exp = dict(old[key])
                            exp["version"] = ver
                        else:
                            exp = {
                                "deployment_id": dep_id,
                                "advisory_id": aid,
                                "ecosystem": eco,
                                "package": pkg,
                                "version": ver,
                                "opened_day": day,
                                "fix_by": world_3.fix_by(day, adv["severity"]),
                            }
                        self.exposures[key] = exp


def _cost(upgrades: list[dict]) -> int:
    grouped = {
        (u["ecosystem"], u["package"], versions.canon(u["ecosystem"], u["version"]))
        for u in upgrades
        if u["ecosystem"] != "plain"
    }
    return len(grouped) + sum(u["ecosystem"] == "plain" for u in upgrades)


def _broken(state: _MiniState3, dep_id: str, upgrades: list[dict]):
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


def _check_rules(state: _MiniState3, day: int, slots: int, upgrades: list[dict], check_rule4: bool = True) -> None:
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

    if check_rule4 and taken < slots:
        # Mirror world_3.World.closing() search.
        for (dep_id, aid), exp in sorted(state.exposures.items()):
            pk = (exp["ecosystem"], exp["package"])
            if (dep_id, pk) in done:
                continue
            dep = state.deployments[dep_id]
            if wd not in dep["windows"] or state.frozen(dep_id, day):
                continue
            running = dep["packages"]
            if pk not in running:
                continue
            ranges = state.advisories[aid]["ranges"]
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
                extra = [{"deployment_id": dep_id, "ecosystem": p[0], "package": p[1], "version": v} for p, v in chosen.items()]
                if _cost(upgrades + extra) > slots:
                    return None
                prob = _broken(state, dep_id, upgrades + extra)
                if prob is None:
                    return extra
                holder, _, target_pk, wanted, _ = prob
                opts = [(target_pk, v) for v in newer(target_pk) if target_pk not in chosen and state.holds(target_pk, v, wanted)]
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
    state = _MiniState3()
    for d in quarter["reset"]["deployments"]:
        pk_map = {tuple(k.split("/")): v for k, v in quarter["initial"].get(d["deployment_id"], {}).items()}
        state.deployments[d["deployment_id"]] = {
            "deployment_id": d["deployment_id"],
            "team_id": d["team_id"],
            "criticality": d["criticality"],
            "windows": list(d["windows"]),
            "packages": pk_map,
            "last_scan_day": 0,
        }

    total_loss = 0
    max_ms = 0.0
    total_ms = 0.0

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
            state.advisories[adv["advisory_id"]] = {
                "advisory_id": adv["advisory_id"],
                "ecosystem": eco,
                "package": adv["package"],
                "ranges": adv["ranges"],
                "severity": adv["severity"],
                "likelihood": adv["likelihood"],
                "published_day": adv["day"],
                "exploited_day": None,
            }
            state.advisories_by_package.setdefault(pk, []).append(adv["advisory_id"])
        for aid in ev["exploited"]:
            state.advisories[aid]["exploited_day"] = day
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
            dep = state.deployments[dc["deployment_id"]]
            for k, v in dc["packages"].items():
                pk = tuple(k.split("/"))
                if v is None:
                    dep["packages"].pop(pk, None)
                else:
                    dep["packages"][pk] = v

        state._refresh_exposures(day)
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
        for u in upgrades:
            state.deployments[u["deployment_id"]]["packages"][(u["ecosystem"], u["package"])] = u["version"]
        state._refresh_exposures(day)
        for exp in state.exposures.values():
            total_loss += state.weight(exp, day)

    return total_loss, max_ms, total_ms


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--seeds", type=int, default=20)
    parser.add_argument("--largest", action="store_true")
    parser.add_argument("--profile", default="standard", choices=("standard", "shared", "staggered", "all"))
    parser.add_argument("--no-check", action="store_true")
    args = parser.parse_args()

    profiles = ("standard", "shared", "staggered") if args.profile == "all" else (args.profile,)
    for prof in profiles:
        cases = [(f"{prof}:s{s}", world_3.make_quarter(s, profile=prof)) for s in range(1, args.seeds + 1)]
        if args.largest:
            for s in (1, 2, 3):
                spec = world_3.largest(prof)
                cases.append((f"{prof}:L{s}", world_3.make_quarter(s, profile=prof, **spec)))
        print(f"\n=== profile: {prof} ===")
        print(f"{'case':<16} {'policy':>12} {'planner':>12} {'reduction%':>11} {'max_ms':>8} {'avg_ms':>8}")
        wins = 0
        for label, q in cases:
            p_loss, _, _ = run_quarter(q, make_plan_policy, check_rules=not args.no_check)
            s_loss, max_ms, tot_ms = run_quarter(q, make_plan, check_rules=not args.no_check)
            red = (1.0 - s_loss / p_loss) * 100.0 if p_loss > 0 else 0.0
            if s_loss < p_loss:
                wins += 1
            print(f"{label:<16} {p_loss:>12,} {s_loss:>12,} {red:>10.2f}% {max_ms:>8.1f} {tot_ms/len(q['days']):>8.1f}")
        print(f"wins ({prof}): {wins}/{len(cases)}")


if __name__ == "__main__":
    main()
