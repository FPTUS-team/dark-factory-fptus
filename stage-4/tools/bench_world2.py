"""Benchmark Stage 2 planner against make_plan_policy on world_2 quarters.

Usage (from stage-2/):
    python3 tools/bench_world2.py [--seeds 20] [--largest]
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
import world_2  # noqa: E402


class _MiniState:
    """Minimal Stage 2 State adapter matching the Stage 2 module contract."""

    def __init__(self) -> None:
        self.high_day = 0
        self.deployments: dict[str, dict] = {}
        self.releases: dict[tuple[str, str], list[str]] = {}
        self.yanked: dict[tuple[str, str], set] = {}
        self.freezes: dict[str, list[tuple[int, int]]] = {}
        self.advisories: dict[str, dict] = {}
        self.advisories_by_package: dict[tuple[str, str], list[str]] = {}
        self.exposures: dict[tuple[str, str], dict] = {}
        self.plans: dict[int, dict] = {}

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
                                "fix_by": world_2.fix_by(day, adv["severity"]),
                            }
                        self.exposures[key] = exp


def _cost(upgrades: list[dict]) -> int:
    grouped = {
        (u["ecosystem"], u["package"], versions.canon(u["ecosystem"], u["version"]))
        for u in upgrades
        if u["ecosystem"] != "plain"
    }
    return len(grouped) + sum(u["ecosystem"] == "plain" for u in upgrades)


def _check_rules(state: _MiniState, day: int, slots: int, upgrades: list[dict]) -> None:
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
        rels = state.releases.get(pk, ())
        if ver not in rels:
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
    if taken < slots:
        for (dep_id, aid), exp in state.exposures.items():
            eco = exp["ecosystem"]
            pkg = exp["package"]
            pk = (eco, pkg)
            if (dep_id, pk) in done:
                continue
            dep = state.deployments[dep_id]
            if wd not in dep["windows"] or state.frozen(dep_id, day):
                continue
            cur_ver = dep["packages"].get(pk)
            if cur_ver is None:
                continue
            yanked = state.yanked.get(pk, ())
            ranges = state.advisories[aid]["ranges"]
            for rel_ver in state.releases.get(pk, ()):
                if versions.canon(eco, rel_ver) in yanked:
                    continue
                if versions.older(eco, cur_ver, rel_ver) and not versions.in_ranges(eco, rel_ver, ranges):
                    raise AssertionError(
                        f"day {day}: Rule 4 violated: {taken}/{slots} used while ({dep_id}, {pk}) -> {rel_ver} closes {aid}"
                    )


def run_quarter(quarter: dict, planner_fn, check_rules: bool = True) -> tuple[int, float, float]:
    state = _MiniState()
    reset = quarter["reset"]
    for d in reset["deployments"]:
        init_pkgs = quarter["initial"].get(d["deployment_id"], {})
        pk_map = {}
        for k, v in init_pkgs.items():
            eco, pkg = k.split("/")
            pk_map[(eco, pkg)] = v
        state.deployments[d["deployment_id"]] = {
            "deployment_id": d["deployment_id"],
            "team_id": d["team_id"],
            "criticality": d["criticality"],
            "windows": list(d["windows"]),
            "packages": pk_map,
            "last_scan_day": 0,
        }

    # Precompute truth exploit days using same hmac key logic as harness?
    # Note: quarter["days"][d]["exploited"] gives actual exploited events on day d.
    total_loss = 0
    max_ms = 0.0
    total_ms = 0.0
    rel_sets: dict[tuple[str, str], list[str]] = {}

    for ev in quarter["days"]:
        day = ev["day"]
        state.high_day = day
        for rel in ev["releases"]:
            pk = (rel.get("ecosystem", "plain"), rel["package"])
            lst = rel_sets.setdefault(pk, [])
            lst.append(rel["version"])
            lst.sort(key=lambda v, e=pk[0]: versions.sort_key(e, v))
            state.releases[pk] = lst
        for adv in ev["advisories"]:
            eco = adv.get("ecosystem", "plain")
            pk = (eco, adv["package"])
            rec = {
                "advisory_id": adv["advisory_id"],
                "ecosystem": eco,
                "package": adv["package"],
                "ranges": adv["ranges"],
                "severity": adv["severity"],
                "likelihood": adv["likelihood"],
                "published_day": adv["day"],
                "exploited_day": None,
            }
            state.advisories[adv["advisory_id"]] = rec
            state.advisories_by_package.setdefault(pk, []).append(adv["advisory_id"])
        for aid in ev["exploited"]:
            state.advisories[aid]["exploited_day"] = day
        for yank in ev.get("yanks", ()):
            eco = yank.get("ecosystem", "plain")
            pk = (eco, yank["package"])
            state.yanked.setdefault(pk, set()).add(versions.canon(eco, yank["version"]))
        for fr in ev.get("freezes", ()):
            state.freezes.setdefault(fr["deployment_id"], []).append((fr["from"], fr["until"]))
        for ch in ev.get("changes", ()):
            dep = state.deployments[ch["deployment_id"]]
            if "criticality" in ch:
                dep["criticality"] = ch["criticality"]
            if "windows" in ch:
                dep["windows"] = list(ch["windows"])
        for dep_chg in ev["deploys"]:
            dep = state.deployments[dep_chg["deployment_id"]]
            for k, v in dep_chg["packages"].items():
                eco, pkg = k.split("/")
                pk = (eco, pkg)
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
            pk = (u["ecosystem"], u["package"])
            state.deployments[u["deployment_id"]]["packages"][pk] = u["version"]
        state._refresh_exposures(day)
        for exp in state.exposures.values():
            total_loss += state.weight(exp, day)

    return total_loss, max_ms, total_ms


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--seeds", type=int, default=20)
    parser.add_argument("--largest", action="store_true")
    parser.add_argument("--no-check", action="store_true")
    args = parser.parse_args()

    cases = [(f"seed={s}", world_2.make_quarter(s)) for s in range(1, args.seeds + 1)]
    if args.largest:
        for s in (1, 2, 3):
            spec = world_2.largest(s)
            cases.append((f"largest({s})", world_2.make_quarter(s, **spec)))

    print(f"{'case':<12} {'policy':>12} {'planner':>12} {'reduction%':>11} {'max_ms':>8} {'avg_ms':>8}")
    wins = 0
    for label, q in cases:
        p_loss, _, _ = run_quarter(q, make_plan_policy, check_rules=not args.no_check)
        s_loss, max_ms, tot_ms = run_quarter(q, make_plan, check_rules=not args.no_check)
        red = (1.0 - s_loss / p_loss) * 100.0 if p_loss > 0 else 0.0
        if s_loss < p_loss:
            wins += 1
        avg_ms = tot_ms / len(q["days"])
        print(f"{label:<12} {p_loss:>12,} {s_loss:>12,} {red:>10.2f}% {max_ms:>8.1f} {avg_ms:>8.1f}")
    print(f"\nwins: {wins}/{len(cases)}")


if __name__ == "__main__":
    main()
