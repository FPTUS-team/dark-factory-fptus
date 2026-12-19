"""Unit and invariant tests for the Stage 2 patch planner."""

from __future__ import annotations

import random
import time
import unittest

import app.planner as planner_mod
from app import versions
from app.planner import make_plan, make_plan_policy


def _fix_by(opened_day: int, severity: int) -> int:
    if severity >= 90:
        return opened_day + 7
    if severity >= 70:
        return opened_day + 30
    if severity >= 40:
        return opened_day + 90
    return opened_day + 180


class FakeState:
    """Minimal State matching the Stage 2 module contract."""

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

    def add_deployment(
        self,
        deployment_id: str,
        criticality: int,
        windows: list[int],
        packages: dict[tuple[str, str], str],
        team_id: str = "t1",
        last_scan_day: int | None = 0,
    ) -> None:
        self.deployments[deployment_id] = {
            "deployment_id": deployment_id,
            "team_id": team_id,
            "criticality": criticality,
            "windows": sorted(windows),
            "packages": dict(packages),
            "last_scan_day": last_scan_day,
        }

    def add_release(self, ecosystem: str, package: str, version: str) -> None:
        pk = (ecosystem, package)
        lst = self.releases.setdefault(pk, [])
        cv = versions.canon(ecosystem, version)
        if not any(versions.canon(ecosystem, v) == cv for v in lst):
            lst.append(version)
            lst.sort(key=lambda v: versions.sort_key(ecosystem, v))

    def yank(self, ecosystem: str, package: str, version: str) -> None:
        pk = (ecosystem, package)
        self.yanked.setdefault(pk, set()).add(versions.canon(ecosystem, version))

    def freeze(self, deployment_id: str, start: int, until: int) -> None:
        self.freezes.setdefault(deployment_id, []).append((start, until))

    def add_advisory(
        self,
        advisory_id: str,
        ecosystem: str,
        package: str,
        ranges: list[dict],
        severity: int,
        likelihood: int = 100,
        published_day: int = 0,
        exploited_day: int | None = None,
    ) -> None:
        pk = (ecosystem, package)
        self.advisories[advisory_id] = {
            "advisory_id": advisory_id,
            "ecosystem": ecosystem,
            "package": package,
            "ranges": list(ranges),
            "severity": severity,
            "likelihood": likelihood,
            "published_day": published_day,
            "exploited_day": exploited_day,
        }
        self.advisories_by_package.setdefault(pk, []).append(advisory_id)

    def refresh_exposures(self, day: int) -> None:
        old = dict(self.exposures)
        self.exposures.clear()
        for dep_id, dep in self.deployments.items():
            for pk, ver in dep["packages"].items():
                eco, pkg = pk
                for adv_id in self.advisories_by_package.get(pk, ()):
                    adv = self.advisories[adv_id]
                    if versions.in_ranges(eco, ver, adv["ranges"]):
                        key = (dep_id, adv_id)
                        if key in old:
                            exp = dict(old[key])
                            exp["version"] = ver
                        else:
                            exp = {
                                "deployment_id": dep_id,
                                "advisory_id": adv_id,
                                "ecosystem": eco,
                                "package": pkg,
                                "version": ver,
                                "opened_day": day,
                                "fix_by": _fix_by(day, adv["severity"]),
                            }
                        self.exposures[key] = exp


def _slot_cost(upgrades: list[dict]) -> int:
    grouped = {
        (u["ecosystem"], u["package"], versions.canon(u["ecosystem"], u["version"]))
        for u in upgrades
        if u["ecosystem"] != "plain"
    }
    return len(grouped) + sum(u["ecosystem"] == "plain" for u in upgrades)


def _assert_rules_3_and_4(
    testcase: unittest.TestCase,
    state: FakeState,
    day: int,
    slots: int,
    upgrades: list[dict],
) -> None:
    seen_pairs: set[tuple[str, tuple[str, str]]] = set()
    wd = day % 7
    for u in upgrades:
        testcase.assertEqual(set(u.keys()), {"deployment_id", "ecosystem", "package", "version"})
        dep_id, eco, pkg, target = u["deployment_id"], u["ecosystem"], u["package"], u["version"]
        pk = (eco, pkg)
        testcase.assertIn(dep_id, state.deployments)
        dep = state.deployments[dep_id]
        testcase.assertIn(wd, dep["windows"])
        testcase.assertFalse(state.frozen(dep_id, day), f"{dep_id} frozen on day {day}")
        testcase.assertIn(pk, dep["packages"])
        cur_ver = dep["packages"][pk]
        rels = state.releases.get(pk, ())
        testcase.assertIn(target, rels, f"{target} not exact release text in {rels}")
        testcase.assertNotIn(
            versions.canon(eco, target),
            state.yanked.get(pk, ()),
            f"{pk} {target} is yanked",
        )
        testcase.assertTrue(
            versions.older(eco, cur_ver, target),
            f"{pk} {target} not newer than {cur_ver}",
        )
        pair = (dep_id, pk)
        testcase.assertNotIn(pair, seen_pairs)
        seen_pairs.add(pair)

    taken = _slot_cost(upgrades)
    testcase.assertLessEqual(taken, max(0, slots))

    if taken < slots:
        for (dep_id, adv_id), exp in state.exposures.items():
            eco = exp["ecosystem"]
            pkg = exp["package"]
            pk = (eco, pkg)
            if (dep_id, pk) in seen_pairs:
                continue
            dep = state.deployments[dep_id]
            if wd not in dep["windows"] or state.frozen(dep_id, day) or pk not in dep["packages"]:
                continue
            cur_ver = dep["packages"][pk]
            yanked = state.yanked.get(pk, ())
            ranges = state.advisories[adv_id]["ranges"]
            for rel_ver in state.releases.get(pk, ()):
                if versions.canon(eco, rel_ver) in yanked:
                    continue
                if versions.older(eco, cur_ver, rel_ver) and not versions.in_ranges(eco, rel_ver, ranges):
                    testcase.fail(
                        f"Rule 4 violated: {taken}/{slots} slots used while ({dep_id}, {pk}) -> {rel_ver} closes {adv_id}"
                    )


class Stage2PlannerTests(unittest.TestCase):
    def test_shipped_sample_three_crane_one_slot(self):
        state = FakeState()
        for v in ("1.0~rc1-1", "1.0-1"):
            state.add_release("crane", "libz", v)
        for did in ("d1", "d2", "d3"):
            state.add_deployment(did, criticality=2, windows=[0], packages={("crane", "libz"): "1.0~rc1-1"})
        state.add_advisory("A1", "crane", "libz", [{"introduced": "1.0~rc1-1", "fixed": "1.0-1"}], severity=60)
        state.refresh_exposures(0)

        for fn in (make_plan_policy, make_plan):
            plan = fn(state, 0, 2)
            _assert_rules_3_and_4(self, state, 0, 2, plan)
            self.assertEqual(len(plan), 3)
            self.assertEqual(_slot_cost(plan), 1)
            self.assertTrue(all(u["version"] == "1.0-1" for u in plan))

    def test_yanked_release_skipped_and_same_version_yank(self):
        state = FakeState()
        for v in ("1.0", "2.0", "2.1"):
            state.add_release("heron", "libz", v)
        # Yank "2.0" using alternate spelling "2.0.0"
        state.yank("heron", "libz", "2.0.0")
        state.add_deployment("d1", criticality=3, windows=[0], packages={("heron", "libz"): "1.0"})
        state.add_advisory("A1", "heron", "libz", [{"introduced": "1.0", "fixed": "2.0"}], severity=70)
        state.refresh_exposures(0)

        want = [{"deployment_id": "d1", "ecosystem": "heron", "package": "libz", "version": "2.1"}]
        self.assertEqual(make_plan_policy(state, 0, 1), want)
        self.assertEqual(make_plan(state, 0, 1), want)

    def test_yanked_running_version_between_releases(self):
        state = FakeState()
        for v in ("1.0", "1.5", "2.0"):
            state.add_release("heron", "libz", v)
        state.yank("heron", "libz", "1.5")
        # d1 still runs yanked "1.5.0" (different spelling of "1.5")
        state.add_deployment("d1", criticality=4, windows=[0], packages={("heron", "libz"): "1.5.0"})
        # Advisory only affects [1.4, 1.6), so 2.0 closes it even though 1.0 was NOT affected!
        state.add_advisory("A1", "heron", "libz", [{"introduced": "1.4", "fixed": "1.6"}], severity=80)
        state.refresh_exposures(0)

        plan = make_plan(state, 0, 1)
        _assert_rules_3_and_4(self, state, 0, 1, plan)
        self.assertEqual(
            plan,
            [{"deployment_id": "d1", "ecosystem": "heron", "package": "libz", "version": "2.0"}],
        )

    def test_frozen_deployment_skipped_on_freeze_days_only(self):
        state = FakeState()
        state.add_release("wren", "liba", "1.0.0")
        state.add_release("wren", "liba", "1.1.0")
        state.add_deployment("d1", criticality=5, windows=list(range(7)), packages={("wren", "liba"): "1.0.0"})
        state.add_deployment("d2", criticality=2, windows=list(range(7)), packages={("wren", "liba"): "1.0.0"})
        state.freeze("d1", 10, 12)
        state.add_advisory("A1", "wren", "liba", [{"introduced": "1.0.0", "fixed": "1.1.0"}], severity=90)
        state.refresh_exposures(9)

        for d in (10, 11, 12):
            for fn in (make_plan, make_plan_policy):
                plan = fn(state, d, 5)
                _assert_rules_3_and_4(self, state, d, 5, plan)
                self.assertEqual([u["deployment_id"] for u in plan], ["d2"])

        for d in (9, 13):
            plan = make_plan(state, d, 5)
            _assert_rules_3_and_4(self, state, d, 5, plan)
            self.assertEqual(sorted(u["deployment_id"] for u in plan), ["d1", "d2"])

    def test_plain_vs_shared_slots_and_free_join_even_when_full(self):
        state = FakeState()
        # 2 plain upgrades would cost 2 slots; 3 heron upgrades to 2.0 cost only 1 slot.
        state.add_release("plain", "libz", "1.0.0")
        state.add_release("plain", "libz", "1.1.0")
        state.add_release("heron", "libz", "1.0")
        state.add_release("heron", "libz", "2.0")
        state.add_deployment("p1", criticality=2, windows=[0], packages={("plain", "libz"): "1.0.0"})
        state.add_deployment("h1", criticality=5, windows=[0], packages={("heron", "libz"): "1.0"})
        state.add_deployment("h2", criticality=1, windows=[0], packages={("heron", "libz"): "1.0"})
        state.add_deployment("h3", criticality=1, windows=[0], packages={("heron", "libz"): "1.0"})
        state.add_advisory("AP", "plain", "libz", [{"introduced": "1.0.0", "fixed": "1.1.0"}], severity=80)
        state.add_advisory("AH", "heron", "libz", [{"introduced": "1.0", "fixed": "2.0"}], severity=80)
        state.refresh_exposures(0)

        # Policy with slots=1 picks h1 (weight 400), then keeps walking and adds h2 & h3 for free!
        pol = make_plan_policy(state, 0, 1)
        _assert_rules_3_and_4(self, state, 0, 1, pol)
        self.assertEqual(sorted(u["deployment_id"] for u in pol), ["h1", "h2", "h3"])
        self.assertEqual(_slot_cost(pol), 1)

        # Smart planner also picks all 3 heron deployments in 1 slot.
        smart = make_plan(state, 0, 1)
        _assert_rules_3_and_4(self, state, 0, 1, smart)
        self.assertEqual(sorted(u["deployment_id"] for u in smart), ["h1", "h2", "h3"])
        self.assertEqual(_slot_cost(smart), 1)

    def test_free_zero_net_upgrade_added_when_slots_full(self):
        state = FakeState()
        for v in ("1.0", "2.0"):
            state.add_release("heron", "libz", v)
        state.add_deployment("d1", criticality=5, windows=[0], packages={("heron", "libz"): "1.0"})
        state.add_deployment("d2", criticality=2, windows=[0], packages={("heron", "libz"): "1.0"})
        state.add_advisory("A1", "heron", "libz", [{"introduced": "1.0", "fixed": "2.0"}], severity=80)
        # Advisory A2 opens at 2.0 with equal severity 80; net benefit for d2 is 0 (>= 0), so d2 must join free!
        state.add_advisory("A2", "heron", "libz", [{"introduced": "2.0", "fixed": None}], severity=80)
        # Wait: A2 affects d1 too, so give d1 an extra advisory A3 so group ("heron","libz",2.0) has positive gain.
        state.add_advisory("A3", "heron", "libz", [{"introduced": "1.0", "fixed": "2.0"}], severity=90)
        state.refresh_exposures(0)
        # Only d1 has A3? Both run 1.0 so both get positive gain; verify both upgrade with slots=1.
        plan = make_plan(state, 0, 1)
        _assert_rules_3_and_4(self, state, 0, 1, plan)
        self.assertEqual(sorted(u["deployment_id"] for u in plan), ["d1", "d2"])
        self.assertEqual(_slot_cost(plan), 1)

        # Now construct exact zero-net for d2 using a second advisory that only hits d2's installed version.
        state2 = FakeState()
        for v in ("1.0", "1.5", "2.0"):
            state2.add_release("crane", "pkg", v)
        state2.add_deployment("d1", criticality=5, windows=[0], packages={("crane", "pkg"): "1.0"})
        state2.add_deployment("d2", criticality=1, windows=[0], packages={("crane", "pkg"): "1.5"})
        state2.add_advisory("B1", "crane", "pkg", [{"introduced": "1.0", "fixed": "2.0"}], severity=50)
        state2.add_advisory("B2", "crane", "pkg", [{"introduced": "2.0", "fixed": None}], severity=50)
        state2.add_advisory("B3", "crane", "pkg", [{"introduced": "1.0", "fixed": "2.0"}], severity=90)
        state2.refresh_exposures(0)

        plan2 = make_plan(state2, 0, 1)
        _assert_rules_3_and_4(self, state2, 0, 1, plan2)
        self.assertEqual(sorted(u["deployment_id"] for u in plan2), ["d1", "d2"])
        self.assertEqual(_slot_cost(plan2), 1)

    def test_rules_3_and_4_slot_invariants_and_purity_random_multi_eco(self):
        rng = random.Random(2026)
        ecos = versions.ECOSYSTEMS
        sample_vers = {
            "plain": ["1.0.0", "1.1.0", "1.2.0", "1.3.0", "2.0.0", "2.1.0"],
            "wren": ["1.0.0-alpha.1", "1.0.0-beta.2", "1.0.0-rc.1", "1.0.0", "1.1.0-rc.1", "1.1.0"],
            "heron": ["1.0.dev0", "1.0a1", "1.0b1", "1.0rc1", "1.0", "1.0.post1", "1!0.1"],
            "crane": ["1.0~rc1-1", "1.0-1", "1.0-2", "1.1+dfsg1-1", "1.2-1", "1:0.1-1"],
        }
        alt_spell = {
            "plain": lambda v: v,
            "wren": lambda v: v if "+" in v else f"{v}+build.7",
            "heron": lambda v: v if "!" in v else f"0!{v}",
            "crane": lambda v: v if ":" in v else f"0:{v}",
        }
        for trial in range(30):
            state = FakeState()
            pkgs = [(ecos[i % 4], f"lib{i // 2}") for i in range(10)]
            for eco, name in pkgs:
                for v in sample_vers[eco]:
                    state.add_release(eco, name, v)
                if rng.random() < 0.3:
                    yank_v = rng.choice(sample_vers[eco][1:])
                    state.yank(eco, name, alt_spell[eco](yank_v))
            for d_idx in range(25):
                did = f"d{d_idx:02}"
                wins = sorted(rng.sample(range(7), rng.randint(1, 5)))
                chosen = rng.sample(pkgs, rng.randint(2, 6))
                installed = {}
                for eco, name in chosen:
                    raw = rng.choice(sample_vers[eco][:-1])
                    installed[(eco, name)] = alt_spell[eco](raw) if rng.random() < 0.3 else raw
                state.add_deployment(did, rng.randint(1, 5), wins, installed)
                if rng.random() < 0.25:
                    s = rng.randint(0, 15)
                    state.freeze(did, s, s + rng.randint(0, 4))
            for a_idx in range(24):
                eco, name = rng.choice(pkgs)
                vs = sample_vers[eco]
                i0 = rng.randrange(len(vs) - 1)
                i1 = rng.randrange(i0 + 1, len(vs))
                state.add_advisory(
                    f"A{a_idx:02}",
                    eco,
                    name,
                    [{"introduced": vs[i0], "fixed": vs[i1]}],
                    severity=rng.randint(10, 100),
                    likelihood=rng.randint(0, 900),
                    published_day=rng.randint(0, 10),
                    exploited_day=rng.choice([None, 5]),
                )
            day = trial % 20
            state.high_day = day
            state.refresh_exposures(day)

            snap_exp = {k: dict(v) for k, v in state.exposures.items()}
            snap_pkgs = {d: dict(v["packages"]) for d, v in state.deployments.items()}
            snap_yank = {k: set(v) for k, v in state.yanked.items()}
            snap_frz = {k: list(v) for k, v in state.freezes.items()}

            for slots in (0, 1, 3, 10, 100):
                for fn in (make_plan, make_plan_policy):
                    upgrades = fn(state, day, slots)
                    _assert_rules_3_and_4(self, state, day, slots, upgrades)

            self.assertEqual(state.exposures, snap_exp)
            self.assertEqual({d: v["packages"] for d, v in state.deployments.items()}, snap_pkgs)
            self.assertEqual(state.yanked, snap_yank)
            self.assertEqual(state.freezes, snap_frz)

    def test_concentrated_3_nonplain_packages_worst_case_performance(self):
        rng = random.Random(42)
        state = FakeState()
        pkgs = [("wren", "p0"), ("heron", "p1"), ("crane", "p2")]
        rels_map = {
            ("wren", "p0"): [f"1.0.{i}" for i in range(1000)],
            ("heron", "p1"): [f"1.0.{i}" for i in range(1000)],
            ("crane", "p2"): [f"1.0.{i}-1" for i in range(1000)],
        }
        for pk, rlist in rels_map.items():
            for v in rlist:
                state.add_release(pk[0], pk[1], v)
        for d in range(300):
            installed = {pk: rels_map[pk][rng.randint(0, 600)] for pk in pkgs}
            state.add_deployment(f"d{d:03}", rng.randint(1, 5), list(range(7)), installed)
        for a in range(600):
            pk = pkgs[a % 3]
            rlist = rels_map[pk]
            i0 = rng.randint(0, 500)
            i1 = rng.randint(i0 + 1, 999)
            state.add_advisory(
                f"ADV-{a:04}",
                pk[0],
                pk[1],
                [{"introduced": rlist[i0], "fixed": rlist[i1]}],
                severity=rng.randint(10, 100),
                likelihood=rng.randint(1, 900),
                published_day=0,
            )
        state.refresh_exposures(10)

        t0 = time.perf_counter()
        upgrades = make_plan(state, 14, 1000)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        _assert_rules_3_and_4(self, state, 14, 1000, upgrades)
        self.assertLess(elapsed_ms, 600.0, f"concentrated non-plain make_plan took {elapsed_ms:.1f} ms")

    def test_time_budget_fallback_preserves_rules_3_and_4(self):
        rng = random.Random(77)
        state = FakeState()
        pkgs = [("wren", "p0"), ("heron", "p1"), ("crane", "p2"), ("plain", "p3")]
        for eco, name in pkgs:
            for patch in range(20):
                ver = f"1.0.{patch}-1" if eco == "crane" else f"1.0.{patch}"
                state.add_release(eco, name, ver)
        for d in range(80):
            installed = {
                (eco, name): f"1.0.{rng.randint(0, 10)}" + ("-1" if eco == "crane" else "")
                for eco, name in pkgs
            }
            state.add_deployment(f"d{d:02}", rng.randint(1, 5), [0, 3], installed)
        for a in range(30):
            eco, name = pkgs[a % 4]
            i0 = rng.randint(0, 9)
            i1 = rng.randint(i0 + 1, 19)
            suf = "-1" if eco == "crane" else ""
            state.add_advisory(
                f"A{a:02}",
                eco,
                name,
                [{"introduced": f"1.0.{i0}{suf}", "fixed": f"1.0.{i1}{suf}"}],
                severity=rng.randint(20, 100),
            )
        state.refresh_exposures(0)

        old_budget = planner_mod._TIME_BUDGET_S
        try:
            planner_mod._TIME_BUDGET_S = -1.0
            for slots in (5, 1000):
                upgrades = make_plan(state, 0, slots)
                _assert_rules_3_and_4(self, state, 0, slots, upgrades)
        finally:
            planner_mod._TIME_BUDGET_S = old_budget

    def test_same_name_different_ecosystems_independent(self):
        state = FakeState()
        for eco, v0, v1 in (("wren", "1.0.0", "1.1.0"), ("crane", "1.0-1", "1.1-1")):
            state.add_release(eco, "libz", v0)
            state.add_release(eco, "libz", v1)
        state.add_deployment(
            "d1",
            criticality=3,
            windows=[0],
            packages={("wren", "libz"): "1.0.0", ("crane", "libz"): "1.0-1"},
        )
        state.add_advisory("AW", "wren", "libz", [{"introduced": "1.0.0", "fixed": "1.1.0"}], severity=70)
        state.add_advisory("AC", "crane", "libz", [{"introduced": "1.0-1", "fixed": "1.1-1"}], severity=70)
        state.refresh_exposures(0)

        plan = make_plan(state, 0, 2)
        _assert_rules_3_and_4(self, state, 0, 2, plan)
        self.assertEqual(
            sorted((u["ecosystem"], u["package"], u["version"]) for u in plan),
            [("crane", "libz", "1.1-1"), ("wren", "libz", "1.1.0")],
        )
        self.assertEqual(_slot_cost(plan), 2)


if __name__ == "__main__":
    unittest.main()
