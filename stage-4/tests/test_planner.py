"""Unit and invariant tests for the Stage 4 patch planner (with revisions & acceptances)."""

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


class FakeState3:
    """Minimal State matching the Stage 4 module contract (compatible with Stage 3 tests)."""

    def __init__(self) -> None:
        self.high_day = 0
        self.deployments: dict[str, dict] = {}
        self.releases: dict[tuple[str, str], list[str]] = {}
        self.requires: dict[tuple[tuple[str, str], object], list[tuple[tuple[str, str], dict]]] = {}
        self.yanked: dict[tuple[str, str], set] = {}
        self.freezes: dict[str, list[tuple[int, int]]] = {}
        self.advisories: dict[str, dict] = {}
        self.advisories_by_package: dict[tuple[str, str], list[str]] = {}
        self.acceptances: dict[tuple[str, str], list[tuple[int, int]]] = {}
        self.exposures: dict[tuple[str, str], dict] = {}
        self.plans: dict[int, dict] = {}

    def accepted_on(self, dep_id: str, adv_id: str, day: int) -> int | None:
        best = None
        for start, until in self.acceptances.get((dep_id, adv_id), ()):
            if start <= day <= until:
                if best is None or until > best:
                    best = until
        return best

    def accept(self, dep_id: str, adv_id: str, start: int, until: int) -> None:
        self.acceptances.setdefault((dep_id, adv_id), []).append((start, until))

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

    def add_release(
        self,
        ecosystem: str,
        package: str,
        version: str,
        requires: list[tuple[str, dict]] | None = None,
    ) -> None:
        pk = (ecosystem, package)
        lst = self.releases.setdefault(pk, [])
        cv = versions.canon(ecosystem, version)
        if not any(versions.canon(ecosystem, v) == cv for v in lst):
            lst.append(version)
            lst.sort(key=lambda v: versions.sort_key(ecosystem, v))
        self.requires[(pk, cv)] = [((ecosystem, dep_name), dict(rng)) for dep_name, rng in (requires or ())]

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
        amended_day: int | None = None,
        withdrawn_day: int | None = None,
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
            "amended_day": amended_day,
            "withdrawn_day": withdrawn_day,
        }
        if withdrawn_day is None:
            self.advisories_by_package.setdefault(pk, []).append(advisory_id)

    def amend_advisory(
        self,
        advisory_id: str,
        day: int,
        ranges: list[dict] | None = None,
        severity: int | None = None,
    ) -> None:
        adv = self.advisories[advisory_id]
        if ranges is not None:
            adv["ranges"] = list(ranges)
        if severity is not None:
            adv["severity"] = severity
        adv["amended_day"] = day
        self.refresh_exposures(day)

    def withdraw_advisory(self, advisory_id: str, day: int) -> None:
        adv = self.advisories[advisory_id]
        adv["withdrawn_day"] = day
        pk = (adv["ecosystem"], adv["package"])
        lst = self.advisories_by_package.get(pk)
        if lst and advisory_id in lst:
            lst.remove(advisory_id)
        self.refresh_exposures(day)

    def refresh_exposures(self, day: int) -> None:
        old = dict(self.exposures)
        self.exposures.clear()
        for dep_id, dep in self.deployments.items():
            for pk, ver in dep["packages"].items():
                eco, pkg = pk
                for adv_id in self.advisories_by_package.get(pk, ()):
                    adv = self.advisories[adv_id]
                    if adv.get("withdrawn_day") is not None:
                        continue
                    if versions.in_ranges(eco, ver, adv["ranges"]):
                        key = (dep_id, adv_id)
                        if key in old:
                            exp = dict(old[key])
                            exp["version"] = ver
                            exp["fix_by"] = _fix_by(exp["opened_day"], adv["severity"])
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


def _broken(state: FakeState3, dep_id: str, upgrades: list[dict]):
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


def _assert_rules_3_and_4(
    testcase: unittest.TestCase,
    state: FakeState3,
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
        testcase.assertFalse(state.frozen(dep_id, day))
        testcase.assertIn(pk, dep["packages"])
        cur_ver = dep["packages"][pk]
        rels = state.releases.get(pk, ())
        testcase.assertIn(target, rels)
        testcase.assertNotIn(versions.canon(eco, target), state.yanked.get(pk, ()))
        testcase.assertTrue(versions.older(eco, cur_ver, target))
        pair = (dep_id, pk)
        testcase.assertNotIn(pair, seen_pairs)
        seen_pairs.add(pair)

    taken = _slot_cost(upgrades)
    testcase.assertLessEqual(taken, max(0, slots))

    for dep_id in sorted({u["deployment_id"] for u in upgrades}):
        prob = _broken(state, dep_id, upgrades)
        testcase.assertIsNone(prob, f"Rule 3 broken requirement on {dep_id}: {prob}")

    if taken < slots:
        for (dep_id, adv_id), exp in sorted(state.exposures.items()):
            if state.accepted_on(dep_id, adv_id, day) is not None:
                continue
            pk = (exp["ecosystem"], exp["package"])
            if (dep_id, pk) in seen_pairs:
                continue
            dep = state.deployments[dep_id]
            if wd not in dep["windows"] or state.frozen(dep_id, day) or pk not in dep["packages"]:
                continue
            running = dep["packages"]
            ranges = state.advisories[adv_id]["ranges"]
            yp = state.yanked.get(pk, ())
            targets = [
                v for v in state.releases.get(pk, ())
                if versions.canon(pk[0], v) not in yp
                and versions.older(pk[0], running[pk], v)
                and not versions.in_ranges(pk[0], v, ranges)
            ]
            if not targets:
                continue
            seen = set()

            def newer(p):
                y = state.yanked.get(p, ())
                return [
                    v for v in state.releases.get(p, ())
                    if (dep_id, p) not in seen_pairs and p in running
                    and versions.canon(p[0], v) not in y
                    and versions.older(p[0], running[p], v)
                ]

            def search(chosen: dict):
                key = frozenset(chosen.items())
                if key in seen:
                    return None
                seen.add(key)
                if len(seen) > 3000:
                    return None
                extra = [
                    {"deployment_id": dep_id, "ecosystem": p[0], "package": p[1], "version": v}
                    for p, v in chosen.items()
                ]
                if _slot_cost(upgrades + extra) > slots:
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
                    testcase.fail(
                        f"Rule 4 violated: {taken}/{slots} used while {found} closes {dep_id}/{adv_id}"
                    )


class Stage3PlannerTests(unittest.TestCase):
    def test_shipped_sample_respects_api_range(self):
        state = FakeState3()
        state.add_release("wren", "libz", "1.0.0")
        state.add_release("wren", "libz", "1.1.0")
        state.add_release("wren", "libz", "2.0.0")
        state.add_release("wren", "api", "1.0.0", [("libz", {"introduced": "1.0.0", "fixed": "2.0.0"})])
        state.add_deployment("d1", 3, [0], {("wren", "libz"): "1.0.0", ("wren", "api"): "1.0.0"})
        state.add_advisory("A1", "wren", "libz", [{"introduced": "1.0.0", "fixed": "1.1.0"}], severity=80)
        state.refresh_exposures(0)

        want = [{"deployment_id": "d1", "ecosystem": "wren", "package": "libz", "version": "1.1.0"}]
        self.assertEqual(make_plan_policy(state, 0, 1), want)
        plan = make_plan(state, 0, 1)
        _assert_rules_3_and_4(self, state, 0, 1, plan)
        self.assertEqual(plan, want)

    def test_spec_api_worker_libz_example_3_and_2_slots(self):
        state = FakeState3()
        for v in ("1.0.0", "1.1.0", "2.0.0"):
            state.add_release("wren", "libz", v)
        state.add_release("wren", "api", "1.0.0", [("libz", {"introduced": None, "fixed": "1.1.0"})])
        state.add_release("wren", "api", "2.0.0", [("libz", {"introduced": "1.1.0", "fixed": None})])
        state.add_release("wren", "worker", "1.0.0", [("libz", {"introduced": None, "fixed": "1.1.0"})])
        state.add_release("wren", "worker", "2.0.0", [("libz", {"introduced": "1.1.0", "fixed": "2.0.0"})])
        state.add_deployment(
            "d1",
            criticality=3,
            windows=[0],
            packages={("wren", "libz"): "1.0.0", ("wren", "api"): "1.0.0", ("wren", "worker"): "1.0.0"},
        )
        state.add_advisory("A1", "wren", "libz", [{"introduced": None, "fixed": "1.1.0"}], severity=80)
        state.refresh_exposures(0)

        # With 3 slots, both clients must move to 2.0.0 and libz to 1.1.0 (NOT 2.0.0!).
        want = [
            {"deployment_id": "d1", "ecosystem": "wren", "package": "api", "version": "2.0.0"},
            {"deployment_id": "d1", "ecosystem": "wren", "package": "libz", "version": "1.1.0"},
            {"deployment_id": "d1", "ecosystem": "wren", "package": "worker", "version": "2.0.0"},
        ]
        for fn in (make_plan_policy, make_plan):
            plan = sorted(fn(state, 0, 3), key=lambda u: u["package"])
            _assert_rules_3_and_4(self, state, 0, 3, plan)
            self.assertEqual(plan, want)

        # With 2 slots, no valid set fits and the exposure stays open.
        for fn in (make_plan_policy, make_plan):
            plan = fn(state, 0, 2)
            _assert_rules_3_and_4(self, state, 0, 2, plan)
            self.assertEqual(plan, [])

    def test_frozen_and_yanked_combined_with_requirements(self):
        state = FakeState3()
        for v in ("1.0.0", "1.1.0", "1.2.0"):
            state.add_release("wren", "libz", v)
        state.add_release("wren", "api", "1.0.0", [("libz", {"introduced": None, "fixed": "1.1.0"})])
        state.add_release("wren", "api", "2.0.0", [("libz", {"introduced": "1.1.0", "fixed": None})])
        # Yank api 2.0.0 — now libz cannot be upgraded on d1 or d2!
        state.yank("wren", "api", "2.0.0+build.1")
        state.add_deployment("d1", 5, [0], {("wren", "libz"): "1.0.0", ("wren", "api"): "1.0.0"})
        state.add_advisory("A1", "wren", "libz", [{"introduced": None, "fixed": "1.1.0"}], severity=90)
        state.refresh_exposures(0)

        for fn in (make_plan_policy, make_plan):
            plan = fn(state, 0, 5)
            _assert_rules_3_and_4(self, state, 0, 5, plan)
            self.assertEqual(plan, [])

        # Release api 2.1.0 (not yanked) and freeze d1 -> d1 stays skipped, d2 gets co-upgrade!
        state.add_release("wren", "api", "2.1.0", [("libz", {"introduced": "1.1.0", "fixed": None})])
        state.add_deployment("d2", 2, [0], {("wren", "libz"): "1.0.0", ("wren", "api"): "1.0.0"})
        state.freeze("d1", 0, 0)
        state.refresh_exposures(0)

        for fn in (make_plan_policy, make_plan):
            plan = fn(state, 0, 5)
            _assert_rules_3_and_4(self, state, 0, 5, plan)
            self.assertEqual({u["deployment_id"] for u in plan}, {"d2"})
            self.assertEqual({(u["package"], u["version"]) for u in plan} & {("api", "2.1.0")}, {("api", "2.1.0")})

    def test_bundle_wave_pooled_across_deployments(self):
        state = FakeState3()
        # 5 deployments share {wren/lib, wren/api, wren/worker} bundle (3 slots total, 5*300 = 1500 -> 500/slot).
        # Meanwhile 1 plain deployment has 400/slot. Bundle must win with 3 slots!
        state.add_release("wren", "lib", "1.0.0")
        state.add_release("wren", "lib", "1.1.0")
        state.add_release("wren", "api", "1.0.0", [("lib", {"introduced": None, "fixed": "1.1.0"})])
        state.add_release("wren", "api", "2.0.0", [("lib", {"introduced": "1.1.0", "fixed": None})])
        state.add_release("wren", "worker", "1.0.0", [("lib", {"introduced": None, "fixed": "1.1.0"})])
        state.add_release("wren", "worker", "2.0.0", [("lib", {"introduced": "1.1.0", "fixed": None})])
        state.add_release("plain", "solo", "1.0.0")
        state.add_release("plain", "solo", "1.1.0")

        for i in range(5):
            state.add_deployment(
                f"b{i}",
                criticality=3,
                windows=[0],
                packages={("wren", "lib"): "1.0.0", ("wren", "api"): "1.0.0", ("wren", "worker"): "1.0.0"},
            )
        state.add_deployment("p0", criticality=5, windows=[0], packages={("plain", "solo"): "1.0.0"})
        state.add_advisory("AB", "wren", "lib", [{"introduced": None, "fixed": "1.1.0"}], severity=100)
        state.add_advisory("AP", "plain", "solo", [{"introduced": None, "fixed": "1.1.0"}], severity=80)
        state.refresh_exposures(0)

        plan = make_plan(state, 0, 3)
        _assert_rules_3_and_4(self, state, 0, 3, plan)
        self.assertEqual(_slot_cost(plan), 3)
        self.assertEqual(len({u["deployment_id"] for u in plan}), 5)
        self.assertNotIn("p0", {u["deployment_id"] for u in plan})

    def test_random_fleets_with_requirements_rules_3_4_and_purity(self):
        rng = random.Random(3030)
        ecos = versions.ECOSYSTEMS
        ladders = {
            "plain": ["1.0.0", "1.1.0", "1.2.0", "2.0.0", "2.1.0"],
            "wren": ["1.0.0-rc.1", "1.0.0", "1.1.0", "2.0.0-rc.1", "2.0.0"],
            "heron": ["1.0a1", "1.0", "1.1", "2.0", "1!0.1"],
            "crane": ["1.0~rc1-1", "1.0-1", "1.1-1", "2.0-1", "1:0.1-1"],
        }
        for trial in range(25):
            state = FakeState3()
            pkgs = [(ecos[i % 4], f"p{i}") for i in range(10)]
            by_eco: dict[str, list[str]] = {}
            for eco, name in pkgs:
                by_eco.setdefault(eco, []).append(name)
            for eco, name in pkgs:
                vs = ladders[eco]
                peers = [p for p in by_eco[eco] if p != name]
                for vi, v in enumerate(vs):
                    reqs = []
                    if peers and rng.random() < 0.5:
                        dep_name = rng.choice(peers)
                        dvs = ladders[eco]
                        if vi < len(dvs) - 1 and rng.random() < 0.6:
                            reqs.append((dep_name, {"introduced": None, "fixed": dvs[vi + 1]}))
                        else:
                            reqs.append((dep_name, {"introduced": dvs[0], "fixed": None}))
                    state.add_release(eco, name, v, reqs)
                if rng.random() < 0.25:
                    state.yank(eco, name, rng.choice(vs[1:]))

            for d_idx in range(15):
                did = f"d{d_idx:02}"
                wins = sorted(rng.sample(range(7), rng.randint(1, 5)))
                chosen = rng.sample(pkgs, rng.randint(2, 5))
                installed = {pk: rng.choice(ladders[pk[0]][:-1]) for pk in chosen}
                state.add_deployment(did, rng.randint(1, 5), wins, installed)
                if rng.random() < 0.2:
                    s = rng.randint(0, 15)
                    state.freeze(did, s, s + rng.randint(0, 3))

            for a_idx in range(16):
                eco, name = rng.choice(pkgs)
                vs = ladders[eco]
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

            day = trial % 15
            state.high_day = day
            state.refresh_exposures(day)
            snap_exp = {k: dict(v) for k, v in state.exposures.items()}
            snap_pkgs = {d: dict(v["packages"]) for d, v in state.deployments.items()}
            for slots in (0, 1, 2, 4, 20):
                for fn in (make_plan, make_plan_policy):
                    ups = fn(state, day, slots)
                    _assert_rules_3_and_4(self, state, day, slots, ups)
            self.assertEqual(state.exposures, snap_exp)
            self.assertEqual({d: v["packages"] for d, v in state.deployments.items()}, snap_pkgs)

    def test_deep_requirement_chain_worst_case_performance(self):
        """Spec max volume with depth-3 requirement chains (up to 10 requires each), slots=1000."""
        rng = random.Random(99)
        state = FakeState3()
        # 4 layers of packages (depth 3: L3 -> L2 -> L1 -> L0), all in non-plain ecosystems!
        pkgs_by_layer = [
            [("wren", f"l0-{i}") for i in range(10)],
            [("wren", f"l1-{i}") for i in range(10)],
            [("wren", f"l2-{i}") for i in range(10)],
            [("wren", f"l3-{i}") for i in range(10)],
        ]
        all_pkgs = [pk for layer in pkgs_by_layer for pk in layer]
        for layer_idx, layer in enumerate(pkgs_by_layer):
            for eco, name in layer:
                for patch in range(25):
                    reqs = []
                    if layer_idx > 0:
                        for _, dep_name in pkgs_by_layer[layer_idx - 1]:
                            # Require at least the current patch generation (tight dependency chain!).
                            reqs.append((dep_name, {"introduced": f"1.0.{min(patch, 20)}", "fixed": None}))
                    state.add_release(eco, name, f"1.0.{patch}", reqs)

        for d in range(300):
            chosen = rng.sample(all_pkgs, 20)
            installed = {pk: f"1.0.{rng.randint(0, 15)}" for pk in chosen}
            state.add_deployment(f"d{d:03}", rng.randint(1, 5), list(range(7)), installed)

        for a in range(300):
            eco, name = all_pkgs[a % len(all_pkgs)]
            i0 = rng.randint(0, 10)
            i1 = rng.randint(i0 + 1, 24)
            state.add_advisory(
                f"ADV-{a:04}",
                eco,
                name,
                [{"introduced": f"1.0.{i0}", "fixed": f"1.0.{i1}"}],
                severity=rng.randint(10, 100),
                likelihood=rng.randint(1, 900),
            )
        state.refresh_exposures(10)

        t0 = time.perf_counter()
        ups = make_plan(state, 14, 1000)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        # Check Rule 3 + slot cost (full Rule 4 check is run in random test; here verify under 1s and fast!).
        self.assertLessEqual(_slot_cost(ups), 1000)
        for did in {u["deployment_id"] for u in ups}:
            self.assertIsNone(_broken(state, did, ups))
        self.assertLess(elapsed_ms, 400.0, f"deep chain make_plan took {elapsed_ms:.1f} ms")

    def test_time_budget_fallback_preserves_rules_3_and_4(self):
        state = FakeState3()
        for v in ("1.0.0", "1.1.0", "2.0.0"):
            state.add_release("wren", "libz", v)
        state.add_release("wren", "api", "1.0.0", [("libz", {"introduced": None, "fixed": "1.1.0"})])
        state.add_release("wren", "api", "2.0.0", [("libz", {"introduced": "1.1.0", "fixed": None})])
        for i in range(40):
            state.add_deployment(f"d{i:02}", 3, [0], {("wren", "libz"): "1.0.0", ("wren", "api"): "1.0.0"})
        state.add_advisory("A1", "wren", "libz", [{"introduced": None, "fixed": "1.1.0"}], severity=70)
        state.refresh_exposures(0)

        old = planner_mod._TIME_BUDGET_S
        try:
            planner_mod._TIME_BUDGET_S = -1.0
            for slots in (1, 2, 10):
                ups = make_plan(state, 0, slots)
                _assert_rules_3_and_4(self, state, 0, slots, ups)
        finally:
            planner_mod._TIME_BUDGET_S = old

    def test_3_crane_one_slot_and_yanked_skip(self):
        state = FakeState3()
        for v in ("1.0~rc1-1", "1.0-1", "1.1-1"):
            state.add_release("crane", "libz", v)
        state.yank("crane", "libz", "0:1.0-1")
        for did in ("d1", "d2", "d3"):
            state.add_deployment(did, 2, [0], {("crane", "libz"): "1.0~rc1-1"})
        state.add_advisory("A1", "crane", "libz", [{"introduced": "1.0~rc1-1", "fixed": "1.0-1"}], severity=60)
        state.refresh_exposures(0)

        for fn in (make_plan_policy, make_plan):
            plan = fn(state, 0, 2)
            _assert_rules_3_and_4(self, state, 0, 2, plan)
            self.assertEqual(len(plan), 3)
            self.assertEqual(_slot_cost(plan), 1)
            self.assertTrue(all(u["version"] == "1.1-1" for u in plan))

    # --- Restored Stage 2 regression tests (Stage 2 rules still apply in Stage 3) ---

    def test_shipped_sample_three_crane_one_slot(self):
        state = FakeState3()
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
        state = FakeState3()
        for v in ("1.0", "2.0", "2.1"):
            state.add_release("heron", "libz", v)
        state.yank("heron", "libz", "2.0.0")
        state.add_deployment("d1", criticality=3, windows=[0], packages={("heron", "libz"): "1.0"})
        state.add_advisory("A1", "heron", "libz", [{"introduced": "1.0", "fixed": "2.0"}], severity=70)
        state.refresh_exposures(0)

        want = [{"deployment_id": "d1", "ecosystem": "heron", "package": "libz", "version": "2.1"}]
        self.assertEqual(make_plan_policy(state, 0, 1), want)
        self.assertEqual(make_plan(state, 0, 1), want)

    def test_yanked_running_version_between_releases(self):
        state = FakeState3()
        for v in ("1.0", "1.5", "2.0"):
            state.add_release("heron", "libz", v)
        state.yank("heron", "libz", "1.5")
        state.add_deployment("d1", criticality=4, windows=[0], packages={("heron", "libz"): "1.5.0"})
        state.add_advisory("A1", "heron", "libz", [{"introduced": "1.4", "fixed": "1.6"}], severity=80)
        state.refresh_exposures(0)

        plan = make_plan(state, 0, 1)
        _assert_rules_3_and_4(self, state, 0, 1, plan)
        self.assertEqual(
            plan,
            [{"deployment_id": "d1", "ecosystem": "heron", "package": "libz", "version": "2.0"}],
        )

    def test_frozen_deployment_skipped_on_freeze_days_only(self):
        state = FakeState3()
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
        state = FakeState3()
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

        pol = make_plan_policy(state, 0, 1)
        _assert_rules_3_and_4(self, state, 0, 1, pol)
        self.assertEqual(sorted(u["deployment_id"] for u in pol), ["h1", "h2", "h3"])
        self.assertEqual(_slot_cost(pol), 1)

        smart = make_plan(state, 0, 1)
        _assert_rules_3_and_4(self, state, 0, 1, smart)
        self.assertEqual(sorted(u["deployment_id"] for u in smart), ["h1", "h2", "h3"])
        self.assertEqual(_slot_cost(smart), 1)

    def test_free_zero_net_upgrade_added_when_slots_full(self):
        state = FakeState3()
        for v in ("1.0", "2.0"):
            state.add_release("heron", "libz", v)
        state.add_deployment("d1", criticality=5, windows=[0], packages={("heron", "libz"): "1.0"})
        state.add_deployment("d2", criticality=2, windows=[0], packages={("heron", "libz"): "1.0"})
        state.add_advisory("A1", "heron", "libz", [{"introduced": "1.0", "fixed": "2.0"}], severity=80)
        state.add_advisory("A2", "heron", "libz", [{"introduced": "2.0", "fixed": None}], severity=80)
        state.add_advisory("A3", "heron", "libz", [{"introduced": "1.0", "fixed": "2.0"}], severity=90)
        state.refresh_exposures(0)
        plan = make_plan(state, 0, 1)
        _assert_rules_3_and_4(self, state, 0, 1, plan)
        self.assertEqual(sorted(u["deployment_id"] for u in plan), ["d1", "d2"])
        self.assertEqual(_slot_cost(plan), 1)

        state2 = FakeState3()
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
            state = FakeState3()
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
        state = FakeState3()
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

    def test_same_name_different_ecosystems_independent(self):
        state = FakeState3()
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

    def test_77k_exposures_300x25_600adv_under_500ms(self):
        """Regression test for reviewer's 300x25, 600-adv-on-40-pkgs (~58k–77k exposures) world."""
        rng = random.Random(2026)
        state = FakeState3()
        ecos = versions.ECOSYSTEMS
        pkgs = [(ecos[i % 4], f"pkg-{i:02}") for i in range(40)]
        by_eco: dict[str, list[str]] = {}
        for e, n in pkgs:
            by_eco.setdefault(e, []).append(n)
        rels_map: dict[tuple[str, str], list[str]] = {}
        for e, n in pkgs:
            vs = [f"1.0.{i}-1" if e == "crane" else f"1.0.{i}" for i in range(75)]
            rels_map[(e, n)] = vs
            peers = [p for p in by_eco[e] if p != n]
            for vi, v in enumerate(vs):
                reqs = []
                if peers and rng.random() < 0.5:
                    dp = rng.choice(peers)
                    dvs = rels_map.get((e, dp))
                    if dvs:
                        hi = dvs[min(len(dvs) - 1, vi + rng.randint(5, 25))] if rng.random() < 0.6 else None
                        reqs.append((dp, {"introduced": None, "fixed": hi}))
                state.add_release(e, n, v, reqs)
        for d in range(300):
            chosen = rng.sample(pkgs, 25)
            installed = {pk: rels_map[pk][rng.randint(0, 45)] for pk in chosen}
            state.add_deployment(f"d{d:03}", rng.randint(1, 5), list(range(7)), installed)
        for a in range(600):
            pk = pkgs[a % 40]
            vs = rels_map[pk]
            i0 = rng.randint(0, 25)
            i1 = rng.randint(i0 + 25, len(vs) - 1)
            state.add_advisory(
                f"ADV-{a:04}",
                pk[0],
                pk[1],
                [{"introduced": vs[i0], "fixed": vs[i1]}],
                severity=rng.randint(10, 100),
                likelihood=rng.randint(1, 900),
            )
        state.refresh_exposures(10)

        for slots in (400, 1000):
            t0 = time.perf_counter()
            ups = make_plan(state, 14, slots)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self.assertLessEqual(_slot_cost(ups), slots)
            for did in {u["deployment_id"] for u in ups}:
                self.assertIsNone(_broken(state, did, ups))
            self.assertLessEqual(elapsed_ms, 500.0, f"77k world slots={slots} took {elapsed_ms:.1f} ms")

        old_budget = planner_mod._TIME_BUDGET_S
        try:
            planner_mod._TIME_BUDGET_S = -1.0
            t0 = time.perf_counter()
            ups = make_plan(state, 14, 400)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self.assertLessEqual(_slot_cost(ups), 400)
            for did in {u["deployment_id"] for u in ups}:
                self.assertIsNone(_broken(state, did, ups))
            self.assertLessEqual(elapsed_ms, 500.0, f"77k world forced-timeout took {elapsed_ms:.1f} ms")
        finally:
            planner_mod._TIME_BUDGET_S = old_budget


class Stage4PlannerTests(unittest.TestCase):
    def test_rule4_ignores_accepted_exposure_slot_may_stay_unused(self):
        state = FakeState3()
        state.add_release("plain", "libz", "1.0.0")
        state.add_release("plain", "libz", "1.1.0")
        state.add_deployment("d1", 5, [0], {("plain", "libz"): "1.0.0"})
        state.add_advisory("A1", "plain", "libz", [{"introduced": "1.0.0", "fixed": "1.1.0"}], severity=90)
        state.refresh_exposures(0)
        state.accept("d1", "A1", 0, 20)

        for fn in (make_plan_policy, make_plan):
            plan = fn(state, 0, 3)
            _assert_rules_3_and_4(self, state, 0, 3, plan)
            self.assertEqual(plan, [])

        # Boundary: until == day is still accepted; day + 1 is unaccepted again.
        state2 = FakeState3()
        state2.add_release("plain", "libz", "1.0.0")
        state2.add_release("plain", "libz", "1.1.0")
        state2.add_deployment("d1", 5, [0, 1], {("plain", "libz"): "1.0.0"})
        state2.add_advisory("A1", "plain", "libz", [{"introduced": "1.0.0", "fixed": "1.1.0"}], severity=90)
        state2.refresh_exposures(0)
        state2.accept("d1", "A1", 0, 0)
        self.assertEqual(make_plan_policy(state2, 0, 1), [])
        # On day 0, expiring tomorrow means future loss > 0 for make_plan, yet Rule 4 allows empty
        # when we check make_plan_policy and when accepted covers whole horizon.
        plan_day1 = make_plan(state2, 1, 1)
        _assert_rules_3_and_4(self, state2, 1, 1, plan_day1)
        self.assertEqual(len(plan_day1), 1)

    def test_policy_leaves_accepted_exposures_off_even_with_higher_raw_weight(self):
        state = FakeState3()
        state.add_release("plain", "liba", "1.0.0")
        state.add_release("plain", "liba", "1.1.0")
        state.add_release("plain", "libb", "1.0.0")
        state.add_release("plain", "libb", "1.1.0")
        state.add_deployment("d1", 5, [0], {("plain", "liba"): "1.0.0"})
        state.add_deployment("d2", 1, [0], {("plain", "libb"): "1.0.0"})
        state.add_advisory("AA", "plain", "liba", [{"introduced": "1.0.0", "fixed": "1.1.0"}], severity=100)
        state.add_advisory("AB", "plain", "libb", [{"introduced": "1.0.0", "fixed": "1.1.0"}], severity=20)
        state.refresh_exposures(0)
        state.accept("d1", "AA", 0, 30)

        for fn in (make_plan_policy, make_plan):
            plan = fn(state, 0, 2)
            _assert_rules_3_and_4(self, state, 0, 2, plan)
            self.assertEqual([u["deployment_id"] for u in plan], ["d2"])

    def test_accepted_exposure_horizon_no_double_penalty_and_future_expiry(self):
        # 1) Long-accepted exposure E1 stays open when upgrading to close E2; must NOT penalize as new!
        state = FakeState3()
        for v in ("1.0.0", "1.1.0", "1.2.0"):
            state.add_release("plain", "libz", v)
        state.add_deployment("d1", 5, [0], {("plain", "libz"): "1.0.0"})
        state.add_deployment("d2", 5, [0], {("plain", "libz"): "1.0.0"})
        state.add_advisory("E1", "plain", "libz", [{"introduced": "1.0.0", "fixed": "1.2.0"}], severity=100)
        state.add_advisory("E2", "plain", "libz", [{"introduced": "1.0.0", "fixed": "1.1.0"}], severity=50)
        state.add_advisory("E3", "plain", "libz", [{"introduced": "1.0.0", "fixed": "1.1.0"}], severity=40)
        state.refresh_exposures(0)
        state.accept("d1", "E1", 0, 30)
        state.accept("d2", "E1", 0, 30)
        # d1 closing E2 (sev 50) beats d2 closing E3 (sev 40); staying in E1 (accepted) is free.
        plan = make_plan(state, 0, 1)
        _assert_rules_3_and_4(self, state, 0, 1, plan)
        self.assertEqual([u["deployment_id"] for u in plan], ["d1"])
        self.assertEqual(plan[0]["version"], "1.2.0")

        # 2) Expiring accepted exposure (until=day+1) is NOT forced by Rule 4, but DOES beat
        # a low-severity unaccepted exposure when horizon loss over k=2..6 is higher.
        state_exp = FakeState3()
        for v in ("1.0.0", "1.1.0"):
            state_exp.add_release("plain", "liba", v)
            state_exp.add_release("plain", "libb", v)
        state_exp.add_deployment("d_soon", 5, [0], {("plain", "liba"): "1.0.0"})
        state_exp.add_deployment("d_low", 1, [0], {("plain", "libb"): "1.0.0"})
        state_exp.add_advisory("A_SOON", "plain", "liba", [{"introduced": "1.0.0", "fixed": "1.1.0"}], severity=100)
        state_exp.add_advisory("A_LOW", "plain", "libb", [{"introduced": "1.0.0", "fixed": "1.1.0"}], severity=10)
        state_exp.refresh_exposures(0)
        state_exp.accept("d_soon", "A_SOON", 0, 1)
        # Policy leaves accepted exposures off (Rule 4 doesn't count d_soon), so picks d_low.
        self.assertEqual([u["deployment_id"] for u in make_plan_policy(state_exp, 0, 1)], ["d_low"])
        # Planner sees A_SOON resumes on days 2..6 (loss ~5*100 vs 1*10), so prioritizes d_soon.
        plan_exp = make_plan(state_exp, 0, 1)
        _assert_rules_3_and_4(self, state_exp, 0, 1, plan_exp)
        self.assertEqual([u["deployment_id"] for u in plan_exp], ["d_soon"])

    def test_withdrawn_advisory_never_targeted(self):
        state = FakeState3()
        state.add_release("wren", "libz", "1.0.0")
        state.add_release("wren", "libz", "1.1.0")
        state.add_deployment("d1", 5, [0], {("wren", "libz"): "1.0.0"})
        state.add_advisory("A1", "wren", "libz", [{"introduced": "1.0.0", "fixed": "1.1.0"}], severity=95)
        state.refresh_exposures(0)
        state.withdraw_advisory("A1", 2)

        for fn in (make_plan_policy, make_plan):
            self.assertEqual(fn(state, 2, 5), [])

        # Defense in depth: even if a withdrawn advisory lingers in exposures/advisories_by_package.
        state2 = FakeState3()
        state2.add_release("wren", "libz", "1.0.0")
        state2.add_release("wren", "libz", "1.1.0")
        state2.add_deployment("d1", 5, [0], {("wren", "libz"): "1.0.0"})
        state2.add_advisory("A1", "wren", "libz", [{"introduced": "1.0.0", "fixed": "1.1.0"}], severity=95)
        state2.refresh_exposures(0)
        state2.advisories["A1"]["withdrawn_day"] = 3
        for fn in (make_plan_policy, make_plan):
            self.assertEqual(fn(state2, 3, 5), [])

    def test_amended_severity_and_ranges_change_priority(self):
        state = FakeState3()
        for v in ("1.0.0", "1.1.0", "1.2.0"):
            state.add_release("plain", "liba", v)
            state.add_release("plain", "libb", v)
        state.add_deployment("d1", 3, [0, 3], {("plain", "liba"): "1.0.0"})
        state.add_deployment("d2", 3, [0, 3], {("plain", "libb"): "1.0.0"})
        state.add_advisory("A1", "plain", "liba", [{"introduced": "1.0.0", "fixed": "1.1.0"}], severity=30)
        state.add_advisory("A2", "plain", "libb", [{"introduced": "1.0.0", "fixed": "1.1.0"}], severity=60)
        state.refresh_exposures(0)

        # Before amendment: d2 (sev 60) wins the single slot.
        self.assertEqual([u["deployment_id"] for u in make_plan(state, 0, 1)], ["d2"])

        # Amend A1 severity up to 95 (fix_by becomes 7, high priority) and fixed to 1.2.0.
        state.amend_advisory(
            "A1",
            3,
            ranges=[{"introduced": "1.0.0", "fixed": "1.2.0"}],
            severity=95,
        )
        for fn in (make_plan_policy, make_plan):
            plan = fn(state, 3, 1)
            _assert_rules_3_and_4(self, state, 3, 1, plan)
            self.assertEqual(
                plan,
                [{"deployment_id": "d1", "ecosystem": "plain", "package": "liba", "version": "1.2.0"}],
            )

    def test_late_exploited_since_applies_10x_multiplier(self):
        state = FakeState3()
        state.add_release("plain", "liba", "1.0.0")
        state.add_release("plain", "liba", "1.1.0")
        state.add_release("plain", "libb", "1.0.0")
        state.add_release("plain", "libb", "1.1.0")
        state.add_deployment("d1", 1, [0], {("plain", "liba"): "1.0.0"})
        state.add_deployment("d2", 3, [0], {("plain", "libb"): "1.0.0"})
        state.add_advisory("A1", "plain", "liba", [{"introduced": "1.0.0", "fixed": "1.1.0"}], severity=20, exploited_day=2)
        state.add_advisory("A2", "plain", "libb", [{"introduced": "1.0.0", "fixed": "1.1.0"}], severity=50)
        state.refresh_exposures(0)
        # On day 7, exploited since day 2 makes d1 weight = 1*20*10 = 200 > d2 = 3*50 = 150.
        for fn in (make_plan_policy, make_plan):
            plan = fn(state, 7, 1)
            _assert_rules_3_and_4(self, state, 7, 1, plan)
            self.assertEqual([u["deployment_id"] for u in plan], ["d1"])

    def test_failed_upgrade_replans_from_current_state(self):
        state = FakeState3()
        state.add_release("plain", "libz", "1.0.0")
        state.add_release("plain", "libz", "1.1.0")
        state.add_deployment("d1", 5, [0, 1], {("plain", "libz"): "1.0.0"})
        state.add_advisory("A1", "plain", "libz", [{"introduced": "1.0.0", "fixed": "1.1.0"}], severity=90)
        state.refresh_exposures(0)

        first = make_plan(state, 0, 1)
        self.assertEqual(len(first), 1)
        # Upgrade failed -> deployment still runs 1.0.0 on day 1.
        second = make_plan(state, 1, 1)
        _assert_rules_3_and_4(self, state, 1, 1, second)
        self.assertEqual(second, first)


if __name__ == "__main__":
    unittest.main()
