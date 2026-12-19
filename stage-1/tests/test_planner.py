import random
import time
import unittest

from app.planner import make_plan, make_plan_policy
from app.validate import in_ranges, vkey


def _fix_by(opened_day: int, severity: int) -> int:
    if severity >= 90:
        return opened_day + 7
    if severity >= 70:
        return opened_day + 30
    if severity >= 40:
        return opened_day + 90
    return opened_day + 180


class FakeState:
    """Minimal State matching the Stage 1 module contract."""

    def __init__(self) -> None:
        self.high_day = 0
        self.deployments = {}
        self.releases = {}
        self.advisories = {}
        self.advisories_by_package = {}
        self.exposures = {}
        self.plans = {}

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
        packages: dict[str, str],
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

    def add_release(self, package: str, version: str) -> None:
        lst = self.releases.setdefault(package, [])
        if version not in lst:
            lst.append(version)
            lst.sort(key=vkey)

    def add_advisory(
        self,
        advisory_id: str,
        package: str,
        ranges: list[dict],
        severity: int,
        likelihood: int = 100,
        published_day: int = 0,
        exploited_day: int | None = None,
    ) -> None:
        self.advisories[advisory_id] = {
            "advisory_id": advisory_id,
            "package": package,
            "ranges": list(ranges),
            "severity": severity,
            "likelihood": likelihood,
            "published_day": published_day,
            "exploited_day": exploited_day,
        }
        self.advisories_by_package.setdefault(package, []).append(advisory_id)

    def refresh_exposures(self, day: int) -> None:
        old = dict(self.exposures)
        self.exposures.clear()
        for dep_id, dep in self.deployments.items():
            for pkg, ver in dep["packages"].items():
                for adv_id in self.advisories_by_package.get(pkg, ()):
                    adv = self.advisories[adv_id]
                    if in_ranges(ver, adv["ranges"]):
                        key = (dep_id, adv_id)
                        if key in old:
                            exp = dict(old[key])
                            exp["version"] = ver
                        else:
                            exp = {
                                "deployment_id": dep_id,
                                "advisory_id": adv_id,
                                "package": pkg,
                                "version": ver,
                                "opened_day": day,
                                "fix_by": _fix_by(day, adv["severity"]),
                            }
                        self.exposures[key] = exp


def _assert_rules_3_and_4(testcase: unittest.TestCase, state: FakeState, day: int, slots: int, upgrades: list[dict]) -> None:
    testcase.assertLessEqual(len(upgrades), max(0, slots))
    seen_pairs = set()
    wd = day % 7
    for u in upgrades:
        testcase.assertEqual(set(u.keys()), {"deployment_id", "package", "version"})
        dep_id, pkg, target = u["deployment_id"], u["package"], u["version"]
        testcase.assertIn(dep_id, state.deployments)
        dep = state.deployments[dep_id]
        testcase.assertIn(wd, dep["windows"])
        testcase.assertIn(pkg, dep["packages"])
        cur_ver = dep["packages"][pkg]
        rels = state.releases.get(pkg, ())
        testcase.assertIn(target, rels)
        testcase.assertGreater(vkey(target), vkey(cur_ver))
        pair = (dep_id, pkg)
        testcase.assertNotIn(pair, seen_pairs)
        seen_pairs.add(pair)

    if len(upgrades) < slots:
        for (_, adv_id), exp in state.exposures.items():
            dep_id = exp["deployment_id"]
            pkg = exp["package"]
            if (dep_id, pkg) in seen_pairs:
                continue
            dep = state.deployments[dep_id]
            if wd not in dep["windows"] or pkg not in dep["packages"]:
                continue
            cur_key = vkey(dep["packages"][pkg])
            ranges = state.advisories[adv_id]["ranges"]
            for rel_ver in state.releases.get(pkg, ()):
                if vkey(rel_ver) > cur_key and not in_ranges(rel_ver, ranges):
                    testcase.fail(
                        f"Rule 4 violated: slot unused while ({dep_id}, {pkg}) -> {rel_ver} closes {adv_id}"
                    )


def _simulate_generated_quarter(seed: int, planner_fn, days: int = 60) -> int:
    rng = random.Random(seed)
    state = FakeState()
    pkgs = [f"pkg-{i}" for i in range(18)]
    for pkg in pkgs:
        ver = (1, 0, 0)
        state.add_release(pkg, f"{ver[0]}.{ver[1]}.{ver[2]}")
        for _ in range(rng.randint(5, 10)):
            if rng.random() < 0.25:
                ver = (ver[0], ver[1] + 1, 0)
            else:
                ver = (ver[0], ver[1], ver[2] + 1)
            state.add_release(pkg, f"{ver[0]}.{ver[1]}.{ver[2]}")

    for i in range(50):
        kind = rng.random()
        if kind < 0.4:
            wins = [rng.randrange(7)]
        elif kind < 0.8:
            wins = sorted(rng.sample(range(7), 2))
        else:
            wins = list(range(7))
        chosen = rng.sample(pkgs, rng.randint(4, 10))
        installed = {}
        for p in chosen:
            rels = state.releases[p]
            idx = max(0, len(rels) - 1 - rng.randint(0, min(6, len(rels) - 1)))
            installed[p] = rels[idx]
        state.add_deployment(f"d{i + 1:03}", rng.randint(1, 5), wins, installed)

    adv_num = 0
    total_loss = 0
    scheduled_exploits: dict[int, list[str]] = {}
    for day in range(days):
        state.high_day = day
        if day > 0 and rng.random() < 0.6:
            p = rng.choice(pkgs)
            last = vkey(state.releases[p][-1])
            nxt = f"{last[0]}.{last[1]}.{last[2] + 1}"
            state.add_release(p, nxt)

        for _ in range(rng.randint(1, 3)):
            adv_num += 1
            p = rng.choice(pkgs)
            rels = state.releases[p]
            if len(rels) >= 2:
                i0 = rng.randrange(len(rels) - 1)
                i1 = rng.randrange(i0 + 1, len(rels))
                aid = f"ADV-{adv_num:04}"
                sev = rng.choice([25, 55, 75, 95])
                lik = rng.choice([20, 80, 350, 750])
                state.add_advisory(
                    aid,
                    p,
                    [{"introduced": rels[i0], "fixed": rels[i1]}],
                    severity=sev,
                    likelihood=lik,
                    published_day=day,
                )
                if rng.random() < lik / 1000.0:
                    ed = day + 1 + rng.randint(0, 15)
                    if ed < days:
                        scheduled_exploits.setdefault(ed, []).append(aid)

        for aid in scheduled_exploits.get(day, ()):
            state.advisories[aid]["exploited_day"] = day

        state.refresh_exposures(day)
        slots = 10 if day % 7 < 5 else 4
        upgrades = planner_fn(state, day, slots)
        for u in upgrades:
            state.deployments[u["deployment_id"]]["packages"][u["package"]] = u["version"]
        state.refresh_exposures(day)
        for exp in state.exposures.values():
            total_loss += state.weight(exp, day)

    return total_loss


class PlannerTests(unittest.TestCase):
    def test_shipped_sample(self):
        state = FakeState()
        state.add_deployment("d1", criticality=3, windows=[0, 3], packages={"libz": "1.0.0"})
        state.add_release("libz", "1.0.0")
        state.add_release("libz", "1.2.0")
        state.add_advisory(
            "A1",
            "libz",
            [{"introduced": "1.0.0", "fixed": "1.2.0"}],
            severity=75,
            likelihood=100,
        )
        state.refresh_exposures(0)

        want = [{"deployment_id": "d1", "package": "libz", "version": "1.2.0"}]
        self.assertEqual(make_plan_policy(state, 0, 1), want)
        self.assertEqual(make_plan(state, 0, 1), want)

    def test_policy_tie_break_behavior(self):
        state = FakeState()
        for did in ("d2", "d1"):
            state.add_deployment(did, criticality=2, windows=[0], packages={"liba": "1.0.0", "libb": "1.0.0"})
        for pkg in ("liba", "libb"):
            state.add_release(pkg, "1.0.0")
            state.add_release(pkg, "1.1.0")
            state.add_release(pkg, "1.2.0")
        # All 4 exposures have identical weight 2 * 50 = 100
        state.add_advisory("A2", "liba", [{"introduced": "1.0.0", "fixed": "1.1.0"}], severity=50)
        state.add_advisory("A1", "libb", [{"introduced": "1.0.0", "fixed": "1.1.0"}], severity=50)
        state.refresh_exposures(0)

        plan = make_plan_policy(state, 0, 2)
        # Lower deployment_id ("d1") before "d2", then lower advisory_id ("A1" on libb before "A2" on liba),
        # and oldest closing version ("1.1.0").
        self.assertEqual(
            plan,
            [
                {"deployment_id": "d1", "package": "libb", "version": "1.1.0"},
                {"deployment_id": "d1", "package": "liba", "version": "1.1.0"},
            ],
        )

    def test_multi_advisory_closure_prefers_version_closing_both(self):
        state = FakeState()
        state.add_deployment("d1", criticality=3, windows=[0], packages={"libz": "1.0.0"})
        state.add_deployment("d2", criticality=3, windows=[0], packages={"libq": "1.0.0"})
        for v in ("1.0.0", "1.1.0", "1.2.0"):
            state.add_release("libz", v)
        for v in ("1.0.0", "1.1.0"):
            state.add_release("libq", v)

        # On d1/libz, 1.1.0 closes A1 only (weight 150), while 1.2.0 closes both A1 and A2 (total 300).
        # On d2/libq, 1.1.0 closes A3 (weight 180).
        # Policy picks d2/libq (180 > 150); smart planner recognizes d1/libz -> 1.2.0 closes 300 > 180.
        state.add_advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "1.1.0"}], severity=50)
        state.add_advisory("A2", "libz", [{"introduced": "1.0.0", "fixed": "1.2.0"}], severity=50)
        state.add_advisory("A3", "libq", [{"introduced": "1.0.0", "fixed": "1.1.0"}], severity=60)
        state.refresh_exposures(0)

        self.assertEqual(
            make_plan(state, 0, 1),
            [{"deployment_id": "d1", "package": "libz", "version": "1.2.0"}],
        )

    def test_avoids_opening_worse_advisory_and_fills_rule4_fallback(self):
        state = FakeState()
        state.add_deployment("d1", criticality=5, windows=[1], packages={"libx": "1.0.0"})
        for v in ("1.0.0", "1.1.0", "1.2.0"):
            state.add_release("libx", v)
        # Closing A1 via 1.1.0 opens high-severity A2; 1.2.0 closes A1 without opening A2.
        state.add_advisory("A1", "libx", [{"introduced": "1.0.0", "fixed": "1.1.0"}], severity=40)
        state.add_advisory("A2", "libx", [{"introduced": "1.1.0", "fixed": "1.2.0"}], severity=95)
        state.refresh_exposures(1)

        self.assertEqual(
            make_plan(state, 1, 1),
            [{"deployment_id": "d1", "package": "libx", "version": "1.2.0"}],
        )

        # If only 1.1.0 is released and slots=1, net score is negative, yet Rule 4 requires filling the slot.
        state2 = FakeState()
        state2.add_deployment("d1", criticality=5, windows=[1], packages={"libx": "1.0.0"})
        state2.add_release("libx", "1.0.0")
        state2.add_release("libx", "1.1.0")
        state2.add_advisory("A1", "libx", [{"introduced": "1.0.0", "fixed": "1.1.0"}], severity=40)
        state2.add_advisory("A2", "libx", [{"introduced": "1.1.0", "fixed": None}], severity=95)
        state2.refresh_exposures(1)

        self.assertEqual(
            make_plan(state2, 1, 1),
            [{"deployment_id": "d1", "package": "libx", "version": "1.1.0"}],
        )

    def test_rules_3_and_4_invariants_and_purity_on_random_fleets(self):
        rng = random.Random(12345)
        for trial in range(25):
            state = FakeState()
            pkgs = [f"p{i}" for i in range(8)]
            for p in pkgs:
                for minor in range(1, 7):
                    state.add_release(p, f"1.{minor}.0")
            for d_idx in range(20):
                wins = sorted(rng.sample(range(7), rng.randint(1, 4)))
                chosen = rng.sample(pkgs, rng.randint(2, 5))
                installed = {p: f"1.{rng.randint(1, 5)}.0" for p in chosen}
                state.add_deployment(f"d{d_idx:02}", rng.randint(1, 5), wins, installed)
            for a_idx in range(18):
                p = rng.choice(pkgs)
                i0 = rng.randint(1, 4)
                i1 = rng.randint(i0 + 1, 6)
                state.add_advisory(
                    f"A{a_idx:02}",
                    p,
                    [{"introduced": f"1.{i0}.0", "fixed": f"1.{i1}.0"}],
                    severity=rng.randint(10, 100),
                    likelihood=rng.randint(0, 900),
                    published_day=rng.randint(0, 10),
                    exploited_day=rng.choice([None, 5]),
                )
            day = trial % 30
            state.high_day = day
            state.refresh_exposures(day)

            snapshot_exposures = {k: dict(v) for k, v in state.exposures.items()}
            snapshot_pkgs = {d: dict(v["packages"]) for d, v in state.deployments.items()}

            for slots in (0, 3, 10, 100):
                for fn in (make_plan, make_plan_policy):
                    upgrades = fn(state, day, slots)
                    _assert_rules_3_and_4(self, state, day, slots, upgrades)

            self.assertEqual(state.exposures, snapshot_exposures)
            self.assertEqual(
                {d: v["packages"] for d, v in state.deployments.items()},
                snapshot_pkgs,
            )

    def test_loss_not_worse_than_policy_on_generated_quarters(self):
        for seed in (11, 22, 33, 44, 55):
            policy_loss = _simulate_generated_quarter(seed, make_plan_policy)
            smart_loss = _simulate_generated_quarter(seed, make_plan)
            self.assertLessEqual(smart_loss, policy_loss, f"seed {seed}: {smart_loss} > {policy_loss}")

    def test_max_scale_performance_under_400ms(self):
        rng = random.Random(999)
        state = FakeState()
        pkgs = [f"pkg-{i:03}" for i in range(100)]
        for p in pkgs:
            for patch in range(30):
                state.add_release(p, f"1.0.{patch}")
        for d in range(300):
            wins = list(range(7)) if d % 2 == 0 else [0, 3]
            installed = {p: f"1.0.{rng.randint(0, 20)}" for p in rng.sample(pkgs, 30)}
            state.add_deployment(f"d{d:03}", rng.randint(1, 5), wins, installed)
        for a in range(600):
            p = pkgs[a % 100]
            i0 = rng.randint(0, 15)
            i1 = rng.randint(i0 + 1, 29)
            state.add_advisory(
                f"ADV-{a:04}",
                p,
                [{"introduced": f"1.0.{i0}", "fixed": f"1.0.{i1}"}],
                severity=rng.randint(10, 100),
                likelihood=rng.randint(1, 900),
                published_day=0,
            )
        state.refresh_exposures(10)

        t0 = time.perf_counter()
        upgrades = make_plan(state, 14, 36)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        _assert_rules_3_and_4(self, state, 14, 36, upgrades)
        self.assertLess(elapsed_ms, 400.0, f"make_plan took {elapsed_ms:.1f} ms")

    def test_concentrated_3_packages_performance_and_rules(self):
        rng = random.Random(42)
        state = FakeState()
        pkgs = [f"pkg-{i:03}" for i in range(3)]
        for p in pkgs:
            for patch in range(1000):
                state.add_release(p, f"1.0.{patch}")
        for d in range(300):
            installed = {p: f"1.0.{rng.randint(0, 600)}" for p in pkgs}
            state.add_deployment(f"d{d:03}", rng.randint(1, 5), list(range(7)), installed)
        for a in range(600):
            p = pkgs[a % 3]
            i0 = rng.randint(0, 500)
            i1 = rng.randint(i0 + 1, 999)
            state.add_advisory(
                f"ADV-{a:04}",
                p,
                [{"introduced": f"1.0.{i0}", "fixed": f"1.0.{i1}"}],
                severity=rng.randint(10, 100),
                likelihood=rng.randint(1, 900),
                published_day=0,
            )
        state.refresh_exposures(10)

        t0 = time.perf_counter()
        upgrades = make_plan(state, 14, 1000)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        _assert_rules_3_and_4(self, state, 14, 1000, upgrades)
        self.assertLess(elapsed_ms, 600.0, f"concentrated make_plan took {elapsed_ms:.1f} ms")

    def test_time_budget_fallback_preserves_rules_3_and_4(self):
        import app.planner as planner_mod

        rng = random.Random(77)
        state = FakeState()
        for p in ("p0", "p1", "p2"):
            for patch in range(20):
                state.add_release(p, f"1.0.{patch}")
        for d in range(80):
            installed = {p: f"1.0.{rng.randint(0, 10)}" for p in ("p0", "p1", "p2")}
            state.add_deployment(f"d{d:02}", rng.randint(1, 5), [0, 3], installed)
        for a in range(30):
            p = f"p{a % 3}"
            i0 = rng.randint(0, 9)
            state.add_advisory(
                f"A{a:02}",
                p,
                [{"introduced": f"1.0.{i0}", "fixed": f"1.0.{rng.randint(i0 + 1, 19)}"}],
                severity=rng.randint(20, 100),
            )
        state.refresh_exposures(0)

        old_budget = planner_mod._TIME_BUDGET_S
        try:
            planner_mod._TIME_BUDGET_S = -1.0
            upgrades = make_plan(state, 0, 1000)
            _assert_rules_3_and_4(self, state, 0, 1000, upgrades)
        finally:
            planner_mod._TIME_BUDGET_S = old_budget

    def test_overlapping_multi_range_advisory(self):
        state = FakeState()
        for patch in range(10):
            state.add_release("libx", f"1.0.{patch}")
        state.add_deployment("d1", 5, [0], {"libx": "1.0.2"})
        state.add_advisory(
            "A1",
            "libx",
            [
                {"introduced": "1.0.0", "fixed": "1.0.5"},
                {"introduced": "1.0.3", "fixed": "1.0.7"},
            ],
            severity=80,
        )
        state.add_advisory(
            "A2",
            "libx",
            [{"introduced": "1.0.6", "fixed": "1.0.9"}],
            severity=90,
        )
        state.refresh_exposures(0)
        upgrades = make_plan(state, 0, 1)
        _assert_rules_3_and_4(self, state, 0, 1, upgrades)
        self.assertEqual(upgrades, [{"deployment_id": "d1", "package": "libx", "version": "1.0.9"}])


if __name__ == "__main__":
    unittest.main()
