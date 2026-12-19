"""Unit tests for Stage 3 validation, requirements, via, history (as_of), and migrations."""

import json
import random
import sys
import time
import types
import unittest
from unittest import mock

try:
    from app.errors import ApiError
except ModuleNotFoundError:
    if "app" not in sys.modules:
        _app_pkg = types.ModuleType("app")
        _app_pkg.__path__ = []
        sys.modules["app"] = _app_pkg
    _errors_mod = types.ModuleType("app.errors")

    class ApiError(Exception):
        def __init__(self, status, code, message=None):
            super().__init__(code)
            self.status = status
            self.code = code
            self.message = message or code

    _errors_mod.ApiError = ApiError
    sys.modules["app.errors"] = _errors_mod

from app.domain import State
from app.validate import in_ranges, parse_version, vkey


def base_reset() -> dict:
    return {
        "teams": [
            {"team_id": "t1", "token": "tok-t1"},
            {"team_id": "t2", "token": "tok-t2"},
        ],
        "deployments": [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [3, 0]},
            {"deployment_id": "d2", "team_id": "t2", "criticality": 2, "windows": [1]},
        ],
        "feed_token": "tok-feed",
        "scanner_token": "tok-scanner",
        "ops_token": "tok-ops",
    }


class TestVersionsAndRanges(unittest.TestCase):
    def test_valid_plain_versions(self):
        self.assertEqual(parse_version("0.0.0"), (0, 0, 0))
        self.assertEqual(parse_version("1.10.2"), (1, 10, 2))
        self.assertGreater(vkey("1.10.0"), vkey("1.9.0"))

    def test_in_ranges_multi_ecosystem(self):
        self.assertTrue(in_ranges("2.0.0-rc.1", [{"introduced": "1.0.0", "fixed": "2.0.0"}], "wren"))
        self.assertFalse(in_ranges("2.0.0+build.9", [{"introduced": "1.0.0", "fixed": "2.0.0"}], "wren"))
        self.assertTrue(in_ranges("9.0", [{"introduced": "1.0", "fixed": "1!0.1"}], "heron"))
        self.assertTrue(in_ranges("1.0~rc1-1", [{"introduced": None, "fixed": "1.0-1"}], "crane"))


class TestValidators(unittest.TestCase):
    def assert_422(self, fn, payload):
        with self.assertRaises(ApiError) as ctx:
            fn(payload)
        self.assertEqual(ctx.exception.status, 422)
        self.assertEqual(ctx.exception.code, "validation_failed")

    def test_requires_validation(self):
        # Valid release with and without requires
        State.validate_release({"package": "app", "version": "1.0.0", "day": 0})
        State.validate_release({"package": "app", "version": "1.0.0", "day": 0, "requires": []})
        State.validate_release({
            "ecosystem": "wren",
            "package": "app",
            "version": "2.1.0",
            "day": 3,
            "requires": [
                {"package": "libz", "range": {"introduced": "1.2.0", "fixed": "2.0.0"}},
                {"package": "liba", "range": {"introduced": None, "fixed": "3.0.0"}},
                {"package": "libb", "range": {"introduced": "0.1.0", "fixed": None}},
            ],
        })
        # Up to 10 allowed
        ten = [{"package": f"dep-{i}", "range": {"introduced": None, "fixed": None}} for i in range(10)]
        State.validate_release({"package": "app", "version": "1.0.0", "day": 0, "requires": ten})

        # Invalid cases -> 422
        eleven = [{"package": f"dep-{i}", "range": {"introduced": None, "fixed": None}} for i in range(11)]
        for bad in (
            {"package": "app", "version": "1.0.0", "day": 0, "requires": None},
            {"package": "app", "version": "1.0.0", "day": 0, "requires": "libz"},
            {"package": "app", "version": "1.0.0", "day": 0, "requires": eleven},
            # Self-requirement
            {"package": "app", "version": "1.0.0", "day": 0, "requires": [
                {"package": "app", "range": {"introduced": None, "fixed": None}}
            ]},
            # Duplicate required package
            {"package": "app", "version": "1.0.0", "day": 0, "requires": [
                {"package": "libz", "range": {"introduced": None, "fixed": "1.0.0"}},
                {"package": "libz", "range": {"introduced": "2.0.0", "fixed": None}},
            ]},
            # Unknown/missing field in requirement or range
            {"package": "app", "version": "1.0.0", "day": 0, "requires": [
                {"package": "libz", "range": {"introduced": None, "fixed": None}, "extra": 1}
            ]},
            {"package": "app", "version": "1.0.0", "day": 0, "requires": [
                {"package": "libz", "range": {"introduced": None}}
            ]},
            {"package": "app", "version": "1.0.0", "day": 0, "requires": [
                {"package": "libz", "range": {"introduced": None, "fixed": None, "x": 1}}
            ]},
            # Bad range order in ecosystem
            {"ecosystem": "heron", "package": "app", "version": "1.0", "day": 0, "requires": [
                {"package": "libz", "range": {"introduced": "2.0", "fixed": "2.0.0"}}
            ]},
            {"ecosystem": "wren", "package": "app", "version": "1.0.0", "day": 0, "requires": [
                {"package": "libz", "range": {"introduced": "2.0.0", "fixed": "2.0.0-rc.1"}}
            ]},
            # Wrong ecosystem version syntax
            {"ecosystem": "plain", "package": "app", "version": "1.0.0", "day": 0, "requires": [
                {"package": "libz", "range": {"introduced": "1.0", "fixed": "2.0"}}
            ]},
            # Invalid package name
            {"package": "app", "version": "1.0.0", "day": 0, "requires": [
                {"package": "BadPkg", "range": {"introduced": None, "fixed": None}}
            ]},
        ):
            with self.subTest(bad=bad):
                self.assert_422(State.validate_release, bad)

    def test_as_of_validation_and_check_order(self):
        s = State.from_reset(base_reset())
        s.high_day = 5
        s.history_floor = 2

        for bad in ("1", "6", "-1", "+3", "abc", "١٠", ""):
            with self.subTest(bad=bad):
                with self.assertRaises(ApiError) as ctx:
                    s.list_exposures("ops", {"as_of": bad})
                self.assertEqual(ctx.exception.status, 422)
                with self.assertRaises(ApiError) as ctx:
                    s.summary({"as_of": bad})
                self.assertEqual(ctx.exception.status, 422)
                with self.assertRaises(ApiError) as ctx:
                    s.get_deployment("d1", {"as_of": bad})
                self.assertEqual(ctx.exception.status, 422)

        # Unknown deployment -> 404 beats bad as_of 422
        with self.assertRaises(ApiError) as ctx:
            s.get_deployment("missing", {"as_of": "999"})
        self.assertEqual(ctx.exception.status, 404)

        # Valid boundaries
        self.assertEqual(s.summary({"as_of": "2"})["day"], 2)
        self.assertEqual(s.summary({"as_of": "5"})["day"], 5)
        self.assertEqual(s.list_exposures("ops", {"as_of": "2"})["exposures"], [])
        self.assertEqual(s.get_deployment("d1", {"as_of": "2"})["deployment"]["last_scan_day"], None)


class TestRequirementsViaAndHistory(unittest.TestCase):
    def setUp(self):
        self.state = State.from_reset(base_reset())

    def test_release_requires_output_and_needs_holds(self):
        st, r0 = self.state.apply_release({"package": "libz", "version": "1.0.0", "day": 0})
        self.assertEqual(st, 201)
        self.assertEqual(r0["release"]["requires"], [])

        reqs = [{"package": "libz", "range": {"introduced": "1.0", "fixed": "2.0"}}]
        st, r1 = self.state.apply_release({
            "ecosystem": "heron",
            "package": "api",
            "version": "2.0",
            "day": 0,
            "requires": reqs,
        })
        self.assertEqual(st, 201)
        self.assertEqual(r1["release"]["requires"], reqs)

        # needs() matches by canon ("2.0.0" == "2.0")
        self.assertEqual(
            self.state.needs(("heron", "api"), "2.0.0"),
            [(("heron", "libz"), {"introduced": "1.0", "fixed": "2.0"})],
        )
        self.assertEqual(self.state.needs(("heron", "api"), "9.9"), [])

        # holds()
        rng = {"introduced": "1.0", "fixed": "2.0"}
        self.assertTrue(self.state.holds(("heron", "libz"), "1.5.0", rng))
        self.assertFalse(self.state.holds(("heron", "libz"), "2.0.0", rng))
        self.assertFalse(self.state.holds(("heron", "libz"), None, rng))

    def test_via_chains_diamonds_cycles_and_standalone(self):
        def rel(pkg, ver="1.0.0", reqs=None):
            body = {"ecosystem": "wren", "package": pkg, "version": ver, "day": 0}
            if reqs:
                body["requires"] = [
                    {"package": r, "range": {"introduced": None, "fixed": None}} for r in reqs
                ]
            self.state.apply_release(body)

        # Chain + Diamond: api -> b, api -> c, b -> d, c -> d; worker -> d
        rel("d")
        rel("b", reqs=["d"])
        rel("c", reqs=["d"])
        rel("api", reqs=["b", "c"])
        rel("worker", reqs=["d"])
        # Standalone package
        rel("solo")
        # Pure cycle: x <-> y
        rel("x", reqs=["y"])
        rel("y", reqs=["x"])
        # Cycle with top-level entry: top -> p <-> q
        rel("p", reqs=["q"])
        rel("q", reqs=["p"])
        rel("top", reqs=["p"])

        self.state.apply_advisory({
            "advisory_id": "A-d", "ecosystem": "wren", "package": "d",
            "ranges": [{"introduced": "0.0.0", "fixed": "2.0.0"}], "severity": 50, "likelihood": 100, "day": 0,
        })
        self.state.apply_advisory({
            "advisory_id": "A-x", "ecosystem": "wren", "package": "x",
            "ranges": [{"introduced": "0.0.0", "fixed": "2.0.0"}], "severity": 50, "likelihood": 100, "day": 0,
        })
        self.state.apply_advisory({
            "advisory_id": "A-p", "ecosystem": "wren", "package": "p",
            "ranges": [{"introduced": "0.0.0", "fixed": "2.0.0"}], "severity": 50, "likelihood": 100, "day": 0,
        })
        self.state.apply_advisory({
            "advisory_id": "A-solo", "ecosystem": "wren", "package": "solo",
            "ranges": [{"introduced": "0.0.0", "fixed": "2.0.0"}], "severity": 50, "likelihood": 100, "day": 0,
        })

        all_pkgs = ["d", "b", "c", "api", "worker", "solo", "x", "y", "p", "q", "top"]
        self.state.apply_scan("d1", {
            "day": 1,
            "packages": [{"ecosystem": "wren", "package": p, "version": "1.0.0"} for p in all_pkgs],
        })
        via_map = self.state.via("d1")
        self.assertEqual(via_map[("wren", "d")], ["api", "worker"])
        self.assertEqual(via_map[("wren", "api")], ["api"])
        self.assertEqual(via_map[("wren", "solo")], ["solo"])
        self.assertEqual(via_map[("wren", "x")], [])
        self.assertEqual(via_map[("wren", "y")], [])
        self.assertEqual(via_map[("wren", "p")], ["top"])
        self.assertEqual(via_map[("wren", "q")], ["top"])

        exps = {e["advisory_id"]: e["via"] for e in self.state.list_exposures("ops", {})["exposures"]}
        self.assertEqual(exps["A-d"], ["api", "worker"])
        self.assertEqual(exps["A-x"], [])
        self.assertEqual(exps["A-p"], ["top"])
        self.assertEqual(exps["A-solo"], ["solo"])

        # Removing `top` drops `p` and `q` into a pure cycle -> A-p via becomes []
        self.state.apply_scan("d1", {
            "day": 2,
            "packages": [
                {"ecosystem": "wren", "package": p, "version": "1.0.0"}
                for p in all_pkgs if p != "top"
            ],
        })
        exps_d2 = {e["advisory_id"]: e["via"] for e in self.state.list_exposures("ops", {})["exposures"]}
        self.assertEqual(exps_d2["A-p"], [])
        # And as_of=1 still reports via=["top"]!
        self.state.high_day = 2
        exps_d1 = {e["advisory_id"]: e["via"] for e in self.state.list_exposures("ops", {"as_of": "1"})["exposures"]}
        self.assertEqual(exps_d1["A-p"], ["top"])

    def test_as_of_across_scans_changes_exploited_and_closings(self):
        # Day 0: release libz 1.0.0, 2.0.0; api 1.0.0 (requires libz)
        self.state.apply_release({"package": "libz", "version": "1.0.0", "day": 0})
        self.state.apply_release({"package": "libz", "version": "2.0.0", "day": 0})
        self.state.apply_release({
            "package": "api", "version": "1.0.0", "day": 0,
            "requires": [{"package": "libz", "range": {"introduced": None, "fixed": None}}],
        })
        self.state.apply_advisory({
            "advisory_id": "A1", "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            "severity": 90, "likelihood": 100, "day": 0,
        })
        # Day 0: scan d1 with api + libz 1.0.0 -> opened_day=0, fix_by=7, via=["api"], crit=3 => risk 270
        self.state.apply_scan("d1", {
            "day": 0,
            "packages": [
                {"package": "api", "version": "1.0.0"},
                {"package": "libz", "version": "1.0.0"},
            ],
        })
        # Day 2: change d1 criticality 3 -> 5 (risk 450)
        self.state.apply_change("d1", {"day": 2, "criticality": 5})
        # Day 3: drop api from d1 so libz becomes top-level (via=["libz"])
        self.state.apply_scan("d1", {"day": 3, "packages": [{"package": "libz", "version": "1.0.0"}]})
        # Day 4: mark A1 exploited (risk 5 * 90 * 10 = 4500)
        self.state.apply_exploited("A1", {"day": 4})
        # Day 8: overdue (risk 5 * 90 * 10 * 5 = 22500)
        # Day 9: fix libz -> 2.0.0 (closes A1)
        self.state.apply_scan("d1", {"day": 9, "packages": [{"package": "libz", "version": "2.0.0"}]})
        self.state.high_day = 9

        self.assertEqual(self.state.summary({"as_of": "0"}), {
            "day": 0, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 270,
        })
        self.assertEqual(self.state.summary({"as_of": "2"}), {
            "day": 2, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 450,
        })
        self.assertEqual(self.state.summary({"as_of": "4"}), {
            "day": 4, "open_exposures": 1, "overdue": 0, "exploited_open": 1, "risk": 4500,
        })
        self.assertEqual(self.state.summary({"as_of": "8"}), {
            "day": 8, "open_exposures": 1, "overdue": 1, "exploited_open": 1, "risk": 22500,
        })
        self.assertEqual(self.state.summary({"as_of": "9"}), {
            "day": 9, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0,
        })

        # Exposures as_of check
        e0 = self.state.list_exposures("ops", {"as_of": "0"})["exposures"][0]
        self.assertEqual(e0["via"], ["api"])
        self.assertFalse(e0["exploited"])
        self.assertFalse(e0["overdue"])

        e3 = self.state.list_exposures("ops", {"as_of": "3"})["exposures"][0]
        self.assertEqual(e3["via"], ["libz"])
        self.assertFalse(e3["exploited"])

        e8 = self.state.list_exposures("ops", {"as_of": "8"})["exposures"][0]
        self.assertTrue(e8["exploited"])
        self.assertTrue(e8["overdue"])

        # Deployment as_of check
        d1_d1 = self.state.get_deployment("d1", {"as_of": "1"})["deployment"]
        self.assertEqual(d1_d1["criticality"], 3)
        self.assertEqual(d1_d1["last_scan_day"], 0)
        self.assertEqual(len(d1_d1["packages"]), 2)
        d1_d9 = self.state.get_deployment("d1", {"as_of": "9"})["deployment"]
        self.assertEqual(d1_d9["criticality"], 5)
        self.assertEqual(d1_d9["last_scan_day"], 9)
        self.assertEqual(len(d1_d9["packages"]), 1)

    def test_to_dict_from_dict_and_from_stage2_dict(self):
        self.state.apply_release({"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0})
        self.state.apply_release({
            "ecosystem": "wren", "package": "api", "version": "1.0.0", "day": 0,
            "requires": [{"package": "libz", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}],
        })
        self.state.apply_advisory({
            "advisory_id": "A1", "ecosystem": "wren", "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            "severity": 90, "likelihood": 100, "day": 0,
        })
        self.state.apply_scan("d1", {
            "day": 1,
            "packages": [
                {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
                {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
            ],
        })
        self.state.apply_change("d1", {"day": 2, "criticality": 5})
        self.state.high_day = 3

        raw = json.loads(json.dumps(self.state.to_dict()))
        self.assertEqual(raw["version"], 3)
        restored = State.from_dict(raw)
        self.assertEqual(restored.to_dict(), raw)
        self.assertEqual(restored.summary({"as_of": "1"})["risk"], 270)
        self.assertEqual(restored.summary({"as_of": "2"})["risk"], 450)
        self.assertEqual(restored.list_exposures("ops", {"as_of": "1"})["exposures"][0]["via"], ["api"])

        # Empty round-trip
        empty_raw = json.loads(json.dumps(State.empty().to_dict()))
        self.assertEqual(State.from_dict(empty_raw).to_dict(), empty_raw)

        # Stage-2 dict migration sets history_floor = high_day and requires = []
        s2_doc = {
            "version": 2,
            "high_day": 5,
            "feed_token": "tok-feed",
            "scanner_token": "tok-scanner",
            "ops_token": "tok-ops",
            "teams": [{"team_id": "t1", "token": "tok-t1"}],
            "used_tokens": ["tok-feed", "tok-ops", "tok-scanner", "tok-t1"],
            "deployments": [
                {
                    "deployment_id": "d1",
                    "team_id": "t1",
                    "criticality": 4,
                    "windows": [0],
                    "packages": [{"ecosystem": "heron", "package": "libz", "version": "1.0.0"}],
                    "last_scan_day": 3,
                }
            ],
            "releases": [{"ecosystem": "heron", "package": "libz", "versions": ["1.0"]}],
            "yanked": [],
            "freezes": [],
            "advisories": [
                {
                    "advisory_id": "A1",
                    "ecosystem": "heron",
                    "package": "libz",
                    "ranges": [{"introduced": "1.0", "fixed": "2.0"}],
                    "severity": 90,
                    "likelihood": 100,
                    "published_day": 1,
                    "exploited_day": None,
                }
            ],
            "exposures": [
                {
                    "deployment_id": "d1",
                    "advisory_id": "A1",
                    "ecosystem": "heron",
                    "package": "libz",
                    "version": "1.0.0",
                    "opened_day": 3,
                    "fix_by": 10,
                }
            ],
            "plans": [],
        }
        migrated = State.from_stage2_dict(s2_doc)
        self.assertEqual(migrated.history_floor, 5)
        self.assertEqual(migrated.needs(("heron", "libz"), "1.0"), [])
        self.assertEqual(migrated.summary({"as_of": "5"})["risk"], 360)
        self.assertEqual(migrated.list_exposures("ops", {"as_of": "5"})["exposures"][0]["via"], ["libz"])
        with self.assertRaises(ApiError) as ctx:
            migrated.summary({"as_of": "4"})
        self.assertEqual(ctx.exception.status, 422)
        # Round-trips as valid stage-3
        m_raw = json.loads(json.dumps(migrated.to_dict()))
        self.assertEqual(State.from_dict(m_raw).to_dict(), m_raw)

        # Malformed stage-2 -> 422
        with self.assertRaises(ApiError) as ctx:
            State.from_stage2_dict({**s2_doc, "version": 1})
        self.assertEqual(ctx.exception.status, 422)

    def test_as_of_performance_under_100ms_at_max_scale(self):
        rng = random.Random(77)
        reset = {
            "teams": [{"team_id": f"t{i:02d}", "token": f"tok-t{i:02d}"} for i in range(20)],
            "deployments": [
                {"deployment_id": f"d{i:03d}", "team_id": f"t{i % 20:02d}", "criticality": rng.randint(1, 5), "windows": [0, 3]}
                for i in range(300)
            ],
            "feed_token": "tok-f",
            "scanner_token": "tok-s",
            "ops_token": "tok-o",
        }
        s = State.from_reset(reset)
        pkgs = [f"pkg-{i:02d}" for i in range(100)]
        for p in pkgs:
            s.apply_release({"package": p, "version": "1.0.0", "day": 0})
            s.apply_release({"package": p, "version": "2.0.0", "day": 0})
        for i in range(600):
            s.apply_advisory({
                "advisory_id": f"A{i:03d}",
                "package": pkgs[i % 100],
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "severity": rng.randint(10, 100),
                "likelihood": 100,
                "day": i % 10,
            })
        for i in range(300):
            s.apply_scan(f"d{i:03d}", {
                "day": 10,
                "packages": [{"package": p, "version": "1.0.0"} for p in rng.sample(pkgs, 30)],
            })
        s.high_day = 179

        t0 = time.perf_counter()
        s.summary({"as_of": "90"})
        dt_sum = (time.perf_counter() - t0) * 1000.0

        t0 = time.perf_counter()
        s.list_exposures("ops", {"as_of": "90", "limit": "500"})
        dt_list = (time.perf_counter() - t0) * 1000.0

        t0 = time.perf_counter()
        s.get_deployment("d000", {"as_of": "90"})
        dt_dep = (time.perf_counter() - t0) * 1000.0

        self.assertLess(dt_sum, 100.0, f"summary(as_of) took {dt_sum:.1f} ms")
        self.assertLess(dt_list, 100.0, f"list_exposures(as_of) took {dt_list:.1f} ms")
        self.assertLess(dt_dep, 100.0, f"get_deployment(as_of) took {dt_dep:.1f} ms")


if __name__ == "__main__":
    unittest.main()
