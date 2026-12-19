"""Unit tests for Stage 1 validation and domain state."""

import json
import sys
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
    def test_valid_versions(self):
        self.assertEqual(parse_version("0.0.0"), (0, 0, 0))
        self.assertEqual(parse_version("1.10.2"), (1, 10, 2))
        self.assertEqual(parse_version("999999999.0.123456789"), (999999999, 0, 123456789))
        self.assertGreater(vkey("1.10.0"), vkey("1.9.0"))
        self.assertEqual(vkey("1.2.3"), (1, 2, 3))

    def test_invalid_versions(self):
        bad = [
            "01.0.0",
            "1.02.0",
            "1.0.00",
            "1.0",
            "1.0.0.0",
            "1234567890.0.0",
            " 1.0.0",
            "1.0.0 ",
            "1.0.0\n",
            "v1.0.0",
            "-1.0.0",
            "1.+2.0",
            "",
            True,
            False,
            100,
            None,
            ["1", "0", "0"],
        ]
        for val in bad:
            with self.subTest(val=val):
                with self.assertRaises(ValueError):
                    parse_version(val)

    def test_in_ranges(self):
        self.assertTrue(in_ranges("1.0.0", [{"introduced": "1.0.0", "fixed": "1.2.0"}]))
        self.assertTrue(in_ranges("1.1.9", [{"introduced": "1.0.0", "fixed": "1.2.0"}]))
        self.assertFalse(in_ranges("0.9.9", [{"introduced": "1.0.0", "fixed": "1.2.0"}]))
        self.assertFalse(in_ranges("1.2.0", [{"introduced": "1.0.0", "fixed": "1.2.0"}]))
        self.assertTrue(in_ranges("0.0.1", [{"introduced": None, "fixed": "1.0.0"}]))
        self.assertFalse(in_ranges("1.0.0", [{"introduced": None, "fixed": "1.0.0"}]))
        self.assertTrue(in_ranges("9.9.9", [{"introduced": "2.0.0", "fixed": None}]))
        self.assertFalse(in_ranges("1.9.9", [{"introduced": "2.0.0", "fixed": None}]))
        self.assertTrue(in_ranges("5.0.0", [{"introduced": None, "fixed": None}]))
        ranges = [
            {"introduced": "1.0.0", "fixed": "1.2.0"},
            {"introduced": "2.0.0", "fixed": "2.1.0"},
        ]
        self.assertFalse(in_ranges("1.5.0", ranges))
        self.assertTrue(in_ranges("2.0.5", ranges))


class TestValidators(unittest.TestCase):
    def assert_422(self, fn, payload):
        with self.assertRaises(ApiError) as ctx:
            fn(payload)
        self.assertEqual(ctx.exception.status, 422)
        self.assertEqual(ctx.exception.code, "validation_failed")

    def test_reset_validation(self):
        s = State.from_reset(base_reset())
        self.assertEqual(s.high_day, 0)
        self.assertEqual(s.deployments["d1"]["windows"], [0, 3])
        self.assertEqual(s.caller_for_token("tok-t1"), "team:t1")
        self.assertEqual(s.caller_for_token("tok-ops"), "ops")

        # Unknown top-level field
        bad = base_reset()
        bad["extra"] = 1
        self.assert_422(State.from_reset, bad)

        # Bool as criticality
        bad = base_reset()
        bad["deployments"][0]["criticality"] = True
        self.assert_422(State.from_reset, bad)

        # Bool in windows
        bad = base_reset()
        bad["deployments"][0]["windows"] = [True]
        self.assert_422(State.from_reset, bad)

        # Empty windows
        bad = base_reset()
        bad["deployments"][0]["windows"] = []
        self.assert_422(State.from_reset, bad)

        # Duplicate windows
        bad = base_reset()
        bad["deployments"][0]["windows"] = [1, 1]
        self.assert_422(State.from_reset, bad)

        # Unknown team in deployment
        bad = base_reset()
        bad["deployments"][0]["team_id"] = "t99"
        self.assert_422(State.from_reset, bad)

        # Duplicate token across roles/teams
        bad = base_reset()
        bad["teams"][0]["token"] = "tok-feed"
        self.assert_422(State.from_reset, bad)

        # Unknown field inside team
        bad = base_reset()
        bad["teams"][0]["extra"] = "x"
        self.assert_422(State.from_reset, bad)

        # Invalid id
        bad = base_reset()
        bad["teams"][0]["team_id"] = "bad/id"
        self.assert_422(State.from_reset, bad)

    def test_release_validation(self):
        State.validate_release({"package": "libz", "version": "1.0.0", "day": 0})
        for payload in (
            {"package": "libz", "version": "1.0.0", "day": True},
            {"package": "libz", "version": "1.0.0", "day": -1},
            {"package": "LibZ", "version": "1.0.0", "day": 0},
            {"package": "-libz", "version": "1.0.0", "day": 0},
            {"package": "libz", "version": "01.0.0", "day": 0},
            {"package": "libz", "version": "1.0.0", "day": 0, "extra": 1},
            {"package": "libz", "version": "1.0.0"},
            "not-a-dict",
        ):
            self.assert_422(State.validate_release, payload)

    def test_advisory_validation(self):
        valid = {
            "advisory_id": "A-1",
            "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
            "severity": 75,
            "likelihood": 120,
            "day": 3,
        }
        State.validate_advisory(valid)
        for bad in (
            {**valid, "severity": True},
            {**valid, "severity": 101},
            {**valid, "likelihood": 1001},
            {**valid, "likelihood": False},
            {**valid, "day": False},
            {**valid, "ranges": []},
            {**valid, "ranges": [{"introduced": "1.2.0", "fixed": "1.2.0"}]},
            {**valid, "ranges": [{"introduced": "1.3.0", "fixed": "1.2.0"}]},
            {**valid, "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0", "extra": 1}]},
            {**valid, "ranges": [{"introduced": "1.0.0"}]},
            {**valid, "extra": 1},
        ):
            self.assert_422(State.validate_advisory, bad)

    def test_exploited_scan_change_token_plan_validation(self):
        State.validate_exploited({"day": 0})
        self.assert_422(State.validate_exploited, {"day": True})
        self.assert_422(State.validate_exploited, {"day": 0, "extra": 1})

        State.validate_scan({"day": 1, "packages": []})
        State.validate_scan({"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}]})
        self.assert_422(
            State.validate_scan,
            {
                "day": 1,
                "packages": [
                    {"package": "libz", "version": "1.0.0"},
                    {"package": "libz", "version": "1.1.0"},
                ],
            },
        )
        self.assert_422(
            State.validate_scan,
            {"day": 1, "packages": [{"package": "libz", "version": "1.0.0", "x": 1}]},
        )

        State.validate_change({"day": 2, "criticality": 5})
        State.validate_change({"day": 2, "windows": [0, 6]})
        self.assert_422(State.validate_change, {"day": 2})
        self.assert_422(State.validate_change, {"day": 2, "criticality": True})
        self.assert_422(State.validate_change, {"day": 2, "criticality": 6})
        self.assert_422(State.validate_change, {"day": 2, "windows": [0, 7]})
        self.assert_422(State.validate_change, {"day": 2, "criticality": 3, "extra": 1})

        State.validate_token({"role": "feed", "token": "f2", "day": 0})
        State.validate_token({"team_id": "t1", "token": "t1b", "day": 0})
        self.assert_422(State.validate_token, {"token": "x", "day": 0})
        self.assert_422(State.validate_token, {"role": "feed", "team_id": "t1", "token": "x", "day": 0})
        self.assert_422(State.validate_token, {"role": "ops", "token": "x", "day": 0})
        self.assert_422(State.validate_token, {"role": "feed", "token": "", "day": 0})
        self.assert_422(State.validate_token, {"role": "feed", "token": "x", "day": True})

        State.validate_plan({"day": 0, "slots": 0})
        State.validate_plan({"day": 0, "slots": 1000})
        self.assert_422(State.validate_plan, {"day": 0, "slots": True})
        self.assert_422(State.validate_plan, {"day": 0, "slots": 1001})
        self.assert_422(State.validate_plan, {"day": 0, "slots": -1})


class TestDomainTransitions(unittest.TestCase):
    def setUp(self):
        self.state = State.from_reset(base_reset())

    def test_releases_sorted_and_duplicate_409(self):
        self.state.apply_release({"package": "libz", "version": "1.10.0", "day": 0})
        self.state.apply_release({"package": "libz", "version": "1.2.0", "day": 0})
        status, body = self.state.apply_release({"package": "libz", "version": "1.9.0", "day": 1})
        self.assertEqual(status, 201)
        self.assertEqual(body, {"release": {"package": "libz", "version": "1.9.0", "day": 1}})
        self.assertEqual(self.state.releases["libz"], ["1.2.0", "1.9.0", "1.10.0"])

        with self.assertRaises(ApiError) as ctx:
            self.state.apply_release({"package": "libz", "version": "1.2.0", "day": 2})
        self.assertEqual(ctx.exception.status, 409)
        self.assertEqual(ctx.exception.code, "already_released")

    def test_fix_by_bands_and_scan_exposure_lifecycle(self):
        for ver in ("1.0.0", "1.1.0", "1.2.0"):
            self.state.apply_release({"package": "libz", "version": ver, "day": 0})

        # Unreleased package scan -> 409 and state untouched
        with self.assertRaises(ApiError) as ctx:
            self.state.apply_scan("d1", {"day": 1, "packages": [{"package": "libz", "version": "9.9.9"}]})
        self.assertEqual(ctx.exception.status, 409)
        self.assertEqual(ctx.exception.code, "unknown_release")
        self.assertIsNone(self.state.deployments["d1"]["last_scan_day"])

        # Publish four advisories covering all 4 severity bands
        bands = [
            ("A90", 90, 7),
            ("A70", 70, 30),
            ("A40", 40, 90),
            ("A39", 39, 180),
        ]
        for aid, sev, _ in bands:
            self.state.apply_advisory({
                "advisory_id": aid,
                "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                "severity": sev,
                "likelihood": 100,
                "day": 2,
            })

        # Scan d1 on day 4 with 1.0.0 -> opens all 4 exposures
        status, dep_resp = self.state.apply_scan(
            "d1",
            {"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]},
        )
        self.assertEqual(status, 200)
        self.assertEqual(dep_resp["deployment"]["last_scan_day"], 4)
        for aid, _, delta in bands:
            exp = self.state.exposures[("d1", aid)]
            self.assertEqual(exp["opened_day"], 4)
            self.assertEqual(exp["fix_by"], 4 + delta)
            self.assertEqual(exp["version"], "1.0.0")

        # Scan d1 on day 10 with 1.1.0 (still in range) -> keeps opened_day=4 and fix_by, updates version
        self.state.apply_scan("d1", {"day": 10, "packages": [{"package": "libz", "version": "1.1.0"}]})
        for aid, _, delta in bands:
            exp = self.state.exposures[("d1", aid)]
            self.assertEqual(exp["opened_day"], 4)
            self.assertEqual(exp["fix_by"], 4 + delta)
            self.assertEqual(exp["version"], "1.1.0")

        # Advisory published after scan opens exposure immediately on publication day
        self.state.apply_advisory({
            "advisory_id": "A-post",
            "package": "libz",
            "ranges": [{"introduced": "1.1.0", "fixed": "1.2.0"}],
            "severity": 80,
            "likelihood": 500,
            "day": 11,
        })
        self.assertEqual(self.state.exposures[("d1", "A-post")]["opened_day"], 11)
        self.assertEqual(self.state.exposures[("d1", "A-post")]["fix_by"], 41)

        # Scan d1 on day 12 with 1.2.0 -> closes all
        self.state.apply_scan("d1", {"day": 12, "packages": [{"package": "libz", "version": "1.2.0"}]})
        self.assertEqual(self.state.exposures, {})

        # Scan d1 on day 15 back to 1.0.0 -> opens NEW exposures with opened_day=15
        self.state.apply_scan("d1", {"day": 15, "packages": [{"package": "libz", "version": "1.0.0"}]})
        self.assertEqual(self.state.exposures[("d1", "A90")]["opened_day"], 15)
        self.assertEqual(self.state.exposures[("d1", "A90")]["fix_by"], 22)

        # Scan d1 on day 16 with empty packages -> closes all exposures
        self.state.apply_scan("d1", {"day": 16, "packages": []})
        self.assertEqual(self.state.exposures, {})
        self.assertEqual(self.state.get_deployment("d1")["deployment"]["packages"], [])

    def test_reads_and_overdue_boundary(self):
        self.state.apply_release({"package": "zlib", "version": "1.0.0", "day": 0})
        self.state.apply_release({"package": "alpha", "version": "2.0.0", "day": 0})
        self.state.apply_advisory({
            "advisory_id": "A1",
            "package": "alpha",
            "ranges": [{"introduced": "1.0.0", "fixed": None}],
            "severity": 90,
            "likelihood": 100,
            "day": 0,
        })
        self.assertTrue(self.state.advisory_exists("A1"))
        self.assertFalse(self.state.advisory_exists("missing"))
        self.assertEqual(self.state.get_advisory("A1")["advisory"]["advisory_id"], "A1")
        with self.assertRaises(ApiError) as ctx:
            self.state.get_advisory("missing")
        self.assertEqual(ctx.exception.status, 404)

        self.assertTrue(self.state.deployment_visible("d1", "ops"))
        self.assertTrue(self.state.deployment_visible("d1", "team:t1"))
        self.assertFalse(self.state.deployment_visible("d1", "team:t2"))
        self.assertFalse(self.state.deployment_visible("missing", "ops"))
        self.assertIsNone(self.state.get_deployment("d1")["deployment"]["last_scan_day"])

        self.state.apply_scan(
            "d1",
            {
                "day": 0,
                "packages": [
                    {"package": "zlib", "version": "1.0.0"},
                    {"package": "alpha", "version": "2.0.0"},
                ],
            },
        )
        dep_pkgs = self.state.get_deployment("d1")["deployment"]["packages"]
        self.assertEqual([p["package"] for p in dep_pkgs], ["alpha", "zlib"])

        # fix_by = 0 + 7 = 7; on day 7 not overdue, on day 8 overdue
        self.state.high_day = 7
        exps = self.state.list_exposures("team:t1", {})["exposures"]
        self.assertEqual(len(exps), 1)
        self.assertFalse(exps[0]["overdue"])
        self.assertFalse(exps[0]["exploited"])

        self.state.high_day = 8
        exps = self.state.list_exposures("team:t1", {})["exposures"]
        self.assertTrue(exps[0]["overdue"])

    def test_change_exploited_and_summary_weights(self):
        self.state.apply_release({"package": "libz", "version": "1.0.0", "day": 0})
        self.state.apply_advisory({
            "advisory_id": "A1",
            "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
            "severity": 95,
            "likelihood": 100,
            "day": 0,
        })
        self.state.apply_scan("d1", {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]})
        # opened_day=0, fix_by=7, crit=3, sev=95
        self.state.high_day = 0
        self.assertEqual(self.state.summary(), {
            "day": 0, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 3 * 95
        })

        # Change criticality to 5 on day 5 (fix_by stays 7)
        self.state.apply_change("d1", {"day": 5, "criticality": 5, "windows": [6, 2]})
        self.assertEqual(self.state.deployments["d1"]["windows"], [2, 6])
        self.assertEqual(self.state.exposures[("d1", "A1")]["fix_by"], 7)

        # Flag exploited on day 6
        self.state.apply_exploited("A1", {"day": 6})
        self.state.high_day = 6
        self.assertEqual(self.state.summary(), {
            "day": 6, "open_exposures": 1, "overdue": 0, "exploited_open": 1, "risk": 5 * 95 * 10
        })

        # On day 8 (> fix_by=7), overdue multiplier x5 also applies
        self.state.high_day = 8
        self.assertEqual(self.state.summary(), {
            "day": 8, "open_exposures": 1, "overdue": 1, "exploited_open": 1, "risk": 5 * 95 * 10 * 5
        })

        # Already exploited -> 409
        with self.assertRaises(ApiError) as ctx:
            self.state.apply_exploited("A1", {"day": 9})
        self.assertEqual(ctx.exception.code, "already_exploited")

    def test_token_rotation_and_reuse(self):
        # Unknown team -> 404
        with self.assertRaises(ApiError) as ctx:
            self.state.apply_token({"team_id": "missing", "token": "new-tok", "day": 1})
        self.assertEqual(ctx.exception.status, 404)

        # Reusing active token -> 409
        with self.assertRaises(ApiError) as ctx:
            self.state.apply_token({"role": "feed", "token": "tok-ops", "day": 1})
        self.assertEqual(ctx.exception.code, "token_taken")

        # Rotate feed token
        status, body = self.state.apply_token({"role": "feed", "token": "tok-feed-2", "day": 2})
        self.assertEqual(status, 200)
        self.assertEqual(body, {"token": {"role": "feed", "day": 2}})
        self.assertIsNone(self.state.caller_for_token("tok-feed"))
        self.assertEqual(self.state.caller_for_token("tok-feed-2"), "feed")

        # Old token cannot be reused even by another caller
        with self.assertRaises(ApiError) as ctx:
            self.state.apply_token({"team_id": "t1", "token": "tok-feed", "day": 3})
        self.assertEqual(ctx.exception.code, "token_taken")

        # Rotate team token
        status, body = self.state.apply_token({"team_id": "t1", "token": "tok-t1-new", "day": 3})
        self.assertEqual(status, 200)
        self.assertEqual(body, {"token": {"team_id": "t1", "day": 3}})
        self.assertIsNone(self.state.caller_for_token("tok-t1"))
        self.assertEqual(self.state.caller_for_token("tok-t1-new"), "team:t1")

    def test_list_exposures_paging_visibility_and_query_validation(self):
        self.state.apply_release({"package": "libz", "version": "1.0.0", "day": 0})
        for aid in ("A2", "A1", "A3"):
            self.state.apply_advisory({
                "advisory_id": aid,
                "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                "severity": 50,
                "likelihood": 100,
                "day": 0,
            })
        self.state.apply_scan("d2", {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]})
        self.state.apply_scan("d1", {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]})

        # Team t1 sees only d1 (3 items), sorted by (deployment_id, advisory_id)
        res = self.state.list_exposures("team:t1", {"unknown": "ignored"})
        self.assertFalse(res["has_more"])
        self.assertEqual([(e["deployment_id"], e["advisory_id"]) for e in res["exposures"]], [
            ("d1", "A1"), ("d1", "A2"), ("d1", "A3")
        ])

        # Team t1 querying d2 -> 404
        with self.assertRaises(ApiError) as ctx:
            self.state.list_exposures("team:t1", {"deployment_id": "d2"})
        self.assertEqual(ctx.exception.status, 404)

        # Ops paging across all 6 exposures with limit=2 and after
        p1 = self.state.list_exposures("ops", {"limit": "2"})
        self.assertTrue(p1["has_more"])
        self.assertEqual([(e["deployment_id"], e["advisory_id"]) for e in p1["exposures"]], [
            ("d1", "A1"), ("d1", "A2")
        ])
        p2 = self.state.list_exposures("ops", {"limit": "2", "after": "d1/A2"})
        self.assertTrue(p2["has_more"])
        self.assertEqual([(e["deployment_id"], e["advisory_id"]) for e in p2["exposures"]], [
            ("d1", "A3"), ("d2", "A1")
        ])
        p3 = self.state.list_exposures("ops", {"limit": "2", "after": "d2/A1"})
        self.assertFalse(p3["has_more"])
        self.assertEqual([(e["deployment_id"], e["advisory_id"]) for e in p3["exposures"]], [
            ("d2", "A2"), ("d2", "A3")
        ])

        # Invalid limit / after -> 422
        for bad_q in (
            {"limit": "0"},
            {"limit": "501"},
            {"limit": "-1"},
            {"limit": "+5"},
            {"limit": "abc"},
            {"limit": "١٠"},
            {"after": "d1"},
            {"after": "d1/A1/extra"},
            {"after": "d1/"},
            {"after": "/A1"},
        ):
            with self.subTest(bad_q=bad_q):
                with self.assertRaises(ApiError) as ctx:
                    self.state.list_exposures("ops", bad_q)
                self.assertEqual(ctx.exception.status, 422)

    def test_apply_plan_and_already_planned(self):
        stub_planner = types.ModuleType("app.planner")
        stub_planner.make_plan = lambda state, day, slots: [
            {"deployment_id": "d1", "package": "libz", "version": "1.2.0"}
        ]
        with mock.patch.dict(sys.modules, {"app.planner": stub_planner}):
            if "app" in sys.modules:
                with mock.patch.object(sys.modules["app"], "planner", stub_planner, create=True):
                    status, body = self.state.apply_plan({"day": 7, "slots": 12})
            else:
                status, body = self.state.apply_plan({"day": 7, "slots": 12})
        self.assertEqual(status, 201)
        self.assertEqual(
            body,
            {
                "plan": {
                    "day": 7,
                    "slots": 12,
                    "upgrades": [{"deployment_id": "d1", "package": "libz", "version": "1.2.0"}],
                }
            },
        )
        with self.assertRaises(ApiError) as ctx:
            self.state.apply_plan({"day": 7, "slots": 5})
        self.assertEqual(ctx.exception.code, "already_planned")

    def test_to_dict_from_dict_round_trip_and_malformed(self):
        self.state.apply_release({"package": "libz", "version": "1.0.0", "day": 0})
        self.state.apply_release({"package": "libz", "version": "1.2.0", "day": 0})
        self.state.apply_advisory({
            "advisory_id": "A1",
            "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
            "severity": 75,
            "likelihood": 100,
            "day": 1,
        })
        self.state.apply_scan("d1", {"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]})
        self.state.apply_exploited("A1", {"day": 3})
        self.state.apply_token({"role": "feed", "token": "tok-feed-2", "day": 4})
        self.state.high_day = 4

        stub_planner = types.ModuleType("app.planner")
        stub_planner.make_plan = lambda state, day, slots: []
        with mock.patch.dict(sys.modules, {"app.planner": stub_planner}):
            if "app" in sys.modules:
                with mock.patch.object(sys.modules["app"], "planner", stub_planner, create=True):
                    self.state.apply_plan({"day": 4, "slots": 3})
            else:
                self.state.apply_plan({"day": 4, "slots": 3})

        raw = json.loads(json.dumps(self.state.to_dict()))
        restored = State.from_dict(raw)
        self.assertEqual(restored.to_dict(), raw)
        self.assertEqual(restored.summary(), self.state.summary())
        self.assertIsNone(restored.caller_for_token("tok-feed"))
        self.assertEqual(restored.caller_for_token("tok-feed-2"), "feed")
        with self.assertRaises(ApiError) as ctx:
            restored.apply_token({"team_id": "t1", "token": "tok-feed", "day": 5})
        self.assertEqual(ctx.exception.code, "token_taken")

        # Empty state round-trip
        empty_raw = json.loads(json.dumps(State.empty().to_dict()))
        self.assertEqual(State.from_dict(empty_raw).to_dict(), empty_raw)

        # Malformed inputs -> 422
        for bad in (
            None,
            [],
            {},
            {**raw, "version": 2},
            {**raw, "high_day": True},
            {**raw, "extra": 1},
            {**raw, "exposures": [{**raw["exposures"][0], "fix_by": 999}]},
        ):
            with self.assertRaises(ApiError) as ctx:
                State.from_dict(bad)
            self.assertEqual(ctx.exception.status, 422)


if __name__ == "__main__":
    unittest.main()
