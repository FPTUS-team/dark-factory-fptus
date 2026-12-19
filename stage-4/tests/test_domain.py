"""Unit tests for Stage 3 validation, Stage 1/2 regressions, requirements, via, history (as_of), and migrations."""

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
        self.assertEqual(parse_version("999999999.0.123456789"), (999999999, 0, 123456789))
        self.assertGreater(vkey("1.10.0"), vkey("1.9.0"))
        self.assertEqual(vkey("1.2.3"), (1, 2, 3))

    def test_invalid_plain_versions(self):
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

    def test_in_ranges_multi_ecosystem(self):
        self.assertTrue(in_ranges("1.0.0", [{"introduced": "1.0.0", "fixed": "1.2.0"}]))
        self.assertFalse(in_ranges("1.2.0", [{"introduced": "1.0.0", "fixed": "1.2.0"}]))
        self.assertTrue(in_ranges("2.0.0-rc.1", [{"introduced": "1.0.0", "fixed": "2.0.0"}], "wren"))
        self.assertFalse(in_ranges("2.0.0+build.9", [{"introduced": "1.0.0", "fixed": "2.0.0"}], "wren"))
        self.assertTrue(in_ranges("9.0", [{"introduced": "1.0", "fixed": "1!0.1"}], "heron"))
        self.assertFalse(in_ranges("1!0.1", [{"introduced": "1.0", "fixed": "1!0.1"}], "heron"))
        self.assertTrue(in_ranges("1.0~rc1-1", [{"introduced": None, "fixed": "1.0-1"}], "crane"))
        self.assertFalse(in_ranges("1.0-1", [{"introduced": None, "fixed": "1.0-1"}], "crane"))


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

        bad = base_reset()
        bad["extra"] = 1
        self.assert_422(State.from_reset, bad)

        bad = base_reset()
        bad["deployments"][0]["criticality"] = True
        self.assert_422(State.from_reset, bad)

        bad = base_reset()
        bad["deployments"][0]["windows"] = []
        self.assert_422(State.from_reset, bad)

        bad = base_reset()
        bad["deployments"][0]["team_id"] = "t99"
        self.assert_422(State.from_reset, bad)

        bad = base_reset()
        bad["teams"][0]["token"] = "tok-feed"
        self.assert_422(State.from_reset, bad)

    def test_release_and_yank_validation(self):
        for eco, ver in (
            (None, "1.0.0"),
            ("plain", "1.10.0"),
            ("wren", "1.4.0-rc.2+exp.7"),
            ("heron", "1!0.3.post1"),
            ("heron", "2.0rc1"),
            ("crane", "2:0.9~rc1-1"),
        ):
            payload = {"package": "libz", "version": ver, "day": 0}
            if eco is not None:
                payload["ecosystem"] = eco
            State.validate_release(payload)
            State.validate_yank(payload)

        for payload in (
            {"ecosystem": "pip", "package": "libz", "version": "1.0.0", "day": 0},
            {"ecosystem": None, "package": "libz", "version": "1.0.0", "day": 0},
            {"ecosystem": 123, "package": "libz", "version": "1.0.0", "day": 0},
            {"ecosystem": "plain", "package": "libz", "version": "2.0", "day": 0},
            {"ecosystem": "wren", "package": "libz", "version": "1.0", "day": 0},
            {"ecosystem": "heron", "package": "libz", "version": "1.0-alpha", "day": 0},
            {"ecosystem": "crane", "package": "libz", "version": "a.1", "day": 0},
            {"ecosystem": "wren", "package": "libz", "version": "1.0.0+" + "a" * 60, "day": 0},
            {"package": "libz", "version": "1.0.0", "day": True},
            {"package": "libz", "version": "1.0.0", "day": -1},
            {"package": "libz", "version": "1.0.0", "day": 0, "extra": 1},
            {"package": "libz", "version": "1.0.0"},
            "not-a-dict",
        ):
            with self.subTest(payload=payload):
                self.assert_422(State.validate_release, payload)
                self.assert_422(State.validate_yank, payload)

    def test_freeze_validation(self):
        State.validate_freeze({"deployment_id": "d1", "from": 10, "until": 10, "day": 10})
        State.validate_freeze({"deployment_id": "d1", "from": 12, "until": 15, "day": 10})
        for bad in (
            {"deployment_id": "d1", "from": 9, "until": 15, "day": 10},
            {"deployment_id": "d1", "from": 12, "until": 11, "day": 10},
            {"deployment_id": "d1", "from": True, "until": 15, "day": 10},
            {"deployment_id": "d1", "from": 12, "until": True, "day": 10},
            {"deployment_id": "d1", "from": 12, "until": 15, "day": True},
            {"deployment_id": "d1", "from": 12, "until": 15, "day": -1},
            {"deployment_id": "bad/id", "from": 12, "until": 15, "day": 10},
            {"deployment_id": "d1", "from": 12, "until": 15, "day": 10, "extra": 1},
            {"deployment_id": "d1", "from": 12, "until": 15},
            "nope",
        ):
            with self.subTest(bad=bad):
                self.assert_422(State.validate_freeze, bad)

    def test_advisory_validation_ecosystems(self):
        State.validate_advisory({
            "advisory_id": "A-heron",
            "ecosystem": "heron",
            "package": "libz",
            "ranges": [{"introduced": "9.0", "fixed": "1!0.1"}],
            "severity": 75,
            "likelihood": 120,
            "day": 3,
        })
        State.validate_advisory({
            "advisory_id": "A-wren",
            "ecosystem": "wren",
            "package": "libz",
            "ranges": [{"introduced": "2.0.0-rc.1", "fixed": "2.0.0"}],
            "severity": 50,
            "likelihood": 100,
            "day": 0,
        })
        State.validate_advisory({
            "advisory_id": "A-crane",
            "ecosystem": "crane",
            "package": "libz",
            "ranges": [{"introduced": "1.0~rc1-1", "fixed": "1.0-1"}],
            "severity": 50,
            "likelihood": 100,
            "day": 0,
        })
        for eco, intro, fixed in (
            ("heron", "2.0", "2.0.0"),
            ("heron", "1!0.1", "9.0"),
            ("wren", "1.0.0+a", "1.0.0+b"),
            ("wren", "2.0.0", "2.0.0-rc.1"),
            ("crane", "1.2", "1.2-0"),
            ("crane", "1.0-1", "1.0~rc1-1"),
        ):
            with self.subTest(eco=eco, intro=intro, fixed=fixed):
                self.assert_422(State.validate_advisory, {
                    "advisory_id": "A-bad",
                    "ecosystem": eco,
                    "package": "libz",
                    "ranges": [{"introduced": intro, "fixed": fixed}],
                    "severity": 50,
                    "likelihood": 100,
                    "day": 0,
                })
        self.assert_422(State.validate_advisory, {
            "advisory_id": "A-pip",
            "ecosystem": "pip",
            "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            "severity": 50,
            "likelihood": 100,
            "day": 0,
        })

    def test_scan_validation_allows_same_name_different_ecosystems(self):
        State.validate_scan({
            "day": 1,
            "packages": [
                {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                {"ecosystem": "crane", "package": "libz", "version": "1.0-1"},
                {"package": "libz", "version": "1.0.0"},
            ],
        })
        self.assert_422(State.validate_scan, {
            "day": 1,
            "packages": [
                {"package": "libz", "version": "1.0.0"},
                {"ecosystem": "plain", "package": "libz", "version": "1.1.0"},
            ],
        })
        self.assert_422(State.validate_scan, {
            "day": 1,
            "packages": [{"ecosystem": "pip", "package": "libz", "version": "1.0.0"}],
        })

    def test_change_token_plan_exploited_validation(self):
        State.validate_exploited({"day": 0})
        self.assert_422(State.validate_exploited, {"day": True})
        State.validate_change({"day": 2, "criticality": 5})
        self.assert_422(State.validate_change, {"day": 2})
        State.validate_token({"role": "feed", "token": "f2", "day": 0})
        State.validate_token({"team_id": "t1", "token": "t1b", "day": 0})
        self.assert_422(State.validate_token, {"role": "ops", "token": "x", "day": 0})
        State.validate_plan({"day": 0, "slots": 0})
        State.validate_plan({"day": 0, "slots": 1000})
        self.assert_422(State.validate_plan, {"day": 0, "slots": 1001})

    def test_requires_validation(self):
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
        ten = [{"package": f"dep-{i}", "range": {"introduced": None, "fixed": None}} for i in range(10)]
        State.validate_release({"package": "app", "version": "1.0.0", "day": 0, "requires": ten})

        eleven = [{"package": f"dep-{i}", "range": {"introduced": None, "fixed": None}} for i in range(11)]
        for bad in (
            {"package": "app", "version": "1.0.0", "day": 0, "requires": None},
            {"package": "app", "version": "1.0.0", "day": 0, "requires": "libz"},
            {"package": "app", "version": "1.0.0", "day": 0, "requires": eleven},
            {"package": "app", "version": "1.0.0", "day": 0, "requires": [
                {"package": "app", "range": {"introduced": None, "fixed": None}}
            ]},
            {"package": "app", "version": "1.0.0", "day": 0, "requires": [
                {"package": "libz", "range": {"introduced": None, "fixed": "1.0.0"}},
                {"package": "libz", "range": {"introduced": "2.0.0", "fixed": None}},
            ]},
            {"package": "app", "version": "1.0.0", "day": 0, "requires": [
                {"package": "libz", "range": {"introduced": None, "fixed": None}, "extra": 1}
            ]},
            {"package": "app", "version": "1.0.0", "day": 0, "requires": [
                {"package": "libz", "range": {"introduced": None}}
            ]},
            {"package": "app", "version": "1.0.0", "day": 0, "requires": [
                {"package": "libz", "range": {"introduced": None, "fixed": None, "x": 1}}
            ]},
            {"ecosystem": "heron", "package": "app", "version": "1.0", "day": 0, "requires": [
                {"package": "libz", "range": {"introduced": "2.0", "fixed": "2.0.0"}}
            ]},
            {"ecosystem": "wren", "package": "app", "version": "1.0.0", "day": 0, "requires": [
                {"package": "libz", "range": {"introduced": "2.0.0", "fixed": "2.0.0-rc.1"}}
            ]},
            {"ecosystem": "plain", "package": "app", "version": "1.0.0", "day": 0, "requires": [
                {"package": "libz", "range": {"introduced": "1.0", "fixed": "2.0"}}
            ]},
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

        with self.assertRaises(ApiError) as ctx:
            s.get_deployment("missing", {"as_of": "999"})
        self.assertEqual(ctx.exception.status, 404)

        self.assertEqual(s.summary({"as_of": "2"})["day"], 2)
        self.assertEqual(s.summary({"as_of": "5"})["day"], 5)
        self.assertEqual(s.list_exposures("ops", {"as_of": "2"})["exposures"], [])
        self.assertEqual(s.get_deployment("d1", {"as_of": "2"})["deployment"]["last_scan_day"], None)


class TestDomainTransitions(unittest.TestCase):
    def setUp(self):
        self.state = State.from_reset(base_reset())

    def test_ecosystems_isolation_sorting_and_plain_default(self):
        st, body = self.state.apply_release({"package": "libz", "version": "1.0.0", "day": 0})
        self.assertEqual(st, 201)
        # Stage 3 "Requirements": release records always include "requires" ([] when none).
        self.assertEqual(
            body,
            {"release": {"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 0, "requires": []}},
        )

        self.state.apply_release({"ecosystem": "wren", "package": "libz", "version": "2.0.0", "day": 0})
        self.state.apply_release({"ecosystem": "wren", "package": "libz", "version": "2.0.0-rc.1", "day": 0})
        self.state.apply_release({"ecosystem": "crane", "package": "libz", "version": "1.0-1", "day": 0})
        self.state.apply_release({"ecosystem": "crane", "package": "libz", "version": "1.0~rc1-1", "day": 0})
        self.state.apply_release({"ecosystem": "heron", "package": "libz", "version": "1!0.1", "day": 0})
        self.state.apply_release({"ecosystem": "heron", "package": "libz", "version": "9.0", "day": 0})

        self.assertEqual(self.state.releases[("wren", "libz")], ["2.0.0-rc.1", "2.0.0"])
        self.assertEqual(self.state.releases[("crane", "libz")], ["1.0~rc1-1", "1.0-1"])
        self.assertEqual(self.state.releases[("heron", "libz")], ["9.0", "1!0.1"])

        st, dep_resp = self.state.apply_scan("d1", {
            "day": 1,
            "packages": [
                {"ecosystem": "wren", "package": "libz", "version": "2.0.0-rc.1"},
                {"package": "libz", "version": "1.0.0"},
                {"ecosystem": "crane", "package": "libz", "version": "1.0~rc1-1"},
                {"ecosystem": "heron", "package": "libz", "version": "9.0"},
            ],
        })
        self.assertEqual(st, 200)
        self.assertEqual(
            [(p["ecosystem"], p["package"], p["version"]) for p in dep_resp["deployment"]["packages"]],
            [
                ("crane", "libz", "1.0~rc1-1"),
                ("heron", "libz", "9.0"),
                ("plain", "libz", "1.0.0"),
                ("wren", "libz", "2.0.0-rc.1"),
            ],
        )

    def test_same_version_canon_preserves_text_and_exposure(self):
        self.state.apply_release({"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 0})
        with self.assertRaises(ApiError) as ctx:
            self.state.apply_release({"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 1})
        self.assertEqual(ctx.exception.status, 409)
        self.assertEqual(ctx.exception.code, "already_released")

        self.state.apply_advisory({
            "advisory_id": "A-h",
            "ecosystem": "heron",
            "package": "libz",
            "ranges": [{"introduced": "1.0", "fixed": "3.0"}],
            "severity": 90,
            "likelihood": 100,
            "day": 1,
        })
        self.state.apply_scan("d1", {
            "day": 2,
            "packages": [{"ecosystem": "heron", "package": "libz", "version": "2.0.0"}],
        })
        self.assertEqual(self.state.exposures[("d1", "A-h")]["version"], "2.0.0")
        self.assertEqual(self.state.exposures[("d1", "A-h")]["opened_day"], 2)
        self.assertEqual(self.state.exposures[("d1", "A-h")]["fix_by"], 9)

        self.state.apply_scan("d1", {
            "day": 5,
            "packages": [{"ecosystem": "heron", "package": "libz", "version": "0!2"}],
        })
        self.assertEqual(self.state.exposures[("d1", "A-h")]["version"], "0!2")
        self.assertEqual(self.state.exposures[("d1", "A-h")]["opened_day"], 2)
        self.assertEqual(self.state.exposures[("d1", "A-h")]["fix_by"], 9)

        self.state.apply_release({"ecosystem": "wren", "package": "foo", "version": "1.0.0+a", "day": 5})
        with self.assertRaises(ApiError) as ctx:
            self.state.apply_release({"ecosystem": "wren", "package": "foo", "version": "1.0.0+b", "day": 5})
        self.assertEqual(ctx.exception.code, "already_released")
        self.state.apply_scan("d2", {
            "day": 5,
            "packages": [{"ecosystem": "wren", "package": "foo", "version": "1.0.0+b"}],
        })
        self.assertEqual(self.state.deployments["d2"]["packages"][("wren", "foo")], "1.0.0+b")

    def test_yank_semantics_and_scan_allowed(self):
        self.state.apply_release({"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 0})
        with self.assertRaises(ApiError) as ctx:
            self.state.apply_yank({"ecosystem": "heron", "package": "libz", "version": "3.0", "day": 1})
        self.assertEqual(ctx.exception.status, 409)
        self.assertEqual(ctx.exception.code, "unknown_release")

        st, body = self.state.apply_yank({"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 2})
        self.assertEqual(st, 200)
        self.assertEqual(body, {"yank": {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 2}})
        self.assertEqual(len(self.state.yanked[("heron", "libz")]), 1)

        with self.assertRaises(ApiError) as ctx:
            self.state.apply_yank({"ecosystem": "heron", "package": "libz", "version": "0!2", "day": 3})
        self.assertEqual(ctx.exception.status, 409)
        self.assertEqual(ctx.exception.code, "already_yanked")

        st, _ = self.state.apply_scan("d1", {
            "day": 3,
            "packages": [{"ecosystem": "heron", "package": "libz", "version": "2.0.0"}],
        })
        self.assertEqual(st, 200)

    def test_freezes_and_visibility(self):
        with self.assertRaises(ApiError) as ctx:
            self.state.apply_freeze("team:t2", {"deployment_id": "d1", "from": 10, "until": 12, "day": 10})
        self.assertEqual(ctx.exception.status, 404)
        self.assertEqual(ctx.exception.code, "not_found")

        with self.assertRaises(ApiError) as ctx:
            self.state.apply_freeze("ops", {"deployment_id": "missing", "from": 10, "until": 12, "day": 10})
        self.assertEqual(ctx.exception.status, 404)

        st, body = self.state.apply_freeze("team:t1", {"deployment_id": "d1", "from": 12, "until": 15, "day": 10})
        self.assertEqual(st, 201)
        self.assertEqual(body, {"freeze": {"deployment_id": "d1", "from": 12, "until": 15, "day": 10}})
        self.assertFalse(self.state.frozen("d1", 11))
        self.assertTrue(self.state.frozen("d1", 12))
        self.assertTrue(self.state.frozen("d1", 14))
        self.assertTrue(self.state.frozen("d1", 15))
        self.assertFalse(self.state.frozen("d1", 16))
        self.assertFalse(self.state.frozen("d2", 12))

    def test_list_exposures_ecosystem_filter_and_validation(self):
        self.state.apply_release({"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0})
        self.state.apply_release({"ecosystem": "crane", "package": "libz", "version": "1.0-1", "day": 0})
        self.state.apply_advisory({
            "advisory_id": "A-w",
            "ecosystem": "wren",
            "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            "severity": 50,
            "likelihood": 100,
            "day": 0,
        })
        self.state.apply_advisory({
            "advisory_id": "A-c",
            "ecosystem": "crane",
            "package": "libz",
            "ranges": [{"introduced": "1.0-0", "fixed": "2.0-0"}],
            "severity": 50,
            "likelihood": 100,
            "day": 0,
        })
        self.state.apply_scan("d1", {
            "day": 0,
            "packages": [
                {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                {"ecosystem": "crane", "package": "libz", "version": "1.0-1"},
            ],
        })
        all_exps = self.state.list_exposures("ops", {})["exposures"]
        self.assertEqual([(e["advisory_id"], e["ecosystem"]) for e in all_exps], [
            ("A-c", "crane"), ("A-w", "wren")
        ])
        wren_exps = self.state.list_exposures("ops", {"ecosystem": "wren"})["exposures"]
        self.assertEqual([(e["advisory_id"], e["ecosystem"]) for e in wren_exps], [("A-w", "wren")])
        plain_exps = self.state.list_exposures("ops", {"ecosystem": "plain"})["exposures"]
        self.assertEqual(plain_exps, [])

        for bad_eco in ("", "pip", "WREN"):
            with self.assertRaises(ApiError) as ctx:
                self.state.list_exposures("ops", {"ecosystem": bad_eco})
            self.assertEqual(ctx.exception.status, 422)

    def test_to_dict_from_dict_round_trip_with_slot_sharing_and_malformed(self):
        self.state.apply_release({"ecosystem": "crane", "package": "libz", "version": "1.0-1", "day": 0})
        self.state.apply_release({"ecosystem": "crane", "package": "libz", "version": "1.0-2", "day": 0})
        self.state.apply_release({"ecosystem": "heron", "package": "libh", "version": "2.0", "day": 0})
        self.state.apply_yank({"ecosystem": "heron", "package": "libh", "version": "2.0.0", "day": 1})
        self.state.apply_advisory({
            "advisory_id": "A1",
            "ecosystem": "crane",
            "package": "libz",
            "ranges": [{"introduced": "1.0-0", "fixed": "1.0-2"}],
            "severity": 75,
            "likelihood": 100,
            "day": 1,
        })
        self.state.apply_scan("d1", {
            "day": 2,
            "packages": [{"ecosystem": "crane", "package": "libz", "version": "1.0-1"}],
        })
        self.state.apply_freeze("ops", {"deployment_id": "d1", "from": 10, "until": 12, "day": 2})
        self.state.apply_token({"role": "feed", "token": "tok-feed-2", "day": 4})
        self.state.high_day = 4

        stub_planner = types.ModuleType("app.planner")
        stub_planner.make_plan = lambda state, day, slots: [
            {"deployment_id": "d1", "ecosystem": "crane", "package": "libz", "version": "1.0-2"},
            {"deployment_id": "d2", "ecosystem": "crane", "package": "libz", "version": "1.0-2"},
        ]
        with mock.patch.dict(sys.modules, {"app.planner": stub_planner}):
            if "app" in sys.modules:
                with mock.patch.object(sys.modules["app"], "planner", stub_planner, create=True):
                    self.state.apply_plan({"day": 4, "slots": 1})
            else:
                self.state.apply_plan({"day": 4, "slots": 1})

        raw = json.loads(json.dumps(self.state.to_dict()))
        # Stage 3 module contract: to_dict/from_dict format is version 3 (adds requires & history).
        self.assertEqual(raw["version"], 3)
        restored = State.from_dict(raw)
        self.assertEqual(restored.to_dict(), raw)
        self.assertTrue(restored.frozen("d1", 10))
        self.assertFalse(restored.frozen("d1", 13))
        self.assertEqual(restored.summary(), self.state.summary())

        empty_raw = json.loads(json.dumps(State.empty().to_dict()))
        self.assertEqual(State.from_dict(empty_raw).to_dict(), empty_raw)

        # Stage 3 module contract: from_dict accepts version 3 only (version 2 goes through from_stage2_dict).
        for bad in (
            None,
            {},
            {**raw, "version": 2},
            {**raw, "yanked": [{"ecosystem": "heron", "package": "libh", "versions": ["9.9"]}]},
            {**raw, "freezes": [{"deployment_id": "d1", "from": 5, "until": 4}]},
            {**raw, "freezes": [{"deployment_id": "nope", "from": 5, "until": 6}]},
            {
                **raw,
                "plans": [{
                    "day": 4,
                    "slots": 1,
                    "upgrades": [
                        {"deployment_id": "d1", "ecosystem": "plain", "package": "a", "version": "1.0.0"},
                        {"deployment_id": "d2", "ecosystem": "plain", "package": "a", "version": "1.0.0"},
                    ],
                }],
            },
        ):
            with self.assertRaises(ApiError) as ctx:
                State.from_dict(bad)
            self.assertEqual(ctx.exception.status, 422)

    def test_from_stage1_dict_migration_and_malformed(self):
        s1 = {
            "version": 1,
            "high_day": 6,
            "feed_token": "tok-feed-2",
            "scanner_token": "tok-scanner",
            "ops_token": "tok-ops",
            "teams": [
                {"team_id": "t1", "token": "tok-t1"},
                {"team_id": "t2", "token": "tok-t2"},
            ],
            "used_tokens": ["tok-feed", "tok-feed-2", "tok-ops", "tok-scanner", "tok-t1", "tok-t2"],
            "deployments": [
                {
                    "deployment_id": "d1",
                    "team_id": "t1",
                    "criticality": 4,
                    "windows": [0, 3],
                    "packages": {"libz": "1.0.0"},
                    "last_scan_day": 2,
                }
            ],
            "releases": {"libz": ["1.0.0", "1.2.0"]},
            "advisories": [
                {
                    "advisory_id": "A1",
                    "package": "libz",
                    "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                    "severity": 90,
                    "likelihood": 100,
                    "published_day": 1,
                    "exploited_day": 5,
                }
            ],
            "exposures": [
                {
                    "deployment_id": "d1",
                    "advisory_id": "A1",
                    "package": "libz",
                    "version": "1.0.0",
                    "opened_day": 2,
                    "fix_by": 9,
                }
            ],
            "plans": [
                {
                    "day": 3,
                    "slots": 2,
                    "upgrades": [{"deployment_id": "d1", "package": "libz", "version": "1.2.0"}],
                }
            ],
        }
        migrated = State.from_stage1_dict(s1)
        self.assertEqual(migrated.high_day, 6)
        # Stage 3 "Upgrades": imported state sets history_floor = imported high_day.
        self.assertEqual(migrated.history_floor, 6)
        self.assertEqual(migrated.releases[("plain", "libz")], ["1.0.0", "1.2.0"])
        self.assertEqual(migrated.deployments["d1"]["packages"], {("plain", "libz"): "1.0.0"})
        self.assertEqual(migrated.deployments["d1"]["criticality"], 4)
        self.assertEqual(migrated.advisories["A1"]["ecosystem"], "plain")
        self.assertEqual(migrated.exposures[("d1", "A1")]["ecosystem"], "plain")
        self.assertEqual(migrated.exposures[("d1", "A1")]["opened_day"], 2)
        self.assertEqual(migrated.exposures[("d1", "A1")]["fix_by"], 9)
        self.assertEqual(
            migrated.plans[3]["upgrades"],
            [{"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "1.2.0"}],
        )
        self.assertIsNone(migrated.caller_for_token("tok-feed"))
        self.assertEqual(migrated.caller_for_token("tok-feed-2"), "feed")
        with self.assertRaises(ApiError) as ctx:
            migrated.apply_token({"team_id": "t1", "token": "tok-feed", "day": 6})
        self.assertEqual(ctx.exception.code, "token_taken")

        # Round-trips as valid stage-3 state
        s3_raw = json.loads(json.dumps(migrated.to_dict()))
        self.assertEqual(State.from_dict(s3_raw).to_dict(), s3_raw)

        for bad in (
            None,
            {},
            {**s1, "version": 2},
            {**s1, "extra": 1},
            {**s1, "releases": {"libz": ["2.0"]}},
            {**s1, "exposures": [{**s1["exposures"][0], "fix_by": 999}]},
        ):
            with self.assertRaises(ApiError) as ctx:
                State.from_stage1_dict(bad)
            self.assertEqual(ctx.exception.status, 422)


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

        self.assertEqual(
            self.state.needs(("heron", "api"), "2.0.0"),
            [(("heron", "libz"), {"introduced": "1.0", "fixed": "2.0"})],
        )
        self.assertEqual(self.state.needs(("heron", "api"), "9.9"), [])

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

        rel("d")
        rel("b", reqs=["d"])
        rel("c", reqs=["d"])
        rel("api", reqs=["b", "c"])
        rel("worker", reqs=["d"])
        rel("solo")
        rel("x", reqs=["y"])
        rel("y", reqs=["x"])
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

        self.state.apply_scan("d1", {
            "day": 2,
            "packages": [
                {"ecosystem": "wren", "package": p, "version": "1.0.0"}
                for p in all_pkgs if p != "top"
            ],
        })
        exps_d2 = {e["advisory_id"]: e["via"] for e in self.state.list_exposures("ops", {})["exposures"]}
        self.assertEqual(exps_d2["A-p"], [])
        self.state.high_day = 2
        exps_d1 = {e["advisory_id"]: e["via"] for e in self.state.list_exposures("ops", {"as_of": "1"})["exposures"]}
        self.assertEqual(exps_d1["A-p"], ["top"])

    def test_as_of_across_scans_changes_exploited_and_closings(self):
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
        self.state.apply_scan("d1", {
            "day": 0,
            "packages": [
                {"package": "api", "version": "1.0.0"},
                {"package": "libz", "version": "1.0.0"},
            ],
        })
        self.state.apply_change("d1", {"day": 2, "criticality": 5})
        self.state.apply_scan("d1", {"day": 3, "packages": [{"package": "libz", "version": "1.0.0"}]})
        self.state.apply_exploited("A1", {"day": 4})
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

        empty_raw = json.loads(json.dumps(State.empty().to_dict()))
        self.assertEqual(State.from_dict(empty_raw).to_dict(), empty_raw)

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
        m_raw = json.loads(json.dumps(migrated.to_dict()))
        self.assertEqual(State.from_dict(m_raw).to_dict(), m_raw)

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
