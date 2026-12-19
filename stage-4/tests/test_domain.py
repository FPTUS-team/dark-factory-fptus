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
        # Stage 4 module contract: to_dict/from_dict format is version 4.
        self.assertEqual(raw["version"], 4)
        restored = State.from_dict(raw)
        self.assertEqual(restored.to_dict(), raw)
        self.assertTrue(restored.frozen("d1", 10))
        self.assertFalse(restored.frozen("d1", 13))
        self.assertEqual(restored.summary(), self.state.summary())

        empty_raw = json.loads(json.dumps(State.empty().to_dict()))
        self.assertEqual(State.from_dict(empty_raw).to_dict(), empty_raw)

        # Stage 4 module contract: from_dict accepts version 4 only (older go through from_stage*_dict).
        for bad in (
            None,
            {},
            {**raw, "version": 3},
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
        self.assertEqual(raw["version"], 4)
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


class TestStage4Domain(unittest.TestCase):
    def setUp(self):
        self.state = State.from_reset(base_reset())

    def assert_err(self, fn, status, code, *args):
        with self.assertRaises(ApiError) as ctx:
            fn(*args)
        self.assertEqual(ctx.exception.status, status)
        self.assertEqual(ctx.exception.code, code)

    def _do(self, day, fn, *args):
        res = fn(*args)
        self.state.note_accepted(day)
        return res

    def test_stage4_validators(self):
        # validate_amendment
        State.validate_amendment({"day": 0, "severity": 50})
        State.validate_amendment({"day": 1, "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}]})
        State.validate_amendment({"day": 1, "ranges": [{"introduced": None, "fixed": "2.0"}], "severity": 80})
        for bad in (
            None,
            {"day": 1},
            {"day": -1, "severity": 50},
            {"day": True, "severity": 50},
            {"day": 1, "severity": 101},
            {"day": 1, "severity": -1},
            {"day": 1, "severity": True},
            {"day": 1, "ranges": []},
            {"day": 1, "ranges": [{"introduced": "1.0.0"}]},
            {"day": 1, "ranges": [{"introduced": 123, "fixed": "2.0.0"}]},
            {"day": 1, "severity": 50, "extra": 1},
        ):
            self.assert_err(State.validate_amendment, 422, "validation_failed", bad)

        # validate_withdrawal
        State.validate_withdrawal({"day": 0})
        for bad in (None, {}, {"day": -1}, {"day": "1"}, {"day": False}, {"day": 1, "extra": 1}):
            self.assert_err(State.validate_withdrawal, 422, "validation_failed", bad)

        # validate_exploited with since
        State.validate_exploited({"day": 10})
        State.validate_exploited({"day": 10, "since": 0})
        State.validate_exploited({"day": 10, "since": 10})
        for bad in (
            {"day": 10, "since": -1},
            {"day": 10, "since": 11},
            {"day": 10, "since": True},
            {"day": 10, "since": "5"},
            {"day": 10, "since": None},
            {"day": 10, "since": 5, "extra": 1},
        ):
            self.assert_err(State.validate_exploited, 422, "validation_failed", bad)

        # validate_acceptance
        State.validate_acceptance({"deployment_id": "d1", "advisory_id": "A1", "day": 5, "until": 5})
        State.validate_acceptance({"deployment_id": "d1", "advisory_id": "A1", "day": 5, "until": 20})
        for bad in (
            None,
            {"deployment_id": "d1", "advisory_id": "A1", "day": 5},
            {"deployment_id": "d1", "advisory_id": "A1", "day": 5, "until": 4},
            {"deployment_id": "d1", "advisory_id": "A1", "day": -1, "until": 4},
            {"deployment_id": "bad id", "advisory_id": "A1", "day": 5, "until": 10},
            {"deployment_id": "d1", "advisory_id": "A1", "day": 5, "until": True},
            {"deployment_id": "d1", "advisory_id": "A1", "day": 5, "until": 10, "extra": 1},
        ):
            self.assert_err(State.validate_acceptance, 422, "validation_failed", bad)

    def test_amendments_widen_narrow_rewiden_and_severity_moves_fix_by(self):
        self._do(0, self.state.apply_release, {"package": "libz", "version": "1.0.0", "day": 0})
        self._do(0, self.state.apply_release, {"package": "libz", "version": "1.1.0", "day": 0})
        self._do(0, self.state.apply_release, {"package": "libz", "version": "1.2.0", "day": 0})
        _, adv_res = self._do(0, self.state.apply_advisory, {
            "advisory_id": "A1", "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}],
            "severity": 50, "likelihood": 100, "day": 0,
        })
        self.assertIsNone(adv_res["advisory"]["amended_day"])
        self.assertIsNone(adv_res["advisory"]["withdrawn_day"])

        self._do(0, self.state.apply_scan, "d1", {"day": 0, "packages": [{"package": "libz", "version": "1.1.0"}]})
        self._do(0, self.state.apply_scan, "d2", {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]})
        self.assertEqual([e["deployment_id"] for e in self.state.list_exposures("ops", {})["exposures"]], ["d2"])

        # Invalid ecosystem version in amendment -> 422
        self.assert_err(
            self.state.apply_amendment, 422, "validation_failed",
            "A1", {"day": 2, "ranges": [{"introduced": "1.0", "fixed": "1.2.0"}]},
        )

        # Widen on day 3: d1 becomes exposed with opened_day=3, d2 stays opened_day=0
        st, am = self._do(3, self.state.apply_amendment, "A1", {
            "day": 3, "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
        })
        self.assertEqual(st, 200)
        self.assertEqual(am["advisory"]["amended_day"], 3)
        self.assertIsNone(am["advisory"]["withdrawn_day"])
        exps = {e["deployment_id"]: e for e in self.state.list_exposures("ops", {})["exposures"]}
        self.assertEqual(exps["d1"]["opened_day"], 3)
        self.assertEqual(exps["d1"]["fix_by"], 93)
        self.assertEqual(exps["d2"]["opened_day"], 0)
        self.assertEqual(exps["d2"]["fix_by"], 90)

        # Narrow on day 5: closes d1, keeps d2
        self._do(5, self.state.apply_amendment, "A1", {
            "day": 5, "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}],
        })
        self.assertEqual([e["deployment_id"] for e in self.state.list_exposures("ops", {})["exposures"]], ["d2"])

        # Re-widen on day 8: d1 reopens with NEW opened_day=8
        self._do(8, self.state.apply_amendment, "A1", {
            "day": 8, "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
        })
        exps = {e["deployment_id"]: e for e in self.state.list_exposures("ops", {})["exposures"]}
        self.assertEqual(exps["d1"]["opened_day"], 8)
        self.assertEqual(exps["d2"]["opened_day"], 0)

        # Severity change on day 10 moves fix_by (sev 50->90 => window 90->7)
        self._do(10, self.state.apply_amendment, "A1", {"day": 10, "severity": 90})
        exps_now = {e["deployment_id"]: e for e in self.state.list_exposures("ops", {})["exposures"]}
        self.assertEqual(exps_now["d1"]["fix_by"], 15)
        self.assertFalse(exps_now["d1"]["overdue"])
        self.assertEqual(exps_now["d2"]["fix_by"], 7)
        self.assertTrue(exps_now["d2"]["overdue"])

        # as_of=9 sees OLD severity 50 -> fix_by 90, NOT overdue!
        exps_9 = {e["deployment_id"]: e for e in self.state.list_exposures("ops", {"as_of": "9"})["exposures"]}
        self.assertEqual(exps_9["d2"]["fix_by"], 90)
        self.assertFalse(exps_9["d2"]["overdue"])
        self.assertEqual(exps_9["d1"]["opened_day"], 8)
        self.assertEqual(exps_9["d1"]["fix_by"], 98)

    def test_withdrawal_and_409_withdrawn_on_all_three_routes(self):
        self._do(0, self.state.apply_release, {"package": "libz", "version": "1.0.0", "day": 0})
        self._do(0, self.state.apply_advisory, {
            "advisory_id": "A1", "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            "severity": 50, "likelihood": 100, "day": 0,
        })
        self._do(0, self.state.apply_scan, "d1", {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]})
        self.assertIn("A1", self.state.advisories_by_package[("plain", "libz")])

        st, wd = self._do(4, self.state.apply_withdrawal, "A1", {"day": 4})
        self.assertEqual(st, 200)
        self.assertEqual(wd["advisory"]["withdrawn_day"], 4)
        self.assertNotIn("A1", self.state.advisories_by_package.get(("plain", "libz"), []))
        self.assertEqual(self.state.list_exposures("ops", {})["exposures"], [])
        self.assertEqual(len(self.state.list_exposures("ops", {"as_of": "3"})["exposures"]), 1)

        # 409 withdrawn on all three routes (amend, withdraw, exploited)
        self.assert_err(self.state.apply_amendment, 409, "withdrawn", "A1", {"day": 5, "severity": 80})
        self.assert_err(self.state.apply_withdrawal, 409, "withdrawn", "A1", {"day": 5})
        self.assert_err(self.state.apply_exploited, 409, "withdrawn", "A1", {"day": 5})
        # 404 unknown advisory
        self.assert_err(self.state.apply_amendment, 404, "not_found", "NOPE", {"day": 5, "severity": 80})
        self.assert_err(self.state.apply_withdrawal, 404, "not_found", "NOPE", {"day": 5})

    def test_exploited_since_before_publication_and_retroactive_risk(self):
        self._do(0, self.state.apply_release, {"package": "libz", "version": "1.0.0", "day": 0})
        self._do(5, self.state.apply_advisory, {
            "advisory_id": "A1", "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            "severity": 50, "likelihood": 100, "day": 5,
        })
        self._do(5, self.state.apply_scan, "d1", {"day": 5, "packages": [{"package": "libz", "version": "1.0.0"}]})

        # since < published_day -> 409 before_publication
        self.assert_err(self.state.apply_exploited, 409, "before_publication", "A1", {"day": 20, "since": 4})

        # Flag on day 20 with since 10
        st, body = self._do(20, self.state.apply_exploited, "A1", {"day": 20, "since": 10})
        self.assertEqual(st, 200)
        self.assertEqual(body["advisory"]["exploited_day"], 10)

        # Retroactive x10 when reading as_of=12 (known now = 20)
        self.assertEqual(self.state.summary({"as_of": "9"})["risk"], 3 * 50)
        self.assertEqual(self.state.summary({"as_of": "10"})["risk"], 3 * 50 * 10)
        self.assertEqual(self.state.summary({"as_of": "12"})["risk"], 3 * 50 * 10)
        # Reading as_of=12 with known=19 (before day-20 flag) -> NOT exploited yet!
        self.assertEqual(self.state.summary({"as_of": "12", "known": "19"})["risk"], 3 * 50)
        e_k19 = self.state.list_exposures("ops", {"as_of": "12", "known": "19"})["exposures"][0]
        self.assertFalse(e_k19["exploited"])
        e_k20 = self.state.list_exposures("ops", {"as_of": "12", "known": "20"})["exposures"][0]
        self.assertTrue(e_k20["exploited"])

    def test_late_scans_bounds_same_day_ordering_and_known_cut(self):
        self._do(0, self.state.apply_release, {"package": "libz", "version": "1.0.0", "day": 0})
        self._do(0, self.state.apply_release, {"package": "libz", "version": "2.0.0", "day": 0})
        self._do(0, self.state.apply_advisory, {
            "advisory_id": "A1", "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            "severity": 50, "likelihood": 100, "day": 0,
        })
        self._do(1, self.state.apply_scan, "d2", {"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}]})
        self._do(10, self.state.apply_scan, "d2", {"day": 10, "packages": [{"package": "libz", "version": "1.0.0"}]})
        self._do(20, self.state.apply_release, {"package": "libz", "version": "3.0.0", "day": 20})

        # Late scan of d1 at day 6 (14 days back from 20)
        self._do(6, self.state.apply_scan, "d1", {"day": 6, "packages": [{"package": "libz", "version": "1.0.0"}]})
        self.assertEqual(self.state.deployments["d1"]["last_scan_day"], 6)
        exps_now = {e["deployment_id"]: e for e in self.state.list_exposures("ops", {})["exposures"]}
        self.assertEqual(exps_now["d1"]["opened_day"], 6)
        self.assertEqual(exps_now["d1"]["fix_by"], 96)
        self.assertEqual([e["deployment_id"] for e in self.state.list_exposures("ops", {"as_of": "5"})["exposures"]], ["d2"])
        self.assertEqual([e["deployment_id"] for e in self.state.list_exposures("ops", {"as_of": "6"})["exposures"]], ["d1", "d2"])
        # known=19 excludes late scan on day 6 accepted after day 20 release
        self.assertEqual([e["deployment_id"] for e in self.state.list_exposures("ops", {"as_of": "6", "known": "19"})["exposures"]], ["d2"])

        # Late scan of d2 at day 6 with FIXED 2.0.0 closes gap between day 1 and day 10 -> reopens d2 at day 10!
        self._do(6, self.state.apply_scan, "d2", {"day": 6, "packages": [{"package": "libz", "version": "2.0.0"}]})
        self.assertEqual(self.state.deployments["d2"]["last_scan_day"], 10)
        exps_now = {e["deployment_id"]: e for e in self.state.list_exposures("ops", {})["exposures"]}
        self.assertEqual(exps_now["d2"]["opened_day"], 10)
        self.assertEqual([e["deployment_id"] for e in self.state.list_exposures("ops", {"as_of": "6"})["exposures"]], ["d1"])
        self.assertEqual([e["deployment_id"] for e in self.state.list_exposures("ops", {"as_of": "5"})["exposures"]], ["d2"])
        # Same-day late scan of d2 at day 6 with VULNERABLE 1.0.0:
        # Moment (6, s_fix) closed the interval from day 1, then (6, s_vuln) reopens it at day 6!
        # At the end of day 6, the later-accepted scan wins (d2 IS exposed on day 6).
        self._do(6, self.state.apply_scan, "d2", {"day": 6, "packages": [{"package": "libz", "version": "1.0.0"}]})
        exps_now = {e["deployment_id"]: e for e in self.state.list_exposures("ops", {})["exposures"]}
        self.assertEqual(exps_now["d2"]["opened_day"], 6)
        self.assertEqual([e["deployment_id"] for e in self.state.list_exposures("ops", {"as_of": "6"})["exposures"]], ["d1", "d2"])
        # known=19 still sees d2 opened_day=1 (both day-6 late scans excluded)
        e_d2_k19 = [e for e in self.state.list_exposures("ops", {"as_of": "10", "known": "19"})["exposures"] if e["deployment_id"] == "d2"][0]
        self.assertEqual(e_d2_k19["opened_day"], 1)

    def test_acceptances_and_known_422_rules(self):
        self._do(0, self.state.apply_release, {"package": "libz", "version": "1.0.0", "day": 0})
        self._do(0, self.state.apply_advisory, {
            "advisory_id": "A1", "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            "severity": 90, "likelihood": 100, "day": 0,
        })
        self._do(0, self.state.apply_scan, "d1", {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]})

        # 404 wrong team / unknown dep
        self.assert_err(self.state.apply_acceptance, 404, "not_found", "team:t2", {
            "deployment_id": "d1", "advisory_id": "A1", "day": 1, "until": 20,
        })
        self.assert_err(self.state.apply_acceptance, 404, "not_found", "ops", {
            "deployment_id": "missing", "advisory_id": "A1", "day": 1, "until": 20,
        })
        # 409 not_exposed (unknown adv / unexposed dep)
        self.assert_err(self.state.apply_acceptance, 409, "not_exposed", "ops", {
            "deployment_id": "d1", "advisory_id": "UNKNOWN", "day": 1, "until": 20,
        })
        self.assert_err(self.state.apply_acceptance, 409, "not_exposed", "team:t2", {
            "deployment_id": "d2", "advisory_id": "A1", "day": 1, "until": 20,
        })

        # Accept d1/A1 from 5 until 20
        st, body = self._do(5, self.state.apply_acceptance, "team:t1", {
            "deployment_id": "d1", "advisory_id": "A1", "day": 5, "until": 20,
        })
        self.assertEqual(st, 201)
        self.assertEqual(body, {"acceptance": {"deployment_id": "d1", "advisory_id": "A1", "from": 5, "until": 20}})
        # Overlapping acceptance with lower until (15) keeps max until=20
        self._do(5, self.state.apply_acceptance, "ops", {
            "deployment_id": "d1", "advisory_id": "A1", "day": 5, "until": 15,
        })
        self.assertEqual(self.state.accepted_on("d1", "A1", 5), 20)
        self.assertEqual(self.state.accepted_on("d1", "A1", 4), None)

        # Advance to day 20 (boundary day: still accepted, NOT overdue, risk 0)
        self._do(20, self.state.apply_release, {"package": "libz", "version": "2.0.0", "day": 20})
        e20 = self.state.list_exposures("ops", {})["exposures"][0]
        self.assertEqual(e20["accepted_until"], 20)
        self.assertFalse(e20["overdue"])
        self.assertEqual(self.state.summary()["risk"], 0)
        self.assertEqual(self.state.summary({"as_of": "4"})["risk"], 3 * 90)
        self.assertIsNone(self.state.list_exposures("ops", {"as_of": "4"})["exposures"][0]["accepted_until"])

        # Advance to day 21 (past until=20 -> overdue & risky again!)
        self._do(21, self.state.apply_release, {"package": "libz", "version": "3.0.0", "day": 21})
        e21 = self.state.list_exposures("ops", {})["exposures"][0]
        self.assertIsNone(e21["accepted_until"])
        self.assertTrue(e21["overdue"])
        self.assertEqual(self.state.summary()["risk"], 3 * 90 * 5)

        # known 422 rules (checked after as_of)
        self.state.known_floor = 2
        for bad_q in (
            {"known": "5"},
            {"as_of": "5", "known": "abc"},
            {"as_of": "5", "known": "-1"},
            {"as_of": "5", "known": "4"},
            {"as_of": "1", "known": "1"},  # < known_floor (2)
            {"as_of": "5", "known": "22"},  # > high_day (21)
        ):
            self.assert_err(self.state.list_exposures, 422, "validation_failed", "ops", bad_q)
            self.assert_err(self.state.summary, 422, "validation_failed", bad_q)

    def test_from_stage3_dict_migration_and_floors(self):
        # Build a valid stage-3 dict manually
        s3 = {
            "version": 3,
            "high_day": 10,
            "history_floor": 2,
            "feed_token": "tok-feed",
            "scanner_token": "tok-scanner",
            "ops_token": "tok-ops",
            "teams": [{"team_id": "t1", "token": "tok-t1"}],
            "used_tokens": ["tok-feed", "tok-ops", "tok-scanner", "tok-t1"],
            "deployments": [
                {
                    "deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0],
                    "packages": [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}],
                    "last_scan_day": 5,
                }
            ],
            "releases": [{"ecosystem": "plain", "package": "libz", "versions": ["1.0.0", "2.0.0"]}],
            "requires": [],
            "yanked": [],
            "freezes": [],
            "advisories": [
                {
                    "advisory_id": "A1", "ecosystem": "plain", "package": "libz",
                    "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                    "severity": 50, "likelihood": 100, "published_day": 3, "exploited_day": None,
                }
            ],
            "exposures": [
                {
                    "deployment_id": "d1", "advisory_id": "A1", "ecosystem": "plain",
                    "package": "libz", "version": "1.0.0", "via": ["libz"], "opened_day": 5, "fix_by": 95,
                }
            ],
            "plans": [],
            "exp_history": [
                {"deployment_id": "d1", "advisory_id": "A1", "entries": [[5, ["1.0.0", ["libz"], 5, 95]]]}
            ],
            "dep_history": [
                {"deployment_id": "d1", "entries": [
                    [0, [3, [0], [], None]],
                    [5, [3, [0], [["plain", "libz", "1.0.0"]], 5]],
                ]}
            ],
        }
        m = State.from_stage3_dict(s3)
        self.assertEqual(m.high_day, 10)
        self.assertEqual(m.history_floor, 2)
        self.assertEqual(m.scan_floor, 10)
        self.assertEqual(m.known_floor, 10)
        self.assertIsNone(m.advisories["A1"]["amended_day"])
        self.assertIsNone(m.advisories["A1"]["withdrawn_day"])

        # Pre-import as_of works; known < known_floor -> 422
        self.assertEqual(len(m.list_exposures("ops", {"as_of": "5"})["exposures"]), 1)
        self.assertEqual(len(m.list_exposures("ops", {"as_of": "4"})["exposures"]), 0)
        self.assert_err(m.list_exposures, 422, "validation_failed", "ops", {"as_of": "5", "known": "9"})
        self.assertEqual(len(m.list_exposures("ops", {"as_of": "5", "known": "10"})["exposures"]), 1)

        # Post-import same-day scan keeps opened_day=5 if still exposed
        m.apply_scan("d1", {"day": 10, "packages": [{"package": "libz", "version": "1.0.0"}]})
        m.note_accepted(10)
        self.assertEqual(m.list_exposures("ops", {})["exposures"][0]["opened_day"], 5)

        # Post-import flag with since < high_day applies retroactively
        m.apply_exploited("A1", {"day": 12, "since": 6})
        m.note_accepted(12)
        self.assertTrue(m.list_exposures("ops", {"as_of": "6"})["exposures"][0]["exploited"])
        self.assertFalse(m.list_exposures("ops", {"as_of": "6", "known": "10"})["exposures"][0]["exploited"])

        # /4 round-trip identical
        raw = json.loads(json.dumps(m.to_dict()))
        self.assertEqual(State.from_dict(raw).to_dict(), raw)

    def test_rows_at_property_matches_incremental_and_brute_force_and_roundtrip(self):
        for seed in range(1, 16):
            rng = random.Random(seed)
            deps_spec = [
                {"deployment_id": f"d{i}", "team_id": f"t{i % 2}", "criticality": rng.randint(1, 5), "windows": [0, 3]}
                for i in range(4)
            ]
            s = State.from_reset({
                "teams": [{"team_id": "t0", "token": "tok-0"}, {"team_id": "t1", "token": "tok-1"}],
                "deployments": deps_spec,
                "feed_token": "tok-f", "scanner_token": "tok-s", "ops_token": "tok-o",
            })
            pkgs = ["a", "b", "c", "d"]
            vers = ["1.0.0", "1.1.0", "1.2.0", "2.0.0"]
            for p in pkgs:
                for v in vers:
                    s.apply_release({"package": p, "version": v, "day": 0})
                    s.note_accepted(0)
            s.apply_release({"package": "app", "version": "1.0.0", "day": 0, "requires": [
                {"package": "a", "range": {"introduced": None, "fixed": None}},
            ]})
            s.note_accepted(0)

            # Log every accepted operation for an independent brute-force replay
            ops_log: list[tuple[int, int, str, dict]] = []
            op_seq = s.seq

            def rec(day, kind, payload, fn, *args):
                nonlocal op_seq
                fn(*args)
                s.note_accepted(day)
                op_seq = s.seq
                ops_log.append((day, op_seq, kind, payload))

            adv_ids = []
            for d in range(1, 25):
                # Maybe publish an advisory
                if rng.random() < 0.25 and len(adv_ids) < 6:
                    aid = f"A{len(adv_ids)}"
                    p = rng.choice(pkgs)
                    fx = rng.choice(["1.1.0", "1.2.0", "2.0.0"])
                    sev = rng.choice([25, 50, 80, 95])
                    body = {"advisory_id": aid, "package": p, "ranges": [{"introduced": "1.0.0", "fixed": fx}], "severity": sev, "likelihood": 100, "day": d}
                    rec(d, "adv", body, s.apply_advisory, body)
                    adv_ids.append(aid)

                # Maybe amend or withdraw
                if adv_ids and rng.random() < 0.25:
                    aid = rng.choice(adv_ids)
                    adv = s.advisories[aid]
                    if adv["withdrawn_day"] is None:
                        if rng.random() < 0.15:
                            rec(d, "withdraw", {"advisory_id": aid, "day": d}, s.apply_withdrawal, aid, {"day": d})
                        else:
                            body = {"day": d}
                            if rng.random() < 0.7:
                                body["ranges"] = [{"introduced": "1.0.0", "fixed": rng.choice(["1.1.0", "1.2.0", "2.0.0"])}]
                            if rng.random() < 0.7 or "ranges" not in body:
                                body["severity"] = rng.choice([20, 50, 75, 95])
                            rec(d, "amend", {"advisory_id": aid, **body}, s.apply_amendment, aid, body)

                # Maybe exploit with since
                if adv_ids and rng.random() < 0.2:
                    aid = rng.choice(adv_ids)
                    adv = s.advisories[aid]
                    if adv["withdrawn_day"] is None and adv["exploited_day"] is None:
                        since = rng.randint(adv["published_day"], d)
                        rec(d, "exp", {"advisory_id": aid, "day": d, "since": since}, s.apply_exploited, aid, {"day": d, "since": since})

                # Normal scans (possibly multiple same-day!)
                for _ in range(rng.randint(1, 3)):
                    did = f"d{rng.randrange(4)}"
                    chosen = {p: rng.choice(vers) for p in rng.sample(pkgs, rng.randint(1, 3))}
                    if rng.random() < 0.5:
                        chosen["app"] = "1.0.0"
                    plist = [{"package": p, "version": v} for p, v in chosen.items()]
                    rec(d, "scan", {"did": did, "day": d, "pkgs": dict(chosen)}, s.apply_scan, did, {"day": d, "packages": plist})

                # Late scan (up to 14 days back)
                if d >= 3 and rng.random() < 0.4:
                    did = f"d{rng.randrange(4)}"
                    ld = max(0, d - rng.randint(1, min(14, d)))
                    chosen = {p: rng.choice(vers) for p in rng.sample(pkgs, rng.randint(0, 3))}
                    plist = [{"package": p, "version": v} for p, v in chosen.items()]
                    rec(ld, "scan", {"did": did, "day": ld, "pkgs": dict(chosen)}, s.apply_scan, did, {"day": ld, "packages": plist})

                # Change criticality
                if rng.random() < 0.2:
                    did = f"d{rng.randrange(4)}"
                    c = rng.randint(1, 5)
                    rec(d, "change", {"did": did, "day": d, "criticality": c}, s.apply_change, did, {"day": d, "criticality": c})

                # Acceptance
                if s.exposures and rng.random() < 0.3:
                    did, aid = rng.choice(sorted(s.exposures.keys()))
                    until = d + rng.randint(0, 8)
                    rec(d, "acc", {"did": did, "aid": aid, "from": d, "until": until}, s.apply_acceptance, "ops", {
                        "deployment_id": did, "advisory_id": aid, "day": d, "until": until,
                    })

            # 1. rows_at(high_day, None) == incremental current rows
            cur_rows = s.list_exposures("ops", {"limit": "500"})["exposures"]
            tl_rows = s.rows_at(s.high_day, None)
            self.assertEqual(tl_rows, cur_rows, f"seed={seed} mismatch current vs rows_at")

            # 2. Check /4 export/import round trip
            raw = json.loads(json.dumps(s.to_dict()))
            restored = State.from_dict(raw)
            self.assertEqual(restored.to_dict(), raw, f"seed={seed} round-trip mismatch")

            # 3. Check rows_at(as_of, cut_seq) on sampled (as_of, known) pairs against brute-force replay
            from app import versions as _v
            def _win(sev):
                return 7 if sev >= 90 else (30 if sev >= 70 else (90 if sev >= 40 else 180))

            for known in (5, 10, 15, 20, s.high_day):
                cut = s._cut_for_known(known)
                for as_of in sorted({0, known // 2, max(0, known - 4), known}):
                    # Brute-force from ops_log: keep only seq < cut and day <= as_of
                    ev_pkgs = {f"d{i}": {} for i in range(4)}
                    ev_advs = {}
                    ev_exp = {}  # (did, aid) -> (ver, opened_day)
                    ev_acc = {}  # (did, aid) -> [(frm, until)]
                    filtered = [
                        (dy, sq, kd, pl) for dy, sq, kd, pl in ops_log
                        if (cut is None or sq < cut)
                    ]
                    filtered_le = [x for x in filtered if x[0] <= as_of]
                    filtered_le.sort(key=lambda x: (x[0], x[1]))
                    # Exploited flags accepted before cut (even if flag day > as_of!)
                    exp_flags = {
                        pl["advisory_id"]: pl["since"]
                        for _dy, _sq, kd, pl in filtered if kd == "exp"
                    }
                    for dy, _sq, kd, pl in filtered_le:
                        if kd == "adv":
                            ev_advs[pl["advisory_id"]] = {"pkg": pl["package"], "ranges": pl["ranges"], "sev": pl["severity"], "wd": False}
                        elif kd == "amend":
                            a = ev_advs[pl["advisory_id"]]
                            if "ranges" in pl:
                                a["ranges"] = pl["ranges"]
                            if "severity" in pl:
                                a["sev"] = pl["severity"]
                        elif kd == "withdraw":
                            ev_advs[pl["advisory_id"]]["wd"] = True
                        elif kd == "scan":
                            ev_pkgs[pl["did"]] = {("plain", p): v for p, v in pl["pkgs"].items()}
                        elif kd == "acc":
                            ev_acc.setdefault((pl["did"], pl["aid"]), []).append((pl["from"], pl["until"]))
                        # Recompute open/close transitions after every event
                        if kd in ("adv", "amend", "withdraw", "scan"):
                            for did_k in ev_pkgs:
                                for aid_k, a in ev_advs.items():
                                    ver = ev_pkgs[did_k].get(("plain", a["pkg"]))
                                    now_e = (not a["wd"]) and (ver is not None) and _v.in_ranges("plain", ver, a["ranges"])
                                    k = (did_k, aid_k)
                                    if now_e:
                                        if k not in ev_exp:
                                            ev_exp[k] = (ver, dy)
                                        else:
                                            ev_exp[k] = (ver, ev_exp[k][1])
                                    else:
                                        ev_exp.pop(k, None)

                    expected = []
                    for (did_k, aid_k) in sorted(ev_exp):
                        ver, op = ev_exp[(did_k, aid_k)]
                        a = ev_advs[aid_k]
                        fb = op + _win(a["sev"])
                        ex = aid_k in exp_flags and exp_flags[aid_k] <= as_of
                        accs = [u for f, u in ev_acc.get((did_k, aid_k), ()) if f <= as_of <= u]
                        au = max(accs) if accs else None
                        expected.append((did_k, aid_k, ver, op, fb, ex, (as_of > fb) and (au is None), au))

                    got_rows = s.rows_at(as_of, cut)
                    got = [
                        (r["deployment_id"], r["advisory_id"], r["version"], r["opened_day"], r["fix_by"], r["exploited"], r["overdue"], r["accepted_until"])
                        for r in got_rows
                    ]
                    self.assertEqual(got, expected, f"seed={seed} as_of={as_of} known={known} cut={cut}")
                    # Also verify list_exposures and restored state agree
                    got_api = [
                        (r["deployment_id"], r["advisory_id"], r["version"], r["opened_day"], r["fix_by"], r["exploited"], r["overdue"], r["accepted_until"])
                        for r in restored.list_exposures("ops", {"as_of": str(as_of), "known": str(known), "limit": "500"})["exposures"]
                    ]
                    self.assertEqual(got_api, expected, f"seed={seed} API as_of={as_of} known={known}")


    def test_stage4_export_import_performance_at_scale(self):
        """S4-B3 regression: compact /4 to_dict + round-trip at §2 scale (300 deps, 600 advs, 180 days)."""
        rng = random.Random(42)
        reset = {
            "teams": [{"team_id": f"t{i:02d}", "token": f"tok-t{i:02d}"} for i in range(20)],
            "deployments": [
                {"deployment_id": f"d{i:03d}", "team_id": f"t{i % 20:02d}", "criticality": rng.randint(1, 5), "windows": [i % 7, (i + 3) % 7]}
                for i in range(300)
            ],
            "feed_token": "tok-f", "scanner_token": "tok-s", "ops_token": "tok-o",
        }
        s = State.from_reset(reset)
        pkgs = [f"pkg-{i:02d}" for i in range(100)]
        vers = [f"1.{v}.0" for v in range(30)]
        for p in pkgs:
            for v in vers:
                s.apply_release({"package": p, "version": v, "day": 0})
                s.note_accepted(0)
        adv_ids = []
        for i in range(600):
            aid = f"A{i:03d}"
            p = pkgs[i % 100]
            s.apply_advisory({
                "advisory_id": aid, "package": p,
                "ranges": [{"introduced": "1.0.0", "fixed": f"1.{rng.randint(5, 25)}.0"}],
                "severity": rng.randint(20, 100), "likelihood": 100, "day": 0,
            })
            s.note_accepted(0)
            adv_ids.append(aid)

        dep_pkgs = {f"d{i:03d}": {p: f"1.{rng.randint(0, 15)}.0" for p in rng.sample(pkgs, 30)} for i in range(300)}
        for did, pm in dep_pkgs.items():
            s.apply_scan(did, {"day": 0, "packages": [{"package": p, "version": v} for p, v in pm.items()]})
            s.note_accepted(0)
        dep_ids = list(dep_pkgs.keys())
        for d in range(1, 180):
            for did in rng.sample(dep_ids, 20):
                pm = dep_pkgs[did]
                p = rng.choice(list(pm.keys()))
                pm[p] = f"1.{rng.randint(0, 29)}.0"
                s.apply_scan(did, {"day": d, "packages": [{"package": k, "version": v} for k, v in pm.items()]})
                s.note_accepted(d)
            if d >= 14:
                for _ in range(2):
                    did = rng.choice(dep_ids)
                    ld = d - rng.randint(1, 14)
                    pm = dict(dep_pkgs[did])
                    p = rng.choice(list(pm.keys()))
                    pm[p] = f"1.{rng.randint(0, 29)}.0"
                    s.apply_scan(did, {"day": ld, "packages": [{"package": k, "version": v} for k, v in pm.items()]})
                    s.note_accepted(ld)
            if d % 10 == 0:
                aid = rng.choice(adv_ids)
                if s.advisories[aid]["withdrawn_day"] is None:
                    s.apply_amendment(aid, {"day": d, "severity": rng.randint(20, 100)})
                    s.note_accepted(d)
            if d % 30 == 0:
                aid = rng.choice(adv_ids)
                if s.advisories[aid]["withdrawn_day"] is None:
                    s.apply_withdrawal(aid, {"day": d})
                    s.note_accepted(d)
            if d % 15 == 0:
                aid = rng.choice(adv_ids)
                if s.advisories[aid]["withdrawn_day"] is None and s.advisories[aid]["exploited_day"] is None:
                    s.apply_exploited(aid, {"day": d, "since": max(0, d - 5)})
                    s.note_accepted(d)
            if d % 5 == 0 and s.exposures:
                did, aid = rng.choice(list(s.exposures.keys()))
                s.apply_acceptance("ops", {"deployment_id": did, "advisory_id": aid, "day": d, "until": d + 30})
                s.note_accepted(d)

        t0 = time.perf_counter()
        doc = s.to_dict()
        dt_to_dict = (time.perf_counter() - t0) * 1000.0
        raw = json.dumps(doc, separators=(",", ":")).encode("utf-8")
        t1 = time.perf_counter()
        restored = State.from_dict(json.loads(raw.decode("utf-8")))
        dt_from_dict = (time.perf_counter() - t1) * 1000.0

        self.assertLess(dt_to_dict, 700.0, f"to_dict took {dt_to_dict:.1f} ms")
        self.assertLess(dt_from_dict, 3000.0, f"loads+from_dict took {dt_from_dict:.1f} ms")
        self.assertEqual(restored.to_dict(), doc)


if __name__ == "__main__":
    unittest.main()
