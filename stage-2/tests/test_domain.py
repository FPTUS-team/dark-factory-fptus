"""Unit tests for Stage 2 validation and domain state."""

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
        # Same version written differently -> introduced >= fixed -> 422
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
        # Unknown ecosystem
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
                {"package": "libz", "version": "1.0.0"},  # defaults to plain
            ],
        })
        # Explicit plain duplicates omitted ecosystem (also plain)
        self.assert_422(State.validate_scan, {
            "day": 1,
            "packages": [
                {"package": "libz", "version": "1.0.0"},
                {"ecosystem": "plain", "package": "libz", "version": "1.1.0"},
            ],
        })
        # Unknown ecosystem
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


class TestDomainTransitions(unittest.TestCase):
    def setUp(self):
        self.state = State.from_reset(base_reset())

    def test_ecosystems_isolation_sorting_and_plain_default(self):
        st, body = self.state.apply_release({"package": "libz", "version": "1.0.0", "day": 0})
        self.assertEqual(st, 201)
        self.assertEqual(body, {"release": {"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 0}})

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
        # Scan writes "2.0.0" (same canon as "2.0") -> allowed, keeps "2.0.0"
        self.state.apply_scan("d1", {
            "day": 2,
            "packages": [{"ecosystem": "heron", "package": "libz", "version": "2.0.0"}],
        })
        self.assertEqual(self.state.exposures[("d1", "A-h")]["version"], "2.0.0")
        self.assertEqual(self.state.exposures[("d1", "A-h")]["opened_day"], 2)
        self.assertEqual(self.state.exposures[("d1", "A-h")]["fix_by"], 9)

        # Scan writes "0!2" later (same canon) -> keeps exposure (opened_day=2, fix_by=9), updates text
        self.state.apply_scan("d1", {
            "day": 5,
            "packages": [{"ecosystem": "heron", "package": "libz", "version": "0!2"}],
        })
        self.assertEqual(self.state.exposures[("d1", "A-h")]["version"], "0!2")
        self.assertEqual(self.state.exposures[("d1", "A-h")]["opened_day"], 2)
        self.assertEqual(self.state.exposures[("d1", "A-h")]["fix_by"], 9)

        # Wren build metadata ignored for already_released and scan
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
        # Unknown release -> 409
        with self.assertRaises(ApiError) as ctx:
            self.state.apply_yank({"ecosystem": "heron", "package": "libz", "version": "3.0", "day": 1})
        self.assertEqual(ctx.exception.status, 409)
        self.assertEqual(ctx.exception.code, "unknown_release")

        # Yank by equivalent version text returns original release text
        st, body = self.state.apply_yank({"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 2})
        self.assertEqual(st, 200)
        self.assertEqual(body, {"yank": {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 2}})
        self.assertEqual(len(self.state.yanked[("heron", "libz")]), 1)

        # Already yanked (even with different equivalent text) -> 409
        with self.assertRaises(ApiError) as ctx:
            self.state.apply_yank({"ecosystem": "heron", "package": "libz", "version": "0!2", "day": 3})
        self.assertEqual(ctx.exception.status, 409)
        self.assertEqual(ctx.exception.code, "already_yanked")

        # Scan may still report yanked release
        st, _ = self.state.apply_scan("d1", {
            "day": 3,
            "packages": [{"ecosystem": "heron", "package": "libz", "version": "2.0.0"}],
        })
        self.assertEqual(st, 200)

    def test_freezes_and_visibility(self):
        # Team t2 cannot freeze t1's deployment d1 -> 404
        with self.assertRaises(ApiError) as ctx:
            self.state.apply_freeze("team:t2", {"deployment_id": "d1", "from": 10, "until": 12, "day": 10})
        self.assertEqual(ctx.exception.status, 404)
        self.assertEqual(ctx.exception.code, "not_found")

        # Unknown deployment -> 404
        with self.assertRaises(ApiError) as ctx:
            self.state.apply_freeze("ops", {"deployment_id": "missing", "from": 10, "until": 12, "day": 10})
        self.assertEqual(ctx.exception.status, 404)

        # Team t1 freezes own deployment d1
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

        # Plan with 2 crane upgrades to the same version taking only 1 slot (slots=1)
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
        self.assertEqual(raw["version"], 2)
        restored = State.from_dict(raw)
        self.assertEqual(restored.to_dict(), raw)
        self.assertTrue(restored.frozen("d1", 10))
        self.assertFalse(restored.frozen("d1", 13))
        self.assertEqual(restored.summary(), self.state.summary())

        # Empty state round-trip
        empty_raw = json.loads(json.dumps(State.empty().to_dict()))
        self.assertEqual(State.from_dict(empty_raw).to_dict(), empty_raw)

        # Malformed stage-2 payloads -> 422
        for bad in (
            None,
            {},
            {**raw, "version": 1},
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
        # Old rotated token remains rejected as unauthenticated and token_taken
        self.assertIsNone(migrated.caller_for_token("tok-feed"))
        self.assertEqual(migrated.caller_for_token("tok-feed-2"), "feed")
        with self.assertRaises(ApiError) as ctx:
            migrated.apply_token({"team_id": "t1", "token": "tok-feed", "day": 6})
        self.assertEqual(ctx.exception.code, "token_taken")

        # Round-trips as valid stage-2 state
        s2_raw = json.loads(json.dumps(migrated.to_dict()))
        self.assertEqual(State.from_dict(s2_raw).to_dict(), s2_raw)

        # Malformed stage-1 dict -> 422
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


if __name__ == "__main__":
    unittest.main()
