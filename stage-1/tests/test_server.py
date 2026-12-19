import copy
import http.client
import json
import os
import sys
import tempfile
import threading
import types
import unittest
from unittest.mock import patch

from app.errors import ApiError


def _install_domain_stub_if_missing():
    try:
        import app.domain  # noqa: F401
        return
    except ImportError:
        pass

    stub_mod = types.ModuleType("app.domain")

    class StubState:
        def __init__(self):
            self.high_day = 0
            self.teams = {}
            self.deployments = {}
            self.releases = {}
            self.advisories = {}
            self.advisories_by_package = {}
            self.exposures = {}
            self.plans = {}
            self.feed_token = None
            self.scanner_token = None
            self.ops_token = None
            self.used_tokens = set()

        @classmethod
        def empty(cls):
            return cls()

        @classmethod
        def from_reset(cls, body):
            if not isinstance(body, dict):
                raise ApiError(422, "validation_failed", "reset body must be object")
            required = {"teams", "deployments", "feed_token", "scanner_token", "ops_token"}
            if set(body.keys()) != required:
                raise ApiError(422, "validation_failed", "invalid reset fields")
            st = cls()
            for tok_field in ("feed_token", "scanner_token", "ops_token"):
                tok = body[tok_field]
                if not isinstance(tok, str) or not tok or tok in st.used_tokens:
                    raise ApiError(422, "validation_failed", "invalid token")
                st.used_tokens.add(tok)
            st.feed_token = body["feed_token"]
            st.scanner_token = body["scanner_token"]
            st.ops_token = body["ops_token"]
            if not isinstance(body["teams"], list) or not isinstance(body["deployments"], list):
                raise ApiError(422, "validation_failed", "invalid teams/deployments")
            for t in body["teams"]:
                if not isinstance(t, dict) or set(t.keys()) != {"team_id", "token"}:
                    raise ApiError(422, "validation_failed", "invalid team")
                tid, tok = t["team_id"], t["token"]
                if not isinstance(tid, str) or not tid or tid in st.teams:
                    raise ApiError(422, "validation_failed", "invalid team_id")
                if not isinstance(tok, str) or not tok or tok in st.used_tokens:
                    raise ApiError(422, "validation_failed", "duplicate token")
                st.teams[tid] = tok
                st.used_tokens.add(tok)
            for d in body["deployments"]:
                if not isinstance(d, dict) or set(d.keys()) != {"deployment_id", "team_id", "criticality", "windows"}:
                    raise ApiError(422, "validation_failed", "invalid deployment")
                did = d["deployment_id"]
                tid = d["team_id"]
                crit = d["criticality"]
                wins = d["windows"]
                if not isinstance(did, str) or not did or did in st.deployments or tid not in st.teams:
                    raise ApiError(422, "validation_failed", "invalid deployment id or team")
                if type(crit) is not int or not (1 <= crit <= 5):
                    raise ApiError(422, "validation_failed", "invalid criticality")
                if not isinstance(wins, list) or not wins:
                    raise ApiError(422, "validation_failed", "invalid windows")
                st.deployments[did] = {
                    "deployment_id": did,
                    "team_id": tid,
                    "criticality": crit,
                    "windows": sorted(wins),
                    "packages": {},
                    "last_scan_day": None,
                }
            return st

        def to_dict(self):
            return {
                "high_day": self.high_day,
                "teams": copy.deepcopy(self.teams),
                "deployments": copy.deepcopy(self.deployments),
                "releases": copy.deepcopy(self.releases),
                "advisories": copy.deepcopy(self.advisories),
                "advisories_by_package": copy.deepcopy(self.advisories_by_package),
                "plans": copy.deepcopy(self.plans),
                "feed_token": self.feed_token,
                "scanner_token": self.scanner_token,
                "ops_token": self.ops_token,
                "used_tokens": sorted(self.used_tokens),
            }

        @classmethod
        def from_dict(cls, d):
            if not isinstance(d, dict) or "high_day" not in d or "teams" not in d:
                raise ApiError(422, "validation_failed", "invalid state dict")
            st = cls()
            st.high_day = d["high_day"]
            st.teams = copy.deepcopy(d["teams"])
            st.deployments = copy.deepcopy(d["deployments"])
            st.releases = copy.deepcopy(d["releases"])
            st.advisories = copy.deepcopy(d["advisories"])
            st.advisories_by_package = copy.deepcopy(d["advisories_by_package"])
            st.plans = {int(k): v for k, v in d.get("plans", {}).items()}
            st.feed_token = d["feed_token"]
            st.scanner_token = d["scanner_token"]
            st.ops_token = d["ops_token"]
            st.used_tokens = set(d["used_tokens"])
            return st

        def caller_for_token(self, token):
            if token == self.feed_token:
                return "feed"
            if token == self.scanner_token:
                return "scanner"
            if token == self.ops_token:
                return "ops"
            for tid, tok in self.teams.items():
                if tok == token:
                    return f"team:{tid}"
            return None

        def deployment_visible(self, deployment_id, caller):
            dep = self.deployments.get(deployment_id)
            if dep is None:
                return False
            if caller.startswith("team:"):
                return dep["team_id"] == caller.split(":", 1)[1]
            return True

        def advisory_exists(self, advisory_id):
            return advisory_id in self.advisories

        def validate_release(self, body):
            if set(body.keys()) != {"package", "version", "day"}:
                raise ApiError(422, "validation_failed")
            if type(body["day"]) is not int or body["day"] < 0:
                raise ApiError(422, "validation_failed")
            if not isinstance(body["package"], str) or not isinstance(body["version"], str):
                raise ApiError(422, "validation_failed")

        def validate_advisory(self, body):
            if set(body.keys()) != {"advisory_id", "package", "ranges", "severity", "likelihood", "day"}:
                raise ApiError(422, "validation_failed")
            if type(body["day"]) is not int or body["day"] < 0:
                raise ApiError(422, "validation_failed")

        def validate_exploited(self, body):
            if set(body.keys()) != {"day"} or type(body["day"]) is not int or body["day"] < 0:
                raise ApiError(422, "validation_failed")

        def validate_scan(self, body):
            if set(body.keys()) != {"day", "packages"} or type(body["day"]) is not int or body["day"] < 0:
                raise ApiError(422, "validation_failed")
            if not isinstance(body["packages"], list):
                raise ApiError(422, "validation_failed")

        def validate_change(self, body):
            if "day" not in body or type(body["day"]) is not int or body["day"] < 0:
                raise ApiError(422, "validation_failed")
            if not (set(body.keys()) - {"day"}):
                raise ApiError(422, "validation_failed")

        def validate_token(self, body):
            if "day" not in body or type(body["day"]) is not int or body["day"] < 0:
                raise ApiError(422, "validation_failed")
            if "token" not in body or not isinstance(body["token"], str) or not body["token"]:
                raise ApiError(422, "validation_failed")
            keys = set(body.keys())
            if keys not in ({"role", "token", "day"}, {"team_id", "token", "day"}):
                raise ApiError(422, "validation_failed")
            if "role" in body and body["role"] not in ("feed", "scanner"):
                raise ApiError(422, "validation_failed")

        def validate_plan(self, body):
            if set(body.keys()) != {"day", "slots"}:
                raise ApiError(422, "validation_failed")
            if type(body["day"]) is not int or body["day"] < 0:
                raise ApiError(422, "validation_failed")
            if type(body["slots"]) is not int or not (0 <= body["slots"] <= 1000):
                raise ApiError(422, "validation_failed")

        def apply_release(self, body):
            pkg, ver, day = body["package"], body["version"], body["day"]
            vers = self.releases.setdefault(pkg, [])
            if ver in vers:
                raise ApiError(409, "already_released")
            vers.append(ver)
            return 201, {"release": {"package": pkg, "version": ver, "day": day}}

        def apply_advisory(self, body):
            aid = body["advisory_id"]
            if aid in self.advisories:
                raise ApiError(409, "already_exists")
            adv = {
                "advisory_id": aid,
                "package": body["package"],
                "ranges": copy.deepcopy(body["ranges"]),
                "severity": body["severity"],
                "likelihood": body["likelihood"],
                "published_day": body["day"],
                "exploited_day": None,
            }
            self.advisories[aid] = adv
            self.advisories_by_package.setdefault(body["package"], []).append(aid)
            return 201, {"advisory": copy.deepcopy(adv)}

        def apply_exploited(self, advisory_id, body):
            adv = self.advisories[advisory_id]
            if adv["exploited_day"] is not None:
                raise ApiError(409, "already_exploited")
            adv["exploited_day"] = body["day"]
            return 200, {"advisory": copy.deepcopy(adv)}

        def apply_scan(self, deployment_id, body):
            dep = self.deployments[deployment_id]
            new_pkgs = {}
            for item in body["packages"]:
                pkg, ver = item["package"], item["version"]
                if ver not in self.releases.get(pkg, []):
                    raise ApiError(409, "unknown_release")
                new_pkgs[pkg] = ver
            dep["packages"] = new_pkgs
            dep["last_scan_day"] = body["day"]
            return 200, self.get_deployment(deployment_id)

        def apply_change(self, deployment_id, body):
            dep = self.deployments[deployment_id]
            if "criticality" in body:
                dep["criticality"] = body["criticality"]
            if "windows" in body:
                dep["windows"] = sorted(body["windows"])
            return 200, self.get_deployment(deployment_id)

        def apply_token(self, body):
            tok = body["token"]
            day = body["day"]
            if "team_id" in body:
                tid = body["team_id"]
                if tid not in self.teams:
                    raise ApiError(404, "not_found")
                if tok in self.used_tokens:
                    raise ApiError(409, "token_taken")
                self.teams[tid] = tok
                self.used_tokens.add(tok)
                return 200, {"token": {"team_id": tid, "day": day}}
            role = body["role"]
            if tok in self.used_tokens:
                raise ApiError(409, "token_taken")
            if role == "feed":
                self.feed_token = tok
            else:
                self.scanner_token = tok
            self.used_tokens.add(tok)
            return 200, {"token": {"role": role, "day": day}}

        def apply_plan(self, body):
            day = body["day"]
            if day in self.plans:
                raise ApiError(409, "already_planned")
            plan = {"day": day, "slots": body["slots"], "upgrades": []}
            self.plans[day] = plan
            return 201, {"plan": copy.deepcopy(plan)}

        def get_deployment(self, deployment_id):
            dep = self.deployments[deployment_id]
            return {
                "deployment": {
                    "deployment_id": dep["deployment_id"],
                    "team_id": dep["team_id"],
                    "criticality": dep["criticality"],
                    "windows": list(dep["windows"]),
                    "packages": [{"package": k, "version": dep["packages"][k]} for k in sorted(dep["packages"])],
                    "last_scan_day": dep["last_scan_day"],
                }
            }

        def get_advisory(self, advisory_id):
            return {"advisory": copy.deepcopy(self.advisories[advisory_id])}

        def list_exposures(self, caller, query):
            return {"exposures": [], "has_more": False}

        def summary(self):
            return {
                "day": self.high_day,
                "open_exposures": 0,
                "overdue": 0,
                "exploited_open": 0,
                "risk": 0,
            }

    stub_mod.State = StubState
    sys.modules["app.domain"] = stub_mod


_install_domain_stub_if_missing()

from app import server as srv  # noqa: E402


RESET_BODY = {
    "teams": [
        {"team_id": "t1", "token": "tok-t1"},
        {"team_id": "t2", "token": "tok-t2"},
    ],
    "deployments": [
        {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
        {"deployment_id": "d2", "team_id": "t2", "criticality": 4, "windows": [1]},
    ],
    "feed_token": "tok-feed",
    "scanner_token": "tok-scan",
    "ops_token": "tok-ops",
}


class ServerTestBase(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.server = None
        self.thread = None
        self.start_server()

    def tearDown(self):
        self.stop_server()
        self.tmp_dir.cleanup()

    def start_server(self):
        self.server = srv.make_server(host="127.0.0.1", port=0, data_dir=self.tmp_dir.name)
        self.port = self.server.server_port
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def stop_server(self):
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()
            self.server = None
        if self.thread is not None:
            self.thread.join(timeout=5)
            self.thread = None

    def request(self, method, path, body=None, token=None, idem_key=None, raw_body=None, extra_headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            headers = {}
            if token is not None:
                headers["Authorization"] = f"Bearer {token}"
            if idem_key is not None:
                headers["Idempotency-Key"] = idem_key
            if extra_headers:
                headers.update(extra_headers)
            payload = None
            if raw_body is not None:
                payload = raw_body
            elif body is not None:
                payload = json.dumps(body).encode("utf-8")
                headers.setdefault("Content-Type", "application/json")
            conn.request(method, path, body=payload, headers=headers)
            resp = conn.getresponse()
            raw = resp.read()
            parsed = json.loads(raw.decode("utf-8")) if raw else None
            return resp.status, resp.headers, parsed, raw
        finally:
            conn.close()

    def reset(self, payload=None):
        status, _, body, _ = self.request("POST", "/_test/reset", body=RESET_BODY if payload is None else payload)
        return status, body


class TestServerBehavior(ServerTestBase):
    def test_health_and_reset_validation(self):
        status, headers, body, _ = self.request("GET", "/health")
        self.assertEqual(status, 200)
        self.assertEqual(body, {"status": "ok"})
        self.assertEqual(headers.get("Content-Type"), "application/json")
        self.assertIsNotNone(headers.get("Content-Length"))

        status, _ = self.reset()
        self.assertEqual(status, 204)

        # Invalid reset does not clear prior valid state
        bad_status, _, bad_body, _ = self.request("POST", "/_test/reset", body={"bad": 1})
        self.assertEqual(bad_status, 422)
        self.assertEqual(bad_body["error"]["code"], "validation_failed")

        dep_status, _, dep_body, _ = self.request("GET", "/deployments/d1", token="tok-ops")
        self.assertEqual(dep_status, 200)
        self.assertEqual(dep_body["deployment"]["deployment_id"], "d1")

    def test_check_order_401_403_404_422(self):
        self.assertEqual(self.reset()[0], 204)

        # Unknown route or empty id segment -> 404
        self.assertEqual(self.request("GET", "/nope", token="tok-ops")[0], 404)
        self.assertEqual(self.request("GET", "/deployments/")[0], 404)
        self.assertEqual(self.request("POST", "/deployments//scans")[0], 404)
        self.assertEqual(self.request("GET", "/deployments/bad!id", token="tok-ops")[0], 404)

        # Illegal-character path ids must still follow check order: 401 -> 403 -> 404
        st, _, err, _ = self.request("POST", "/deployments/bad$id/scans", body={})
        self.assertEqual(st, 401)
        self.assertEqual(err["error"]["code"], "unauthenticated")

        st, _, err, _ = self.request("POST", "/deployments/bad$id/changes", body={}, token="tok-scan")
        self.assertEqual(st, 403)
        self.assertEqual(err["error"]["code"], "forbidden")

        st, _, err, _ = self.request("POST", "/deployments/bad$id/scans", body={}, token="tok-scan")
        self.assertEqual(st, 404)
        self.assertEqual(err["error"]["code"], "not_found")

        st, _, _, _ = self.request("GET", "/advisories/bad$id")
        self.assertEqual(st, 401)
        st, _, _, _ = self.request("GET", "/advisories/bad$id", token="tok-feed")
        self.assertEqual(st, 403)
        st, _, _, _ = self.request("GET", "/advisories/bad$id", token="tok-ops")
        self.assertEqual(st, 404)

        # (a) Missing/bad token -> 401 even when path id doesn't exist or role wouldn't match
        st, _, err, _ = self.request("GET", "/deployments/missing")
        self.assertEqual(st, 401)
        self.assertEqual(err["error"]["code"], "unauthenticated")
        st, _, _, _ = self.request("POST", "/releases", body={}, token="wrong-tok")
        self.assertEqual(st, 401)

        # (b) Caller not allowed -> 403 BEFORE path id 404 or body 422
        st, _, err, _ = self.request("GET", "/deployments/missing", token="tok-feed")
        self.assertEqual(st, 403)
        self.assertEqual(err["error"]["code"], "forbidden")

        st, _, _, _ = self.request("POST", "/releases", body={"bad": 1}, token="tok-ops")
        self.assertEqual(st, 403)

        # (c) Path id check -> 404 BEFORE body/header 422; team cannot see other team's deployment
        st, _, err, _ = self.request("GET", "/deployments/d2", token="tok-t1")
        self.assertEqual(st, 404)
        self.assertEqual(err["error"]["code"], "not_found")

        st, _, _, _ = self.request("POST", "/deployments/d2/changes", body={"bad": 1}, token="tok-t1")
        self.assertEqual(st, 403)  # team is not allowed on /changes -> 403

        st, _, _, _ = self.request("POST", "/deployments/missing/changes", body={"bad": 1}, token="tok-ops")
        self.assertEqual(st, 404)  # ops allowed on /changes, missing path id -> 404 before 422

        # (d) Missing / invalid Idempotency-Key -> 422
        st, _, err, _ = self.request(
            "POST", "/releases", body={"package": "libz", "version": "1.0.0", "day": 1}, token="tok-feed"
        )
        self.assertEqual(st, 422)
        self.assertEqual(err["error"]["code"], "validation_failed")

        st, _, _, _ = self.request(
            "POST", "/releases", body={"package": "libz", "version": "1.0.0", "day": 1},
            token="tok-feed", idem_key=""
        )
        self.assertEqual(st, 422)

        st, _, _, _ = self.request(
            "POST", "/releases", body={"package": "libz", "version": "1.0.0", "day": 1},
            token="tok-feed", idem_key="x" * 201
        )
        self.assertEqual(st, 422)

        # Non-object / NaN body -> 422
        st, _, _, _ = self.request(
            "POST", "/releases", raw_body=b'{"package":"libz","version":"1.0.0","day":NaN}',
            token="tok-feed", idem_key="k-nan"
        )
        self.assertEqual(st, 422)

    def test_idempotency_repeat_reuse_and_token_rotation(self):
        self.assertEqual(self.reset()[0], 204)

        req_body = {"package": "libz", "version": "1.0.0", "day": 2}
        st1, _, b1, _ = self.request("POST", "/releases", body=req_body, token="tok-feed", idem_key="rel-1")
        self.assertEqual(st1, 201)

        # Exact repeat with different JSON key ordering -> same 201 response (not 409 already_released)
        raw_reordered = b'{"day":2, "version":"1.0.0", "package":"libz"}'
        st2, _, b2, _ = self.request("POST", "/releases", raw_body=raw_reordered, token="tok-feed", idem_key="rel-1")
        self.assertEqual(st2, 201)
        self.assertEqual(b2, b1)

        # Same key, different body -> 409 idempotency_key_reuse
        st3, _, err3, _ = self.request(
            "POST", "/releases", body={"package": "libz", "version": "1.1.0", "day": 2},
            token="tok-feed", idem_key="rel-1"
        )
        self.assertEqual(st3, 409)
        self.assertEqual(err3["error"]["code"], "idempotency_key_reuse")

        # Same key, different path -> 409 idempotency_key_reuse
        st4, _, err4, _ = self.request(
            "POST", "/advisories",
            body={
                "advisory_id": "A1",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                "severity": 50,
                "likelihood": 100,
                "day": 2,
            },
            token="tok-feed",
            idem_key="rel-1",
        )
        self.assertEqual(st4, 409)
        self.assertEqual(err4["error"]["code"], "idempotency_key_reuse")

        # Rotate feed token; old token becomes 401, new token retains caller's idempotency keys
        st_tok, _, _, _ = self.request(
            "POST", "/tokens", body={"role": "feed", "token": "tok-feed-2", "day": 3},
            token="tok-ops", idem_key="tok-rot-1"
        )
        self.assertEqual(st_tok, 200)
        self.assertEqual(self.request("POST", "/releases", body=req_body, token="tok-feed", idem_key="rel-1")[0], 401)
        st5, _, b5, _ = self.request("POST", "/releases", body=req_body, token="tok-feed-2", idem_key="rel-1")
        self.assertEqual(st5, 201)
        self.assertEqual(b5, b1)

    def test_stale_time_stored_and_restart_durability(self):
        self.assertEqual(self.reset()[0], 204)

        # Advance high_day to 10
        st, _, _, _ = self.request(
            "POST", "/releases", body={"package": "libz", "version": "1.0.0", "day": 10},
            token="tok-feed", idem_key="r10"
        )
        self.assertEqual(st, 201)

        # Day 5 < 10 -> 409 stale_time, stored under key "stale-k"
        st_stale, _, err_stale, _ = self.request(
            "POST", "/releases", body={"package": "libz", "version": "2.0.0", "day": 5},
            token="tok-feed", idem_key="stale-k"
        )
        self.assertEqual(st_stale, 409)
        self.assertEqual(err_stale["error"]["code"], "stale_time")

        # Scan on day 10
        st_scan, _, _, _ = self.request(
            "POST", "/deployments/d1/scans",
            body={"day": 10, "packages": [{"package": "libz", "version": "1.0.0"}]},
            token="tok-scan", idem_key="scan-1"
        )
        self.assertEqual(st_scan, 200)

        # Simulate crash leaving a torn last line in journal.jsonl, then restart
        self.stop_server()
        journal_path = os.path.join(self.tmp_dir.name, "journal.jsonl")
        with open(journal_path, "ab") as f:
            f.write(b'{"gen":1,"caller":"feed","key":"torn"')
        self.start_server()

        # State survived restart
        st_dep, _, dep_body, _ = self.request("GET", "/deployments/d1", token="tok-t1")
        self.assertEqual(st_dep, 200)
        self.assertEqual(dep_body["deployment"]["last_scan_day"], 10)
        self.assertEqual(dep_body["deployment"]["packages"], [{"package": "libz", "version": "1.0.0"}])

        st_sum, _, sum_body, _ = self.request("GET", "/summary", token="tok-ops")
        self.assertEqual(st_sum, 200)
        self.assertEqual(sum_body["day"], 10)

        # Idempotency keys (both 201 and stored 409 stale_time) survived restart
        st_rep, _, _, _ = self.request(
            "POST", "/releases", body={"package": "libz", "version": "1.0.0", "day": 10},
            token="tok-feed", idem_key="r10"
        )
        self.assertEqual(st_rep, 201)

        st_rep_stale, _, err_rep_stale, _ = self.request(
            "POST", "/releases", body={"package": "libz", "version": "2.0.0", "day": 5},
            token="tok-feed", idem_key="stale-k"
        )
        self.assertEqual(st_rep_stale, 409)
        self.assertEqual(err_rep_stale["error"]["code"], "stale_time")

        # Reusing key with different body after restart still gives 409 idempotency_key_reuse
        st_reuse, _, err_reuse, _ = self.request(
            "POST", "/releases", body={"package": "libz", "version": "9.9.9", "day": 10},
            token="tok-feed", idem_key="r10"
        )
        self.assertEqual(st_reuse, 409)
        self.assertEqual(err_reuse["error"]["code"], "idempotency_key_reuse")

        # New write after torn-line recovery appends cleanly and survives another restart
        st_new, _, _, _ = self.request(
            "POST", "/releases", body={"package": "libz", "version": "1.1.0", "day": 11},
            token="tok-feed", idem_key="r11"
        )
        self.assertEqual(st_new, 201)
        self.stop_server()
        self.start_server()
        st_sum2, _, sum_body2, _ = self.request("GET", "/summary", token="tok-ops")
        self.assertEqual(st_sum2, 200)
        self.assertEqual(sum_body2["day"], 11)

    def test_compaction_and_restart(self):
        self.assertEqual(self.reset()[0], 204)
        with patch.object(srv, "COMPACTION_THRESHOLD", 4):
            for i in range(6):
                st, _, _, _ = self.request(
                    "POST", "/releases", body={"package": "libz", "version": f"1.0.{i}", "day": i},
                    token="tok-feed", idem_key=f"c-{i}"
                )
                self.assertEqual(st, 201)
        self.stop_server()
        self.start_server()
        st, _, sum_body, _ = self.request("GET", "/summary", token="tok-ops")
        self.assertEqual(st, 200)
        self.assertEqual(sum_body["day"], 5)
        # Key compacted into snapshot still replays
        st_rep, _, _, _ = self.request(
            "POST", "/releases", body={"package": "libz", "version": "1.0.0", "day": 0},
            token="tok-feed", idem_key="c-0"
        )
        self.assertEqual(st_rep, 201)

    def test_export_reset_import_and_tamper_rejected(self):
        self.assertEqual(self.reset()[0], 204)
        self.assertEqual(
            self.request(
                "POST", "/releases", body={"package": "libz", "version": "1.0.0", "day": 7},
                token="tok-feed", idem_key="exp-r1"
            )[0],
            201,
        )
        self.assertEqual(
            self.request(
                "POST", "/tokens", body={"role": "feed", "token": "tok-feed-new", "day": 8},
                token="tok-ops", idem_key="exp-t1"
            )[0],
            200,
        )

        st_exp, _, exported, _ = self.request("GET", "/_test/export")
        self.assertEqual(st_exp, 200)
        self.assertEqual(exported["format"], "exposure-export/1")
        self.assertIn("mac", exported)

        # Reset to empty-ish different tokens
        other_reset = {
            "teams": [],
            "deployments": [],
            "feed_token": "other-feed",
            "scanner_token": "other-scan",
            "ops_token": "other-ops",
        }
        self.assertEqual(self.reset(other_reset)[0], 204)
        self.assertEqual(self.request("GET", "/deployments/d1", token="tok-ops")[0], 401)

        # Tampered import fails with 422 and changes nothing
        tampered = copy.deepcopy(exported)
        tampered["state"]["high_day"] = 999
        st_bad, _, bad_body, _ = self.request("POST", "/_test/import", body=tampered)
        self.assertEqual(st_bad, 422)
        self.assertEqual(bad_body["error"]["code"], "validation_failed")
        self.assertEqual(self.request("GET", "/summary", token="other-ops")[2]["day"], 0)

        # Unauthenticated fabricated document fails with 422
        st_fab, _, _, _ = self.request("POST", "/_test/import", body={"format": "other", "state": {}, "keys": [], "mac": "00"})
        self.assertEqual(st_fab, 422)

        # Valid import restores state, tokens, high_day, and keys
        st_imp, _, _, _ = self.request("POST", "/_test/import", body=exported)
        self.assertEqual(st_imp, 204)
        self.assertEqual(self.request("GET", "/summary", token="tok-ops")[2]["day"], 8)
        self.assertEqual(
            self.request(
                "POST", "/releases", body={"package": "libz", "version": "1.0.0", "day": 7},
                token="tok-feed-new", idem_key="exp-r1"
            )[0],
            201,
        )
        # Survives restart after import
        self.stop_server()
        self.start_server()
        self.assertEqual(self.request("GET", "/summary", token="tok-ops")[2]["day"], 8)

    def test_concurrent_requests(self):
        self.assertEqual(self.reset()[0], 204)
        errors = []
        statuses = []
        lock = threading.Lock()

        def worker(i):
            try:
                st, _, _, _ = self.request(
                    "POST", "/releases",
                    body={"package": "libz", "version": f"1.0.{i % 5}", "day": 5},
                    token="tok-feed",
                    idem_key=f"conc-{i % 5}",
                )
                with lock:
                    statuses.append(st)
            except Exception as exc:
                with lock:
                    errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(25)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)
        self.assertEqual(errors, [])
        self.assertEqual(len(statuses), 25)
        self.assertTrue(all(s == 201 for s in statuses), f"unexpected statuses: {statuses}")

    def test_no_dns_lookup_on_bind_or_request(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            with patch("socket.getfqdn", side_effect=AssertionError("unexpected getfqdn")), \
                 patch("socket.gethostbyaddr", side_effect=AssertionError("unexpected gethostbyaddr")):
                server_obj = srv.make_server("127.0.0.1", 0, tmpdir)
                self.assertEqual(server_obj.server_name, "localhost")
                port = server_obj.server_address[1]
                self.assertEqual(server_obj.server_port, port)
                t = threading.Thread(target=server_obj.serve_forever, daemon=True)
                t.start()
                try:
                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                    conn.request("GET", "/health")
                    resp = conn.getresponse()
                    body = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(resp.status, 200)
                    self.assertEqual(body, {"status": "ok"})
                    conn.close()
                finally:
                    server_obj.shutdown()
                    server_obj.server_close()
                    t.join(timeout=5)


if __name__ == "__main__":
    unittest.main()
