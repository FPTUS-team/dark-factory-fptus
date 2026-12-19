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
        self.assertEqual(dep_body["deployment"]["packages"], [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}])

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
        self.assertEqual(exported["format"], "exposure-export/4")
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

    def test_dashboard_endpoint(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request("GET", "/dashboard")
        resp = conn.getresponse()
        raw = resp.read()
        self.assertEqual(resp.status, 200)
        self.assertEqual(resp.getheader("Content-Type"), "text/html; charset=utf-8")
        html = raw.decode("utf-8")
        conn.close()

        # Required data-testids from spec
        for tid in (
            "dashboard-token",
            "dashboard-open",
            "dashboard-refresh",
            "dashboard-error",
            "summary-day",
            "summary-open-exposures",
            "summary-overdue",
            "summary-exploited-open",
            "summary-risk",
            "exposures-ecosystem",
            "exposures",
        ):
            self.assertIn(f'data-testid="{tid}"', html)

        # Must contain all 5 select option values and no external host references
        for opt in ('value=""', 'value="plain"', 'value="wren"', 'value="heron"', 'value="crane"'):
            self.assertIn(opt, html)
        self.assertNotIn("http://", html)
        self.assertNotIn("https://", html)
        self.assertNotIn("src=\"//", html)
        self.assertNotIn("href=\"//", html)

        # HEAD returns 200 with HTML header and empty body; POST returns 404
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request("HEAD", "/dashboard")
        hresp = conn.getresponse()
        hbody = hresp.read()
        self.assertEqual(hresp.status, 200)
        self.assertEqual(hresp.getheader("Content-Type"), "text/html; charset=utf-8")
        self.assertEqual(hbody, b"")
        conn.close()

        st_post, _, _, _ = self.request("POST", "/dashboard", body={})
        self.assertEqual(st_post, 404)

    def test_yanks_and_freezes_server_contract(self):
        self.assertEqual(self.reset()[0], 204)
        calls = []

        def fake_validate_yank(st_self, body):
            if "version" not in body:
                raise ApiError(422, "validation_failed", "missing version")

        def fake_apply_yank(st_self, body):
            calls.append(("yank", body["version"]))
            return 200, {"yank": {"ecosystem": body.get("ecosystem", "plain"), "package": body["package"], "version": body["version"], "day": body["day"]}}

        def fake_validate_freeze(st_self, body):
            if body.get("until", -1) < body.get("from", 0):
                raise ApiError(422, "validation_failed", "until < from")

        def fake_apply_freeze(st_self, caller, body):
            calls.append(("freeze", caller, body["deployment_id"]))
            if caller.startswith("team:") and body["deployment_id"] != "d1":
                raise ApiError(404, "not_found", "deployment not found")
            return 201, {"freeze": {"deployment_id": body["deployment_id"], "from": body["from"], "until": body["until"], "day": body["day"]}}

        with patch.object(srv.State, "validate_yank", fake_validate_yank, create=True), \
             patch.object(srv.State, "apply_yank", fake_apply_yank, create=True), \
             patch.object(srv.State, "validate_freeze", fake_validate_freeze, create=True), \
             patch.object(srv.State, "apply_freeze", fake_apply_freeze, create=True):
            # POST /yanks: 401 -> 403 -> 422 -> 200 -> idempotent replay
            self.assertEqual(self.request("POST", "/yanks", body={})[0], 401)
            self.assertEqual(self.request("POST", "/yanks", body={}, token="tok-ops")[0], 403)
            self.assertEqual(
                self.request("POST", "/yanks", body={"package": "libz", "day": 2}, token="tok-feed", idem_key="yk-bad")[0],
                422,
            )
            st, _, body, _ = self.request(
                "POST", "/yanks",
                body={"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 2},
                token="tok-feed",
                idem_key="yk-1",
            )
            self.assertEqual(st, 200)
            self.assertEqual(body["yank"]["version"], "2.0.0")
            # Replay doesn't re-invoke apply_yank
            st_rep, _, body_rep, _ = self.request(
                "POST", "/yanks",
                body={"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 2},
                token="tok-feed",
                idem_key="yk-1",
            )
            self.assertEqual(st_rep, 200)
            self.assertEqual(body_rep, body)
            self.assertEqual(len([c for c in calls if c[0] == "yank"]), 1)

            # POST /freezes: 401 -> 403 -> 422 -> 409 stale_time -> 404 from applier -> 201 + replay
            self.assertEqual(self.request("POST", "/freezes", body={})[0], 401)
            self.assertEqual(self.request("POST", "/freezes", body={}, token="tok-feed")[0], 403)
            self.assertEqual(self.request("POST", "/freezes", body={}, token="tok-scan")[0], 403)
            self.assertEqual(
                self.request("POST", "/freezes", body={"deployment_id": "d1", "from": 5, "until": 4, "day": 2}, token="tok-t1", idem_key="fr-bad")[0],
                422,
            )
            # stale_time before applier's 404 check
            st_stale, _, err_stale, _ = self.request(
                "POST", "/freezes",
                body={"deployment_id": "d2", "from": 1, "until": 2, "day": 1},
                token="tok-t1",
                idem_key="fr-stale",
            )
            self.assertEqual(st_stale, 409)
            self.assertEqual(err_stale["error"]["code"], "stale_time")

            # Another team's deployment -> 404 raised by applier with caller='team:t1'
            st_404, _, err_404, _ = self.request(
                "POST", "/freezes",
                body={"deployment_id": "d2", "from": 3, "until": 4, "day": 2},
                token="tok-t1",
                idem_key="fr-404",
            )
            self.assertEqual(st_404, 404)
            self.assertEqual(err_404["error"]["code"], "not_found")
            self.assertIn(("freeze", "team:t1", "d2"), calls)

            # Own deployment succeeds with 201
            st_ok, _, body_ok, _ = self.request(
                "POST", "/freezes",
                body={"deployment_id": "d1", "from": 3, "until": 5, "day": 3},
                token="tok-t1",
                idem_key="fr-ok",
            )
            self.assertEqual(st_ok, 201)
            self.assertEqual(body_ok["freeze"]["deployment_id"], "d1")

            # Restart and confirm journal replay passes caller to apply_freeze cleanly
            self.stop_server()
            calls.clear()
            self.start_server()
            self.assertTrue(any(c[0] == "freeze" and c[1] == "team:t1" for c in calls))

    def test_import_stage1_export_contract(self):
        self.assertEqual(self.reset()[0], 204)
        # Build a valid stage-1 exposure-export/1 document using stage-1 HMAC secret
        s1_state_dict = self.server.app.state.to_dict()
        s1_state_dict["high_day"] = 6
        s1_key_entry = {
            "caller": "feed",
            "key": "s1-rel-1",
            "method": "POST",
            "path": "/releases",
            "canon_body": '{"day":6,"package":"libz","version":"1.0.0"}',
            "status": 201,
            "response": {"release": {"package": "libz", "version": "1.0.0", "day": 6}},
        }
        payload = {"format": "exposure-export/1", "state": s1_state_dict, "keys": [s1_key_entry]}
        s1_doc = dict(payload)
        s1_doc["mac"] = srv._compute_export_mac(payload)

        converted = []

        def fake_from_stage1_dict(cls, d):
            converted.append(d)
            return cls.from_dict(d)

        with patch.object(srv.State, "from_stage1_dict", classmethod(fake_from_stage1_dict), create=True):
            # Tampered stage-1 MAC rejected with 422 and changes nothing
            bad_s1 = copy.deepcopy(s1_doc)
            bad_s1["state"]["high_day"] = 99
            self.assertEqual(self.request("POST", "/_test/import", body=bad_s1)[0], 422)
            self.assertEqual(self.request("GET", "/summary", token="tok-ops")[2]["day"], 0)

            # Valid stage-1 import succeeds and preserves exact stage-1 response
            self.assertEqual(self.request("POST", "/_test/import", body=s1_doc)[0], 204)
            self.assertEqual(len(converted), 1)
            self.assertEqual(self.request("GET", "/summary", token="tok-ops")[2]["day"], 6)
            st_rep, _, body_rep, _ = self.request(
                "POST", "/releases",
                body={"package": "libz", "version": "1.0.0", "day": 6},
                token="tok-feed",
                idem_key="s1-rel-1",
            )
            self.assertEqual(st_rep, 201)
            self.assertEqual(body_rep, s1_key_entry["response"])
            self.assertNotIn("ecosystem", body_rep["release"])

            # Re-exporting from stage-4 produces exposure-export/4
            st_exp, _, exp4, _ = self.request("GET", "/_test/export")
            self.assertEqual(st_exp, 200)
            self.assertEqual(exp4["format"], "exposure-export/4")

    def test_stage1_export_import_end_to_end(self):
        stage1_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "stage-1"))
        import subprocess
        with tempfile.TemporaryDirectory() as s1_data:
            env = dict(os.environ, PORT="0", DATA_DIR=s1_data)
            # Start real stage-1 server on an ephemeral port and run a quick script against it
            driver = (
                "import http.client, json, threading, app.server as s1\n"
                "srv = s1.make_server('127.0.0.1', 0, " + repr(s1_data) + ")\n"
                "port = srv.server_port\n"
                "t = threading.Thread(target=srv.serve_forever, daemon=True)\n"
                "t.start()\n"
                "def req(m, p, b=None, tok=None, k=None):\n"
                "    c = http.client.HTTPConnection('127.0.0.1', port, timeout=5)\n"
                "    h = {}\n"
                "    if tok: h['Authorization'] = f'Bearer {tok}'\n"
                "    if k: h['Idempotency-Key'] = k\n"
                "    pl = b'' if b is None else json.dumps(b).encode()\n"
                "    if pl: h['Content-Type'] = 'application/json'\n"
                "    c.request(m, p, body=pl or None, headers=h)\n"
                "    r = c.getresponse(); d = r.read(); c.close()\n"
                "    return r.status, (json.loads(d) if d else None)\n"
                "assert req('POST', '/_test/reset', {'teams':[{'team_id':'t1','token':'tok-t1'}],"
                "'deployments':[{'deployment_id':'d1','team_id':'t1','criticality':3,'windows':[0,1]}],"
                "'feed_token':'tok-f','scanner_token':'tok-s','ops_token':'tok-o'})[0] == 204\n"
                "st_r, rel = req('POST', '/releases', {'package':'libz','version':'1.0.0','day':1}, 'tok-f', 'r1')\n"
                "assert st_r == 201\n"
                "assert req('POST', '/advisories', {'advisory_id':'A1','package':'libz','ranges':[{'introduced':None,'fixed':'2.0.0'}],'severity':80,'likelihood':100,'day':1}, 'tok-f', 'a1')[0] == 201\n"
                "assert req('POST', '/deployments/d1/scans', {'day':2,'packages':[{'package':'libz','version':'1.0.0'}]}, 'tok-s', 'sc1')[0] == 200\n"
                "_, summary = req('GET', '/summary', tok='tok-o')\n"
                "_, exported = req('GET', '/_test/export')\n"
                "srv.shutdown(); srv.server_close(); t.join(5)\n"
                "print(json.dumps({'summary': summary, 'release_resp': rel, 'exported': exported}))\n"
            )
            raw_out = subprocess.check_output(
                [sys.executable, "-c", driver],
                cwd=stage1_dir,
                env=env,
                text=True,
            )
            s1_result = json.loads(raw_out)
            exported = s1_result["exported"]
            self.assertEqual(exported["format"], "exposure-export/1")

            self.assertEqual(self.request("POST", "/_test/import", body=exported)[0], 204)
            st_sum, _, s2_sum, _ = self.request("GET", "/summary", token="tok-o")
            self.assertEqual(st_sum, 200)
            self.assertEqual(s2_sum, s1_result["summary"])

            st_exps, _, exps_body, _ = self.request("GET", "/exposures", token="tok-o")
            self.assertEqual(st_exps, 200)
            self.assertEqual(len(exps_body["exposures"]), 1)
            self.assertEqual(exps_body["exposures"][0]["ecosystem"], "plain")

            st_rep, _, rel_rep, _ = self.request(
                "POST", "/releases",
                body={"package": "libz", "version": "1.0.0", "day": 1},
                token="tok-f",
                idem_key="r1",
            )
            self.assertEqual(st_rep, 201)
            self.assertEqual(rel_rep, s1_result["release_resp"])
            self.assertNotIn("ecosystem", rel_rep["release"])
            self.assertNotIn("requires", rel_rep["release"])
            if hasattr(srv.State, "from_stage2_dict"):
                self.assertEqual(self.request("GET", "/summary?as_of=1", token="tok-o")[0], 422)
                st_f, _, sum_f, _ = self.request("GET", "/summary?as_of=2", token="tok-o")
                self.assertEqual(st_f, 200)
                self.assertEqual(sum_f, s1_result["summary"])

    @unittest.skipUnless(hasattr(srv.State, "from_stage2_dict"), "waiting for Stage 3 domain.py")
    def test_stage2_export_import_end_to_end(self):
        stage2_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "stage-2"))
        import subprocess
        with tempfile.TemporaryDirectory() as s2_data:
            env = dict(os.environ, PORT="0", DATA_DIR=s2_data)
            driver = (
                "import http.client, json, threading, app.server as s2\n"
                "srv = s2.make_server('127.0.0.1', 0, " + repr(s2_data) + ")\n"
                "port = srv.server_port\n"
                "t = threading.Thread(target=srv.serve_forever, daemon=True)\n"
                "t.start()\n"
                "def req(m, p, b=None, tok=None, k=None):\n"
                "    c = http.client.HTTPConnection('127.0.0.1', port, timeout=5)\n"
                "    h = {}\n"
                "    if tok: h['Authorization'] = f'Bearer {tok}'\n"
                "    if k: h['Idempotency-Key'] = k\n"
                "    pl = b'' if b is None else json.dumps(b).encode()\n"
                "    if pl: h['Content-Type'] = 'application/json'\n"
                "    c.request(m, p, body=pl or None, headers=h)\n"
                "    r = c.getresponse(); d = r.read(); c.close()\n"
                "    return r.status, (json.loads(d) if d else None)\n"
                "assert req('POST', '/_test/reset', {'teams':[{'team_id':'t1','token':'tok-t1'}],"
                "'deployments':[{'deployment_id':'d1','team_id':'t1','criticality':3,'windows':[0,1]}],"
                "'feed_token':'tok-f','scanner_token':'tok-s','ops_token':'tok-o'})[0] == 204\n"
                "st_r, rel = req('POST', '/releases', {'ecosystem':'wren','package':'libz','version':'1.0.0','day':1}, 'tok-f', 'r2-1')\n"
                "assert st_r == 201\n"
                "assert req('POST', '/advisories', {'advisory_id':'A1','ecosystem':'wren','package':'libz','ranges':[{'introduced':None,'fixed':'2.0.0'}],'severity':80,'likelihood':100,'day':1}, 'tok-f', 'a2-1')[0] == 201\n"
                "assert req('POST', '/deployments/d1/scans', {'day':4,'packages':[{'ecosystem':'wren','package':'libz','version':'1.0.0+b1'}]}, 'tok-s', 'sc2-1')[0] == 200\n"
                "_, summary = req('GET', '/summary', tok='tok-o')\n"
                "_, exported = req('GET', '/_test/export')\n"
                "srv.shutdown(); srv.server_close(); t.join(5)\n"
                "print(json.dumps({'summary': summary, 'release_resp': rel, 'exported': exported}))\n"
            )
            raw_out = subprocess.check_output(
                [sys.executable, "-c", driver],
                cwd=stage2_dir,
                env=env,
                text=True,
            )
            s2_result = json.loads(raw_out)
            exported = s2_result["exported"]
            self.assertEqual(exported["format"], "exposure-export/2")

            # Tampered /2 import rejected with 422 and leaves state unchanged
            self.assertEqual(self.reset()[0], 204)
            bad = copy.deepcopy(exported)
            bad["state"]["high_day"] = 99
            self.assertEqual(self.request("POST", "/_test/import", body=bad)[0], 422)
            self.assertEqual(self.request("GET", "/summary", token="tok-ops")[2]["day"], 0)

            # Valid /2 import restores state with history_floor=4
            self.assertEqual(self.request("POST", "/_test/import", body=exported)[0], 204)
            st_sum, _, s3_sum, _ = self.request("GET", "/summary", token="tok-o")
            self.assertEqual(st_sum, 200)
            self.assertEqual(s3_sum, s2_result["summary"])

            # as_of below floor (4) -> 422 on all three routes; at floor (4) -> 200
            for path in ("/summary", "/exposures", "/deployments/d1"):
                self.assertEqual(self.request("GET", f"{path}?as_of=3", token="tok-o")[0], 422)
                self.assertEqual(self.request("GET", f"{path}?as_of=4", token="tok-o")[0], 200)
                self.assertEqual(self.request("GET", f"{path}?as_of=5", token="tok-o")[0], 422)
                self.assertEqual(self.request("GET", f"{path}?as_of=abc", token="tok-o")[0], 422)

            # Exact replay of stored Stage-2 release response (no 'requires' key)
            st_rep, _, rel_rep, _ = self.request(
                "POST", "/releases",
                body={"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 1},
                token="tok-f",
                idem_key="r2-1",
            )
            self.assertEqual(st_rep, 201)
            self.assertEqual(rel_rep, s2_result["release_resp"])
            self.assertNotIn("requires", rel_rep["release"])

            # Re-exporting produces exposure-export/4
            st_e4, _, exp4, _ = self.request("GET", "/_test/export")
            self.assertEqual(st_e4, 200)
            self.assertEqual(exp4["format"], "exposure-export/4")

    @unittest.skipUnless(hasattr(srv.State, "from_stage2_dict"), "waiting for Stage 3 domain.py")
    def test_as_of_routes_and_journal_replay(self):
        self.assertEqual(self.reset()[0], 204)
        # Day 0: release libz 1.0.0, api 1.0.0 (requires libz), advisory A1 (<2.0.0), scan d1
        st, _, r1, _ = self.request(
            "POST", "/releases",
            body={"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0},
            token="tok-feed", idem_key="ao-r1",
        )
        self.assertEqual(st, 201)
        self.assertEqual(r1["release"]["requires"], [])
        st, _, r2, _ = self.request(
            "POST", "/releases",
            body={
                "ecosystem": "wren", "package": "api", "version": "1.0.0", "day": 0,
                "requires": [{"package": "libz", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}],
            },
            token="tok-feed", idem_key="ao-r2",
        )
        self.assertEqual(st, 201)
        self.assertEqual(len(r2["release"]["requires"]), 1)
        self.assertEqual(
            self.request(
                "POST", "/advisories",
                body={
                    "advisory_id": "A1", "ecosystem": "wren", "package": "libz",
                    "ranges": [{"introduced": None, "fixed": "2.0.0"}],
                    "severity": 80, "likelihood": 100, "day": 0,
                },
                token="tok-feed", idem_key="ao-a1",
            )[0],
            201,
        )
        self.assertEqual(
            self.request(
                "POST", "/deployments/d1/scans",
                body={
                    "day": 1,
                    "packages": [
                        {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
                        {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                    ],
                },
                token="tok-scan", idem_key="ao-s1",
            )[0],
            200,
        )
        # Day 2: change d1 criticality from 3 -> 5
        self.assertEqual(
            self.request(
                "POST", "/deployments/d1/changes",
                body={"day": 2, "criticality": 5},
                token="tok-ops", idem_key="ao-c1",
            )[0],
            200,
        )
        # Day 3: release 2.0.0 and scan fixing d1
        self.assertEqual(
            self.request(
                "POST", "/releases",
                body={"ecosystem": "wren", "package": "libz", "version": "2.0.0", "day": 3},
                token="tok-feed", idem_key="ao-r3",
            )[0],
            201,
        )
        self.assertEqual(
            self.request(
                "POST", "/deployments/d1/scans",
                body={"day": 3, "packages": [{"ecosystem": "wren", "package": "libz", "version": "2.0.0"}]},
                token="tok-scan", idem_key="ao-s2",
            )[0],
            200,
        )

        # Validation: out of range, non-integer, empty
        for path in ("/summary", "/exposures", "/deployments/d1"):
            for bad in ("-1", "4", "abc", "", "1.5"):
                self.assertEqual(self.request("GET", f"{path}?as_of={bad}", token="tok-ops")[0], 422)

        def snapshot_as_of():
            out = {}
            for d in (0, 1, 2, 3):
                out[d] = {
                    "summary": self.request("GET", f"/summary?as_of={d}", token="tok-ops")[2],
                    "exposures": self.request("GET", f"/exposures?as_of={d}", token="tok-ops")[2],
                    "d1": self.request("GET", f"/deployments/d1?as_of={d}", token="tok-ops")[2],
                }
            return out

        before = snapshot_as_of()
        self.assertEqual(before[0]["summary"]["open_exposures"], 0)
        self.assertEqual(before[1]["summary"]["open_exposures"], 1)
        self.assertEqual(before[1]["exposures"]["exposures"][0]["via"], ["api"])
        self.assertEqual(before[1]["d1"]["deployment"]["criticality"], 3)
        self.assertEqual(before[2]["d1"]["deployment"]["criticality"], 5)
        self.assertEqual(before[3]["summary"]["open_exposures"], 0)

        # Restart and verify journal replay rebuilt identical history across all days
        self.stop_server()
        self.start_server()
        after = snapshot_as_of()
        self.assertEqual(after, before)

    def test_stage4_routes_roles_check_order_and_idempotency(self):
        self.assertEqual(self.reset()[0], 204)
        self.assertEqual(
            self.request(
                "POST", "/advisories",
                body={
                    "advisory_id": "A1", "ecosystem": "plain", "package": "libz",
                    "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                    "severity": 50, "likelihood": 100, "day": 1,
                },
                token="tok-feed", idem_key="s4-adv-1",
            )[0],
            201,
        )

        # Temporary domain hooks if builder-2's stage-4 domain has not landed yet.
        patches = []
        calls = []
        if not hasattr(srv.State, "validate_amendment"):
            def _val_amend(self, body):
                if type(body.get("day")) is not int or body["day"] < 0:
                    raise ApiError(422, "validation_failed", "bad day")
                if "ranges" not in body and "severity" not in body:
                    raise ApiError(422, "validation_failed", "missing amendment field")
            def _app_amend(self, advisory_id, body):
                calls.append(("amend", advisory_id, body))
                adv = copy.deepcopy(self.advisories[advisory_id])
                if adv.get("withdrawn_day") is not None:
                    raise ApiError(409, "withdrawn", "withdrawn")
                if "ranges" in body:
                    adv["ranges"] = copy.deepcopy(body["ranges"])
                if "severity" in body:
                    adv["severity"] = body["severity"]
                adv["amended_day"] = body["day"]
                adv["withdrawn_day"] = None
                self.advisories[advisory_id] = adv
                return 200, {"advisory": copy.deepcopy(adv)}
            patches.append(patch.object(srv.State, "validate_amendment", _val_amend, create=True))
            patches.append(patch.object(srv.State, "apply_amendment", _app_amend, create=True))
        if not hasattr(srv.State, "validate_withdrawal"):
            def _val_wd(self, body):
                if set(body.keys()) != {"day"} or type(body["day"]) is not int or body["day"] < 0:
                    raise ApiError(422, "validation_failed", "bad day")
            def _app_wd(self, advisory_id, body):
                calls.append(("withdraw", advisory_id, body))
                adv = copy.deepcopy(self.advisories[advisory_id])
                if adv.get("withdrawn_day") is not None:
                    raise ApiError(409, "withdrawn", "withdrawn")
                adv["withdrawn_day"] = body["day"]
                self.advisories[advisory_id] = adv
                return 200, {"advisory": copy.deepcopy(adv)}
            patches.append(patch.object(srv.State, "validate_withdrawal", _val_wd, create=True))
            patches.append(patch.object(srv.State, "apply_withdrawal", _app_wd, create=True))
        if not hasattr(srv.State, "validate_acceptance"):
            def _val_acc(self, body):
                if set(body.keys()) != {"deployment_id", "advisory_id", "until", "day"}:
                    raise ApiError(422, "validation_failed", "bad fields")
                if type(body["day"]) is not int or type(body["until"]) is not int or body["until"] < body["day"]:
                    raise ApiError(422, "validation_failed", "bad range")
            def _app_acc(self, caller, body):
                calls.append(("accept", caller, body))
                if not self.deployment_visible(body["deployment_id"], caller):
                    raise ApiError(404, "not_found", "not found")
                if not self.advisory_exists(body["advisory_id"]):
                    raise ApiError(409, "not_exposed", "not exposed")
                return 201, {
                    "acceptance": {
                        "deployment_id": body["deployment_id"],
                        "advisory_id": body["advisory_id"],
                        "from": body["day"],
                        "until": body["until"],
                    }
                }
            patches.append(patch.object(srv.State, "validate_acceptance", _val_acc, create=True))
            patches.append(patch.object(srv.State, "apply_acceptance", _app_acc, create=True))

        for p in patches:
            p.start()
        try:
            # 401 before 403/404/422
            for path in ("/advisories/MISSING/amendments", "/advisories/MISSING/withdrawal", "/acceptances"):
                self.assertEqual(self.request("POST", path, body={})[0], 401)

            # 403 roles
            for path in ("/advisories/A1/amendments", "/advisories/A1/withdrawal"):
                for tok in ("tok-ops", "tok-scan", "tok-t1"):
                    self.assertEqual(self.request("POST", path, body={"day": 2}, token=tok, idem_key="r")[0], 403)
            for tok in ("tok-feed", "tok-scan"):
                self.assertEqual(
                    self.request("POST", "/acceptances", body={}, token=tok, idem_key="r")[0],
                    403,
                )

            # 404 before 422 on advisory path id
            for path in ("/advisories/NO_SUCH/amendments", "/advisories/NO_SUCH/withdrawal"):
                self.assertEqual(
                    self.request("POST", path, body={}, token="tok-feed", idem_key="m")[0],
                    404,
                )

            # Amendment validation, idempotency replay & conflict
            self.assertEqual(
                self.request("POST", "/advisories/A1/amendments", body={"day": 2}, token="tok-feed", idem_key="am-bad")[0],
                422,
            )
            amend_body = {"day": 2, "severity": 85}
            self.assertEqual(
                self.request("POST", "/advisories/A1/amendments", body=amend_body, token="tok-feed")[0],
                422,  # missing Idempotency-Key
            )
            st1, _, b1, raw1 = self.request(
                "POST", "/advisories/A1/amendments", body=amend_body, token="tok-feed", idem_key="am-1"
            )
            self.assertEqual(st1, 200)
            self.assertEqual(b1["advisory"]["severity"], 85)
            st2, _, b2, raw2 = self.request(
                "POST", "/advisories/A1/amendments", body=amend_body, token="tok-feed", idem_key="am-1"
            )
            self.assertEqual(st2, 200)
            self.assertEqual(raw2, raw1)
            self.assertEqual(
                self.request(
                    "POST", "/advisories/A1/amendments",
                    body={"day": 2, "severity": 90}, token="tok-feed", idem_key="am-1",
                )[0],
                409,
            )

            # Acceptance (when domain is real, create a real exposure first)
            if hasattr(srv.State, "note_accepted"):
                self.assertEqual(
                    self.request(
                        "POST", "/releases",
                        body={"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 2},
                        token="tok-feed", idem_key="acc-r1",
                    )[0],
                    201,
                )
                self.assertEqual(
                    self.request(
                        "POST", "/deployments/d1/scans",
                        body={"day": 2, "packages": [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}]},
                        token="tok-scan", idem_key="acc-s1",
                    )[0],
                    200,
                )
            # Other team's deployment -> 404
            self.assertEqual(
                self.request(
                    "POST", "/acceptances",
                    body={"deployment_id": "d2", "advisory_id": "A1", "until": 20, "day": 2},
                    token="tok-t1", idem_key="ac-other",
                )[0],
                404,
            )
            # Team accepts own deployment -> 201 + exact replay + reuse 409
            acc_body = {"deployment_id": "d1", "advisory_id": "A1", "until": 20, "day": 2}
            sa1, _, ba1, rawa1 = self.request(
                "POST", "/acceptances", body=acc_body, token="tok-t1", idem_key="ac-1"
            )
            self.assertEqual(sa1, 201)
            self.assertEqual(ba1, {"acceptance": {"deployment_id": "d1", "advisory_id": "A1", "from": 2, "until": 20}})
            sa2, _, _, rawa2 = self.request(
                "POST", "/acceptances", body=acc_body, token="tok-t1", idem_key="ac-1"
            )
            self.assertEqual(sa2, 201)
            self.assertEqual(rawa2, rawa1)
            self.assertEqual(
                self.request(
                    "POST", "/acceptances",
                    body={"deployment_id": "d1", "advisory_id": "A1", "until": 25, "day": 2},
                    token="tok-t1", idem_key="ac-1",
                )[0],
                409,
            )

            # Withdrawal: validation, 200, replay, 409 reuse, and 409 withdrawn on second withdrawal/amendment
            self.assertEqual(
                self.request("POST", "/advisories/A1/withdrawal", body={"day": 3, "extra": 1}, token="tok-feed", idem_key="wd-bad")[0],
                422,
            )
            sw1, _, bw1, raww1 = self.request(
                "POST", "/advisories/A1/withdrawal", body={"day": 3}, token="tok-feed", idem_key="wd-1"
            )
            self.assertEqual(sw1, 200)
            self.assertEqual(bw1["advisory"]["withdrawn_day"], 3)
            sw2, _, _, raww2 = self.request(
                "POST", "/advisories/A1/withdrawal", body={"day": 3}, token="tok-feed", idem_key="wd-1"
            )
            self.assertEqual(sw2, 200)
            self.assertEqual(raww2, raww1)
            self.assertEqual(
                self.request("POST", "/advisories/A1/withdrawal", body={"day": 4}, token="tok-feed", idem_key="wd-1")[0],
                409,
            )
            sw3, _, bw3, _ = self.request(
                "POST", "/advisories/A1/withdrawal", body={"day": 4}, token="tok-feed", idem_key="wd-2"
            )
            self.assertEqual(sw3, 409)
            self.assertEqual(bw3["error"]["code"], "withdrawn")
        finally:
            for p in reversed(patches):
                p.stop()

    def test_stage4_late_scan_stale_window_and_scan_floor(self):
        self.assertEqual(self.reset()[0], 204)
        # Advance high_day to 20
        self.assertEqual(
            self.request(
                "POST", "/releases",
                body={"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 20},
                token="tok-feed", idem_key="ls-r1",
            )[0],
            201,
        )
        # Non-scan route at day 19 -> 409 stale_time
        st_ns, _, b_ns, _ = self.request(
            "POST", "/deployments/d1/changes",
            body={"day": 19, "criticality": 5},
            token="tok-ops", idem_key="ls-c1",
        )
        self.assertEqual(st_ns, 409)
        self.assertEqual(b_ns["error"]["code"], "stale_time")

        # Scan at day 5 (high_day - 15) -> 409 stale_time
        st_too_old, _, b_too_old, _ = self.request(
            "POST", "/deployments/d1/scans",
            body={"day": 5, "packages": []},
            token="tok-scan", idem_key="ls-s-old",
        )
        self.assertEqual(st_too_old, 409)
        self.assertEqual(b_too_old["error"]["code"], "stale_time")

        # Scan at day 6 (high_day - 14) -> 200 OK
        st_edge, _, _, _ = self.request(
            "POST", "/deployments/d1/scans",
            body={"day": 6, "packages": []},
            token="tok-scan", idem_key="ls-s-edge",
        )
        self.assertEqual(st_edge, 200)

        # scan_floor blocks scans below the imported high day even inside high_day - 14
        with self.server.app.lock:
            self.server.app.state.scan_floor = 12
        st_fl, _, b_fl, _ = self.request(
            "POST", "/deployments/d2/scans",
            body={"day": 11, "packages": []},
            token="tok-scan", idem_key="ls-s-fl",
        )
        self.assertEqual(st_fl, 409)
        self.assertEqual(b_fl["error"]["code"], "stale_time")
        st_fl_ok, _, _, _ = self.request(
            "POST", "/deployments/d2/scans",
            body={"day": 12, "packages": []},
            token="tok-scan", idem_key="ls-s-fl-ok",
        )
        self.assertEqual(st_fl_ok, 200)

    def test_stage4_note_accepted_called_on_write_and_replay(self):
        self.assertEqual(self.reset()[0], 204)
        recorded = []

        def fake_note(self, day):
            recorded.append(day)
            if day > self.high_day:
                self.high_day = day

        with patch.object(srv.State, "note_accepted", fake_note, create=True):
            # 201 write calls note_accepted(10)
            self.assertEqual(
                self.request(
                    "POST", "/releases",
                    body={"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 10},
                    token="tok-feed", idem_key="na-r1",
                )[0],
                201,
            )
            # Duplicate release (409) must NOT call note_accepted
            self.assertEqual(
                self.request(
                    "POST", "/releases",
                    body={"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 11},
                    token="tok-feed", idem_key="na-r2",
                )[0],
                409,
            )
            # Late scan (200) calls note_accepted(4)
            self.assertEqual(
                self.request(
                    "POST", "/deployments/d1/scans",
                    body={"day": 4, "packages": []},
                    token="tok-scan", idem_key="na-s1",
                )[0],
                200,
            )
            self.assertEqual(recorded, [10, 4])

            # Journal replay calls note_accepted in journal order for accepted entries only
            recorded.clear()
            self.stop_server()
            self.start_server()
            self.assertEqual(recorded, [10, 4])

    def test_stage3_export_import_mocked(self):
        self.assertEqual(self.reset()[0], 204)
        s3_state_dict = self.server.app.state.to_dict()
        s3_state_dict["high_day"] = 7
        s3_key_entry = {
            "caller": "feed",
            "key": "s3-rel-1",
            "method": "POST",
            "path": "/releases",
            "canon_body": '{"day":7,"ecosystem":"plain","package":"libz","version":"1.0.0"}',
            "status": 201,
            "response": {"release": {"ecosystem": "plain", "package": "libz", "version": "1.0.0", "requires": [], "day": 7}},
        }
        payload = {"format": "exposure-export/3", "state": s3_state_dict, "keys": [s3_key_entry]}
        s3_doc = dict(payload)
        s3_doc["mac"] = srv._compute_export_mac(payload)

        converted = []

        def fake_from_stage3_dict(cls, d):
            converted.append(d)
            return cls.from_dict(d)

        with patch.object(srv.State, "from_stage3_dict", classmethod(fake_from_stage3_dict), create=True):
            # Tampered /3 MAC rejected with 422
            bad_s3 = copy.deepcopy(s3_doc)
            bad_s3["state"]["high_day"] = 99
            self.assertEqual(self.request("POST", "/_test/import", body=bad_s3)[0], 422)
            self.assertEqual(self.request("GET", "/summary", token="tok-ops")[2]["day"], 0)

            # Valid /3 import succeeds and replays byte-exact
            self.assertEqual(self.request("POST", "/_test/import", body=s3_doc)[0], 204)
            self.assertEqual(len(converted), 1)
            self.assertEqual(self.request("GET", "/summary", token="tok-ops")[2]["day"], 7)
            st_rep, _, body_rep, raw_rep = self.request(
                "POST", "/releases",
                body={"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 7},
                token="tok-feed",
                idem_key="s3-rel-1",
            )
            self.assertEqual(st_rep, 201)
            self.assertEqual(body_rep, s3_key_entry["response"])
            self.assertEqual(
                raw_rep,
                json.dumps(s3_key_entry["response"], separators=(",", ":")).encode("utf-8"),
            )

            # Re-exporting from stage-4 produces exposure-export/4
            st_exp, _, exp4, _ = self.request("GET", "/_test/export")
            self.assertEqual(st_exp, 200)
            self.assertEqual(exp4["format"], "exposure-export/4")

    @unittest.skipUnless(hasattr(srv.State, "from_stage3_dict"), "waiting for Stage 4 domain.py")
    def test_stage3_export_import_end_to_end(self):
        stage3_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "stage-3"))
        import subprocess
        with tempfile.TemporaryDirectory() as s3_data:
            env = dict(os.environ, PORT="0", DATA_DIR=s3_data)
            driver = (
                "import http.client, json, threading, app.server as s3\n"
                "srv = s3.make_server('127.0.0.1', 0, " + repr(s3_data) + ")\n"
                "port = srv.server_port\n"
                "t = threading.Thread(target=srv.serve_forever, daemon=True)\n"
                "t.start()\n"
                "def req(m, p, b=None, tok=None, k=None):\n"
                "    c = http.client.HTTPConnection('127.0.0.1', port, timeout=5)\n"
                "    h = {}\n"
                "    if tok: h['Authorization'] = f'Bearer {tok}'\n"
                "    if k: h['Idempotency-Key'] = k\n"
                "    pl = b'' if b is None else json.dumps(b).encode()\n"
                "    if pl: h['Content-Type'] = 'application/json'\n"
                "    c.request(m, p, body=pl or None, headers=h)\n"
                "    r = c.getresponse(); d = r.read(); c.close()\n"
                "    return r.status, (json.loads(d) if d else None)\n"
                "assert req('POST', '/_test/reset', {'teams':[{'team_id':'t1','token':'tok-t1'}],"
                "'deployments':[{'deployment_id':'d1','team_id':'t1','criticality':3,'windows':[0,1]}],"
                "'feed_token':'tok-f','scanner_token':'tok-s','ops_token':'tok-o'})[0] == 204\n"
                "st_r, rel = req('POST', '/releases', {'ecosystem':'wren','package':'libz','version':'1.0.0','day':1}, 'tok-f', 'r3-1')\n"
                "assert st_r == 201\n"
                "assert req('POST', '/advisories', {'advisory_id':'A1','ecosystem':'wren','package':'libz','ranges':[{'introduced':None,'fixed':'2.0.0'}],'severity':80,'likelihood':100,'day':1}, 'tok-f', 'a3-1')[0] == 201\n"
                "assert req('POST', '/deployments/d1/scans', {'day':5,'packages':[{'ecosystem':'wren','package':'libz','version':'1.0.0+b1'}]}, 'tok-s', 'sc3-1')[0] == 200\n"
                "_, summary = req('GET', '/summary', tok='tok-o')\n"
                "_, exported = req('GET', '/_test/export')\n"
                "srv.shutdown(); srv.server_close(); t.join(5)\n"
                "print(json.dumps({'summary': summary, 'release_resp': rel, 'exported': exported}))\n"
            )
            raw_out = subprocess.check_output(
                [sys.executable, "-c", driver],
                cwd=stage3_dir,
                env=env,
                text=True,
            )
            s3_result = json.loads(raw_out)
            exported = s3_result["exported"]
            self.assertEqual(exported["format"], "exposure-export/3")

            self.assertEqual(self.request("POST", "/_test/import", body=exported)[0], 204)
            st_sum, _, s4_sum, _ = self.request("GET", "/summary", token="tok-o")
            self.assertEqual(st_sum, 200)
            self.assertEqual(s4_sum, s3_result["summary"])

            # Scan before imported high_day (5) -> 409 stale_time; at 5 -> 200
            self.assertEqual(
                self.request("POST", "/deployments/d1/scans", body={"day": 4, "packages": []}, token="tok-s", idem_key="s4-fl")[0],
                409,
            )
            # known below imported high_day (5) -> 422
            self.assertEqual(
                self.request("GET", "/exposures?as_of=5&known=4", token="tok-o")[0],
                422,
            )
            self.assertEqual(
                self.request("GET", "/exposures?as_of=5&known=5", token="tok-o")[0],
                200,
            )
            # Byte-exact replay of stage-3 release response
            st_rep, _, rel_rep, _ = self.request(
                "POST", "/releases",
                body={"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 1},
                token="tok-f",
                idem_key="r3-1",
            )
            self.assertEqual(st_rep, 201)
            self.assertEqual(rel_rep, s3_result["release_resp"])

            # Re-exporting produces exposure-export/4
            st_e4, _, exp4, _ = self.request("GET", "/_test/export")
            self.assertEqual(st_e4, 200)
            self.assertEqual(exp4["format"], "exposure-export/4")


if __name__ == "__main__":
    unittest.main()
