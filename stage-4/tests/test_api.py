"""Black-box HTTP API conformance suite for Exposure Stage 3.

Runs only when ``BASE_URL`` is set in the environment (e.g.
``BASE_URL=http://127.0.0.1:8080``). Uses only the Python standard library.
"""

from __future__ import annotations

import copy
import http.client
import json
import os
import random
import re
import unittest
import urllib.parse
import uuid

BASE_URL = os.environ.get("BASE_URL", "").strip().rstrip("/")

FEED_TOKEN = "feed-tok-1"
SCANNER_TOKEN = "scanner-tok-1"
OPS_TOKEN = "ops-tok-1"
T1_TOKEN = "t1-tok-1"
T2_TOKEN = "t2-tok-1"


def default_reset_body() -> dict:
    return {
        "teams": [
            {"team_id": "t1", "token": T1_TOKEN},
            {"team_id": "t2", "token": T2_TOKEN},
        ],
        "deployments": [
            {
                "deployment_id": "d1",
                "team_id": "t1",
                "criticality": 3,
                "windows": [0, 3],
            },
            {
                "deployment_id": "d2",
                "team_id": "t2",
                "criticality": 2,
                "windows": [0, 1],
            },
        ],
        "feed_token": FEED_TOKEN,
        "scanner_token": SCANNER_TOKEN,
        "ops_token": OPS_TOKEN,
    }


def parse_version_tuple(version: str) -> tuple[int, int, int]:
    parts = version.split(".")
    return (int(parts[0]), int(parts[1]), int(parts[2]))


_CONN_STATE: dict[str, http.client.HTTPConnection] = {}


def _get_conn(base_url: str, timeout: float) -> tuple[http.client.HTTPConnection, str]:
    parsed = urllib.parse.urlsplit(base_url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    conn = _CONN_STATE.get(base_url)
    if conn is None:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
        _CONN_STATE[base_url] = conn
    return conn, parsed.path.rstrip("/")


def raw_http(
    method: str,
    path: str,
    *,
    body: dict | list | str | bytes | None = None,
    token: str | None = None,
    auth_header: str | None = None,
    key: str | None = None,
    send_key: bool = True,
    content_type: str = "application/json",
    timeout: float = 10.0,
) -> tuple[int, dict | list | None, bytes]:
    headers: dict[str, str] = {}
    if auth_header is not None:
        headers["Authorization"] = auth_header
    elif token is not None:
        headers["Authorization"] = f"Bearer {token}"

    if key is not None:
        headers["Idempotency-Key"] = key
    elif send_key and method == "POST" and not path.startswith("/_test/"):
        headers["Idempotency-Key"] = str(uuid.uuid4())

    data: bytes | None = None
    if body is not None:
        headers["Content-Type"] = content_type
        if isinstance(body, bytes):
            data = body
        elif isinstance(body, str):
            data = body.encode("utf-8")
        else:
            data = json.dumps(body).encode("utf-8")

    raw = b""
    status = 0
    for attempt in range(2):
        conn, base_path = _get_conn(BASE_URL, timeout)
        try:
            conn.request(method, f"{base_path}{path}", body=data, headers=headers)
            resp = conn.getresponse()
            raw = resp.read()
            status = resp.status
            break
        except (http.client.HTTPException, OSError):
            try:
                conn.close()
            except Exception:
                pass
            _CONN_STATE.pop(BASE_URL, None)
            if attempt == 1:
                raise

    if not raw:
        return status, None, raw
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except ValueError:
        parsed = None
    return status, parsed, raw


@unittest.skipUnless(BASE_URL, "BASE_URL not set; skipping black-box API conformance tests")
class ExposureStage1ApiTests(unittest.TestCase):
    def setUp(self) -> None:
        status, data, raw = raw_http(
            "POST", "/_test/reset", body=default_reset_body(), send_key=False
        )
        self.assertEqual(status, 204, f"reset failed: {status} {raw!r}")
        self.assertIsNone(data)

    def assert_error(
        self,
        status: int,
        data: dict | list | None,
        expected_status: int,
        expected_code: str,
    ) -> None:
        self.assertEqual(status, expected_status, f"expected {expected_status}, got {status}: {data!r}")
        self.assertIsInstance(data, dict, f"error response must be JSON object: {data!r}")
        self.assertEqual(set(data.keys()), {"error"}, f"unexpected top-level error keys: {data!r}")
        err = data["error"]
        self.assertIsInstance(err, dict, f"error field must be object: {data!r}")
        self.assertEqual(set(err.keys()), {"code", "message"}, f"unexpected error object keys: {err!r}")
        self.assertEqual(err["code"], expected_code)
        self.assertIsInstance(err["message"], str)

    def fresh_key(self) -> str:
        return f"k-{uuid.uuid4().hex}"

    # Convenience helpers
    def release(
        self,
        package: str,
        version: str,
        day: int,
        *,
        ecosystem: str | None = None,
        requires: list[dict] | None = None,
        token: str = FEED_TOKEN,
        key: str | None = None,
    ) -> tuple[int, dict | list | None, bytes]:
        body: dict = {"package": package, "version": version, "day": day}
        if ecosystem is not None:
            body["ecosystem"] = ecosystem
        if requires is not None:
            body["requires"] = requires
        return raw_http(
            "POST",
            "/releases",
            body=body,
            token=token,
            key=key,
        )

    def yank(
        self,
        package: str,
        version: str,
        day: int,
        *,
        ecosystem: str | None = None,
        token: str = FEED_TOKEN,
        key: str | None = None,
    ) -> tuple[int, dict | list | None, bytes]:
        body: dict = {"package": package, "version": version, "day": day}
        if ecosystem is not None:
            body["ecosystem"] = ecosystem
        return raw_http(
            "POST",
            "/yanks",
            body=body,
            token=token,
            key=key,
        )

    def freeze(
        self,
        deployment_id: str,
        frm: int,
        until: int,
        day: int,
        *,
        token: str = OPS_TOKEN,
        key: str | None = None,
    ) -> tuple[int, dict | list | None, bytes]:
        return raw_http(
            "POST",
            "/freezes",
            body={"deployment_id": deployment_id, "from": frm, "until": until, "day": day},
            token=token,
            key=key,
        )

    def advisory(
        self,
        advisory_id: str,
        package: str,
        ranges: list[dict],
        severity: int,
        likelihood: int,
        day: int,
        *,
        ecosystem: str | None = None,
        token: str = FEED_TOKEN,
        key: str | None = None,
    ) -> tuple[int, dict | list | None, bytes]:
        body: dict = {
            "advisory_id": advisory_id,
            "package": package,
            "ranges": ranges,
            "severity": severity,
            "likelihood": likelihood,
            "day": day,
        }
        if ecosystem is not None:
            body["ecosystem"] = ecosystem
        return raw_http(
            "POST",
            "/advisories",
            body=body,
            token=token,
            key=key,
        )

    def exploit(
        self,
        advisory_id: str,
        day: int,
        *,
        token: str = FEED_TOKEN,
        key: str | None = None,
    ) -> tuple[int, dict | list | None, bytes]:
        return raw_http(
            "POST",
            f"/advisories/{advisory_id}/exploited",
            body={"day": day},
            token=token,
            key=key,
        )

    def scan(
        self,
        deployment_id: str,
        packages: list[dict],
        day: int,
        *,
        token: str = SCANNER_TOKEN,
        key: str | None = None,
    ) -> tuple[int, dict | list | None, bytes]:
        return raw_http(
            "POST",
            f"/deployments/{deployment_id}/scans",
            body={"day": day, "packages": packages},
            token=token,
            key=key,
        )

    def change(
        self,
        deployment_id: str,
        body: dict,
        *,
        token: str = OPS_TOKEN,
        key: str | None = None,
    ) -> tuple[int, dict | list | None, bytes]:
        return raw_http(
            "POST",
            f"/deployments/{deployment_id}/changes",
            body=body,
            token=token,
            key=key,
        )

    def rotate_token(
        self,
        body: dict,
        *,
        token: str = OPS_TOKEN,
        key: str | None = None,
    ) -> tuple[int, dict | list | None, bytes]:
        return raw_http(
            "POST",
            "/tokens",
            body=body,
            token=token,
            key=key,
        )

    def plan(
        self,
        day: int,
        slots: int,
        *,
        token: str = OPS_TOKEN,
        key: str | None = None,
    ) -> tuple[int, dict | list | None, bytes]:
        return raw_http(
            "POST",
            "/plans",
            body={"day": day, "slots": slots},
            token=token,
            key=key,
        )

    # ------------------------------------------------------------------
    # 1. §4 Check order, auth, routing, validation basics
    # ------------------------------------------------------------------
    def test_health_no_auth(self) -> None:
        status, data, _ = raw_http("GET", "/health")
        self.assertEqual(status, 200)
        self.assertIsInstance(data, dict)

    def test_check_order_auth_forbidden_notfound_validation_key_stale_state(self) -> None:
        # Unauthenticated: missing, malformed, unknown token -> 401 (beats 403/404/422)
        st, data, _ = raw_http(
            "POST", "/deployments/nope/scans", body={"bad": True}, send_key=False
        )
        self.assert_error(st, data, 401, "unauthenticated")

        st, data, _ = raw_http(
            "GET", "/summary", auth_header=f"Basic {OPS_TOKEN}"
        )
        self.assert_error(st, data, 401, "unauthenticated")

        st, data, _ = raw_http(
            "GET", "/summary", token="no-such-token"
        )
        self.assert_error(st, data, 401, "unauthenticated")

        # Forbidden beats 404/422
        st, data, _ = raw_http(
            "POST", "/releases", body={"bad": 1}, token=SCANNER_TOKEN, send_key=False
        )
        self.assert_error(st, data, 403, "forbidden")

        st, data, _ = raw_http(
            "POST", "/deployments/nope/changes", body={"bad": 1}, token=SCANNER_TOKEN, send_key=False
        )
        self.assert_error(st, data, 403, "forbidden")

        st, data, _ = raw_http("POST", "/plans", body={"day": 0, "slots": 1}, token=T1_TOKEN)
        self.assert_error(st, data, 403, "forbidden")

        st, data, _ = raw_http("GET", "/summary", token=FEED_TOKEN)
        self.assert_error(st, data, 403, "forbidden")

        # Not found beats 422 and missing Idempotency-Key
        st, data, _ = raw_http(
            "POST", "/deployments/nope/scans", body={"bad": 1}, token=SCANNER_TOKEN, send_key=False
        )
        self.assert_error(st, data, 404, "not_found")

        # Team t2 asking for t1's deployment d1 -> 404 (not 403)
        st, data, _ = raw_http("GET", "/deployments/d1", token=T2_TOKEN)
        self.assert_error(st, data, 404, "not_found")

        # Unknown advisory
        st, data, _ = raw_http("GET", "/advisories/nope", token=OPS_TOKEN)
        self.assert_error(st, data, 404, "not_found")

        # Unknown route and invalid path id characters -> 404
        st, data, _ = raw_http("GET", "/does-not-exist", token=OPS_TOKEN)
        self.assert_error(st, data, 404, "not_found")
        st, data, _ = raw_http("GET", f"/deployments/{'a' * 65}", token=OPS_TOKEN)
        self.assert_error(st, data, 404, "not_found")

        # Validation beats repeated key and stale_time
        k = self.fresh_key()
        st, _, _ = self.release("libz", "1.0.0", 5, key=k)
        self.assertEqual(st, 201)

        # Invalid body with already-used key -> 422 (not 409 idempotency_key_reuse)
        st, data, _ = raw_http(
            "POST",
            "/releases",
            body={"package": "libz", "version": "1.0.1", "day": 1, "extra": 1},
            token=FEED_TOKEN,
            key=k,
        )
        self.assert_error(st, data, 422, "validation_failed")

        # Missing Idempotency-Key with stale day -> 422 (not 409 stale_time)
        st, data, _ = raw_http(
            "POST",
            "/releases",
            body={"package": "libz", "version": "1.0.1", "day": 1},
            token=FEED_TOKEN,
            send_key=False,
        )
        self.assert_error(st, data, 422, "validation_failed")

        # Stale_time beats domain 409 (already_released)
        st, data, _ = self.release("libz", "1.0.0", 2)
        self.assert_error(st, data, 409, "stale_time")

    def test_idempotency_key_validation_and_body_validation(self) -> None:
        # Missing key
        st, data, _ = raw_http(
            "POST",
            "/releases",
            body={"package": "libz", "version": "1.0.0", "day": 0},
            token=FEED_TOKEN,
            send_key=False,
        )
        self.assert_error(st, data, 422, "validation_failed")

        # Empty key and 201-char key -> 422
        st, data, _ = self.release("libz", "1.0.0", 0, key="")
        self.assert_error(st, data, 422, "validation_failed")
        st, data, _ = self.release("libz", "1.0.0", 0, key="x" * 201)
        self.assert_error(st, data, 422, "validation_failed")

        # 200-char key is valid
        st, _, _ = self.release("libz", "1.0.0", 0, key="x" * 200)
        self.assertEqual(st, 201)

        # Malformed JSON and non-object JSON -> 422
        st, data, _ = raw_http(
            "POST", "/releases", body="{not-json", token=FEED_TOKEN
        )
        self.assert_error(st, data, 422, "validation_failed")
        st, data, _ = raw_http(
            "POST", "/releases", body=[], token=FEED_TOKEN
        )
        self.assert_error(st, data, 422, "validation_failed")

        # Unknown field in top-level body and inside nested range -> 422
        st, data, _ = raw_http(
            "POST",
            "/releases",
            body={"package": "libz", "version": "1.0.1", "day": 0, "unexpected": 1},
            token=FEED_TOKEN,
        )
        self.assert_error(st, data, 422, "validation_failed")

        st, data, _ = raw_http(
            "POST",
            "/advisories",
            body={
                "advisory_id": "A1",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0", "extra": "no"}],
                "severity": 50,
                "likelihood": 100,
                "day": 0,
            },
            token=FEED_TOKEN,
        )
        self.assert_error(st, data, 422, "validation_failed")

        # Bool is not an integer anywhere
        st, data, _ = self.release("libz", "1.0.1", True)  # type: ignore[arg-type]
        self.assert_error(st, data, 422, "validation_failed")
        st, data, _ = self.release("libz", "1.0.1", False)  # type: ignore[arg-type]
        self.assert_error(st, data, 422, "validation_failed")
        st, data, _ = self.advisory(
            "A-bool",
            "libz",
            [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            True,  # type: ignore[arg-type]
            10,
            0,
        )
        self.assert_error(st, data, 422, "validation_failed")
        st, data, _ = self.plan(0, True)  # type: ignore[arg-type]
        self.assert_error(st, data, 422, "validation_failed")

    def test_reset_validation_leaves_state_unchanged(self) -> None:
        st, _, _ = self.release("libz", "1.0.0", 5)
        self.assertEqual(st, 201)

        bad_bodies = [
            {**default_reset_body(), "extra": 1},
            {
                **default_reset_body(),
                "teams": [{"team_id": "t1", "token": T1_TOKEN, "extra": 1}],
            },
            {
                **default_reset_body(),
                "deployments": [
                    {
                        "deployment_id": "d1",
                        "team_id": "unknown-team",
                        "criticality": 3,
                        "windows": [0],
                    }
                ],
            },
            {
                **default_reset_body(),
                "feed_token": T1_TOKEN,  # duplicate token
            },
            {
                **default_reset_body(),
                "deployments": [
                    {
                        "deployment_id": "d1",
                        "team_id": "t1",
                        "criticality": True,
                        "windows": [0],
                    }
                ],
            },
            {
                **default_reset_body(),
                "deployments": [
                    {
                        "deployment_id": "d1",
                        "team_id": "t1",
                        "criticality": 3,
                        "windows": [0, 0],
                    }
                ],
            },
        ]
        for body in bad_bodies:
            st, data, _ = raw_http("POST", "/_test/reset", body=body, send_key=False)
            self.assert_error(st, data, 422, "validation_failed")

        # State unchanged: high_day still 5 and libz 1.0.0 still released
        st, data, _ = raw_http("GET", "/summary", token=OPS_TOKEN)
        self.assertEqual(st, 200)
        self.assertEqual(data["day"], 5)
        st, data, _ = self.release("libz", "1.0.0", 5)
        self.assert_error(st, data, 409, "already_released")

    # ------------------------------------------------------------------
    # 2. §3 Days, versions, ranges
    # ------------------------------------------------------------------
    def test_stale_time_and_highest_day_not_raised_on_refusal(self) -> None:
        st, _, _ = self.release("libz", "1.0.0", 10)
        self.assertEqual(st, 201)

        # Refusals at higher day must NOT raise high_day
        st, data, _ = self.release("libz", "1.0.0", 20)
        self.assert_error(st, data, 409, "already_released")
        st, data, _ = self.scan("d1", [{"package": "libz", "version": "9.9.9"}], 25)
        self.assert_error(st, data, 409, "unknown_release")
        st, data, _ = self.release("libz", "bad", 30)
        self.assert_error(st, data, 422, "validation_failed")

        # high_day is still 10
        st, data, _ = raw_http("GET", "/summary", token=OPS_TOKEN)
        self.assertEqual(st, 200)
        self.assertEqual(data["day"], 10)

        # Day 10 still succeeds; day 9 is stale and changes nothing
        st, data, _ = self.release("libz", "1.1.0", 9)
        self.assert_error(st, data, 409, "stale_time")
        st, _, _ = self.release("libz", "1.1.0", 10)
        self.assertEqual(st, 201)

    def test_version_and_range_validation(self) -> None:
        bad_versions = [
            "01.0.0",
            "1.0",
            "1.0.0.0",
            "1234567890.0.0",
            " 1.0.0",
            "1.0.0 ",
            "1.0.0\n",
            "v1.0.0",
            "1.0.a",
            "",
        ]
        for ver in bad_versions:
            st, data, _ = self.release("libz", ver, 0)
            self.assert_error(st, data, 422, "validation_failed")

        # Valid boundary versions
        for ver in ["0.0.0", "1.9.0", "1.10.0", "999999999.0.0"]:
            st, _, _ = self.release("libz", ver, 0)
            self.assertEqual(st, 201, f"expected 201 for valid version {ver}")

        # introduced >= fixed -> 422
        for intro, fixed in [("1.2.0", "1.2.0"), ("2.0.0", "1.2.0")]:
            st, data, _ = self.advisory(
                f"A-{intro}-{fixed}",
                "libz",
                [{"introduced": intro, "fixed": fixed}],
                50,
                100,
                0,
            )
            self.assert_error(st, data, 422, "validation_failed")

        # Open-ended ranges allowed
        st, _, _ = self.advisory(
            "A-open-low", "libz", [{"introduced": None, "fixed": "1.10.0"}], 50, 100, 0
        )
        self.assertEqual(st, 201)
        st, _, _ = self.advisory(
            "A-open-high", "libz", [{"introduced": "1.10.0", "fixed": None}], 50, 100, 0
        )
        self.assertEqual(st, 201)

    # ------------------------------------------------------------------
    # 3. §12 Idempotency
    # ------------------------------------------------------------------
    def test_idempotency_replay_refusals_reuse_and_token_rotation(self) -> None:
        # 1) Same key + same body returns exact same 201 even after day advances
        k_ok = self.fresh_key()
        st1, d1, _ = self.release("libz", "1.0.0", 2, key=k_ok)
        self.assertEqual(st1, 201)

        st_adv, _, _ = self.release("libz", "2.0.0", 10)
        self.assertEqual(st_adv, 201)

        st2, d2, _ = self.release("libz", "1.0.0", 2, key=k_ok)
        self.assertEqual(st2, 201)
        self.assertEqual(d2, d1)

        # 2) Same key + same body for a refusal (409 already_released) returns exact same 409
        k_dup = self.fresh_key()
        st_r1, d_r1, _ = self.release("libz", "1.0.0", 10, key=k_dup)
        self.assert_error(st_r1, d_r1, 409, "already_released")
        st_r2, d_r2, _ = self.release("libz", "1.0.0", 10, key=k_dup)
        self.assertEqual(st_r2, st_r1)
        self.assertEqual(d_r2, d_r1)

        # 3) Same key + same body for stale_time refusal retried after day moved on
        k_stale = self.fresh_key()
        st_s1, d_s1, _ = self.release("libz", "3.0.0", 5, key=k_stale)
        self.assert_error(st_s1, d_s1, 409, "stale_time")

        st_adv2, _, _ = self.release("libz", "4.0.0", 20)
        self.assertEqual(st_adv2, 201)

        st_s2, d_s2, _ = self.release("libz", "3.0.0", 5, key=k_stale)
        self.assertEqual(st_s2, st_s1)
        self.assertEqual(d_s2, d_s1)

        # 4) Same key + different body -> 409 idempotency_key_reuse (original preserved)
        st_reuse, d_reuse, _ = self.release("libz", "5.0.0", 20, key=k_ok)
        self.assert_error(st_reuse, d_reuse, 409, "idempotency_key_reuse")
        st_orig, d_orig, _ = self.release("libz", "1.0.0", 2, key=k_ok)
        self.assertEqual(st_orig, 201)
        self.assertEqual(d_orig, d1)

        # 5) Same key on a different path -> 409 idempotency_key_reuse
        st_path, d_path, _ = self.advisory(
            "A-diff-path",
            "libz",
            [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            50,
            100,
            20,
            key=k_ok,
        )
        self.assert_error(st_path, d_path, 409, "idempotency_key_reuse")

        # 6) Keys survive feed token rotation
        st_rot, _, _ = self.rotate_token({"role": "feed", "token": "feed-tok-2", "day": 20})
        self.assertEqual(st_rot, 200)
        st_after, d_after, _ = self.release("libz", "1.0.0", 2, token="feed-tok-2", key=k_ok)
        self.assertEqual(st_after, 201)
        self.assertEqual(d_after, d1)

        # 7) Different caller using the same key string is independent
        st_ops, _, _ = self.plan(20, 0, key=k_ok)
        self.assertEqual(st_ops, 201)

    # ------------------------------------------------------------------
    # 4. §5 Token rotation and reuse
    # ------------------------------------------------------------------
    def test_token_rotation_and_validation(self) -> None:
        # Rotate feed
        st, data, _ = self.rotate_token({"role": "feed", "token": "feed-2", "day": 1})
        self.assertEqual(st, 200)
        self.assertEqual(data, {"token": {"role": "feed", "day": 1}})
        st, data, _ = self.release("libz", "1.0.0", 1, token=FEED_TOKEN)
        self.assert_error(st, data, 401, "unauthenticated")
        st, _, _ = self.release("libz", "1.0.0", 1, token="feed-2")
        self.assertEqual(st, 201)

        # Rotate scanner
        st, data, _ = self.rotate_token({"role": "scanner", "token": "scan-2", "day": 1})
        self.assertEqual(st, 200)
        self.assertEqual(data, {"token": {"role": "scanner", "day": 1}})
        st, data, _ = self.scan("d1", [], 1, token=SCANNER_TOKEN)
        self.assert_error(st, data, 401, "unauthenticated")
        st, _, _ = self.scan("d1", [], 1, token="scan-2")
        self.assertEqual(st, 200)

        # Rotate team_id
        st, data, _ = self.rotate_token({"team_id": "t1", "token": "t1-2", "day": 2})
        self.assertEqual(st, 200)
        self.assertEqual(data, {"token": {"team_id": "t1", "day": 2}})
        st, data, _ = raw_http("GET", "/deployments/d1", token=T1_TOKEN)
        self.assert_error(st, data, 401, "unauthenticated")
        st, _, _ = raw_http("GET", "/deployments/d1", token="t1-2")
        self.assertEqual(st, 200)

        # Reusing old or current tokens -> 409 token_taken
        for used in [FEED_TOKEN, "feed-2", SCANNER_TOKEN, T1_TOKEN, "t1-2", OPS_TOKEN, T2_TOKEN]:
            st, data, _ = self.rotate_token({"team_id": "t2", "token": used, "day": 2})
            self.assert_error(st, data, 409, "token_taken")

        # Unknown team -> 404
        st, data, _ = self.rotate_token({"team_id": "no-team", "token": "new-tok", "day": 2})
        self.assert_error(st, data, 404, "not_found")

        # Both role and team_id, neither, role "ops", empty token -> 422
        bad = [
            {"role": "feed", "team_id": "t1", "token": "x1", "day": 2},
            {"token": "x2", "day": 2},
            {"role": "ops", "token": "x3", "day": 2},
            {"role": "feed", "token": "", "day": 2},
        ]
        for body in bad:
            st, data, _ = self.rotate_token(body)
            self.assert_error(st, data, 422, "validation_failed")

    # ------------------------------------------------------------------
    # 5. §6-§9 Conflicts, exposure lifecycle, fix_by bands, overdue, paging
    # ------------------------------------------------------------------
    def test_domain_conflicts_and_duplicate_scan_package(self) -> None:
        self.assertEqual(self.release("libz", "1.0.0", 0)[0], 201)
        st, data, _ = self.release("libz", "1.0.0", 0)
        self.assert_error(st, data, 409, "already_released")

        self.assertEqual(
            self.advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 50, 100, 0)[0],
            201,
        )
        st, data, _ = self.advisory(
            "A1", "libz", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 50, 100, 0
        )
        self.assert_error(st, data, 409, "already_exists")

        self.assertEqual(self.exploit("A1", 1)[0], 200)
        st, data, _ = self.exploit("A1", 2)
        self.assert_error(st, data, 409, "already_exploited")

        st, data, _ = self.scan("d1", [{"package": "libz", "version": "9.9.9"}], 2)
        self.assert_error(st, data, 409, "unknown_release")

        st, data, _ = self.scan(
            "d1",
            [
                {"package": "libz", "version": "1.0.0"},
                {"package": "libz", "version": "1.0.0"},
            ],
            2,
        )
        self.assert_error(st, data, 422, "validation_failed")

    def test_exposure_lifecycle_and_publication_order(self) -> None:
        for v in ["1.0.0", "1.1.0", "1.2.0"]:
            self.assertEqual(self.release("libz", v, 0)[0], 201)

        # Open on publication
        self.assertEqual(
            self.scan("d1", [{"package": "libz", "version": "1.0.0"}], 1)[0], 200
        )
        st, _, _ = self.advisory(
            "A1", "libz", [{"introduced": "1.0.0", "fixed": "1.2.0"}], 75, 100, 3
        )
        self.assertEqual(st, 201)

        st, data, _ = raw_http("GET", "/exposures", token=OPS_TOKEN)
        self.assertEqual(st, 200)
        self.assertEqual(len(data["exposures"]), 1)
        exp = data["exposures"][0]
        self.assertEqual(exp["opened_day"], 3)
        self.assertEqual(exp["fix_by"], 33)
        self.assertEqual(exp["version"], "1.0.0")

        # Move to another affected version -> kept (same opened_day and fix_by, new version)
        self.assertEqual(
            self.scan("d1", [{"package": "libz", "version": "1.1.0"}], 5)[0], 200
        )
        st, data, _ = raw_http("GET", "/exposures", token=OPS_TOKEN)
        self.assertEqual(st, 200)
        self.assertEqual(len(data["exposures"]), 1)
        exp = data["exposures"][0]
        self.assertEqual(exp["opened_day"], 3)
        self.assertEqual(exp["fix_by"], 33)
        self.assertEqual(exp["version"], "1.1.0")

        # Move out of range -> closed
        self.assertEqual(
            self.scan("d1", [{"package": "libz", "version": "1.2.0"}], 7)[0], 200
        )
        st, data, _ = raw_http("GET", "/exposures", token=OPS_TOKEN)
        self.assertEqual(st, 200)
        self.assertEqual(data["exposures"], [])

        # Regress into range -> new exposure with new opened_day/fix_by
        self.assertEqual(
            self.scan("d1", [{"package": "libz", "version": "1.0.0"}], 10)[0], 200
        )
        st, data, _ = raw_http("GET", "/exposures", token=OPS_TOKEN)
        self.assertEqual(st, 200)
        self.assertEqual(len(data["exposures"]), 1)
        exp = data["exposures"][0]
        self.assertEqual(exp["opened_day"], 10)
        self.assertEqual(exp["fix_by"], 40)
        self.assertEqual(exp["version"], "1.0.0")

        # Empty scan removes packages and closes exposure
        self.assertEqual(self.scan("d1", [], 12)[0], 200)
        st, data, _ = raw_http("GET", "/deployments/d1", token=T1_TOKEN)
        self.assertEqual(st, 200)
        self.assertEqual(data["deployment"]["packages"], [])
        self.assertEqual(data["deployment"]["last_scan_day"], 12)
        st, data, _ = raw_http("GET", "/exposures", token=OPS_TOKEN)
        self.assertEqual(data["exposures"], [])

        # Unscanned deployment has last_scan_day null; scan sorts packages by name
        st, data, _ = raw_http("GET", "/deployments/d2", token=T2_TOKEN)
        self.assertEqual(st, 200)
        self.assertIsNone(data["deployment"]["last_scan_day"])
        self.assertEqual(self.release("alpha", "1.0.0", 12)[0], 201)
        st, data, _ = self.scan(
            "d2",
            [
                {"package": "libz", "version": "1.0.0"},
                {"package": "alpha", "version": "1.0.0"},
            ],
            12,
        )
        self.assertEqual(st, 200)
        self.assertEqual(
            [p["package"] for p in data["deployment"]["packages"]],
            ["alpha", "libz"],
        )

    def test_fix_by_bands_and_overdue_boundary(self) -> None:
        self.assertEqual(self.release("libz", "1.0.0", 0)[0], 201)
        self.assertEqual(
            self.scan("d1", [{"package": "libz", "version": "1.0.0"}], 0)[0], 200
        )
        # opened_day = 0
        cases = [
            ("A90", 90, 7),
            ("A70", 70, 30),
            ("A40", 40, 90),
            ("A39", 39, 180),
        ]
        for aid, sev, _ in cases:
            self.assertEqual(
                self.advisory(aid, "libz", [{"introduced": "1.0.0", "fixed": "2.0.0"}], sev, 100, 0)[0],
                201,
            )

        st, data, _ = raw_http("GET", "/exposures", token=OPS_TOKEN)
        self.assertEqual(st, 200)
        by_id = {e["advisory_id"]: e for e in data["exposures"]}
        for aid, _, fix_by in cases:
            self.assertEqual(by_id[aid]["fix_by"], fix_by)
            self.assertFalse(by_id[aid]["overdue"])

        # Advance to day 7 -> A90 fix_by == 7, still NOT overdue
        self.assertEqual(self.release("libz", "1.0.1", 7)[0], 201)
        st, data, _ = raw_http("GET", "/exposures", token=OPS_TOKEN)
        by_id = {e["advisory_id"]: e for e in data["exposures"]}
        self.assertFalse(by_id["A90"]["overdue"])

        # Advance to day 8 -> A90 IS overdue, others NOT
        self.assertEqual(self.release("libz", "1.0.2", 8)[0], 201)
        st, data, _ = raw_http("GET", "/exposures", token=OPS_TOKEN)
        by_id = {e["advisory_id"]: e for e in data["exposures"]}
        self.assertTrue(by_id["A90"]["overdue"])
        self.assertFalse(by_id["A70"]["overdue"])
        self.assertFalse(by_id["A40"]["overdue"])
        self.assertFalse(by_id["A39"]["overdue"])

    def test_exposures_paging_visibility_and_query_validation(self) -> None:
        self.assertEqual(self.release("libz", "1.0.0", 0)[0], 201)
        self.assertEqual(
            self.scan("d1", [{"package": "libz", "version": "1.0.0"}], 0)[0], 200
        )
        self.assertEqual(
            self.scan("d2", [{"package": "libz", "version": "1.0.0"}], 0)[0], 200
        )
        for aid in ["A1", "A2"]:
            self.assertEqual(
                self.advisory(aid, "libz", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 50, 100, 0)[0],
                201,
            )

        # Ops pages through all 4 exposures with limit=1
        seen: list[tuple[str, str]] = []
        after: str | None = None
        while True:
            q = {"limit": "1"}
            if after is not None:
                q["after"] = after
            st, data, _ = raw_http(
                "GET", f"/exposures?{urllib.parse.urlencode(q)}", token=OPS_TOKEN
            )
            self.assertEqual(st, 200)
            items = data["exposures"]
            self.assertEqual(len(items), 1)
            pair = (items[0]["deployment_id"], items[0]["advisory_id"])
            seen.append(pair)
            after = f"{pair[0]}/{pair[1]}"
            if not data["has_more"]:
                break
            self.assertLess(len(seen), 10, "paging did not terminate")
        self.assertEqual(seen, [("d1", "A1"), ("d1", "A2"), ("d2", "A1"), ("d2", "A2")])

        # Team t1 sees only d1's exposures
        st, data, _ = raw_http("GET", "/exposures", token=T1_TOKEN)
        self.assertEqual(st, 200)
        self.assertEqual(
            [(e["deployment_id"], e["advisory_id"]) for e in data["exposures"]],
            [("d1", "A1"), ("d1", "A2")],
        )
        self.assertFalse(data["has_more"])

        # Team t1 filtering by d2 -> 404; ops filtering by unknown -> 404
        st, data, _ = raw_http("GET", "/exposures?deployment_id=d2", token=T1_TOKEN)
        self.assert_error(st, data, 404, "not_found")
        st, data, _ = raw_http("GET", "/exposures?deployment_id=nope", token=OPS_TOKEN)
        self.assert_error(st, data, 404, "not_found")

        # Invalid limit / after -> 422
        for lim in ["0", "501", "abc", "-1"]:
            st, data, _ = raw_http("GET", f"/exposures?limit={lim}", token=OPS_TOKEN)
            self.assert_error(st, data, 422, "validation_failed")
        for bad_after in ["d1", "d1/A1/extra", "/A1", "d1/", "d1/bad id"]:
            q = urllib.parse.urlencode({"after": bad_after})
            st, data, _ = raw_http("GET", f"/exposures?{q}", token=OPS_TOKEN)
            self.assert_error(st, data, 422, "validation_failed")

    # ------------------------------------------------------------------
    # 6. §10/§11 Plans and summary
    # ------------------------------------------------------------------
    def test_plan_rules_rule4_slots_zero_and_already_planned(self) -> None:
        # d1 windows [0, 3], d2 windows [0, 1]
        for v in ["1.0.0", "1.2.0", "1.10.0"]:
            self.assertEqual(self.release("libz", v, 0)[0], 201)
        self.assertEqual(
            self.advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "1.2.0"}], 75, 100, 0)[0],
            201,
        )
        self.assertEqual(
            self.scan("d1", [{"package": "libz", "version": "1.0.0"}], 0)[0], 200
        )
        self.assertEqual(
            self.scan("d2", [{"package": "libz", "version": "1.0.0"}], 0)[0], 200
        )

        # Day 0: both d1 and d2 are in window. slots=0 -> empty plan
        st, data, _ = self.plan(0, 0)
        self.assertEqual(st, 201)
        self.assertEqual(data["plan"]["upgrades"], [])

        # already_planned on day 0
        st, data, _ = self.plan(0, 5)
        self.assert_error(st, data, 409, "already_planned")

        # Day 1: only d2 is in window (d1 windows [0,3])
        st, data, _ = self.plan(1, 5)
        self.assertEqual(st, 201)
        upgrades = data["plan"]["upgrades"]
        self.assertEqual(len(upgrades), 1)
        self.assertEqual(upgrades[0]["deployment_id"], "d2")
        self.assertEqual(upgrades[0]["ecosystem"], "plain")
        self.assertEqual(upgrades[0]["package"], "libz")
        self.assertIn(upgrades[0]["version"], ["1.2.0", "1.10.0"])

        # Plan does not change what deployment runs
        st, dep, _ = raw_http("GET", "/deployments/d2", token=OPS_TOKEN)
        self.assertEqual(st, 200)
        self.assertEqual(
            dep["deployment"]["packages"],
            [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}],
        )

        # Day 7 (7 % 7 == 0): both d1 and d2 in window. Rule 4: slots=5 with 2 closable -> 2 upgrades
        st, data, _ = self.plan(7, 5)
        self.assertEqual(st, 201)
        upgrades = data["plan"]["upgrades"]
        self.assertEqual(len(upgrades), 2)
        seen_pairs = {(u["deployment_id"], u["package"]) for u in upgrades}
        self.assertEqual(seen_pairs, {("d1", "libz"), ("d2", "libz")})
        for u in upgrades:
            self.assertGreater(parse_version_tuple(u["version"]), (1, 0, 0))

    def test_summary_risk_with_exploited_overdue_and_change(self) -> None:
        self.assertEqual(self.release("libz", "1.0.0", 0)[0], 201)
        self.assertEqual(
            self.scan("d1", [{"package": "libz", "version": "1.0.0"}], 0)[0], 200
        )
        # sev 90 -> fix_by = 7; d1 crit = 3 -> base risk 270
        self.assertEqual(
            self.advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 90, 100, 0)[0],
            201,
        )
        st, s, _ = raw_http("GET", "/summary", token=OPS_TOKEN)
        self.assertEqual(st, 200)
        self.assertEqual(
            s, {"day": 0, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 270}
        )

        # Exploit on day 2 -> x10
        self.assertEqual(self.exploit("A1", 2)[0], 200)
        st, s, _ = raw_http("GET", "/summary", token=OPS_TOKEN)
        self.assertEqual(
            s, {"day": 2, "open_exposures": 1, "overdue": 0, "exploited_open": 1, "risk": 2700}
        )

        # Change criticality to 5 on day 3 (fix_by stays 7) -> 5 * 90 * 10 = 4500
        st, data, _ = self.change("d1", {"day": 3})
        self.assert_error(st, data, 422, "validation_failed")
        self.assertEqual(self.change("d1", {"day": 3, "criticality": 5})[0], 200)
        st, exps, _ = raw_http("GET", "/exposures", token=OPS_TOKEN)
        self.assertEqual(exps["exposures"][0]["fix_by"], 7)
        st, s, _ = raw_http("GET", "/summary", token=OPS_TOKEN)
        self.assertEqual(
            s, {"day": 3, "open_exposures": 1, "overdue": 0, "exploited_open": 1, "risk": 4500}
        )

        # Advance to day 8 (> fix_by 7) -> overdue x5 => 5 * 90 * 10 * 5 = 22500
        self.assertEqual(self.release("libz", "1.0.1", 8)[0], 201)
        st, s, _ = raw_http("GET", "/summary", token=OPS_TOKEN)
        self.assertEqual(
            s, {"day": 8, "open_exposures": 1, "overdue": 1, "exploited_open": 1, "risk": 22500}
        )

    # ------------------------------------------------------------------
    # 7. §13 Export / import
    # ------------------------------------------------------------------
    def test_export_reset_import_and_tampered_document(self) -> None:
        k_rel = self.fresh_key()
        st, rel_resp, _ = self.release("libz", "1.0.0", 2, key=k_rel)
        self.assertEqual(st, 201)
        self.assertEqual(
            self.advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 75, 100, 3)[0],
            201,
        )
        self.assertEqual(
            self.scan("d1", [{"package": "libz", "version": "1.0.0"}], 4)[0], 200
        )
        self.assertEqual(
            self.rotate_token({"role": "feed", "token": "feed-exp", "day": 5})[0], 200
        )

        # Export
        st, exported, _ = raw_http("GET", "/_test/export", send_key=False)
        self.assertEqual(st, 200)
        self.assertIsInstance(exported, dict)

        _, expected_summary, _ = raw_http("GET", "/summary", token=OPS_TOKEN)
        _, expected_exposures, _ = raw_http("GET", "/exposures", token=OPS_TOKEN)
        _, expected_d1, _ = raw_http("GET", "/deployments/d1", token=OPS_TOKEN)
        _, expected_a1, _ = raw_http("GET", "/advisories/A1", token=OPS_TOKEN)

        # Reset to empty/different state
        st, _, _ = raw_http(
            "POST",
            "/_test/reset",
            body={
                "teams": [{"team_id": "tx", "token": "tx-tok"}],
                "deployments": [
                    {"deployment_id": "dx", "team_id": "tx", "criticality": 1, "windows": [2]}
                ],
                "feed_token": "fx",
                "scanner_token": "sx",
                "ops_token": "ox",
            },
            send_key=False,
        )
        self.assertEqual(st, 204)

        # Import exported state
        st, _, _ = raw_http("POST", "/_test/import", body=exported, send_key=False)
        self.assertEqual(st, 204)

        # State matches exported service
        self.assertEqual(raw_http("GET", "/summary", token=OPS_TOKEN)[1], expected_summary)
        self.assertEqual(raw_http("GET", "/exposures", token=OPS_TOKEN)[1], expected_exposures)
        self.assertEqual(raw_http("GET", "/deployments/d1", token=OPS_TOKEN)[1], expected_d1)
        self.assertEqual(raw_http("GET", "/advisories/A1", token=OPS_TOKEN)[1], expected_a1)

        # Rotated token still works, old feed token still 401
        self.assertEqual(self.release("libz", "1.0.1", 5, token=FEED_TOKEN)[0], 401)
        self.assertEqual(self.release("libz", "1.0.1", 5, token="feed-exp")[0], 201)

        # Stored idempotent response still returned after import (even though day moved on)
        st, replay, _ = self.release("libz", "1.0.0", 2, token="feed-exp", key=k_rel)
        self.assertEqual(st, 201)
        self.assertEqual(replay, rel_resp)

        # Tampered document -> 422 and state unchanged
        tampered = copy.deepcopy(exported)
        tampered_str = json.dumps(tampered)
        if "libz" in tampered_str:
            tampered_body = json.loads(tampered_str.replace("libz", "libx", 1))
        else:
            tampered_body = {**tampered, "tampered": True}
        st, data, _ = raw_http("POST", "/_test/import", body=tampered_body, send_key=False)
        self.assert_error(st, data, 422, "validation_failed")

        # Also wrong format / garbage -> 422
        st, data, _ = raw_http("POST", "/_test/import", body={"format": "wrong"}, send_key=False)
        self.assert_error(st, data, 422, "validation_failed")
        st, data, _ = raw_http("POST", "/_test/import", body="not-json", send_key=False)
        self.assert_error(st, data, 422, "validation_failed")

        # Existing state still intact after failed imports
        st, s, _ = raw_http("GET", "/summary", token=OPS_TOKEN)
        self.assertEqual(st, 200)
        self.assertEqual(s["day"], 5)
        self.assertEqual(s["open_exposures"], 1)

    # ------------------------------------------------------------------
    # 8. Stage 2: ecosystems, same-version, yanks, freezes, slot sharing, dashboard
    # ------------------------------------------------------------------
    def test_ecosystems_same_version_and_filter(self) -> None:
        # Unknown ecosystem -> 422
        st, data, _ = self.release("libz", "1.0.0", 0, ecosystem="pip")
        self.assert_error(st, data, 422, "validation_failed")
        st, data, _ = self.advisory(
            "A-bad", "libz", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 50, 100, 0, ecosystem="pip"
        )
        self.assert_error(st, data, 422, "validation_failed")
        st, data, _ = self.scan("d1", [{"ecosystem": "pip", "package": "libz", "version": "1.0.0"}], 0)
        self.assert_error(st, data, 422, "validation_failed")

        # Default ecosystem is plain
        st, rel, _ = self.release("libz", "1.0.0", 0)
        self.assertEqual(st, 201)
        self.assertEqual(rel["release"]["ecosystem"], "plain")

        # Same package name in wren and crane coexist independently
        self.assertEqual(self.release("libz", "2.0.0-rc.1", 0, ecosystem="wren")[0], 201)
        self.assertEqual(self.release("libz", "2.0.0", 0, ecosystem="wren")[0], 201)
        self.assertEqual(self.release("libz", "1.0~rc1-1", 0, ecosystem="crane")[0], 201)
        self.assertEqual(self.release("libz", "1.0-1", 0, ecosystem="crane")[0], 201)
        self.assertEqual(self.release("libz", "9.0", 0, ecosystem="heron")[0], 201)
        self.assertEqual(self.release("libz", "1!0.1", 0, ecosystem="heron")[0], 201)

        # Same version written differently -> 409 already_released (heron, wren)
        self.assertEqual(self.release("libh", "2.0", 0, ecosystem="heron")[0], 201)
        st, data, _ = self.release("libh", "2.0.0", 0, ecosystem="heron")
        self.assert_error(st, data, 409, "already_released")
        self.assertEqual(self.release("libw", "1.0.0+a", 0, ecosystem="wren")[0], 201)
        st, data, _ = self.release("libw", "1.0.0+b", 0, ecosystem="wren")
        self.assert_error(st, data, 409, "already_released")

        # Range order uses ecosystem order
        st, data, _ = self.advisory(
            "A-heron-bad", "libz", [{"introduced": "1!0.1", "fixed": "9.0"}], 50, 100, 0, ecosystem="heron"
        )
        self.assert_error(st, data, 422, "validation_failed")
        st, data, _ = self.advisory(
            "A-wren-bad", "libz", [{"introduced": "2.0.0", "fixed": "2.0.0-rc.1"}], 50, 100, 0, ecosystem="wren"
        )
        self.assert_error(st, data, 422, "validation_failed")

        # Advisories across ecosystems
        self.assertEqual(
            self.advisory(
                "A-wren", "libz", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 50, 100, 0, ecosystem="wren"
            )[0],
            201,
        )
        self.assertEqual(
            self.advisory(
                "A-crane", "libz", [{"introduced": "1.0~rc1-1", "fixed": "1.0-1"}], 50, 100, 0, ecosystem="crane"
            )[0],
            201,
        )
        self.assertEqual(
            self.advisory(
                "A-heron", "libh", [{"introduced": "1.0", "fixed": "3.0"}], 90, 100, 0, ecosystem="heron"
            )[0],
            201,
        )

        # Scan with heron "2.0.0" (matching released "2.0") keeps text "2.0.0", sorted by (eco, pkg)
        st, dep_resp, _ = self.scan(
            "d1",
            [
                {"ecosystem": "wren", "package": "libz", "version": "2.0.0-rc.1"},
                {"package": "libz", "version": "1.0.0"},
                {"ecosystem": "heron", "package": "libh", "version": "2.0.0"},
                {"ecosystem": "crane", "package": "libz", "version": "1.0~rc1-1"},
            ],
            1,
        )
        self.assertEqual(st, 200)
        self.assertEqual(
            [(p["ecosystem"], p["package"], p["version"]) for p in dep_resp["deployment"]["packages"]],
            [
                ("crane", "libz", "1.0~rc1-1"),
                ("heron", "libh", "2.0.0"),
                ("plain", "libz", "1.0.0"),
                ("wren", "libz", "2.0.0-rc.1"),
            ],
        )

        # Ecosystem query filter while wren exposure is open
        st, data, _ = raw_http("GET", "/exposures?ecosystem=wren", token=OPS_TOKEN)
        self.assertEqual(st, 200)
        self.assertEqual([e["advisory_id"] for e in data["exposures"]], ["A-wren"])

        # Rescanning heron "0!2" keeps same opened_day and fix_by, updates version text
        self.assertEqual(
            self.scan("d1", [{"ecosystem": "heron", "package": "libh", "version": "0!2"}], 4)[0],
            200,
        )
        st, data, _ = raw_http("GET", "/exposures?ecosystem=heron", token=OPS_TOKEN)
        self.assertEqual(st, 200)
        self.assertEqual(len(data["exposures"]), 1)
        exp_h = data["exposures"][0]
        self.assertEqual(exp_h["ecosystem"], "heron")
        self.assertEqual(exp_h["package"], "libh")
        self.assertEqual(exp_h["version"], "0!2")
        self.assertEqual(exp_h["opened_day"], 1)
        self.assertEqual(exp_h["fix_by"], 8)

        # Invalid ecosystem query values -> 422
        for bad in ("pip", ""):
            q = urllib.parse.urlencode({"ecosystem": bad})
            st, data, _ = raw_http("GET", f"/exposures?{q}", token=OPS_TOKEN)
            self.assert_error(st, data, 422, "validation_failed")

    def test_yanks_and_planner_skips_yanked(self) -> None:
        self.assertEqual(self.release("libz", "1.0", 0, ecosystem="heron")[0], 201)
        self.assertEqual(self.release("libz", "2.0", 0, ecosystem="heron")[0], 201)
        self.assertEqual(self.release("libz", "3.0", 0, ecosystem="heron")[0], 201)

        # Auth/role checks
        st, data, _ = raw_http(
            "POST", "/yanks", body={"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 1}, send_key=False
        )
        self.assert_error(st, data, 401, "unauthenticated")
        st, data, _ = self.yank("libz", "2.0", 1, ecosystem="heron", token=OPS_TOKEN)
        self.assert_error(st, data, 403, "forbidden")

        # Unknown release -> 409
        st, data, _ = self.yank("libz", "9.9", 1, ecosystem="heron")
        self.assert_error(st, data, 409, "unknown_release")

        # Yank by equivalent version "2.0.0" returns released text "2.0" and supports idempotency
        k = self.fresh_key()
        st, y1, _ = self.yank("libz", "2.0.0", 2, ecosystem="heron", key=k)
        self.assertEqual(st, 200)
        self.assertEqual(y1, {"yank": {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 2}})
        st, y2, _ = self.yank("libz", "2.0.0", 2, ecosystem="heron", key=k)
        self.assertEqual(st, 200)
        self.assertEqual(y2, y1)

        # Already yanked with another equivalent text -> 409
        st, data, _ = self.yank("libz", "0!2", 3, ecosystem="heron")
        self.assert_error(st, data, 409, "already_yanked")

        # Scan may still report yanked release
        self.assertEqual(
            self.scan("d1", [{"ecosystem": "heron", "package": "libz", "version": "2.0.0"}], 3)[0],
            200,
        )
        self.assertEqual(
            self.advisory("A1", "libz", [{"introduced": "1.0", "fixed": "2.0"}], 80, 100, 3, ecosystem="heron")[0],
            201,
        )
        self.assertEqual(
            self.scan("d1", [{"ecosystem": "heron", "package": "libz", "version": "1.0"}], 7)[0],
            200,
        )
        # Day 7: d1 is in window [0, 3]; 2.0 is yanked so planner must skip 2.0 and pick 3.0
        st, p, _ = self.plan(7, 2)
        self.assertEqual(st, 201)
        self.assertEqual(
            p["plan"]["upgrades"],
            [{"deployment_id": "d1", "ecosystem": "heron", "package": "libz", "version": "3.0"}],
        )

    def test_freezes_and_planner_excludes_frozen(self) -> None:
        self.assertEqual(self.release("libz", "1.0.0", 0)[0], 201)
        self.assertEqual(self.release("libz", "2.0.0", 0)[0], 201)
        self.assertEqual(self.advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 80, 100, 0)[0], 201)
        self.assertEqual(self.scan("d1", [{"package": "libz", "version": "1.0.0"}], 0)[0], 200)
        self.assertEqual(self.scan("d2", [{"package": "libz", "version": "1.0.0"}], 0)[0], 200)

        # Validation errors
        st, data, _ = self.freeze("d1", 4, 6, 5)
        self.assert_error(st, data, 422, "validation_failed")
        st, data, _ = self.freeze("d1", 7, 6, 5)
        self.assert_error(st, data, 422, "validation_failed")

        # Team t2 cannot freeze t1's deployment d1 -> 404
        st, data, _ = self.freeze("d1", 7, 7, 5, token=T2_TOKEN)
        self.assert_error(st, data, 404, "not_found")
        st, data, _ = self.freeze("nope", 7, 7, 5, token=OPS_TOKEN)
        self.assert_error(st, data, 404, "not_found")

        # Team t1 freezes own d1 for day 7
        k = self.fresh_key()
        st, f1, _ = self.freeze("d1", 7, 7, 5, token=T1_TOKEN, key=k)
        self.assertEqual(st, 201)
        self.assertEqual(f1, {"freeze": {"deployment_id": "d1", "from": 7, "until": 7, "day": 5}})
        st, f2, _ = self.freeze("d1", 7, 7, 5, token=T1_TOKEN, key=k)
        self.assertEqual(st, 201)
        self.assertEqual(f2, f1)

        # Day 7: both d1 and d2 are in window, but d1 is frozen -> only d2 upgraded
        st, p, _ = self.plan(7, 5)
        self.assertEqual(st, 201)
        self.assertEqual(
            p["plan"]["upgrades"],
            [{"deployment_id": "d2", "ecosystem": "plain", "package": "libz", "version": "2.0.0"}],
        )

        # Day 14: freeze expired -> d1 is eligible and upgraded (d2 also still running 1.0.0)
        st, p14, _ = self.plan(14, 5)
        self.assertEqual(st, 201)
        self.assertEqual(
            p14["plan"]["upgrades"],
            [
                {"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "2.0.0"},
                {"deployment_id": "d2", "ecosystem": "plain", "package": "libz", "version": "2.0.0"},
            ],
        )

    def test_plan_slot_sharing_crane_and_plain(self) -> None:
        # Three deployments all open on day 0
        reset = default_reset_body()
        reset["deployments"].append({
            "deployment_id": "d3",
            "team_id": "t1",
            "criticality": 4,
            "windows": [0],
        })
        st, _, _ = raw_http("POST", "/_test/reset", body=reset, send_key=False)
        self.assertEqual(st, 204)

        self.assertEqual(self.release("libz", "1.0-1", 0, ecosystem="crane")[0], 201)
        self.assertEqual(self.release("libz", "1.0-2", 0, ecosystem="crane")[0], 201)
        self.assertEqual(self.advisory("A-c", "libz", [{"introduced": "1.0-0", "fixed": "1.0-2"}], 80, 100, 0, ecosystem="crane")[0], 201)
        for did in ("d1", "d2", "d3"):
            self.assertEqual(
                self.scan(did, [{"ecosystem": "crane", "package": "libz", "version": "1.0-1"}], 0)[0],
                200,
            )

        # All 3 crane upgrades to 1.0-2 share 1 slot, so slots=1 upgrades all three!
        st, p, _ = self.plan(0, 1)
        self.assertEqual(st, 201)
        upgrades = p["plan"]["upgrades"]
        self.assertEqual(len(upgrades), 3)
        self.assertEqual({u["deployment_id"] for u in upgrades}, {"d1", "d2", "d3"})
        self.assertTrue(all(u["ecosystem"] == "crane" and u["version"] == "1.0-2" for u in upgrades))

    def test_dashboard_served_without_auth(self) -> None:
        st, _, raw = raw_http("GET", "/dashboard", send_key=False)
        self.assertEqual(st, 200)
        html = raw.decode("utf-8")
        for testid in (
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
            self.assertIn(f'data-testid="{testid}"', html)

    # ------------------------------------------------------------------
    # 9. Stage 3: requires, via, co-upgrade plans, as_of history
    # ------------------------------------------------------------------
    def test_requires_and_via_graph(self) -> None:
        # Release without requires always returns requires: []
        st, r0, _ = self.release("libz", "1.0.0", 0)
        self.assertEqual(st, 201)
        self.assertEqual(r0["release"]["requires"], [])

        # Invalid requires -> 422
        st, data, _ = self.release(
            "app", "1.0.0", 0,
            requires=[{"package": "app", "range": {"introduced": None, "fixed": None}}],
        )
        self.assert_error(st, data, 422, "validation_failed")
        st, data, _ = self.release(
            "app", "1.0.0", 0,
            requires=[{"package": "libz", "range": {"introduced": "2.0.0", "fixed": "1.0.0"}}],
        )
        self.assert_error(st, data, 422, "validation_failed")
        st, data, _ = self.release(
            "app", "1.0.0", 0,
            requires=[
                {"package": "libz", "range": {"introduced": None, "fixed": None}},
                {"package": "libz", "range": {"introduced": "1.0.0", "fixed": None}},
            ],
        )
        self.assert_error(st, data, 422, "validation_failed")

        reqs = [{"package": "libz", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}]
        st, r_api, _ = self.release("api", "1.0.0", 0, requires=reqs)
        self.assertEqual(st, 201)
        self.assertEqual(r_api["release"]["requires"], reqs)
        self.assertEqual(self.release("worker", "1.0.0", 0, requires=reqs)[0], 201)
        self.assertEqual(
            self.advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 80, 100, 0)[0],
            201,
        )
        self.assertEqual(
            self.scan(
                "d1",
                [
                    {"package": "api", "version": "1.0.0"},
                    {"package": "worker", "version": "1.0.0"},
                    {"package": "libz", "version": "1.0.0"},
                ],
                0,
            )[0],
            200,
        )
        st, data, _ = raw_http("GET", "/exposures", token=OPS_TOKEN)
        self.assertEqual(st, 200)
        self.assertEqual(data["exposures"][0]["via"], ["api", "worker"])

    def test_plan_respects_requirements_and_co_upgrade(self) -> None:
        # Spec example: libz 1.0.0, 1.1.0, 2.0.0; api & worker require libz < 1.1.0 at 1.0.0;
        # api 2.0.0 requires >= 1.1.0; worker 2.0.0 requires [1.1.0, 2.0.0)
        for v in ("1.0.0", "1.1.0", "2.0.0"):
            self.assertEqual(self.release("libz", v, 0)[0], 201)
        self.assertEqual(
            self.release("api", "1.0.0", 0, requires=[{"package": "libz", "range": {"introduced": None, "fixed": "1.1.0"}}])[0],
            201,
        )
        self.assertEqual(
            self.release("api", "2.0.0", 0, requires=[{"package": "libz", "range": {"introduced": "1.1.0", "fixed": None}}])[0],
            201,
        )
        self.assertEqual(
            self.release("worker", "1.0.0", 0, requires=[{"package": "libz", "range": {"introduced": None, "fixed": "1.1.0"}}])[0],
            201,
        )
        self.assertEqual(
            self.release("worker", "2.0.0", 0, requires=[{"package": "libz", "range": {"introduced": "1.1.0", "fixed": "2.0.0"}}])[0],
            201,
        )
        self.assertEqual(
            self.advisory("A1", "libz", [{"introduced": None, "fixed": "1.1.0"}], 80, 100, 0)[0],
            201,
        )
        self.assertEqual(
            self.scan(
                "d1",
                [
                    {"package": "libz", "version": "1.0.0"},
                    {"package": "api", "version": "1.0.0"},
                    {"package": "worker", "version": "1.0.0"},
                ],
                0,
            )[0],
            200,
        )
        # With 2 slots, no valid set fits (must move api, worker, and libz together)
        st, p2, _ = self.plan(0, 2)
        self.assertEqual(st, 201)
        self.assertEqual(p2["plan"]["upgrades"], [])

        # With 3 slots on day 3 (d1 in window [0, 3]), must move api->2.0.0, worker->2.0.0, libz->1.1.0 (NOT 2.0.0!)
        st, p3, _ = self.plan(3, 3)
        self.assertEqual(st, 201)
        by_pkg = {u["package"]: u["version"] for u in p3["plan"]["upgrades"]}
        self.assertEqual(by_pkg, {"api": "2.0.0", "worker": "2.0.0", "libz": "1.1.0"})

    def test_as_of_exposures_summary_deployments_and_validation(self) -> None:
        self.assertEqual(self.release("libz", "1.0.0", 0)[0], 201)
        self.assertEqual(self.release("libz", "2.0.0", 0)[0], 201)
        self.assertEqual(
            self.advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 80, 100, 0)[0],
            201,
        )
        self.assertEqual(self.scan("d1", [{"package": "libz", "version": "1.0.0"}], 0)[0], 200)
        # Day 2: change d1 criticality 3 -> 5
        self.assertEqual(self.change("d1", {"day": 2, "criticality": 5})[0], 200)
        # Day 3: fix d1 -> 2.0.0
        self.assertEqual(self.scan("d1", [{"package": "libz", "version": "2.0.0"}], 3)[0], 200)

        # as_of=1: still open with old criticality (3 * 80 = 240), last_scan_day=0
        st, s1, _ = raw_http("GET", "/summary?as_of=1", token=OPS_TOKEN)
        self.assertEqual(st, 200)
        self.assertEqual(s1, {"day": 1, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 240})

        st, e1, _ = raw_http("GET", "/exposures?as_of=1", token=OPS_TOKEN)
        self.assertEqual(st, 200)
        self.assertEqual(len(e1["exposures"]), 1)
        self.assertEqual(e1["exposures"][0]["version"], "1.0.0")
        self.assertEqual(e1["exposures"][0]["via"], ["libz"])

        st, d1, _ = raw_http("GET", "/deployments/d1?as_of=1", token=T1_TOKEN)
        self.assertEqual(st, 200)
        self.assertEqual(d1["deployment"]["criticality"], 3)
        self.assertEqual(d1["deployment"]["last_scan_day"], 0)
        self.assertEqual(d1["deployment"]["packages"][0]["version"], "1.0.0")

        # as_of=2: criticality changed to 5 (5 * 80 = 400)
        st, s2, _ = raw_http("GET", "/summary?as_of=2", token=OPS_TOKEN)
        self.assertEqual(st, 200)
        self.assertEqual(s2["risk"], 400)

        # as_of=3: closed
        st, s3, _ = raw_http("GET", "/summary?as_of=3", token=OPS_TOKEN)
        self.assertEqual(st, 200)
        self.assertEqual(s3["open_exposures"], 0)

        # as_of above high_day or malformed -> 422
        for bad in ("4", "-1", "abc"):
            st, data, _ = raw_http("GET", f"/summary?as_of={bad}", token=OPS_TOKEN)
            self.assert_error(st, data, 422, "validation_failed")
            st, data, _ = raw_http("GET", f"/exposures?as_of={bad}", token=OPS_TOKEN)
            self.assert_error(st, data, 422, "validation_failed")
            st, data, _ = raw_http("GET", f"/deployments/d1?as_of={bad}", token=OPS_TOKEN)
            self.assert_error(st, data, 422, "validation_failed")

    def test_random_fleets_stage3_plan_rules_and_purity(self) -> None:
        """Independent black-box oracle over 40 seeded fleets x slots (1, 2, 3, 10)."""
        wren_re = re.compile(r"\A(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?\Z")
        heron_re = re.compile(r"\A(?:(\d+)!)?(\d+(?:\.\d+){0,4})(?:(\.dev|a|b|rc|\.post)(\d+))?\Z")
        heron_suf = {".dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, ".post": 5}

        def ver_key(eco: str, text: str) -> tuple:
            if eco == "plain":
                a, b, c = text.split(".")
                return (int(a), int(b), int(c))
            if eco == "wren":
                m = wren_re.match(text)
                assert m is not None, f"bad wren version {text!r}"
                base = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
                pre = m.group(4)
                if pre is None:
                    return (*base, 1, ())
                items = tuple((1, int(p)) if p.isdigit() else (0, p) for p in pre.split("."))
                return (*base, 0, items)
            if eco == "heron":
                m = heron_re.match(text)
                assert m is not None, f"bad heron version {text!r}"
                ep = int(m.group(1)) if m.group(1) else 0
                rel = [int(p) for p in m.group(2).split(".")]
                rel.extend([0] * (5 - len(rel)))
                return (ep, tuple(rel), heron_suf[m.group(3)], int(m.group(4)) if m.group(4) else 0)
            raise ValueError(f"unsupported eco {eco!r}")

        def in_range(eco: str, ver: str, rng: dict) -> bool:
            vk = ver_key(eco, ver)
            if rng["introduced"] is not None and vk < ver_key(eco, rng["introduced"]):
                return False
            if rng["fixed"] is not None and vk >= ver_key(eco, rng["fixed"]):
                return False
            return True

        def in_any_range(eco: str, ver: str, ranges: list[dict]) -> bool:
            return any(in_range(eco, ver, r) for r in ranges)

        def slot_cost(upgrades: list[dict]) -> int:
            used = 0
            shared: set[tuple[str, str, tuple]] = set()
            for u in upgrades:
                if u["ecosystem"] == "plain":
                    used += 1
                else:
                    g = (u["ecosystem"], u["package"], ver_key(u["ecosystem"], u["version"]))
                    if g not in shared:
                        shared.add(g)
                        used += 1
            return used

        def reqs_hold(final_pkgs: dict, upgraded_pks: set, req_map: dict) -> bool:
            for pk in upgraded_pks:
                v = final_pkgs[pk]
                for dep_pk, rng in req_map.get((pk, ver_key(pk[0], v)), ()):
                    dep_v = final_pkgs.get(dep_pk)
                    if dep_v is None or not in_range(dep_pk[0], dep_v, rng):
                        return False
            for src_pk, src_v in final_pkgs.items():
                for dep_pk, rng in req_map.get((src_pk, ver_key(src_pk[0], src_v)), ()):
                    if dep_pk in upgraded_pks:
                        if not in_range(dep_pk[0], final_pkgs[dep_pk], rng):
                            return False
            return True

        def eco_ladder(eco: str) -> tuple[list[str], dict[str, str]]:
            if eco == "plain":
                return ["1.0.0", "1.1.0", "2.0.0"], {}
            if eco == "wren":
                return (
                    ["1.0.0-rc.1", "1.0.0+b1", "2.0.0"],
                    {"1.0.0+b1": "1.0.0+b2"},
                )
            # heron
            return (
                ["1.0", "1.1", "2.0"],
                {"1.0": "1.0.0", "1.1": "0!1.1.0"},
            )

        def build_spec(seed: int) -> dict:
            rng = random.Random(seed)
            n_deps = rng.randint(2, 6)
            deps = []
            for i in range(n_deps):
                wins = sorted(rng.sample(range(7), rng.randint(1, 3)))
                if i == 0 and 0 not in wins:
                    wins = sorted(set(wins) | {0})
                deps.append({
                    "deployment_id": f"d{i}",
                    "team_id": "t1" if i % 2 == 0 else "t2",
                    "criticality": rng.randint(1, 5),
                    "windows": wins,
                })

            # Build 1 ecosystem graph with depth-3 chain or diamond (4 pkgs), plus 0-1 extra plain/heron/wren pkg
            primary_eco = rng.choice(["wren", "heron", "plain"])
            ladder, alts = eco_ladder(primary_eco)
            shape = rng.choice(["chain3", "diamond", "mixed"])

            # Graph edges (parent -> list[child])
            if shape == "chain3":
                # top -> mid1 -> mid2 -> leaf (depth 3)
                pkg_names = ["top", "mid1", "mid2", "leaf"]
                edges = {"top": ["mid1"], "mid1": ["mid2"], "mid2": ["leaf"], "leaf": []}
            elif shape == "diamond":
                # api -> a, api -> b, a -> leaf, b -> leaf
                pkg_names = ["api", "svc-a", "svc-b", "leaf"]
                edges = {"api": ["svc-a", "svc-b"], "svc-a": ["leaf"], "svc-b": ["leaf"], "leaf": []}
            else:
                pkg_names = ["api", "worker", "leaf"]
                edges = {"api": ["leaf"], "worker": ["leaf"], "leaf": []}

            releases = []
            for p in pkg_names:
                for vi, v in enumerate(ladder):
                    reqs = []
                    for child in edges[p]:
                        mode = rng.choice(["open", "tight", "compat", "cap"])
                        if mode == "open":
                            r = {"introduced": None, "fixed": None}
                        elif mode == "tight":
                            # Requires matching index or newer (forces co-upgrade if child is at v0 and parent moves to v1)
                            if vi == 0:
                                r = {"introduced": None, "fixed": ladder[1]}
                            elif vi == 1:
                                r = {"introduced": ladder[1], "fixed": None}
                            else:
                                r = {"introduced": ladder[1], "fixed": None}
                        elif mode == "cap":
                            if vi == 0:
                                r = {"introduced": None, "fixed": ladder[1]}
                            elif vi == 1:
                                r = {"introduced": ladder[1], "fixed": ladder[2]}
                            else:
                                r = {"introduced": ladder[1], "fixed": None}
                        else:
                            r = {"introduced": ladder[0], "fixed": None}
                        reqs.append({"package": child, "range": r})
                    releases.append({
                        "ecosystem": primary_eco,
                        "package": p,
                        "version": v,
                        "requires": reqs,
                    })

            # Optional extra package in a different ecosystem
            extra_pk = None
            if rng.random() < 0.7:
                other_eco = rng.choice([e for e in ("plain", "wren", "heron") if e != primary_eco])
                o_lad, _ = eco_ladder(other_eco)
                extra_pk = (other_eco, "util")
                for v in o_lad:
                    releases.append({"ecosystem": other_eco, "package": "util", "version": v, "requires": []})

            # Yanks: optionally yank v1 of one package
            yanks = []
            if rng.random() < 0.45:
                yp = rng.choice(pkg_names)
                yanks.append({"ecosystem": primary_eco, "package": yp, "version": ladder[1]})

            # Advisories: cover leaf (and optionally one parent or extra pkg)
            advisories = []
            adv_targets = [(primary_eco, pkg_names[-1], ladder)]
            if rng.random() < 0.5:
                adv_targets.append((primary_eco, pkg_names[0], ladder))
            if extra_pk is not None and rng.random() < 0.7:
                adv_targets.append((extra_pk[0], extra_pk[1], eco_ladder(extra_pk[0])[0]))
            for ai, (ae, ap, alad) in enumerate(adv_targets):
                fixed = alad[1] if rng.random() < 0.7 else alad[2]
                advisories.append({
                    "advisory_id": f"A{ai}",
                    "ecosystem": ae,
                    "package": ap,
                    "ranges": [{"introduced": None, "fixed": fixed}],
                    "severity": rng.randint(40, 100),
                    "likelihood": rng.randint(10, 500),
                })

            # Scans on day 0
            scans = {}
            for d in deps:
                did = d["deployment_id"]
                entries = []
                for p in pkg_names:
                    v = ladder[0] if rng.random() < 0.8 else ladder[1]
                    if v in alts and rng.random() < 0.4:
                        v = alts[v]
                    entries.append({"ecosystem": primary_eco, "package": p, "version": v})
                if extra_pk is not None and rng.random() < 0.7:
                    o_lad, _ = eco_ladder(extra_pk[0])
                    entries.append({"ecosystem": extra_pk[0], "package": extra_pk[1], "version": o_lad[0]})
                scans[did] = entries

            # Freeze 0-1 deployment on plan day 7
            freezes = []
            if rng.random() < 0.4:
                f_did = rng.choice(deps)["deployment_id"]
                freezes.append({"deployment_id": f_did, "from": 7, "until": 7})

            return {
                "seed": seed,
                "deps": deps,
                "releases": releases,
                "yanks": yanks,
                "advisories": advisories,
                "scans": scans,
                "freezes": freezes,
            }

        plan_day = 7  # 7 % 7 == 0
        for seed in range(1000, 1040):
            spec = build_spec(seed)
            for slots in (1, 2, 3, 10):
                reset_body = {
                    "teams": [
                        {"team_id": "t1", "token": T1_TOKEN},
                        {"team_id": "t2", "token": T2_TOKEN},
                    ],
                    "deployments": spec["deps"],
                    "feed_token": FEED_TOKEN,
                    "scanner_token": SCANNER_TOKEN,
                    "ops_token": OPS_TOKEN,
                }
                st, _, _ = raw_http("POST", "/_test/reset", body=reset_body, send_key=False)
                self.assertEqual(st, 204)

                rel_map: dict[tuple[str, str], dict[tuple, str]] = {}
                req_map: dict[tuple[tuple[str, str], tuple], list[tuple[tuple[str, str], dict]]] = {}
                for r in spec["releases"]:
                    st, _, _ = self.release(
                        r["package"], r["version"], 0,
                        ecosystem=r["ecosystem"], requires=r["requires"],
                    )
                    self.assertEqual(st, 201)
                    pk = (r["ecosystem"], r["package"])
                    vk = ver_key(r["ecosystem"], r["version"])
                    rel_map.setdefault(pk, {})[vk] = r["version"]
                    req_map[(pk, vk)] = [((r["ecosystem"], rq["package"]), rq["range"]) for rq in r["requires"]]

                yanked: dict[tuple[str, str], set[tuple]] = {}
                for y in spec["yanks"]:
                    st, _, _ = self.yank(y["package"], y["version"], 0, ecosystem=y["ecosystem"])
                    self.assertEqual(st, 200)
                    pk = (y["ecosystem"], y["package"])
                    yanked.setdefault(pk, set()).add(ver_key(y["ecosystem"], y["version"]))

                adv_by_id = {}
                for a in spec["advisories"]:
                    st, _, _ = self.advisory(
                        a["advisory_id"], a["package"], a["ranges"],
                        a["severity"], a["likelihood"], 0, ecosystem=a["ecosystem"],
                    )
                    self.assertEqual(st, 201)
                    adv_by_id[a["advisory_id"]] = a

                dep_pkgs: dict[str, dict[tuple[str, str], str]] = {}
                for did, entries in spec["scans"].items():
                    st, _, _ = self.scan(did, entries, 0)
                    self.assertEqual(st, 200)
                    dep_pkgs[did] = {(e["ecosystem"], e["package"]): e["version"] for e in entries}

                frozen_deps: set[str] = set()
                for fr in spec["freezes"]:
                    st, _, _ = self.freeze(fr["deployment_id"], fr["from"], fr["until"], 0)
                    self.assertEqual(st, 201)
                    if fr["from"] <= plan_day <= fr["until"]:
                        frozen_deps.add(fr["deployment_id"])

                # Advance high_day to plan_day before snapshotting so POST /plans itself changes nothing
                st, _, _ = self.release("clock-tick", "1.0.0", plan_day, ecosystem="plain")
                self.assertEqual(st, 201)

                dep_by_id = {d["deployment_id"]: d for d in spec["deps"]}

                # Snapshot state before POST /plans for purity check
                pre_sum = raw_http("GET", "/summary", token=OPS_TOKEN)[1]
                pre_exps = raw_http("GET", "/exposures?limit=500", token=OPS_TOKEN)[1]
                pre_deps = {
                    did: raw_http("GET", f"/deployments/{did}", token=OPS_TOKEN)[1]
                    for did in dep_by_id
                }

                k_plan = self.fresh_key()
                st, plan_resp, plan_raw = self.plan(plan_day, slots, key=k_plan)
                self.assertEqual(st, 201, f"seed={seed} slots={slots} plan failed: {plan_resp!r}")
                upgrades = plan_resp["plan"]["upgrades"]
                ctx_msg = f"seed={seed} slots={slots} spec={spec} upgrades={upgrades}"

                # Purity: state unchanged and same keyed request returns identical response
                self.assertEqual(raw_http("GET", "/summary", token=OPS_TOKEN)[1], pre_sum, f"summary mutated: {ctx_msg}")
                self.assertEqual(raw_http("GET", "/exposures?limit=500", token=OPS_TOKEN)[1], pre_exps, f"exposures mutated: {ctx_msg}")
                for did in dep_by_id:
                    self.assertEqual(raw_http("GET", f"/deployments/{did}", token=OPS_TOKEN)[1], pre_deps[did], f"dep {did} mutated: {ctx_msg}")
                st2, _resp2, raw2 = self.plan(plan_day, slots, key=k_plan)
                self.assertEqual(st2, 201)
                self.assertEqual(raw2, plan_raw, f"replay differed: {ctx_msg}")

                # Rule 3 checks
                seen_dp: set[tuple[str, str, str]] = set()
                upgrades_by_dep: dict[str, dict[tuple[str, str], str]] = {}
                for u in upgrades:
                    self.assertEqual(set(u.keys()), {"deployment_id", "ecosystem", "package", "version"}, ctx_msg)
                    did = u["deployment_id"]
                    eco = u["ecosystem"]
                    pkg = u["package"]
                    ver = u["version"]
                    pk = (eco, pkg)
                    self.assertIn(did, dep_by_id, f"unknown dep: {ctx_msg}")
                    self.assertIn(plan_day % 7, dep_by_id[did]["windows"], f"outside window: {ctx_msg}")
                    self.assertNotIn(did, frozen_deps, f"frozen dep upgraded: {ctx_msg}")
                    self.assertNotIn((did, eco, pkg), seen_dp, f"duplicate (dep,pkg): {ctx_msg}")
                    seen_dp.add((did, eco, pkg))
                    self.assertIn(pk, dep_pkgs[did], f"uninstalled pkg upgraded: {ctx_msg}")
                    vk = ver_key(eco, ver)
                    self.assertIn(vk, rel_map.get(pk, {}), f"unreleased target: {ctx_msg}")
                    self.assertEqual(ver, rel_map[pk][vk], f"target text not as released: {ctx_msg}")
                    self.assertNotIn(vk, yanked.get(pk, ()), f"yanked target: {ctx_msg}")
                    self.assertGreater(vk, ver_key(eco, dep_pkgs[did][pk]), f"not newer target: {ctx_msg}")
                    upgrades_by_dep.setdefault(did, {})[pk] = ver

                used_slots = slot_cost(upgrades)
                self.assertLessEqual(used_slots, slots, f"exceeded slots ({used_slots} > {slots}): {ctx_msg}")

                for did, upg_map in upgrades_by_dep.items():
                    final_d = {**dep_pkgs[did], **upg_map}
                    self.assertTrue(
                        reqs_hold(final_d, set(upg_map.keys()), req_map),
                        f"rule 3 requirement violated on {did}: {ctx_msg}",
                    )

                # Rule 4 exhaustive check when fewer slots used than given
                if used_slots < slots:
                    open_by_dep: dict[str, list[dict]] = {}
                    for exp in pre_exps["exposures"]:
                        open_by_dep.setdefault(exp["deployment_id"], []).append(exp)
                    base_groups = {
                        (u["ecosystem"], u["package"], ver_key(u["ecosystem"], u["version"]))
                        for u in upgrades
                        if u["ecosystem"] != "plain"
                    }
                    rem = slots - used_slots

                    for did, dep_exps in open_by_dep.items():
                        if did in frozen_deps or (plan_day % 7) not in dep_by_id[did]["windows"]:
                            continue
                        already = upgrades_by_dep.get(did, {})
                        cand_pks = []
                        cand_vers: dict[tuple[str, str], list[str]] = {}
                        for pk, cur_v in dep_pkgs[did].items():
                            if pk in already:
                                continue
                            cur_vk = ver_key(pk[0], cur_v)
                            opts = [
                                rv for rvk, rv in rel_map.get(pk, {}).items()
                                if rvk > cur_vk and rvk not in yanked.get(pk, ())
                            ]
                            if opts:
                                cand_pks.append(pk)
                                cand_vers[pk] = opts

                        # Group open exposures on this deployment by package key
                        exps_by_pk: dict[tuple[str, str], list[dict]] = {}
                        for exp in dep_exps:
                            epk = (exp["ecosystem"], exp["package"])
                            if epk not in already:
                                exps_by_pk.setdefault(epk, []).append(exp)
                        if not exps_by_pk:
                            continue

                        def closes_open_exposure(chosen: dict) -> bool:
                            for pk, new_v in chosen.items():
                                for exp in exps_by_pk.get(pk, ()):
                                    adv = adv_by_id[exp["advisory_id"]]
                                    if not in_any_range(pk[0], new_v, adv["ranges"]):
                                        return True
                            return False

                        def search(idx: int, chosen: dict, extra_used: int, added_groups: set) -> dict | None:
                            if chosen and closes_open_exposure(chosen):
                                final_d = {**dep_pkgs[did], **already, **chosen}
                                upg_set = set(already.keys()) | set(chosen.keys())
                                if reqs_hold(final_d, upg_set, req_map):
                                    return dict(chosen)
                            if idx >= len(cand_pks):
                                return None
                            # Option 1: skip cand_pks[idx]
                            res = search(idx + 1, chosen, extra_used, added_groups)
                            if res is not None:
                                return res
                            # Option 2: upgrade cand_pks[idx] to one of its valid newer versions
                            pk = cand_pks[idx]
                            for nv in cand_vers[pk]:
                                if pk[0] == "plain":
                                    cost = 1
                                    grp = None
                                else:
                                    grp = (pk[0], pk[1], ver_key(pk[0], nv))
                                    cost = 0 if (grp in base_groups or grp in added_groups) else 1
                                if extra_used + cost > rem:
                                    continue
                                chosen[pk] = nv
                                if grp is not None and cost == 1:
                                    added_groups.add(grp)
                                res = search(idx + 1, chosen, extra_used + cost, added_groups)
                                if grp is not None and cost == 1:
                                    added_groups.remove(grp)
                                del chosen[pk]
                                if res is not None:
                                    return res
                            return None

                        witness = search(0, {}, 0, set())
                        self.assertIsNone(
                            witness,
                            f"rule 4 violated on {did}: unused slots={rem}, valid closing set={witness}, {ctx_msg}",
                        )


@unittest.skipUnless(BASE_URL, "BASE_URL not set; skipping live HTTP API tests")
class TestStage4Samples(unittest.TestCase):
    """Live black-box verification of the Stage 4 sample scenarios."""

    def setUp(self):
        st, _, _ = raw_http("POST", "/_test/reset", body={
            "teams": [
                {"team_id": "t1", "token": T1_TOKEN},
                {"team_id": "t2", "token": T2_TOKEN},
            ],
            "deployments": [
                {"deployment_id": "d1", "team_id": "t1", "criticality": 1, "windows": [0]},
                {"deployment_id": "d2", "team_id": "t2", "criticality": 1, "windows": [0]},
                {"deployment_id": "d3", "team_id": "t1", "criticality": 1, "windows": [0]},
            ],
            "feed_token": FEED_TOKEN,
            "scanner_token": SCANNER_TOKEN,
            "ops_token": OPS_TOKEN,
        })
        self.assertEqual(st, 204)
        for v in ("1.0.0", "1.1.0", "1.2.0", "2.0.0"):
            r_st, _, _ = raw_http("POST", "/releases", body={"package": "libz", "version": v, "day": 0}, token=FEED_TOKEN)
            self.assertEqual(r_st, 201)
        a_st, a_body, _ = raw_http("POST", "/advisories", body={
            "advisory_id": "A1",
            "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}],
            "severity": 50,
            "likelihood": 100,
            "day": 0,
        }, token=FEED_TOKEN)
        self.assertEqual(a_st, 201)
        self.assertIsNone(a_body["advisory"]["amended_day"])
        self.assertIsNone(a_body["advisory"]["withdrawn_day"])
        # d3 runs vulnerable 1.0.0 from day 0
        s_st, _, _ = raw_http("POST", "/deployments/d3/scans", body={
            "day": 0, "packages": [{"package": "libz", "version": "1.0.0"}],
        }, token=SCANNER_TOKEN)
        self.assertEqual(s_st, 200)

    def test_sample1_amendment(self):
        s_st, _, _ = raw_http("POST", "/deployments/d1/scans", body={
            "day": 0, "packages": [{"package": "libz", "version": "1.1.0"}],
        }, token=SCANNER_TOKEN)
        self.assertEqual(s_st, 200)
        am_st, am_body, _ = raw_http("POST", "/advisories/A1/amendments", body={
            "day": 3, "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}], "severity": 50,
        }, token=FEED_TOKEN)
        self.assertEqual(am_st, 200)
        self.assertEqual(am_body["advisory"]["amended_day"], 3)
        self.assertIsNone(am_body["advisory"]["withdrawn_day"])

        l_st, l_body, _ = raw_http("GET", "/exposures", token=OPS_TOKEN)
        self.assertEqual(l_st, 200)
        self.assertEqual(
            [(e["deployment_id"], e["opened_day"]) for e in l_body["exposures"]],
            [("d1", 3), ("d3", 0)],
        )

    def test_sample2_withdrawal(self):
        wd_st, wd_body, _ = raw_http("POST", "/advisories/A1/withdrawal", body={"day": 4}, token=FEED_TOKEN)
        self.assertEqual(wd_st, 200)
        self.assertEqual(wd_body["advisory"]["withdrawn_day"], 4)

        l_now_st, l_now, _ = raw_http("GET", "/exposures", token=OPS_TOKEN)
        self.assertEqual(l_now_st, 200)
        self.assertEqual(l_now["exposures"], [])

        l_3_st, l_3, _ = raw_http("GET", "/exposures?as_of=3", token=OPS_TOKEN)
        self.assertEqual(l_3_st, 200)
        self.assertEqual(len(l_3["exposures"]), 1)

        f_st, f_body, _ = raw_http("POST", "/advisories/A1/exploited", body={"day": 4}, token=FEED_TOKEN)
        self.assertEqual(f_st, 409)
        self.assertEqual(f_body["error"]["code"], "withdrawn")

    def test_sample3_late_scan(self):
        r_st, _, _ = raw_http("POST", "/releases", body={"package": "libz", "version": "3.0.0", "day": 20}, token=FEED_TOKEN)
        self.assertEqual(r_st, 201)

        ls_st, _, _ = raw_http("POST", "/deployments/d1/scans", body={
            "day": 6, "packages": [{"package": "libz", "version": "1.0.0"}],
        }, token=SCANNER_TOKEN)
        self.assertEqual(ls_st, 200)

        l_now_st, l_now, _ = raw_http("GET", "/exposures", token=OPS_TOKEN)
        self.assertEqual(l_now_st, 200)
        d1_row = [e for e in l_now["exposures"] if e["deployment_id"] == "d1"][0]
        self.assertEqual(d1_row["opened_day"], 6)
        self.assertEqual(d1_row["fix_by"], 96)

        l_6_st, l_6, _ = raw_http("GET", "/exposures?as_of=6", token=OPS_TOKEN)
        self.assertEqual(l_6_st, 200)
        self.assertEqual([e["deployment_id"] for e in l_6["exposures"]], ["d1", "d3"])

        l_5_st, l_5, _ = raw_http("GET", "/exposures?as_of=5", token=OPS_TOKEN)
        self.assertEqual(l_5_st, 200)
        self.assertEqual([e["deployment_id"] for e in l_5["exposures"]], ["d3"])

        # known=19 excludes late scan on day 6 accepted after day 20 release
        l_6k19_st, l_6k19, _ = raw_http("GET", "/exposures?as_of=6&known=19", token=OPS_TOKEN)
        self.assertEqual(l_6k19_st, 200)
        self.assertEqual([e["deployment_id"] for e in l_6k19["exposures"]], ["d3"])

        st_stale, b_stale, _ = raw_http("POST", "/deployments/d2/scans", body={
            "day": 5, "packages": [{"package": "libz", "version": "1.0.0"}],
        }, token=SCANNER_TOKEN)
        self.assertEqual(st_stale, 409)
        self.assertEqual(b_stale["error"]["code"], "stale_time")

    def test_sample4_acceptance(self):
        acc_st, acc_body, _ = raw_http("POST", "/acceptances", body={
            "deployment_id": "d3", "advisory_id": "A1", "day": 5, "until": 20,
        }, token=T1_TOKEN)
        self.assertEqual(acc_st, 201)
        self.assertEqual(acc_body, {"acceptance": {"deployment_id": "d3", "advisory_id": "A1", "from": 5, "until": 20}})

        l_now_st, l_now, _ = raw_http("GET", "/exposures", token=OPS_TOKEN)
        self.assertEqual(l_now_st, 200)
        self.assertEqual(l_now["exposures"][0]["accepted_until"], 20)

        s_now_st, s_now, _ = raw_http("GET", "/summary", token=OPS_TOKEN)
        self.assertEqual(s_now_st, 200)
        self.assertEqual(s_now["risk"], 0)

        s_4_st, s_4, _ = raw_http("GET", "/summary?as_of=4", token=OPS_TOKEN)
        self.assertEqual(s_4_st, 200)
        self.assertEqual(s_4["risk"], 50)

    def test_sample5_flag_with_since(self):
        f_st, f_body, _ = raw_http("POST", "/advisories/A1/exploited", body={"day": 5, "since": 2}, token=FEED_TOKEN)
        self.assertEqual(f_st, 200)
        self.assertEqual(f_body["advisory"]["exploited_day"], 2)

        l_2_st, l_2, _ = raw_http("GET", "/exposures?as_of=2", token=OPS_TOKEN)
        self.assertEqual(l_2_st, 200)
        self.assertTrue(l_2["exposures"][0]["exploited"])

        l_2k4_st, l_2k4, _ = raw_http("GET", "/exposures?as_of=2&known=4", token=OPS_TOKEN)
        self.assertEqual(l_2k4_st, 200)
        self.assertFalse(l_2k4["exposures"][0]["exploited"])


if __name__ == "__main__":
    unittest.main()
