from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re
import signal
import socketserver
import threading
import urllib.parse

from app.domain import State
from app.errors import ApiError

ID_RE = re.compile(r"\A[A-Za-z0-9_.:-]{1,64}\Z")
EXPORT_FORMAT = "exposure-export/4"
STAGE3_EXPORT_FORMAT = "exposure-export/3"
STAGE2_EXPORT_FORMAT = "exposure-export/2"
STAGE1_EXPORT_FORMAT = "exposure-export/1"
EXPORT_HMAC_SECRET = b"exposure-stage1-export-hmac-secret-v1"
COMPACTION_THRESHOLD = 20000
DASHBOARD_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dashboard.html")

_EXPORT_DOC_KEYS = frozenset({"format", "state", "keys", "mac"})
_KEY_ENTRY_FIELDS = frozenset({"caller", "key", "method", "path", "canon_body", "status", "response"})


def _reject_json_constant(value: str):
    raise ValueError(f"Invalid JSON constant: {value}")


def _canonical_json(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def _compute_export_mac(payload: dict) -> str:
    raw = _canonical_json(payload).encode("utf-8")
    return hmac.new(EXPORT_HMAC_SECRET, raw, hashlib.sha256).hexdigest()


def _caller_role(caller: str) -> str:
    if caller.startswith("team:"):
        return "team"
    return caller


def _fsync_dir(dir_path: str) -> None:
    if os.name == "nt":
        return
    fd = os.open(dir_path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _atomic_write_json(path: str, data: dict) -> None:
    dir_path = os.path.dirname(os.path.abspath(path))
    tmp_path = f"{path}.tmp"
    encoded = json.dumps(data, separators=(",", ":")).encode("utf-8")
    with open(tmp_path, "wb") as f:
        f.write(encoded)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp_path, path)
    _fsync_dir(dir_path)


def _parse_json_object(raw_body: bytes) -> dict:
    try:
        text = raw_body.decode("utf-8")
        parsed = json.loads(text, parse_constant=_reject_json_constant)
    except (UnicodeDecodeError, ValueError) as exc:
        raise ApiError(422, "validation_failed", "invalid JSON body") from exc
    if not isinstance(parsed, dict):
        raise ApiError(422, "validation_failed", "body must be a JSON object")
    return parsed


def _validate_key_entry(entry) -> tuple[str, str]:
    if not isinstance(entry, dict) or set(entry.keys()) != _KEY_ENTRY_FIELDS:
        raise ApiError(422, "validation_failed", "invalid idempotency entry")
    caller = entry["caller"]
    key = entry["key"]
    method = entry["method"]
    path = entry["path"]
    canon_body = entry["canon_body"]
    status = entry["status"]
    response = entry["response"]
    if not isinstance(caller, str) or not caller:
        raise ApiError(422, "validation_failed", "invalid idempotency caller")
    if not isinstance(key, str) or not (1 <= len(key) <= 200):
        raise ApiError(422, "validation_failed", "invalid idempotency key")
    if method != "POST":
        raise ApiError(422, "validation_failed", "invalid idempotency method")
    if not isinstance(path, str) or not path.startswith("/"):
        raise ApiError(422, "validation_failed", "invalid idempotency path")
    if not isinstance(canon_body, str):
        raise ApiError(422, "validation_failed", "invalid idempotency canon_body")
    if type(status) is not int or not (100 <= status <= 599):
        raise ApiError(422, "validation_failed", "invalid idempotency status")
    if not isinstance(response, dict):
        raise ApiError(422, "validation_failed", "invalid idempotency response")
    return caller, key


@dataclass(frozen=True)
class RouteSpec:
    name: str
    allowed_roles: frozenset[str]
    id_kind: str | None = None
    keyed: bool = False


_AUTH_ROUTES = {
    "tokens": RouteSpec("tokens", frozenset({"ops"}), keyed=True),
    "releases": RouteSpec("releases", frozenset({"feed"}), keyed=True),
    "yanks": RouteSpec("yanks", frozenset({"feed"}), keyed=True),
    "advisories": RouteSpec("advisories", frozenset({"feed"}), keyed=True),
    "advisory_amendments": RouteSpec("advisory_amendments", frozenset({"feed"}), id_kind="advisory", keyed=True),
    "advisory_withdrawal": RouteSpec("advisory_withdrawal", frozenset({"feed"}), id_kind="advisory", keyed=True),
    "advisory_exploited": RouteSpec("advisory_exploited", frozenset({"feed"}), id_kind="advisory", keyed=True),
    "advisory_get": RouteSpec("advisory_get", frozenset({"ops"}), id_kind="advisory"),
    "deployment_scans": RouteSpec("deployment_scans", frozenset({"scanner"}), id_kind="deployment", keyed=True),
    "deployment_get": RouteSpec("deployment_get", frozenset({"team", "ops"}), id_kind="deployment"),
    "deployment_changes": RouteSpec("deployment_changes", frozenset({"ops"}), id_kind="deployment", keyed=True),
    "freezes": RouteSpec("freezes", frozenset({"team", "ops"}), keyed=True),
    "acceptances": RouteSpec("acceptances", frozenset({"team", "ops"}), keyed=True),
    "exposures": RouteSpec("exposures", frozenset({"team", "ops"})),
    "plans": RouteSpec("plans", frozenset({"ops"}), keyed=True),
    "summary": RouteSpec("summary", frozenset({"ops"})),
}


def _match_route(method: str, path: str) -> tuple[str, str | None] | None:
    if method == "GET" and path == "/health":
        return ("health", None)
    if method == "POST" and path == "/_test/reset":
        return ("test_reset", None)
    if method == "GET" and path == "/_test/export":
        return ("test_export", None)
    if method == "POST" and path == "/_test/import":
        return ("test_import", None)

    parts = path.split("/")
    if len(parts) == 2:
        seg = parts[1]
        if method == "POST" and seg == "tokens":
            return ("tokens", None)
        if method == "POST" and seg == "releases":
            return ("releases", None)
        if method == "POST" and seg == "yanks":
            return ("yanks", None)
        if method == "POST" and seg == "advisories":
            return ("advisories", None)
        if method == "POST" and seg == "freezes":
            return ("freezes", None)
        if method == "POST" and seg == "acceptances":
            return ("acceptances", None)
        if method == "GET" and seg == "exposures":
            return ("exposures", None)
        if method == "POST" and seg == "plans":
            return ("plans", None)
        if method == "GET" and seg == "summary":
            return ("summary", None)
    elif len(parts) == 3:
        kind = parts[1]
        if parts[2]:
            raw_id = urllib.parse.unquote(parts[2])
            if method == "GET" and kind == "advisories":
                return ("advisory_get", raw_id)
            if method == "GET" and kind == "deployments":
                return ("deployment_get", raw_id)
    elif len(parts) == 4:
        kind = parts[1]
        action = parts[3]
        if parts[2]:
            raw_id = urllib.parse.unquote(parts[2])
            if method == "POST" and kind == "advisories" and action == "amendments":
                return ("advisory_amendments", raw_id)
            if method == "POST" and kind == "advisories" and action == "withdrawal":
                return ("advisory_withdrawal", raw_id)
            if method == "POST" and kind == "advisories" and action == "exploited":
                return ("advisory_exploited", raw_id)
            if method == "POST" and kind == "deployments" and action == "scans":
                return ("deployment_scans", raw_id)
            if method == "POST" and kind == "deployments" and action == "changes":
                return ("deployment_changes", raw_id)
    return None


def _validate_keyed_body(route_name: str, state: State, body: dict) -> None:
    if route_name == "tokens":
        state.validate_token(body)
    elif route_name == "releases":
        state.validate_release(body)
    elif route_name == "yanks":
        state.validate_yank(body)
    elif route_name == "advisories":
        state.validate_advisory(body)
    elif route_name == "advisory_amendments":
        state.validate_amendment(body)
    elif route_name == "advisory_withdrawal":
        state.validate_withdrawal(body)
    elif route_name == "advisory_exploited":
        state.validate_exploited(body)
    elif route_name == "deployment_scans":
        state.validate_scan(body)
    elif route_name == "deployment_changes":
        state.validate_change(body)
    elif route_name == "freezes":
        state.validate_freeze(body)
    elif route_name == "acceptances":
        state.validate_acceptance(body)
    elif route_name == "plans":
        state.validate_plan(body)
    else:
        raise RuntimeError(f"Unknown keyed route: {route_name}")


def _apply_keyed(
    route_name: str, state: State, path_id: str | None, body: dict, caller: str | None = None
) -> tuple[int, dict]:
    if route_name == "tokens":
        return state.apply_token(body)
    if route_name == "releases":
        return state.apply_release(body)
    if route_name == "yanks":
        return state.apply_yank(body)
    if route_name == "advisories":
        return state.apply_advisory(body)
    if route_name == "advisory_amendments":
        return state.apply_amendment(path_id, body)
    if route_name == "advisory_withdrawal":
        return state.apply_withdrawal(path_id, body)
    if route_name == "advisory_exploited":
        return state.apply_exploited(path_id, body)
    if route_name == "deployment_scans":
        return state.apply_scan(path_id, body)
    if route_name == "deployment_changes":
        return state.apply_change(path_id, body)
    if route_name == "freezes":
        return state.apply_freeze(caller, body)
    if route_name == "acceptances":
        return state.apply_acceptance(caller, body)
    if route_name == "plans":
        return state.apply_plan(body)
    raise RuntimeError(f"Unknown keyed route: {route_name}")


def _execute_keyed_step_fg(
    route_name: str, state: State, path_id: str | None, body: dict, caller: str | None = None
) -> tuple[int, dict]:
    if route_name == "deployment_scans":
        scan_floor = getattr(state, "scan_floor", 0)
        if body["day"] < state.high_day - 14 or body["day"] < scan_floor:
            return 409, {"error": {"code": "stale_time", "message": "stale_time"}}
    elif body["day"] < state.high_day:
        return 409, {"error": {"code": "stale_time", "message": "stale_time"}}
    try:
        status, resp = _apply_keyed(route_name, state, path_id, body, caller=caller)
    except ApiError as exc:
        return exc.status, {"error": {"code": exc.code, "message": exc.message}}
    if status in (200, 201):
        note_accepted = getattr(state, "note_accepted", None)
        if note_accepted is not None:
            note_accepted(body["day"])
        elif body["day"] > state.high_day:
            state.high_day = body["day"]
    return status, resp


class ExposureApp:
    """Thread-safe application state, routing, idempotency, and durable persistence."""

    def __init__(self, data_dir: str):
        self.data_dir = data_dir
        self.snapshot_path = os.path.join(self.data_dir, "snapshot.json")
        self.journal_path = os.path.join(self.data_dir, "journal.jsonl")
        self.lock = threading.Lock()
        self.state = State.empty()
        self.keys: dict[tuple[str, str], dict] = {}
        self._keys_canon_bytes: dict[tuple[str, str], bytes] = {}
        self.gen = 0
        self.journal_count = 0
        self._journal_file = None
        with open(DASHBOARD_PATH, "rb") as f:
            self._dashboard_html = f.read()
        self._load_and_replay()

    def get_dashboard_html(self) -> bytes:
        return self._dashboard_html

    def export_chunks(self) -> tuple[tuple[bytes, ...], int]:
        """Build byte-identical canonical export/4 response as zero-copy chunks."""
        with self.lock:
            cache = self._keys_canon_bytes
            if len(cache) != len(self.keys):
                for ck, entry in self.keys.items():
                    if ck not in cache:
                        cache[ck] = _canonical_json(entry).encode("utf-8")
            prefix = b'{"format":"' + EXPORT_FORMAT.encode("ascii") + b'","keys":['
            keys_bytes = b",".join(cache[ck] for ck in self.keys)
            mid = b'],"state":'
            state_bytes = _canonical_json(self.state.to_dict()).encode("utf-8")
            hm = hmac.new(EXPORT_HMAC_SECRET, prefix, hashlib.sha256)
            hm.update(keys_bytes)
            hm.update(mid)
            hm.update(state_bytes)
            hm.update(b"}")
            mac = hm.hexdigest().encode("ascii")
            tail = b',"mac":"' + mac + b'"}'
            chunks = (prefix, keys_bytes, mid, state_bytes, tail)
            total_len = len(prefix) + len(keys_bytes) + len(mid) + len(state_bytes) + len(tail)
            return chunks, total_len

    def handle_export_raw(self) -> bytes:
        chunks, _ = self.export_chunks()
        return b"".join(chunks)

    def close(self) -> None:
        with self.lock:
            if self._journal_file is not None:
                self._journal_file.close()
                self._journal_file = None

    def _open_journal_append(self) -> None:
        if self._journal_file is not None:
            self._journal_file.close()
        self._journal_file = open(self.journal_path, "ab")

    def _write_snapshot_and_truncate_journal(self) -> None:
        if self._journal_file is not None:
            self._journal_file.close()
            self._journal_file = None
        snapshot_doc = {
            "gen": self.gen,
            "state": self.state.to_dict(),
            "keys": list(self.keys.values()),
        }
        _atomic_write_json(self.snapshot_path, snapshot_doc)
        with open(self.journal_path, "wb") as jf:
            jf.flush()
            os.fsync(jf.fileno())
        _fsync_dir(self.data_dir)
        self.journal_count = 0
        self._open_journal_append()

    def _append_journal_entry(self, entry: dict) -> None:
        if self._journal_file is None:
            self._open_journal_append()
        line = (json.dumps(entry, separators=(",", ":")) + "\n").encode("utf-8")
        self._journal_file.write(line)
        self._journal_file.flush()
        os.fsync(self._journal_file.fileno())
        self.journal_count += 1
        if self.journal_count >= COMPACTION_THRESHOLD:
            self._write_snapshot_and_truncate_journal()

    def _load_and_replay(self) -> None:
        os.makedirs(self.data_dir, exist_ok=True)
        if os.path.exists(self.snapshot_path):
            with open(self.snapshot_path, "rb") as f:
                snap = json.loads(f.read().decode("utf-8"))
            self.gen = snap.get("gen", 0)
            self.state = State.from_dict(snap["state"])
            self.keys = {}
            self._keys_canon_bytes = {}
            for item in snap.get("keys", []):
                caller, key = _validate_key_entry(item)
                ck = (caller, key)
                self.keys[ck] = item
                self._keys_canon_bytes[ck] = _canonical_json(item).encode("utf-8")
        else:
            self.gen = 0
            self.state = State.empty()
            self.keys = {}
            self._keys_canon_bytes = {}

        if os.path.exists(self.journal_path):
            with open(self.journal_path, "rb") as f:
                raw = f.read()
            raw_lines = raw.splitlines(keepends=True)
            valid_end = 0
            for idx, raw_line in enumerate(raw_lines):
                is_last = idx == len(raw_lines) - 1
                stripped = raw_line.strip()
                if not stripped:
                    if raw_line.endswith(b"\n"):
                        valid_end += len(raw_line)
                    continue
                if not raw_line.endswith(b"\n"):
                    if is_last:
                        # Torn last line without newline terminator; skip and truncate below.
                        break
                    raise ValueError(f"Corrupt journal line {idx + 1}: missing newline")
                try:
                    record = json.loads(stripped.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    if is_last:
                        # Torn last line; skip and truncate below.
                        break
                    raise ValueError(f"Corrupt journal line {idx + 1}") from exc
                valid_end += len(raw_line)
                if record.get("gen") != self.gen:
                    continue
                caller = record["caller"]
                key = record["key"]
                method = record["method"]
                path = record["path"]
                path_id = record["path_id"]
                body = record["body"]
                canon_body = _canonical_json(body)
                existing = self.keys.get((caller, key))
                if existing is not None:
                    self.journal_count += 1
                    continue
                matched = _match_route(method, path)
                if matched is None:
                    raise ValueError(f"Unknown route in journal: {method} {path}")
                route_name, _ = matched
                status, response = _execute_keyed_step_fg(route_name, self.state, path_id, body, caller=caller)
                key_entry = {
                    "caller": caller,
                    "key": key,
                    "method": method,
                    "path": path,
                    "canon_body": canon_body,
                    "status": status,
                    "response": response,
                }
                self.keys[(caller, key)] = key_entry
                self._keys_canon_bytes[(caller, key)] = _canonical_json(key_entry).encode("utf-8")
                self.journal_count += 1
            if valid_end != len(raw):
                with open(self.journal_path, "r+b") as f:
                    f.truncate(valid_end)
                    f.flush()
                    os.fsync(f.fileno())
        self._open_journal_append()

    def handle_request(
        self,
        method: str,
        raw_target: str,
        headers,
        raw_body: bytes,
        body_read_error: bool = False,
    ) -> tuple[int, dict | None]:
        parsed = urllib.parse.urlsplit(raw_target)
        path = parsed.path
        matched = _match_route(method, path)
        if matched is None:
            return 404, {"error": {"code": "not_found", "message": "not_found"}}
        route_name, path_id = matched

        with self.lock:
            try:
                return self._dispatch_locked(
                    route_name, method, path, parsed.query, path_id, headers, raw_body, body_read_error
                )
            except ApiError as exc:
                return exc.status, {"error": {"code": exc.code, "message": exc.message}}

    def _dispatch_locked(
        self,
        route_name: str,
        method: str,
        path: str,
        raw_query: str,
        path_id: str | None,
        headers,
        raw_body: bytes,
        body_read_error: bool,
    ) -> tuple[int, dict | None]:
        if route_name == "health":
            return 200, {"status": "ok"}

        if route_name == "test_reset":
            if body_read_error:
                raise ApiError(422, "validation_failed", "malformed request body")
            body = _parse_json_object(raw_body)
            new_state = State.from_reset(body)
            self.state = new_state
            self.keys = {}
            self._keys_canon_bytes = {}
            self.gen += 1
            self._write_snapshot_and_truncate_journal()
            return 204, None

        if route_name == "test_export":
            payload = {
                "format": EXPORT_FORMAT,
                "state": self.state.to_dict(),
                "keys": list(self.keys.values()),
            }
            return 200, {
                "format": payload["format"],
                "state": payload["state"],
                "keys": payload["keys"],
                "mac": _compute_export_mac(payload),
            }

        if route_name == "test_import":
            if body_read_error:
                raise ApiError(422, "validation_failed", "malformed request body")
            doc = _parse_json_object(raw_body)
            if set(doc.keys()) != _EXPORT_DOC_KEYS:
                raise ApiError(422, "validation_failed", "invalid export document shape")
            if doc["format"] not in (EXPORT_FORMAT, STAGE3_EXPORT_FORMAT, STAGE2_EXPORT_FORMAT, STAGE1_EXPORT_FORMAT) or not isinstance(doc["state"], dict) or not isinstance(doc["keys"], list):
                raise ApiError(422, "validation_failed", "invalid export document fields")
            if not isinstance(doc["mac"], str):
                raise ApiError(422, "validation_failed", "invalid export mac")
            expected_mac = _compute_export_mac({
                "format": doc["format"],
                "state": doc["state"],
                "keys": doc["keys"],
            })
            if not hmac.compare_digest(doc["mac"], expected_mac):
                raise ApiError(422, "validation_failed", "export mac mismatch")
            new_keys: dict[tuple[str, str], dict] = {}
            for item in doc["keys"]:
                ck = _validate_key_entry(item)
                if ck in new_keys:
                    raise ApiError(422, "validation_failed", "duplicate idempotency key in export")
                new_keys[ck] = item
            try:
                if doc["format"] == STAGE1_EXPORT_FORMAT:
                    new_state = State.from_stage1_dict(doc["state"])
                elif doc["format"] == STAGE2_EXPORT_FORMAT:
                    new_state = State.from_stage2_dict(doc["state"])
                elif doc["format"] == STAGE3_EXPORT_FORMAT:
                    new_state = State.from_stage3_dict(doc["state"])
                else:
                    new_state = State.from_dict(doc["state"])
            except (ApiError, KeyError, TypeError, ValueError) as exc:
                raise ApiError(422, "validation_failed", "invalid export state") from exc
            self.state = new_state
            self.keys = new_keys
            self._keys_canon_bytes = {
                ck: _canonical_json(item).encode("utf-8") for ck, item in new_keys.items()
            }
            self.gen += 1
            self._write_snapshot_and_truncate_journal()
            return 204, None

        route = _AUTH_ROUTES[route_name]

        # (a) Token
        auth_headers = headers.get_all("Authorization") or []
        if len(auth_headers) != 1:
            raise ApiError(401, "unauthenticated", "missing or duplicate authorization header")
        auth_val = auth_headers[0]
        if not auth_val.startswith("Bearer "):
            raise ApiError(401, "unauthenticated", "invalid authorization scheme")
        token = auth_val[7:]
        if not token:
            raise ApiError(401, "unauthenticated", "empty bearer token")
        caller = self.state.caller_for_token(token)
        if caller is None:
            raise ApiError(401, "unauthenticated", "unknown token")

        # (b) Caller permission
        if _caller_role(caller) not in route.allowed_roles:
            raise ApiError(403, "forbidden", "forbidden")

        # (c) Path ids
        if route.id_kind == "advisory":
            if not path_id or not ID_RE.match(path_id) or not self.state.advisory_exists(path_id):
                raise ApiError(404, "not_found", "advisory not found")
        elif route.id_kind == "deployment":
            if not path_id or not ID_RE.match(path_id) or not self.state.deployment_visible(path_id, caller):
                raise ApiError(404, "not_found", "deployment not found")

        # Non-keyed reads
        if not route.keyed:
            if route_name == "advisory_get":
                return 200, self.state.get_advisory(path_id)
            query = dict(urllib.parse.parse_qsl(raw_query, keep_blank_values=True))
            if route_name == "deployment_get":
                return 200, self.state.get_deployment(path_id, query)
            if route_name == "exposures":
                return 200, self.state.list_exposures(caller, query)
            if route_name == "summary":
                return 200, self.state.summary(query)
            raise RuntimeError(f"Unhandled read route: {route_name}")

        # (d) Body + Idempotency-Key
        if body_read_error:
            raise ApiError(422, "validation_failed", "malformed request body")
        body = _parse_json_object(raw_body)
        _validate_keyed_body(route_name, self.state, body)

        idem_headers = headers.get_all("Idempotency-Key") or []
        if len(idem_headers) != 1:
            raise ApiError(422, "validation_failed", "missing or duplicate Idempotency-Key")
        idem_key = idem_headers[0]
        if not (1 <= len(idem_key) <= 200):
            raise ApiError(422, "validation_failed", "invalid Idempotency-Key length")

        # (e) Repeated key check
        canon_body = _canonical_json(body)
        existing = self.keys.get((caller, idem_key))
        if existing is not None:
            if (
                existing["method"] == method
                and existing["path"] == path
                and existing["canon_body"] == canon_body
            ):
                return existing["status"], existing["response"]
            raise ApiError(409, "idempotency_key_reuse", "idempotency key reused with different request")

        # (f) stale_time + (g) apply_*
        status, response = _execute_keyed_step_fg(route_name, self.state, path_id, body, caller=caller)

        # Persist outcome before sending response
        journal_entry = {
            "gen": self.gen,
            "caller": caller,
            "key": idem_key,
            "method": method,
            "path": path,
            "path_id": path_id,
            "body": body,
        }
        key_entry = {
            "caller": caller,
            "key": idem_key,
            "method": method,
            "path": path,
            "canon_body": canon_body,
            "status": status,
            "response": response,
        }
        self.keys[(caller, idem_key)] = key_entry
        self._keys_canon_bytes[(caller, idem_key)] = _canonical_json(key_entry).encode("utf-8")
        self._append_journal_entry(journal_entry)
        return status, response


class ExposureHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 128

    def __init__(self, server_address, RequestHandlerClass, app: ExposureApp):
        self.app = app
        super().__init__(server_address, RequestHandlerClass)

    def server_bind(self) -> None:
        socketserver.TCPServer.server_bind(self)
        self.server_name = "localhost"
        self.server_port = self.server_address[1]

    def server_close(self) -> None:
        try:
            super().server_close()
        finally:
            self.app.close()


class ExposureHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def address_string(self) -> str:
        return self.client_address[0]

    def log_message(self, format, *args) -> None:
        return

    def _read_body(self) -> tuple[bytes, bool]:
        te = self.headers.get("Transfer-Encoding", "")
        if "chunked" in te.lower():
            return self._read_chunked_body()
        cl_values = self.headers.get_all("Content-Length")
        if not cl_values:
            return b"", False
        if len(cl_values) != 1:
            self.close_connection = True
            return b"", True
        try:
            length = int(cl_values[0].strip())
        except ValueError:
            self.close_connection = True
            return b"", True
        if length < 0:
            self.close_connection = True
            return b"", True
        if length == 0:
            return b"", False
        data = self.rfile.read(length)
        if len(data) != length:
            self.close_connection = True
            return b"", True
        return data, False

    def _read_chunked_body(self) -> tuple[bytes, bool]:
        chunks = []
        try:
            while True:
                line = self.rfile.readline(65536)
                if not line or not line.endswith(b"\n"):
                    self.close_connection = True
                    return b"", True
                size_str = line.split(b";", 1)[0].strip()
                size = int(size_str, 16)
                if size < 0:
                    self.close_connection = True
                    return b"", True
                if size == 0:
                    # Consume trailing headers until empty line
                    while True:
                        trailer = self.rfile.readline(65536)
                        if not trailer or trailer in (b"\r\n", b"\n"):
                            break
                    return b"".join(chunks), False
                chunk = self.rfile.read(size)
                if len(chunk) != size:
                    self.close_connection = True
                    return b"", True
                crlf = self.rfile.read(2)
                if crlf != b"\r\n":
                    self.close_connection = True
                    return b"", True
                chunks.append(chunk)
        except ValueError:
            self.close_connection = True
            return b"", True

    def _handle(self, method: str) -> None:
        raw_body, body_err = self._read_body()
        parsed_path = urllib.parse.urlsplit(self.path).path
        if method in ("GET", "HEAD") and parsed_path == "/dashboard":
            try:
                payload = self.server.app.get_dashboard_html()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                if method != "HEAD":
                    self.wfile.write(payload)
            except (BrokenPipeError, ConnectionResetError, OSError):
                self.close_connection = True
            return
        if method in ("GET", "HEAD") and parsed_path == "/_test/export":
            try:
                chunks, total_len = self.server.app.export_chunks()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(total_len))
                self.end_headers()
                if method != "HEAD":
                    for chunk in chunks:
                        if chunk:
                            self.wfile.write(chunk)
            except (BrokenPipeError, ConnectionResetError, OSError):
                self.close_connection = True
            return
        try:
            status, resp_body = self.server.app.handle_request(
                method, self.path, self.headers, raw_body, body_err
            )
        except Exception:
            status = 500
            resp_body = {"error": {"code": "internal_error", "message": "internal_error"}}

        try:
            if status == 204:
                self.send_response(204)
                self.end_headers()
                return
            payload = json.dumps(resp_body, separators=(",", ":")).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            if method != "HEAD":
                self.wfile.write(payload)
        except (BrokenPipeError, ConnectionResetError, OSError):
            self.close_connection = True

    def do_GET(self) -> None:
        self._handle("GET")

    def do_POST(self) -> None:
        self._handle("POST")

    def do_PUT(self) -> None:
        self._handle("PUT")

    def do_PATCH(self) -> None:
        self._handle("PATCH")

    def do_DELETE(self) -> None:
        self._handle("DELETE")

    def do_HEAD(self) -> None:
        self._handle("HEAD")

    def do_OPTIONS(self) -> None:
        self._handle("OPTIONS")


def make_server(
    host: str = "0.0.0.0",
    port: int | None = None,
    data_dir: str | None = None,
) -> ExposureHTTPServer:
    resolved_port = int(os.environ.get("PORT", "8080")) if port is None else port
    resolved_dir = os.environ.get("DATA_DIR", "/data") if data_dir is None else data_dir
    app = ExposureApp(resolved_dir)
    return ExposureHTTPServer((host, resolved_port), ExposureHandler, app)


def main() -> None:
    server = make_server()

    def _stop(signum, frame):
        threading.Thread(target=server.shutdown, daemon=True).start()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, _stop)
        except (ValueError, AttributeError):
            pass

    try:
        server.serve_forever()
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
