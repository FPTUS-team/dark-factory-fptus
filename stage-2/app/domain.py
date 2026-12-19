"""Domain state, validation, state transitions, and serialization for Exposure Stage 1."""

import bisect

from app.errors import ApiError
from app.validate import (
    ASCII_DIGITS_RE,
    fail,
    in_ranges,
    is_valid_id,
    require_dict_keys,
    require_id,
    require_int,
    require_nonempty_str,
    require_package,
    require_version,
    require_windows,
    vkey,
)


def _fix_window(severity: int) -> int:
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180


def _copy_advisory(adv: dict) -> dict:
    return {
        "advisory_id": adv["advisory_id"],
        "package": adv["package"],
        "ranges": [{"introduced": r["introduced"], "fixed": r["fixed"]} for r in adv["ranges"]],
        "severity": adv["severity"],
        "likelihood": adv["likelihood"],
        "published_day": adv["published_day"],
        "exploited_day": adv["exploited_day"],
    }


def _format_deployment(dep: dict) -> dict:
    return {
        "deployment_id": dep["deployment_id"],
        "team_id": dep["team_id"],
        "criticality": dep["criticality"],
        "windows": list(dep["windows"]),
        "packages": [
            {"package": pkg, "version": dep["packages"][pkg]}
            for pkg in sorted(dep["packages"])
        ],
        "last_scan_day": dep["last_scan_day"],
    }


def _validate_ranges(ranges) -> list[dict]:
    if type(ranges) is not list or not (1 <= len(ranges) <= 10):
        raise fail("ranges must be a list of 1 to 10 items")
    cleaned: list[dict] = []
    for item in ranges:
        require_dict_keys(item, {"introduced", "fixed"}, name="range")
        intro = item["introduced"]
        fixed = item["fixed"]
        if intro is not None:
            require_version(intro, "introduced")
        if fixed is not None:
            require_version(fixed, "fixed")
        if intro is not None and fixed is not None and vkey(intro) >= vkey(fixed):
            raise fail("range introduced must be older than fixed")
        cleaned.append({"introduced": intro, "fixed": fixed})
    return cleaned


class State:
    """In-memory state for the Exposure Stage 1 service."""

    def __init__(self) -> None:
        self.high_day: int = 0
        self.deployments: dict[str, dict] = {}
        self.releases: dict[str, list[str]] = {}
        self._release_sets: dict[str, set[str]] = {}
        self.advisories: dict[str, dict] = {}
        self.advisories_by_package: dict[str, list[str]] = {}
        self.exposures: dict[tuple[str, str], dict] = {}
        self.plans: dict[int, dict] = {}

        self.teams: set[str] = set()
        self.team_tokens: dict[str, str] = {}
        self.feed_token: str | None = None
        self.scanner_token: str | None = None
        self.ops_token: str | None = None
        self.token_to_caller: dict[str, str] = {}
        self.used_tokens: set[str] = set()

    @classmethod
    def empty(cls) -> "State":
        """Create an empty initial state before any reset."""
        return cls()

    @classmethod
    def from_reset(cls, body) -> "State":
        """Validate a /_test/reset payload and return a fresh State."""
        require_dict_keys(
            body,
            {"teams", "deployments", "feed_token", "scanner_token", "ops_token"},
            name="reset",
        )
        feed_token = require_nonempty_str(body["feed_token"], "feed_token")
        scanner_token = require_nonempty_str(body["scanner_token"], "scanner_token")
        ops_token = require_nonempty_str(body["ops_token"], "ops_token")

        teams_raw = body["teams"]
        if type(teams_raw) is not list:
            raise fail("teams must be a list")

        deps_raw = body["deployments"]
        if type(deps_raw) is not list:
            raise fail("deployments must be a list")

        state = cls()
        state.feed_token = feed_token
        state.scanner_token = scanner_token
        state.ops_token = ops_token

        all_tokens: list[tuple[str, str]] = [
            (feed_token, "feed"),
            (scanner_token, "scanner"),
            (ops_token, "ops"),
        ]
        seen_tokens: set[str] = set()
        for tok, caller in all_tokens:
            if tok in seen_tokens:
                raise fail("tokens must be unique")
            seen_tokens.add(tok)
            state.token_to_caller[tok] = caller
            state.used_tokens.add(tok)

        for item in teams_raw:
            require_dict_keys(item, {"team_id", "token"}, name="team")
            tid = require_id(item["team_id"], "team_id")
            if tid in state.teams:
                raise fail(f"duplicate team_id: {tid}")
            tok = require_nonempty_str(item["token"], "token")
            if tok in seen_tokens:
                raise fail("tokens must be unique")
            seen_tokens.add(tok)
            state.teams.add(tid)
            state.team_tokens[tid] = tok
            state.token_to_caller[tok] = f"team:{tid}"
            state.used_tokens.add(tok)

        for item in deps_raw:
            require_dict_keys(
                item,
                {"deployment_id", "team_id", "criticality", "windows"},
                name="deployment",
            )
            did = require_id(item["deployment_id"], "deployment_id")
            if did in state.deployments:
                raise fail(f"duplicate deployment_id: {did}")
            tid = require_id(item["team_id"], "team_id")
            if tid not in state.teams:
                raise fail(f"unknown team_id in deployment: {tid}")
            crit = require_int(item["criticality"], "criticality", 1, 5)
            windows = require_windows(item["windows"], "windows")
            state.deployments[did] = {
                "deployment_id": did,
                "team_id": tid,
                "criticality": crit,
                "windows": windows,
                "packages": {},
                "last_scan_day": None,
            }

        return state

    def to_dict(self) -> dict:
        """Serialize complete state into a JSON-safe dictionary."""
        return {
            "version": 1,
            "high_day": self.high_day,
            "feed_token": self.feed_token,
            "scanner_token": self.scanner_token,
            "ops_token": self.ops_token,
            "teams": [
                {"team_id": tid, "token": self.team_tokens[tid]}
                for tid in sorted(self.teams)
            ],
            "used_tokens": sorted(self.used_tokens),
            "deployments": [
                {
                    "deployment_id": dep["deployment_id"],
                    "team_id": dep["team_id"],
                    "criticality": dep["criticality"],
                    "windows": list(dep["windows"]),
                    "packages": dict(dep["packages"]),
                    "last_scan_day": dep["last_scan_day"],
                }
                for dep in (self.deployments[did] for did in sorted(self.deployments))
            ],
            "releases": {
                pkg: list(self.releases[pkg])
                for pkg in sorted(self.releases)
            },
            "advisories": [
                _copy_advisory(self.advisories[aid])
                for aid in sorted(self.advisories)
            ],
            "exposures": [
                dict(self.exposures[k])
                for k in sorted(self.exposures)
            ],
            "plans": [
                {
                    "day": p["day"],
                    "slots": p["slots"],
                    "upgrades": [dict(u) for u in p["upgrades"]],
                }
                for p in (self.plans[d] for d in sorted(self.plans))
            ],
        }

    @classmethod
    def from_dict(cls, d) -> "State":
        """Reconstruct and validate State from a to_dict() payload."""
        require_dict_keys(
            d,
            {
                "version",
                "high_day",
                "feed_token",
                "scanner_token",
                "ops_token",
                "teams",
                "used_tokens",
                "deployments",
                "releases",
                "advisories",
                "exposures",
                "plans",
            },
            name="state",
        )
        if require_int(d["version"], "version", 1, 1) != 1:
            raise fail("unsupported state version")
        high_day = require_int(d["high_day"], "high_day", 0)

        state = cls()
        state.high_day = high_day

        feed_tok = d["feed_token"]
        scanner_tok = d["scanner_token"]
        ops_tok = d["ops_token"]
        teams_raw = d["teams"]
        used_raw = d["used_tokens"]
        deps_raw = d["deployments"]
        releases_raw = d["releases"]
        advs_raw = d["advisories"]
        exps_raw = d["exposures"]
        plans_raw = d["plans"]

        for name, val in (
            ("teams", teams_raw),
            ("used_tokens", used_raw),
            ("deployments", deps_raw),
            ("advisories", advs_raw),
            ("exposures", exps_raw),
            ("plans", plans_raw),
        ):
            if type(val) is not list:
                raise fail(f"{name} must be a list")
        if type(releases_raw) is not dict:
            raise fail("releases must be an object")

        if feed_tok is None and scanner_tok is None and ops_tok is None:
            if (
                high_day != 0
                or teams_raw
                or used_raw
                or deps_raw
                or releases_raw
                or advs_raw
                or exps_raw
                or plans_raw
            ):
                raise fail("empty token state cannot have data")
            return state

        state.feed_token = require_nonempty_str(feed_tok, "feed_token")
        state.scanner_token = require_nonempty_str(scanner_tok, "scanner_token")
        state.ops_token = require_nonempty_str(ops_tok, "ops_token")

        for tok in used_raw:
            t = require_nonempty_str(tok, "used_tokens entry")
            if t in state.used_tokens:
                raise fail("duplicate entry in used_tokens")
            state.used_tokens.add(t)

        active_tokens: set[str] = set()
        for tok, caller in (
            (state.feed_token, "feed"),
            (state.scanner_token, "scanner"),
            (state.ops_token, "ops"),
        ):
            if tok in active_tokens or tok not in state.used_tokens:
                raise fail("invalid active role token")
            active_tokens.add(tok)
            state.token_to_caller[tok] = caller

        for item in teams_raw:
            require_dict_keys(item, {"team_id", "token"}, name="team")
            tid = require_id(item["team_id"], "team_id")
            if tid in state.teams:
                raise fail(f"duplicate team_id: {tid}")
            tok = require_nonempty_str(item["token"], "token")
            if tok in active_tokens or tok not in state.used_tokens:
                raise fail("invalid active team token")
            active_tokens.add(tok)
            state.teams.add(tid)
            state.team_tokens[tid] = tok
            state.token_to_caller[tok] = f"team:{tid}"

        for pkg, vers in releases_raw.items():
            require_package(pkg, "releases package")
            if type(vers) is not list or len(vers) == 0:
                raise fail("releases list must be non-empty")
            vset: set[str] = set()
            for v in vers:
                require_version(v, "release version")
                if v in vset:
                    raise fail("duplicate release version")
                vset.add(v)
            state.releases[pkg] = sorted(vset, key=vkey)
            state._release_sets[pkg] = vset

        for item in deps_raw:
            require_dict_keys(
                item,
                {
                    "deployment_id",
                    "team_id",
                    "criticality",
                    "windows",
                    "packages",
                    "last_scan_day",
                },
                name="deployment",
            )
            did = require_id(item["deployment_id"], "deployment_id")
            if did in state.deployments:
                raise fail(f"duplicate deployment_id: {did}")
            tid = require_id(item["team_id"], "team_id")
            if tid not in state.teams:
                raise fail(f"unknown team_id: {tid}")
            crit = require_int(item["criticality"], "criticality", 1, 5)
            windows = require_windows(item["windows"], "windows")
            pkgs = item["packages"]
            if type(pkgs) is not dict:
                raise fail("deployment packages must be an object")
            clean_pkgs: dict[str, str] = {}
            for pkg, ver in pkgs.items():
                require_package(pkg, "deployment package")
                require_version(ver, "deployment package version")
                if ver not in state._release_sets.get(pkg, ()):
                    raise fail("deployment runs unreleased version")
                clean_pkgs[pkg] = ver
            last_scan = item["last_scan_day"]
            if last_scan is not None:
                require_int(last_scan, "last_scan_day", 0, high_day)
            state.deployments[did] = {
                "deployment_id": did,
                "team_id": tid,
                "criticality": crit,
                "windows": windows,
                "packages": clean_pkgs,
                "last_scan_day": last_scan,
            }

        for item in advs_raw:
            require_dict_keys(
                item,
                {
                    "advisory_id",
                    "package",
                    "ranges",
                    "severity",
                    "likelihood",
                    "published_day",
                    "exploited_day",
                },
                name="advisory",
            )
            aid = require_id(item["advisory_id"], "advisory_id")
            if aid in state.advisories:
                raise fail(f"duplicate advisory_id: {aid}")
            pkg = require_package(item["package"], "advisory package")
            ranges = _validate_ranges(item["ranges"])
            sev = require_int(item["severity"], "severity", 0, 100)
            lik = require_int(item["likelihood"], "likelihood", 0, 1000)
            pub_day = require_int(item["published_day"], "published_day", 0, high_day)
            exp_day = item["exploited_day"]
            if exp_day is not None:
                require_int(exp_day, "exploited_day", pub_day, high_day)
            state.advisories[aid] = {
                "advisory_id": aid,
                "package": pkg,
                "ranges": ranges,
                "severity": sev,
                "likelihood": lik,
                "published_day": pub_day,
                "exploited_day": exp_day,
            }
            state.advisories_by_package.setdefault(pkg, []).append(aid)

        for item in exps_raw:
            require_dict_keys(
                item,
                {"deployment_id", "advisory_id", "package", "version", "opened_day", "fix_by"},
                name="exposure",
            )
            did = require_id(item["deployment_id"], "deployment_id")
            aid = require_id(item["advisory_id"], "advisory_id")
            if did not in state.deployments or aid not in state.advisories:
                raise fail("exposure references unknown deployment or advisory")
            key = (did, aid)
            if key in state.exposures:
                raise fail("duplicate exposure")
            adv = state.advisories[aid]
            pkg = require_package(item["package"], "exposure package")
            if pkg != adv["package"]:
                raise fail("exposure package mismatch")
            ver = require_version(item["version"], "exposure version")
            if state.deployments[did]["packages"].get(pkg) != ver:
                raise fail("exposure version does not match deployment")
            if not in_ranges(ver, adv["ranges"]):
                raise fail("exposure version is not in advisory ranges")
            opened = require_int(item["opened_day"], "opened_day", 0, high_day)
            fix_by = require_int(item["fix_by"], "fix_by", 0)
            if fix_by != opened + _fix_window(adv["severity"]):
                raise fail("exposure fix_by mismatch")
            state.exposures[key] = {
                "deployment_id": did,
                "advisory_id": aid,
                "package": pkg,
                "version": ver,
                "opened_day": opened,
                "fix_by": fix_by,
            }

        for item in plans_raw:
            require_dict_keys(item, {"day", "slots", "upgrades"}, name="plan")
            pday = require_int(item["day"], "plan day", 0, high_day)
            if pday in state.plans:
                raise fail(f"duplicate plan day: {pday}")
            slots = require_int(item["slots"], "slots", 0, 1000)
            upgrades_raw = item["upgrades"]
            if type(upgrades_raw) is not list or len(upgrades_raw) > slots:
                raise fail("invalid plan upgrades")
            upgrades: list[dict] = []
            for u in upgrades_raw:
                require_dict_keys(u, {"deployment_id", "package", "version"}, name="upgrade")
                udid = require_id(u["deployment_id"], "deployment_id")
                if udid not in state.deployments:
                    raise fail("plan upgrade references unknown deployment")
                upkg = require_package(u["package"], "package")
                uver = require_version(u["version"], "version")
                upgrades.append({
                    "deployment_id": udid,
                    "package": upkg,
                    "version": uver,
                })
            state.plans[pday] = {"day": pday, "slots": slots, "upgrades": upgrades}

        return state

    def caller_for_token(self, token) -> str | None:
        """Return caller identifier ('feed', 'scanner', 'ops', 'team:<id>') or None."""
        if type(token) is not str:
            return None
        return self.token_to_caller.get(token)

    def deployment_visible(self, deployment_id: str, caller: str) -> bool:
        """Return True if deployment exists and is visible to caller."""
        dep = self.deployments.get(deployment_id)
        if dep is None:
            return False
        if type(caller) is str and caller.startswith("team:"):
            return dep["team_id"] == caller[5:]
        return True

    def advisory_exists(self, advisory_id: str) -> bool:
        """Return True if advisory_id is known."""
        return advisory_id in self.advisories

    def weight(self, exposure: dict, day: int) -> int:
        """Compute an open exposure's risk weight on day per spec section 11."""
        dep = self.deployments[exposure["deployment_id"]]
        adv = self.advisories[exposure["advisory_id"]]
        exp_mult = 10 if (adv["exploited_day"] is not None and adv["exploited_day"] <= day) else 1
        over_mult = 5 if day > exposure["fix_by"] else 1
        return dep["criticality"] * adv["severity"] * exp_mult * over_mult

    # --- Pure Validators (raise ApiError(422, "validation_failed")) ---

    @staticmethod
    def validate_release(body) -> None:
        require_dict_keys(body, {"package", "version", "day"}, name="release")
        require_package(body["package"])
        require_version(body["version"])
        require_int(body["day"], "day", 0)

    @staticmethod
    def validate_advisory(body) -> None:
        require_dict_keys(
            body,
            {"advisory_id", "package", "ranges", "severity", "likelihood", "day"},
            name="advisory",
        )
        require_id(body["advisory_id"], "advisory_id")
        require_package(body["package"])
        _validate_ranges(body["ranges"])
        require_int(body["severity"], "severity", 0, 100)
        require_int(body["likelihood"], "likelihood", 0, 1000)
        require_int(body["day"], "day", 0)

    @staticmethod
    def validate_exploited(body) -> None:
        require_dict_keys(body, {"day"}, name="exploited")
        require_int(body["day"], "day", 0)

    @staticmethod
    def validate_scan(body) -> None:
        require_dict_keys(body, {"day", "packages"}, name="scan")
        require_int(body["day"], "day", 0)
        pkgs = body["packages"]
        if type(pkgs) is not list:
            raise fail("packages must be a list")
        seen: set[str] = set()
        for item in pkgs:
            require_dict_keys(item, {"package", "version"}, name="scan package")
            pkg = require_package(item["package"])
            if pkg in seen:
                raise fail(f"duplicate package in scan: {pkg}")
            seen.add(pkg)
            require_version(item["version"])

    @staticmethod
    def validate_change(body) -> None:
        require_dict_keys(
            body,
            {"day"},
            optional={"criticality", "windows"},
            name="change",
        )
        require_int(body["day"], "day", 0)
        has_crit = "criticality" in body
        has_win = "windows" in body
        if not has_crit and not has_win:
            raise fail("change must include criticality or windows")
        if has_crit:
            require_int(body["criticality"], "criticality", 1, 5)
        if has_win:
            require_windows(body["windows"], "windows")

    @staticmethod
    def validate_token(body) -> None:
        require_dict_keys(
            body,
            {"token", "day"},
            optional={"role", "team_id"},
            name="token",
        )
        require_nonempty_str(body["token"], "token")
        require_int(body["day"], "day", 0)
        has_role = "role" in body
        has_team = "team_id" in body
        if has_role == has_team:
            raise fail("token request must include exactly one of role or team_id")
        if has_role:
            role = body["role"]
            if type(role) is not str or role not in ("feed", "scanner"):
                raise fail("role must be 'feed' or 'scanner'")
        else:
            require_id(body["team_id"], "team_id")

    @staticmethod
    def validate_plan(body) -> None:
        require_dict_keys(body, {"day", "slots"}, name="plan")
        require_int(body["day"], "day", 0)
        require_int(body["slots"], "slots", 0, 1000)

    # --- Appliers (check state, mutate on success, return (status, body)) ---

    def apply_release(self, body: dict) -> tuple[int, dict]:
        pkg = body["package"]
        ver = body["version"]
        day = body["day"]

        vset = self._release_sets.get(pkg)
        if vset is not None and ver in vset:
            raise ApiError(409, "already_released", f"{pkg} {ver} already released")

        if vset is None:
            vset = set()
            self._release_sets[pkg] = vset
            self.releases[pkg] = []
        vset.add(ver)

        vers = self.releases[pkg]
        keys = [vkey(x) for x in vers]
        idx = bisect.bisect_left(keys, vkey(ver))
        vers.insert(idx, ver)

        return (201, {"release": {"package": pkg, "version": ver, "day": day}})

    def apply_advisory(self, body: dict) -> tuple[int, dict]:
        aid = body["advisory_id"]
        if aid in self.advisories:
            raise ApiError(409, "already_exists", f"advisory {aid} already exists")

        pkg = body["package"]
        day = body["day"]
        severity = body["severity"]
        ranges = [{"introduced": r["introduced"], "fixed": r["fixed"]} for r in body["ranges"]]

        adv = {
            "advisory_id": aid,
            "package": pkg,
            "ranges": ranges,
            "severity": severity,
            "likelihood": body["likelihood"],
            "published_day": day,
            "exploited_day": None,
        }
        self.advisories[aid] = adv
        self.advisories_by_package.setdefault(pkg, []).append(aid)

        fix_by = day + _fix_window(severity)
        for did, dep in self.deployments.items():
            running_ver = dep["packages"].get(pkg)
            if running_ver is not None and in_ranges(running_ver, ranges):
                self.exposures[(did, aid)] = {
                    "deployment_id": did,
                    "advisory_id": aid,
                    "package": pkg,
                    "version": running_ver,
                    "opened_day": day,
                    "fix_by": fix_by,
                }

        return (201, {"advisory": _copy_advisory(adv)})

    def apply_exploited(self, advisory_id: str, body: dict) -> tuple[int, dict]:
        adv = self.advisories.get(advisory_id)
        if adv is None:
            raise ApiError(404, "not_found", f"advisory {advisory_id} not found")
        if adv["exploited_day"] is not None:
            raise ApiError(409, "already_exploited", f"advisory {advisory_id} already exploited")
        adv["exploited_day"] = body["day"]
        return (200, {"advisory": _copy_advisory(adv)})

    def apply_scan(self, deployment_id: str, body: dict) -> tuple[int, dict]:
        dep = self.deployments.get(deployment_id)
        if dep is None:
            raise ApiError(404, "not_found", f"deployment {deployment_id} not found")

        for item in body["packages"]:
            pkg = item["package"]
            ver = item["version"]
            if ver not in self._release_sets.get(pkg, ()):
                raise ApiError(409, "unknown_release", f"unreleased {pkg} {ver}")

        old_packages = dep["packages"]
        new_packages = {item["package"]: item["version"] for item in body["packages"]}
        day = body["day"]
        dep["packages"] = new_packages
        dep["last_scan_day"] = day

        touched = set(old_packages.keys()) | set(new_packages.keys())
        for pkg in touched:
            new_ver = new_packages.get(pkg)
            for aid in self.advisories_by_package.get(pkg, ()):
                adv = self.advisories[aid]
                key = (deployment_id, aid)
                existing = self.exposures.get(key)
                exposed = new_ver is not None and in_ranges(new_ver, adv["ranges"])
                if exposed:
                    if existing is None:
                        self.exposures[key] = {
                            "deployment_id": deployment_id,
                            "advisory_id": aid,
                            "package": pkg,
                            "version": new_ver,
                            "opened_day": day,
                            "fix_by": day + _fix_window(adv["severity"]),
                        }
                    else:
                        existing["version"] = new_ver
                elif existing is not None:
                    del self.exposures[key]

        return (200, {"deployment": _format_deployment(dep)})

    def apply_change(self, deployment_id: str, body: dict) -> tuple[int, dict]:
        dep = self.deployments.get(deployment_id)
        if dep is None:
            raise ApiError(404, "not_found", f"deployment {deployment_id} not found")
        if "criticality" in body:
            dep["criticality"] = body["criticality"]
        if "windows" in body:
            dep["windows"] = sorted(body["windows"])
        return (200, {"deployment": _format_deployment(dep)})

    def apply_token(self, body: dict) -> tuple[int, dict]:
        new_token = body["token"]
        day = body["day"]

        if "team_id" in body:
            tid = body["team_id"]
            if tid not in self.teams:
                raise ApiError(404, "not_found", f"team {tid} not found")
            if new_token in self.used_tokens:
                raise ApiError(409, "token_taken", "token already used")
            old_token = self.team_tokens[tid]
            self.token_to_caller.pop(old_token, None)
            self.team_tokens[tid] = new_token
            self.token_to_caller[new_token] = f"team:{tid}"
            self.used_tokens.add(new_token)
            return (200, {"token": {"team_id": tid, "day": day}})

        role = body["role"]
        if new_token in self.used_tokens:
            raise ApiError(409, "token_taken", "token already used")
        if role == "feed":
            old_token = self.feed_token
            self.feed_token = new_token
        else:
            old_token = self.scanner_token
            self.scanner_token = new_token
        if old_token is not None:
            self.token_to_caller.pop(old_token, None)
        self.token_to_caller[new_token] = role
        self.used_tokens.add(new_token)
        return (200, {"token": {"role": role, "day": day}})

    def apply_plan(self, body: dict) -> tuple[int, dict]:
        day = body["day"]
        slots = body["slots"]
        if day in self.plans:
            raise ApiError(409, "already_planned", f"day {day} already planned")

        from app import planner

        upgrades = planner.make_plan(self, day, slots)
        plan = {
            "day": day,
            "slots": slots,
            "upgrades": [dict(u) for u in upgrades],
        }
        self.plans[day] = plan
        return (
            201,
            {
                "plan": {
                    "day": day,
                    "slots": slots,
                    "upgrades": [dict(u) for u in upgrades],
                }
            },
        )

    # --- Reads ---

    def get_deployment(self, deployment_id: str) -> dict:
        dep = self.deployments.get(deployment_id)
        if dep is None:
            raise ApiError(404, "not_found", f"deployment {deployment_id} not found")
        return {"deployment": _format_deployment(dep)}

    def get_advisory(self, advisory_id: str) -> dict:
        adv = self.advisories.get(advisory_id)
        if adv is None:
            raise ApiError(404, "not_found", f"advisory {advisory_id} not found")
        return {"advisory": _copy_advisory(adv)}

    def list_exposures(self, caller: str, query: dict[str, str]) -> dict:
        q = query or {}

        limit = 100
        if "limit" in q:
            lim_str = q["limit"]
            if type(lim_str) is not str or ASCII_DIGITS_RE.match(lim_str) is None:
                raise fail("limit must be an integer between 1 and 500")
            limit = int(lim_str)
            if not (1 <= limit <= 500):
                raise fail("limit must be between 1 and 500")

        after_key: tuple[str, str] | None = None
        if "after" in q:
            after_str = q["after"]
            if type(after_str) is not str:
                raise fail("invalid after cursor")
            parts = after_str.split("/")
            if len(parts) != 2 or not is_valid_id(parts[0]) or not is_valid_id(parts[1]):
                raise fail("after must be <deployment_id>/<advisory_id>")
            after_key = (parts[0], parts[1])

        dep_filter: str | None = None
        if "deployment_id" in q:
            dep_filter = q["deployment_id"]
            if not self.deployment_visible(dep_filter, caller):
                raise ApiError(404, "not_found", f"deployment {dep_filter} not found")

        team_filter: str | None = None
        if type(caller) is str and caller.startswith("team:"):
            team_filter = caller[5:]

        keys = []
        for k in self.exposures:
            did, _ = k
            if dep_filter is not None and did != dep_filter:
                continue
            if team_filter is not None and self.deployments[did]["team_id"] != team_filter:
                continue
            if after_key is not None and k <= after_key:
                continue
            keys.append(k)

        keys.sort()
        has_more = len(keys) > limit
        page_keys = keys[:limit]

        exposures = []
        for k in page_keys:
            exp = self.exposures[k]
            adv = self.advisories[exp["advisory_id"]]
            exposures.append(
                {
                    "deployment_id": exp["deployment_id"],
                    "advisory_id": exp["advisory_id"],
                    "package": exp["package"],
                    "version": exp["version"],
                    "opened_day": exp["opened_day"],
                    "fix_by": exp["fix_by"],
                    "exploited": adv["exploited_day"] is not None,
                    "overdue": self.high_day > exp["fix_by"],
                }
            )

        return {"exposures": exposures, "has_more": has_more}

    def summary(self) -> dict:
        day = self.high_day
        open_exposures = len(self.exposures)
        overdue = 0
        exploited_open = 0
        risk = 0
        for exp in self.exposures.values():
            if day > exp["fix_by"]:
                overdue += 1
            adv = self.advisories[exp["advisory_id"]]
            if adv["exploited_day"] is not None:
                exploited_open += 1
            risk += self.weight(exp, day)
        return {
            "day": day,
            "open_exposures": open_exposures,
            "overdue": overdue,
            "exploited_open": exploited_open,
            "risk": risk,
        }


validate_release = State.validate_release
validate_advisory = State.validate_advisory
validate_exploited = State.validate_exploited
validate_scan = State.validate_scan
validate_change = State.validate_change
validate_token = State.validate_token
validate_plan = State.validate_plan
