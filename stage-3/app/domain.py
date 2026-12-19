"""Domain state, validation, state transitions, history, and serialization for Exposure Stage 3."""

import bisect
from collections import deque

from app import versions
from app.errors import ApiError
from app.validate import (
    ASCII_DIGITS_RE,
    fail,
    is_valid_id,
    require_dict_keys,
    require_ecosystem,
    require_id,
    require_int,
    require_nonempty_str,
    require_package,
    require_range,
    require_version,
    require_windows,
)

PkgKey = tuple[str, str]
ReqList = list[tuple[PkgKey, dict]]
# Immutable history snapshots for compact memory and fast bisect reads:
#   exposure snapshot: (version, via_tuple, opened_day, fix_by)
#   deployment snapshot: (criticality, windows_tuple, ((eco, pkg, ver), ...), last_scan_day)
ExpSnap = tuple[str, tuple[str, ...], int, int]
DepSnap = tuple[int, tuple[int, ...], tuple[tuple[str, str, str], ...], int | None]


def _fix_window(severity: int) -> int:
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180


def _eco_of(obj: dict) -> str:
    return obj["ecosystem"] if "ecosystem" in obj else "plain"


def _copy_advisory(adv: dict) -> dict:
    return {
        "advisory_id": adv["advisory_id"],
        "ecosystem": adv["ecosystem"],
        "package": adv["package"],
        "ranges": [{"introduced": r["introduced"], "fixed": r["fixed"]} for r in adv["ranges"]],
        "severity": adv["severity"],
        "likelihood": adv["likelihood"],
        "published_day": adv["published_day"],
        "exploited_day": adv["exploited_day"],
    }


def _copy_requires_out(reqs: ReqList) -> list[dict]:
    return [
        {
            "package": dep_pk[1],
            "range": {"introduced": rng["introduced"], "fixed": rng["fixed"]},
        }
        for dep_pk, rng in reqs
    ]


def _format_deployment(dep: dict) -> dict:
    return {
        "deployment_id": dep["deployment_id"],
        "team_id": dep["team_id"],
        "criticality": dep["criticality"],
        "windows": list(dep["windows"]),
        "packages": [
            {"ecosystem": pk[0], "package": pk[1], "version": dep["packages"][pk]}
            for pk in sorted(dep["packages"])
        ],
        "last_scan_day": dep["last_scan_day"],
    }


def _make_dep_snap(dep: dict) -> DepSnap:
    pkgs_tuple = tuple(
        (pk[0], pk[1], dep["packages"][pk])
        for pk in sorted(dep["packages"])
    )
    return (dep["criticality"], tuple(dep["windows"]), pkgs_tuple, dep["last_scan_day"])


def _format_dep_snap(deployment_id: str, team_id: str, snap: DepSnap) -> dict:
    crit, wins, pkgs_tuple, last_scan = snap
    return {
        "deployment_id": deployment_id,
        "team_id": team_id,
        "criticality": crit,
        "windows": list(wins),
        "packages": [
            {"ecosystem": eco, "package": pkg, "version": ver}
            for eco, pkg, ver in pkgs_tuple
        ],
        "last_scan_day": last_scan,
    }


def _make_exp_snap(exp: dict) -> ExpSnap:
    return (exp["version"], tuple(exp["via"]), exp["opened_day"], exp["fix_by"])


def _validate_ranges(ranges, eco: str = "plain") -> list[dict]:
    if type(ranges) is not list or not (1 <= len(ranges) <= 10):
        raise fail("ranges must be a list of 1 to 10 items")
    return [require_range(item, eco, name="range") for item in ranges]


def _validate_requires(raw_reqs, eco: str, own_pkg: str) -> ReqList:
    if type(raw_reqs) is not list or len(raw_reqs) > 10:
        raise fail("requires must be a list of at most 10 items")
    seen: set[str] = set()
    cleaned: ReqList = []
    for item in raw_reqs:
        require_dict_keys(item, {"package", "range"}, name="requirement")
        dep_pkg = require_package(item["package"], "requirement package")
        if dep_pkg == own_pkg:
            raise fail("release cannot require its own package")
        if dep_pkg in seen:
            raise fail(f"duplicate package in requires: {dep_pkg}")
        seen.add(dep_pkg)
        rng = require_range(item["range"], eco, name="requirement range")
        cleaned.append(((eco, dep_pkg), rng))
    return cleaned


def _count_plan_slots(upgrades: list[dict]) -> int:
    slots_used = 0
    shared: set[tuple[str, str, object]] = set()
    for u in upgrades:
        eco = u["ecosystem"]
        if eco == "plain":
            slots_used += 1
        else:
            key = (eco, u["package"], versions.canon(eco, u["version"]))
            if key not in shared:
                shared.add(key)
                slots_used += 1
    return slots_used


def _record_hist(hist: dict, key, day: int, val) -> None:
    entry = hist.get(key)
    if entry is None:
        hist[key] = ([day], [val])
        return
    days, vals = entry
    if days[-1] == day:
        vals[-1] = val
    else:
        days.append(day)
        vals.append(val)


def _lookup_hist(hist: dict, key, day: int):
    entry = hist.get(key)
    if entry is None:
        return None
    days, vals = entry
    idx = bisect.bisect_right(days, day) - 1
    if idx < 0:
        return None
    return vals[idx]


class State:
    """In-memory state for the Exposure Stage 3 service."""

    def __init__(self) -> None:
        self.high_day: int = 0
        self.history_floor: int = 0
        self.deployments: dict[str, dict] = {}
        self.releases: dict[PkgKey, list[str]] = {}
        self._release_canons: dict[PkgKey, dict[object, str]] = {}
        self.requires: dict[tuple[PkgKey, object], ReqList] = {}
        self.yanked: dict[PkgKey, set[object]] = {}
        self.freezes: dict[str, list[tuple[int, int]]] = {}
        self.advisories: dict[str, dict] = {}
        self.advisories_by_package: dict[PkgKey, list[str]] = {}
        self.exposures: dict[tuple[str, str], dict] = {}
        self._dep_exposures: dict[str, set[str]] = {}
        self.plans: dict[int, dict] = {}

        # Append-only history for as_of reads: key -> (days_list, vals_list)
        self._exp_history: dict[tuple[str, str], tuple[list[int], list[ExpSnap | None]]] = {}
        self._dep_history: dict[str, tuple[list[int], list[DepSnap]]] = {}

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
            dep = {
                "deployment_id": did,
                "team_id": tid,
                "criticality": crit,
                "windows": windows,
                "packages": {},
                "last_scan_day": None,
            }
            state.deployments[did] = dep
            _record_hist(state._dep_history, did, 0, _make_dep_snap(dep))

        return state

    def to_dict(self) -> dict:
        """Serialize complete stage-3 state into a JSON-safe dictionary."""
        requires_out = []
        for (pk, c), reqs in sorted(
            self.requires.items(),
            key=lambda item: (item[0][0], versions.sort_key(item[0][0][0], self._release_canons[item[0][0]][item[0][1]])),
        ):
            if not reqs:
                continue
            ver_text = self._release_canons[pk][c]
            requires_out.append({
                "ecosystem": pk[0],
                "package": pk[1],
                "version": ver_text,
                "requires": _copy_requires_out(reqs),
            })

        yanked_out = []
        for pk in sorted(self.yanked):
            yset = self.yanked[pk]
            if not yset:
                continue
            cmap = self._release_canons.get(pk, {})
            vers = sorted((cmap[c] for c in yset), key=lambda v: versions.sort_key(pk[0], v))
            yanked_out.append({"ecosystem": pk[0], "package": pk[1], "versions": vers})

        freezes_out = []
        for did in sorted(self.freezes):
            for frm, until in sorted(self.freezes[did]):
                freezes_out.append({"deployment_id": did, "from": frm, "until": until})

        exp_hist_out = []
        for k in sorted(self._exp_history):
            days, vals = self._exp_history[k]
            entries = []
            for d, v in zip(days, vals):
                if v is None:
                    entries.append([d, None])
                else:
                    ver, via_t, opened, fix_by = v
                    entries.append([d, [ver, list(via_t), opened, fix_by]])
            exp_hist_out.append({
                "deployment_id": k[0],
                "advisory_id": k[1],
                "entries": entries,
            })

        dep_hist_out = []
        for did in sorted(self._dep_history):
            days, vals = self._dep_history[did]
            entries = []
            for d, v in zip(days, vals):
                crit, wins, pkgs_t, last_scan = v
                entries.append([d, [crit, list(wins), [list(p) for p in pkgs_t], last_scan]])
            dep_hist_out.append({
                "deployment_id": did,
                "entries": entries,
            })

        return {
            "version": 3,
            "high_day": self.high_day,
            "history_floor": self.history_floor,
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
                    "packages": [
                        {"ecosystem": pk[0], "package": pk[1], "version": dep["packages"][pk]}
                        for pk in sorted(dep["packages"])
                    ],
                    "last_scan_day": dep["last_scan_day"],
                }
                for dep in (self.deployments[did] for did in sorted(self.deployments))
            ],
            "releases": [
                {"ecosystem": pk[0], "package": pk[1], "versions": list(self.releases[pk])}
                for pk in sorted(self.releases)
            ],
            "requires": requires_out,
            "yanked": yanked_out,
            "freezes": freezes_out,
            "advisories": [
                _copy_advisory(self.advisories[aid])
                for aid in sorted(self.advisories)
            ],
            "exposures": [
                {**self.exposures[k], "via": list(self.exposures[k]["via"])}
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
            "exp_history": exp_hist_out,
            "dep_history": dep_hist_out,
        }

    @classmethod
    def from_dict(cls, d) -> "State":
        """Reconstruct and validate a stage-3 State from a to_dict() payload."""
        require_dict_keys(
            d,
            {
                "version",
                "high_day",
                "history_floor",
                "feed_token",
                "scanner_token",
                "ops_token",
                "teams",
                "used_tokens",
                "deployments",
                "releases",
                "requires",
                "yanked",
                "freezes",
                "advisories",
                "exposures",
                "plans",
                "exp_history",
                "dep_history",
            },
            name="state",
        )
        if require_int(d["version"], "version", 3, 3) != 3:
            raise fail("unsupported state version")
        high_day = require_int(d["high_day"], "high_day", 0)
        history_floor = require_int(d["history_floor"], "history_floor", 0, high_day)

        state = cls()
        state.high_day = high_day
        state.history_floor = history_floor

        feed_tok = d["feed_token"]
        scanner_tok = d["scanner_token"]
        ops_tok = d["ops_token"]
        teams_raw = d["teams"]
        used_raw = d["used_tokens"]
        deps_raw = d["deployments"]
        releases_raw = d["releases"]
        requires_raw = d["requires"]
        yanked_raw = d["yanked"]
        freezes_raw = d["freezes"]
        advs_raw = d["advisories"]
        exps_raw = d["exposures"]
        plans_raw = d["plans"]
        exp_hist_raw = d["exp_history"]
        dep_hist_raw = d["dep_history"]

        for name, val in (
            ("teams", teams_raw),
            ("used_tokens", used_raw),
            ("deployments", deps_raw),
            ("releases", releases_raw),
            ("requires", requires_raw),
            ("yanked", yanked_raw),
            ("freezes", freezes_raw),
            ("advisories", advs_raw),
            ("exposures", exps_raw),
            ("plans", plans_raw),
            ("exp_history", exp_hist_raw),
            ("dep_history", dep_hist_raw),
        ):
            if type(val) is not list:
                raise fail(f"{name} must be a list")

        if feed_tok is None and scanner_tok is None and ops_tok is None:
            if (
                high_day != 0
                or history_floor != 0
                or teams_raw
                or used_raw
                or deps_raw
                or releases_raw
                or requires_raw
                or yanked_raw
                or freezes_raw
                or advs_raw
                or exps_raw
                or plans_raw
                or exp_hist_raw
                or dep_hist_raw
            ):
                raise fail("empty token state cannot have data")
            return state

        cls._load_tokens_and_teams(state, feed_tok, scanner_tok, ops_tok, used_raw, teams_raw)
        cls._load_releases_stage2(state, releases_raw)

        for entry in requires_raw:
            require_dict_keys(entry, {"ecosystem", "package", "version", "requires"}, name="requires entry")
            eco = require_ecosystem(entry["ecosystem"], "requires ecosystem")
            pkg = require_package(entry["package"], "requires package")
            ver = require_version(entry["version"], eco, "requires version")
            pk = (eco, pkg)
            cmap = state._release_canons.get(pk)
            c = versions.canon(eco, ver)
            if cmap is None or c not in cmap:
                raise fail("requires references unreleased version")
            if (pk, c) in state.requires:
                raise fail("duplicate requires entry")
            reqs = _validate_requires(entry["requires"], eco, pkg)
            if reqs:
                state.requires[(pk, c)] = reqs

        cls._load_yanked_stage2(state, yanked_raw)
        cls._load_deployments_stage2(state, deps_raw, high_day)
        cls._load_freezes_stage2(state, freezes_raw)
        cls._load_advisories_stage2(state, advs_raw, high_day)

        for item in exps_raw:
            require_dict_keys(
                item,
                {"deployment_id", "advisory_id", "ecosystem", "package", "version", "via", "opened_day", "fix_by"},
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
            eco = require_ecosystem(item["ecosystem"], "exposure ecosystem")
            pkg = require_package(item["package"], "exposure package")
            if eco != adv["ecosystem"] or pkg != adv["package"]:
                raise fail("exposure package mismatch")
            ver = require_version(item["version"], eco, "exposure version")
            if state.deployments[did]["packages"].get((eco, pkg)) != ver:
                raise fail("exposure version does not match deployment")
            if not versions.in_ranges(eco, ver, adv["ranges"]):
                raise fail("exposure version is not in advisory ranges")
            via_raw = item["via"]
            if type(via_raw) is not list:
                raise fail("exposure via must be a list")
            via = [require_package(v, "via entry") for v in via_raw]
            opened = require_int(item["opened_day"], "opened_day", 0, high_day)
            fix_by = require_int(item["fix_by"], "fix_by", 0)
            if fix_by != opened + _fix_window(adv["severity"]):
                raise fail("exposure fix_by mismatch")
            state.exposures[key] = {
                "deployment_id": did,
                "advisory_id": aid,
                "ecosystem": eco,
                "package": pkg,
                "version": ver,
                "via": via,
                "opened_day": opened,
                "fix_by": fix_by,
            }
            state._dep_exposures.setdefault(did, set()).add(aid)

        cls._load_plans_stage2(state, plans_raw, high_day)

        for item in exp_hist_raw:
            require_dict_keys(item, {"deployment_id", "advisory_id", "entries"}, name="exp_history entry")
            did = require_id(item["deployment_id"], "deployment_id")
            aid = require_id(item["advisory_id"], "advisory_id")
            if did not in state.deployments or aid not in state.advisories:
                raise fail("exp_history references unknown deployment or advisory")
            key = (did, aid)
            if key in state._exp_history:
                raise fail("duplicate exp_history key")
            entries = item["entries"]
            if type(entries) is not list or len(entries) == 0:
                raise fail("exp_history entries must be a non-empty list")
            eco = state.advisories[aid]["ecosystem"]
            days: list[int] = []
            vals: list[ExpSnap | None] = []
            prev_day = -1
            for pair in entries:
                if type(pair) is not list or len(pair) != 2:
                    raise fail("invalid exp_history entry")
                eday = require_int(pair[0], "exp_history day", 0, high_day)
                if eday <= prev_day:
                    raise fail("exp_history days must be strictly increasing")
                prev_day = eday
                raw_val = pair[1]
                if raw_val is None:
                    vals.append(None)
                else:
                    if type(raw_val) is not list or len(raw_val) != 4:
                        raise fail("invalid exp_history value")
                    ver = require_version(raw_val[0], eco, "exp_history version")
                    if type(raw_val[1]) is not list:
                        raise fail("exp_history via must be a list")
                    via_t = tuple(require_package(v, "exp_history via") for v in raw_val[1])
                    opened = require_int(raw_val[2], "exp_history opened_day", 0, eday)
                    fix_by = require_int(raw_val[3], "exp_history fix_by", 0)
                    vals.append((ver, via_t, opened, fix_by))
                days.append(eday)
            state._exp_history[key] = (days, vals)

        for item in dep_hist_raw:
            require_dict_keys(item, {"deployment_id", "entries"}, name="dep_history entry")
            did = require_id(item["deployment_id"], "deployment_id")
            if did not in state.deployments:
                raise fail("dep_history references unknown deployment")
            if did in state._dep_history:
                raise fail("duplicate dep_history deployment_id")
            entries = item["entries"]
            if type(entries) is not list or len(entries) == 0:
                raise fail("dep_history entries must be a non-empty list")
            days = []
            dep_vals: list[DepSnap] = []
            prev_day = -1
            for pair in entries:
                if type(pair) is not list or len(pair) != 2:
                    raise fail("invalid dep_history entry")
                dday = require_int(pair[0], "dep_history day", 0, high_day)
                if dday <= prev_day:
                    raise fail("dep_history days must be strictly increasing")
                prev_day = dday
                raw_val = pair[1]
                if type(raw_val) is not list or len(raw_val) != 4:
                    raise fail("invalid dep_history value")
                crit = require_int(raw_val[0], "dep_history criticality", 1, 5)
                wins = tuple(require_windows(raw_val[1], "dep_history windows"))
                pkgs_raw = raw_val[2]
                if type(pkgs_raw) is not list:
                    raise fail("dep_history packages must be a list")
                pkgs_list: list[tuple[str, str, str]] = []
                for pe in pkgs_raw:
                    if type(pe) is not list or len(pe) != 3:
                        raise fail("invalid dep_history package entry")
                    peco = require_ecosystem(pe[0], "dep_history ecosystem")
                    ppkg = require_package(pe[1], "dep_history package")
                    pver = require_version(pe[2], peco, "dep_history version")
                    pkgs_list.append((peco, ppkg, pver))
                last_scan = raw_val[3]
                if last_scan is not None:
                    require_int(last_scan, "dep_history last_scan_day", 0, dday)
                days.append(dday)
                dep_vals.append((crit, wins, tuple(pkgs_list), last_scan))
            state._dep_history[did] = (days, dep_vals)

        return state

    @classmethod
    def from_stage2_dict(cls, d) -> "State":
        """Build a stage-3 State from a stage-2 to_dict() payload."""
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
                "yanked",
                "freezes",
                "advisories",
                "exposures",
                "plans",
            },
            name="stage-2 state",
        )
        if require_int(d["version"], "version", 2, 2) != 2:
            raise fail("unsupported stage-2 state version")
        high_day = require_int(d["high_day"], "high_day", 0)

        state = cls()
        state.high_day = high_day
        state.history_floor = high_day

        feed_tok = d["feed_token"]
        scanner_tok = d["scanner_token"]
        ops_tok = d["ops_token"]
        teams_raw = d["teams"]
        used_raw = d["used_tokens"]
        deps_raw = d["deployments"]
        releases_raw = d["releases"]
        yanked_raw = d["yanked"]
        freezes_raw = d["freezes"]
        advs_raw = d["advisories"]
        exps_raw = d["exposures"]
        plans_raw = d["plans"]

        for name, val in (
            ("teams", teams_raw),
            ("used_tokens", used_raw),
            ("deployments", deps_raw),
            ("releases", releases_raw),
            ("yanked", yanked_raw),
            ("freezes", freezes_raw),
            ("advisories", advs_raw),
            ("exposures", exps_raw),
            ("plans", plans_raw),
        ):
            if type(val) is not list:
                raise fail(f"{name} must be a list")

        if feed_tok is None and scanner_tok is None and ops_tok is None:
            if (
                high_day != 0
                or teams_raw
                or used_raw
                or deps_raw
                or releases_raw
                or yanked_raw
                or freezes_raw
                or advs_raw
                or exps_raw
                or plans_raw
            ):
                raise fail("empty token state cannot have data")
            return state

        cls._load_tokens_and_teams(state, feed_tok, scanner_tok, ops_tok, used_raw, teams_raw)
        cls._load_releases_stage2(state, releases_raw)
        cls._load_yanked_stage2(state, yanked_raw)
        cls._load_deployments_stage2(state, deps_raw, high_day)
        cls._load_freezes_stage2(state, freezes_raw)
        cls._load_advisories_stage2(state, advs_raw, high_day)

        for item in exps_raw:
            require_dict_keys(
                item,
                {"deployment_id", "advisory_id", "ecosystem", "package", "version", "opened_day", "fix_by"},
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
            eco = require_ecosystem(item["ecosystem"], "exposure ecosystem")
            pkg = require_package(item["package"], "exposure package")
            if eco != adv["ecosystem"] or pkg != adv["package"]:
                raise fail("exposure package mismatch")
            ver = require_version(item["version"], eco, "exposure version")
            if state.deployments[did]["packages"].get((eco, pkg)) != ver:
                raise fail("exposure version does not match deployment")
            if not versions.in_ranges(eco, ver, adv["ranges"]):
                raise fail("exposure version is not in advisory ranges")
            opened = require_int(item["opened_day"], "opened_day", 0, high_day)
            fix_by = require_int(item["fix_by"], "fix_by", 0)
            if fix_by != opened + _fix_window(adv["severity"]):
                raise fail("exposure fix_by mismatch")
            state.exposures[key] = {
                "deployment_id": did,
                "advisory_id": aid,
                "ecosystem": eco,
                "package": pkg,
                "version": ver,
                "via": [pkg],
                "opened_day": opened,
                "fix_by": fix_by,
            }
            state._dep_exposures.setdefault(did, set()).add(aid)

        cls._load_plans_stage2(state, plans_raw, high_day)
        state._seed_history_at(high_day)
        return state

    @classmethod
    def from_stage1_dict(cls, d) -> "State":
        """Build a stage-3 State from a stage-1 to_dict() payload (all packages in plain)."""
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
            name="stage-1 state",
        )
        if require_int(d["version"], "version", 1, 1) != 1:
            raise fail("unsupported stage-1 state version")
        high_day = require_int(d["high_day"], "high_day", 0)

        state = cls()
        state.high_day = high_day
        state.history_floor = high_day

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

        cls._load_tokens_and_teams(state, feed_tok, scanner_tok, ops_tok, used_raw, teams_raw)

        for pkg, vers in releases_raw.items():
            require_package(pkg, "releases package")
            if type(vers) is not list or len(vers) == 0:
                raise fail("releases list must be non-empty")
            cmap: dict[object, str] = {}
            for v in vers:
                require_version(v, "plain", "release version")
                c = versions.canon("plain", v)
                if c in cmap:
                    raise fail("duplicate release version")
                cmap[c] = v
            pk = ("plain", pkg)
            state._release_canons[pk] = cmap
            state.releases[pk] = sorted(cmap.values(), key=lambda x: versions.sort_key("plain", x))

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
            clean_pkgs: dict[PkgKey, str] = {}
            for pkg, ver in pkgs.items():
                require_package(pkg, "deployment package")
                require_version(ver, "plain", "deployment package version")
                pk = ("plain", pkg)
                if versions.canon("plain", ver) not in state._release_canons.get(pk, ()):
                    raise fail("deployment runs unreleased version")
                clean_pkgs[pk] = ver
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
            ranges = _validate_ranges(item["ranges"], "plain")
            sev = require_int(item["severity"], "severity", 0, 100)
            lik = require_int(item["likelihood"], "likelihood", 0, 1000)
            pub_day = require_int(item["published_day"], "published_day", 0, high_day)
            exp_day = item["exploited_day"]
            if exp_day is not None:
                require_int(exp_day, "exploited_day", pub_day, high_day)
            state.advisories[aid] = {
                "advisory_id": aid,
                "ecosystem": "plain",
                "package": pkg,
                "ranges": ranges,
                "severity": sev,
                "likelihood": lik,
                "published_day": pub_day,
                "exploited_day": exp_day,
            }
            state.advisories_by_package.setdefault(("plain", pkg), []).append(aid)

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
            ver = require_version(item["version"], "plain", "exposure version")
            if state.deployments[did]["packages"].get(("plain", pkg)) != ver:
                raise fail("exposure version does not match deployment")
            if not versions.in_ranges("plain", ver, adv["ranges"]):
                raise fail("exposure version is not in advisory ranges")
            opened = require_int(item["opened_day"], "opened_day", 0, high_day)
            fix_by = require_int(item["fix_by"], "fix_by", 0)
            if fix_by != opened + _fix_window(adv["severity"]):
                raise fail("exposure fix_by mismatch")
            state.exposures[key] = {
                "deployment_id": did,
                "advisory_id": aid,
                "ecosystem": "plain",
                "package": pkg,
                "version": ver,
                "via": [pkg],
                "opened_day": opened,
                "fix_by": fix_by,
            }
            state._dep_exposures.setdefault(did, set()).add(aid)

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
                uver = require_version(u["version"], "plain", "version")
                upgrades.append({
                    "deployment_id": udid,
                    "ecosystem": "plain",
                    "package": upkg,
                    "version": uver,
                })
            state.plans[pday] = {"day": pday, "slots": slots, "upgrades": upgrades}

        state._seed_history_at(high_day)
        return state

    def _seed_history_at(self, day: int) -> None:
        for did, dep in self.deployments.items():
            _record_hist(self._dep_history, did, day, _make_dep_snap(dep))
        for k, exp in self.exposures.items():
            _record_hist(self._exp_history, k, day, _make_exp_snap(exp))

    @staticmethod
    def _load_tokens_and_teams(
        state: "State",
        feed_tok,
        scanner_tok,
        ops_tok,
        used_raw: list,
        teams_raw: list,
    ) -> None:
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

    @staticmethod
    def _load_releases_stage2(state: "State", releases_raw: list) -> None:
        for entry in releases_raw:
            require_dict_keys(entry, {"ecosystem", "package", "versions"}, name="release group")
            eco = require_ecosystem(entry["ecosystem"], "release ecosystem")
            pkg = require_package(entry["package"], "releases package")
            pk = (eco, pkg)
            if pk in state.releases:
                raise fail("duplicate release package entry")
            vers = entry["versions"]
            if type(vers) is not list or len(vers) == 0:
                raise fail("releases list must be non-empty")
            cmap: dict[object, str] = {}
            for v in vers:
                require_version(v, eco, "release version")
                c = versions.canon(eco, v)
                if c in cmap:
                    raise fail("duplicate release version")
                cmap[c] = v
            state._release_canons[pk] = cmap
            state.releases[pk] = sorted(cmap.values(), key=lambda x: versions.sort_key(eco, x))

    @staticmethod
    def _load_yanked_stage2(state: "State", yanked_raw: list) -> None:
        for entry in yanked_raw:
            require_dict_keys(entry, {"ecosystem", "package", "versions"}, name="yanked group")
            eco = require_ecosystem(entry["ecosystem"], "yanked ecosystem")
            pkg = require_package(entry["package"], "yanked package")
            pk = (eco, pkg)
            if pk in state.yanked:
                raise fail("duplicate yanked package entry")
            vers = entry["versions"]
            if type(vers) is not list or len(vers) == 0:
                raise fail("yanked versions list must be non-empty")
            cmap = state._release_canons.get(pk)
            if cmap is None:
                raise fail("yanked references unknown package")
            yset: set[object] = set()
            for v in vers:
                require_version(v, eco, "yanked version")
                c = versions.canon(eco, v)
                if c not in cmap:
                    raise fail("yanked references unreleased version")
                if c in yset:
                    raise fail("duplicate yanked version")
                yset.add(c)
            state.yanked[pk] = yset

    @staticmethod
    def _load_deployments_stage2(state: "State", deps_raw: list, high_day: int) -> None:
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
            if type(pkgs) is not list:
                raise fail("deployment packages must be a list")
            clean_pkgs: dict[PkgKey, str] = {}
            for pentry in pkgs:
                require_dict_keys(pentry, {"ecosystem", "package", "version"}, name="deployment package")
                eco = require_ecosystem(pentry["ecosystem"], "deployment package ecosystem")
                pkg = require_package(pentry["package"], "deployment package")
                ver = require_version(pentry["version"], eco, "deployment package version")
                pk = (eco, pkg)
                if pk in clean_pkgs:
                    raise fail("duplicate deployment package")
                if versions.canon(eco, ver) not in state._release_canons.get(pk, ()):
                    raise fail("deployment runs unreleased version")
                clean_pkgs[pk] = ver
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

    @staticmethod
    def _load_freezes_stage2(state: "State", freezes_raw: list) -> None:
        for item in freezes_raw:
            require_dict_keys(item, {"deployment_id", "from", "until"}, name="freeze")
            did = require_id(item["deployment_id"], "deployment_id")
            if did not in state.deployments:
                raise fail("freeze references unknown deployment")
            frm = require_int(item["from"], "from", 0)
            until = require_int(item["until"], "until", frm)
            state.freezes.setdefault(did, []).append((frm, until))

    @staticmethod
    def _load_advisories_stage2(state: "State", advs_raw: list, high_day: int) -> None:
        for item in advs_raw:
            require_dict_keys(
                item,
                {
                    "advisory_id",
                    "ecosystem",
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
            eco = require_ecosystem(item["ecosystem"], "advisory ecosystem")
            pkg = require_package(item["package"], "advisory package")
            ranges = _validate_ranges(item["ranges"], eco)
            sev = require_int(item["severity"], "severity", 0, 100)
            lik = require_int(item["likelihood"], "likelihood", 0, 1000)
            pub_day = require_int(item["published_day"], "published_day", 0, high_day)
            exp_day = item["exploited_day"]
            if exp_day is not None:
                require_int(exp_day, "exploited_day", pub_day, high_day)
            state.advisories[aid] = {
                "advisory_id": aid,
                "ecosystem": eco,
                "package": pkg,
                "ranges": ranges,
                "severity": sev,
                "likelihood": lik,
                "published_day": pub_day,
                "exploited_day": exp_day,
            }
            state.advisories_by_package.setdefault((eco, pkg), []).append(aid)

    @staticmethod
    def _load_plans_stage2(state: "State", plans_raw: list, high_day: int) -> None:
        for item in plans_raw:
            require_dict_keys(item, {"day", "slots", "upgrades"}, name="plan")
            pday = require_int(item["day"], "plan day", 0, high_day)
            if pday in state.plans:
                raise fail(f"duplicate plan day: {pday}")
            slots = require_int(item["slots"], "slots", 0, 1000)
            upgrades_raw = item["upgrades"]
            if type(upgrades_raw) is not list:
                raise fail("invalid plan upgrades")
            upgrades: list[dict] = []
            seen_dep_pkg: set[tuple[str, str, str]] = set()
            for u in upgrades_raw:
                require_dict_keys(u, {"deployment_id", "ecosystem", "package", "version"}, name="upgrade")
                udid = require_id(u["deployment_id"], "deployment_id")
                if udid not in state.deployments:
                    raise fail("plan upgrade references unknown deployment")
                ueco = require_ecosystem(u["ecosystem"], "ecosystem")
                upkg = require_package(u["package"], "package")
                uver = require_version(u["version"], ueco, "version")
                dpk = (udid, ueco, upkg)
                if dpk in seen_dep_pkg:
                    raise fail("duplicate upgrade for deployment and package")
                seen_dep_pkg.add(dpk)
                upgrades.append({
                    "deployment_id": udid,
                    "ecosystem": ueco,
                    "package": upkg,
                    "version": uver,
                })
            if _count_plan_slots(upgrades) > slots:
                raise fail("plan upgrades exceed slots")
            state.plans[pday] = {"day": pday, "slots": slots, "upgrades": upgrades}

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

    def frozen(self, deployment_id: str, day: int) -> bool:
        """Return True if any freeze on deployment_id covers day (inclusive)."""
        for frm, until in self.freezes.get(deployment_id, ()):
            if frm <= day <= until:
                return True
        return False

    def needs(self, pk: PkgKey, version_text: str) -> ReqList:
        """Return list of (dep_pk, range_dict) required by the release matching version_text."""
        cmap = self._release_canons.get(pk)
        if cmap is None:
            return []
        c = versions.canon(pk[0], version_text)
        if c not in cmap:
            return []
        reqs = self.requires.get((pk, c))
        return list(reqs) if reqs else []

    def holds(self, pk: PkgKey, version_text: str | None, range_dict: dict) -> bool:
        """Return True if version_text is running (not None) and satisfies range_dict."""
        if version_text is None:
            return False
        return versions.in_ranges(pk[0], version_text, [range_dict])

    def via(self, deployment_id: str) -> dict[PkgKey, list[str]]:
        """Compute top-level package names reaching each running package on deployment_id."""
        dep = self.deployments.get(deployment_id)
        if dep is None:
            return {}
        dep_pkgs = dep["packages"]
        if not dep_pkgs:
            return {}

        adj: dict[PkgKey, list[PkgKey]] = {}
        has_parent: set[PkgKey] = set()
        for pk, ver in dep_pkgs.items():
            reqs = self.requires.get((pk, versions.canon(pk[0], ver)))
            if not reqs:
                continue
            children = []
            for dep_pk, _rng in reqs:
                if dep_pk in dep_pkgs:
                    children.append(dep_pk)
                    if dep_pk != pk:
                        has_parent.add(dep_pk)
            if children:
                adj[pk] = children

        top_levels = [pk for pk in dep_pkgs if pk not in has_parent]
        reached: dict[PkgKey, set[str]] = {pk: set() for pk in dep_pkgs}
        for top in top_levels:
            top_name = top[1]
            visited: set[PkgKey] = {top}
            queue: deque[PkgKey] = deque((top,))
            while queue:
                cur = queue.popleft()
                reached[cur].add(top_name)
                for nxt in adj.get(cur, ()):
                    if nxt not in visited:
                        visited.add(nxt)
                        queue.append(nxt)

        return {pk: sorted(names) for pk, names in reached.items()}

    def _refresh_deployment_via(self, deployment_id: str, day: int) -> None:
        aids = self._dep_exposures.get(deployment_id)
        if not aids:
            return
        via_map = self.via(deployment_id)
        for aid in aids:
            key = (deployment_id, aid)
            exp = self.exposures[key]
            new_via = via_map.get((exp["ecosystem"], exp["package"]), [])
            if exp["via"] != new_via:
                exp["via"] = new_via
                _record_hist(self._exp_history, key, day, _make_exp_snap(exp))

    def weight(self, exposure: dict, day: int) -> int:
        """Compute an open exposure's risk weight on day per spec section 11."""
        dep = self.deployments[exposure["deployment_id"]]
        adv = self.advisories[exposure["advisory_id"]]
        exp_mult = 10 if (adv["exploited_day"] is not None and adv["exploited_day"] <= day) else 1
        over_mult = 5 if day > exposure["fix_by"] else 1
        return dep["criticality"] * adv["severity"] * exp_mult * over_mult

    def _parse_as_of(self, q: dict) -> int | None:
        if "as_of" not in q:
            return None
        raw = q["as_of"]
        if type(raw) is not str or ASCII_DIGITS_RE.match(raw) is None:
            raise fail("as_of must be an integer")
        val = int(raw)
        if val < self.history_floor or val > self.high_day:
            raise fail(f"as_of must be between {self.history_floor} and {self.high_day}")
        return val

    # --- Pure Validators (raise ApiError(422, "validation_failed")) ---

    @staticmethod
    def validate_release(body) -> None:
        require_dict_keys(
            body,
            {"package", "version", "day"},
            optional={"ecosystem", "requires"},
            name="release",
        )
        eco = require_ecosystem(_eco_of(body))
        pkg = require_package(body["package"])
        require_version(body["version"], eco)
        require_int(body["day"], "day", 0)
        if "requires" in body:
            _validate_requires(body["requires"], eco, pkg)

    @staticmethod
    def validate_yank(body) -> None:
        require_dict_keys(body, {"package", "version", "day"}, optional={"ecosystem"}, name="yank")
        eco = require_ecosystem(_eco_of(body))
        require_package(body["package"])
        require_version(body["version"], eco)
        require_int(body["day"], "day", 0)

    @staticmethod
    def validate_freeze(body) -> None:
        require_dict_keys(body, {"deployment_id", "from", "until", "day"}, name="freeze")
        require_id(body["deployment_id"], "deployment_id")
        day = require_int(body["day"], "day", 0)
        frm = require_int(body["from"], "from", day)
        require_int(body["until"], "until", frm)

    @staticmethod
    def validate_advisory(body) -> None:
        require_dict_keys(
            body,
            {"advisory_id", "package", "ranges", "severity", "likelihood", "day"},
            optional={"ecosystem"},
            name="advisory",
        )
        require_id(body["advisory_id"], "advisory_id")
        eco = require_ecosystem(_eco_of(body))
        require_package(body["package"])
        _validate_ranges(body["ranges"], eco)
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
        seen: set[PkgKey] = set()
        for item in pkgs:
            require_dict_keys(item, {"package", "version"}, optional={"ecosystem"}, name="scan package")
            eco = require_ecosystem(_eco_of(item))
            pkg = require_package(item["package"])
            pk = (eco, pkg)
            if pk in seen:
                raise fail(f"duplicate package in scan: {eco} {pkg}")
            seen.add(pk)
            require_version(item["version"], eco)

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
        eco = _eco_of(body)
        pkg = body["package"]
        ver = body["version"]
        day = body["day"]
        pk = (eco, pkg)
        c = versions.canon(eco, ver)

        cmap = self._release_canons.get(pk)
        if cmap is not None and c in cmap:
            raise ApiError(409, "already_released", f"{eco} {pkg} {ver} already released")

        reqs: ReqList = []
        if "requires" in body:
            reqs = _validate_requires(body["requires"], eco, pkg)

        if cmap is None:
            cmap = {}
            self._release_canons[pk] = cmap
            self.releases[pk] = []
        cmap[c] = ver

        vers = self.releases[pk]
        keys = [versions.sort_key(eco, x) for x in vers]
        idx = bisect.bisect_left(keys, versions.sort_key(eco, ver))
        vers.insert(idx, ver)

        if reqs:
            self.requires[(pk, c)] = reqs
            # If any deployment already runs this (pk, canon), refresh its exposure via lists
            for did, dep in self.deployments.items():
                running_ver = dep["packages"].get(pk)
                if running_ver is not None and versions.canon(eco, running_ver) == c:
                    self._refresh_deployment_via(did, day)

        return (
            201,
            {
                "release": {
                    "ecosystem": eco,
                    "package": pkg,
                    "version": ver,
                    "day": day,
                    "requires": _copy_requires_out(reqs),
                }
            },
        )

    def apply_yank(self, body: dict) -> tuple[int, dict]:
        eco = _eco_of(body)
        pkg = body["package"]
        ver = body["version"]
        day = body["day"]
        pk = (eco, pkg)
        c = versions.canon(eco, ver)

        cmap = self._release_canons.get(pk)
        if cmap is None or c not in cmap:
            raise ApiError(409, "unknown_release", f"unreleased {eco} {pkg} {ver}")

        yset = self.yanked.get(pk)
        if yset is not None and c in yset:
            raise ApiError(409, "already_yanked", f"{eco} {pkg} {cmap[c]} already yanked")

        if yset is None:
            yset = set()
            self.yanked[pk] = yset
        yset.add(c)

        return (200, {"yank": {"ecosystem": eco, "package": pkg, "version": cmap[c], "day": day}})

    def apply_freeze(self, caller: str, body: dict) -> tuple[int, dict]:
        did = body["deployment_id"]
        if not self.deployment_visible(did, caller):
            raise ApiError(404, "not_found", f"deployment {did} not found")
        frm = body["from"]
        until = body["until"]
        day = body["day"]
        self.freezes.setdefault(did, []).append((frm, until))
        return (201, {"freeze": {"deployment_id": did, "from": frm, "until": until, "day": day}})

    def apply_advisory(self, body: dict) -> tuple[int, dict]:
        aid = body["advisory_id"]
        if aid in self.advisories:
            raise ApiError(409, "already_exists", f"advisory {aid} already exists")

        eco = _eco_of(body)
        pkg = body["package"]
        pk = (eco, pkg)
        day = body["day"]
        severity = body["severity"]
        ranges = [{"introduced": r["introduced"], "fixed": r["fixed"]} for r in body["ranges"]]

        adv = {
            "advisory_id": aid,
            "ecosystem": eco,
            "package": pkg,
            "ranges": ranges,
            "severity": severity,
            "likelihood": body["likelihood"],
            "published_day": day,
            "exploited_day": None,
        }
        self.advisories[aid] = adv
        self.advisories_by_package.setdefault(pk, []).append(aid)

        fix_by = day + _fix_window(severity)
        for did, dep in self.deployments.items():
            running_ver = dep["packages"].get(pk)
            if running_ver is not None and versions.in_ranges(eco, running_ver, ranges):
                via_map = self.via(did)
                exp = {
                    "deployment_id": did,
                    "advisory_id": aid,
                    "ecosystem": eco,
                    "package": pkg,
                    "version": running_ver,
                    "via": via_map.get(pk, []),
                    "opened_day": day,
                    "fix_by": fix_by,
                }
                key = (did, aid)
                self.exposures[key] = exp
                self._dep_exposures.setdefault(did, set()).add(aid)
                _record_hist(self._exp_history, key, day, _make_exp_snap(exp))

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

        new_packages: dict[PkgKey, str] = {}
        for item in body["packages"]:
            eco = _eco_of(item)
            pkg = item["package"]
            ver = item["version"]
            pk = (eco, pkg)
            if versions.canon(eco, ver) not in self._release_canons.get(pk, ()):
                raise ApiError(409, "unknown_release", f"unreleased {eco} {pkg} {ver}")
            new_packages[pk] = ver

        old_packages = dep["packages"]
        day = body["day"]
        dep["packages"] = new_packages
        dep["last_scan_day"] = day
        _record_hist(self._dep_history, deployment_id, day, _make_dep_snap(dep))

        via_map = self.via(deployment_id)
        dep_aids = self._dep_exposures.setdefault(deployment_id, set())

        touched = set(old_packages.keys()) | set(new_packages.keys())
        updated_keys: set[tuple[str, str]] = set()
        for pk in touched:
            eco, pkg = pk
            new_ver = new_packages.get(pk)
            new_via = via_map.get(pk, [])
            for aid in self.advisories_by_package.get(pk, ()):
                adv = self.advisories[aid]
                key = (deployment_id, aid)
                existing = self.exposures.get(key)
                exposed = new_ver is not None and versions.in_ranges(eco, new_ver, adv["ranges"])
                if exposed:
                    if existing is None:
                        exp = {
                            "deployment_id": deployment_id,
                            "advisory_id": aid,
                            "ecosystem": eco,
                            "package": pkg,
                            "version": new_ver,
                            "via": list(new_via),
                            "opened_day": day,
                            "fix_by": day + _fix_window(adv["severity"]),
                        }
                        self.exposures[key] = exp
                        dep_aids.add(aid)
                        _record_hist(self._exp_history, key, day, _make_exp_snap(exp))
                        updated_keys.add(key)
                    else:
                        if existing["version"] != new_ver or existing["via"] != new_via:
                            existing["version"] = new_ver
                            existing["via"] = list(new_via)
                            _record_hist(self._exp_history, key, day, _make_exp_snap(existing))
                            updated_keys.add(key)
                elif existing is not None:
                    del self.exposures[key]
                    dep_aids.discard(aid)
                    _record_hist(self._exp_history, key, day, None)
                    updated_keys.add(key)

        # Also refresh via on any other open exposure of this deployment whose upstream graph changed
        for aid in list(dep_aids):
            key = (deployment_id, aid)
            if key in updated_keys:
                continue
            exp = self.exposures[key]
            new_via = via_map.get((exp["ecosystem"], exp["package"]), [])
            if exp["via"] != new_via:
                exp["via"] = list(new_via)
                _record_hist(self._exp_history, key, day, _make_exp_snap(exp))

        return (200, {"deployment": _format_deployment(dep)})

    def apply_change(self, deployment_id: str, body: dict) -> tuple[int, dict]:
        dep = self.deployments.get(deployment_id)
        if dep is None:
            raise ApiError(404, "not_found", f"deployment {deployment_id} not found")
        if "criticality" in body:
            dep["criticality"] = body["criticality"]
        if "windows" in body:
            dep["windows"] = sorted(body["windows"])
        _record_hist(self._dep_history, deployment_id, body["day"], _make_dep_snap(dep))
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

    def get_deployment(self, deployment_id: str, query: dict[str, str] | None = None) -> dict:
        dep = self.deployments.get(deployment_id)
        if dep is None:
            raise ApiError(404, "not_found", f"deployment {deployment_id} not found")
        q = query or {}
        as_of = self._parse_as_of(q)
        if as_of is None or as_of == self.high_day:
            return {"deployment": _format_deployment(dep)}
        snap = _lookup_hist(self._dep_history, deployment_id, as_of)
        if snap is None:
            return {
                "deployment": {
                    "deployment_id": deployment_id,
                    "team_id": dep["team_id"],
                    "criticality": dep["criticality"],
                    "windows": list(dep["windows"]),
                    "packages": [],
                    "last_scan_day": None,
                }
            }
        return {"deployment": _format_dep_snap(deployment_id, dep["team_id"], snap)}

    def get_advisory(self, advisory_id: str) -> dict:
        adv = self.advisories.get(advisory_id)
        if adv is None:
            raise ApiError(404, "not_found", f"advisory {advisory_id} not found")
        return {"advisory": _copy_advisory(adv)}

    def list_exposures(self, caller: str, query: dict[str, str] | None = None) -> dict:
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

        as_of = self._parse_as_of(q)

        eco_filter: str | None = None
        if "ecosystem" in q:
            eco_filter = require_ecosystem(q["ecosystem"], "ecosystem")

        dep_filter: str | None = None
        if "deployment_id" in q:
            dep_filter = q["deployment_id"]
            if not self.deployment_visible(dep_filter, caller):
                raise ApiError(404, "not_found", f"deployment {dep_filter} not found")

        team_filter: str | None = None
        if type(caller) is str and caller.startswith("team:"):
            team_filter = caller[5:]

        if as_of is None or as_of == self.high_day:
            day = self.high_day
            keys = []
            for k, exp in self.exposures.items():
                did, _ = k
                if dep_filter is not None and did != dep_filter:
                    continue
                if team_filter is not None and self.deployments[did]["team_id"] != team_filter:
                    continue
                if eco_filter is not None and exp["ecosystem"] != eco_filter:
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
                        "ecosystem": exp["ecosystem"],
                        "package": exp["package"],
                        "version": exp["version"],
                        "via": list(exp["via"]),
                        "opened_day": exp["opened_day"],
                        "fix_by": exp["fix_by"],
                        "exploited": adv["exploited_day"] is not None and adv["exploited_day"] <= day,
                        "overdue": day > exp["fix_by"],
                    }
                )
            return {"exposures": exposures, "has_more": has_more}

        # Historical read at end of day `as_of`
        matched: list[tuple[tuple[str, str], ExpSnap]] = []
        for k, (days, vals) in self._exp_history.items():
            did, aid = k
            if dep_filter is not None and did != dep_filter:
                continue
            if team_filter is not None and self.deployments[did]["team_id"] != team_filter:
                continue
            if after_key is not None and k <= after_key:
                continue
            adv = self.advisories[aid]
            if eco_filter is not None and adv["ecosystem"] != eco_filter:
                continue
            idx = bisect.bisect_right(days, as_of) - 1
            if idx < 0:
                continue
            snap = vals[idx]
            if snap is None:
                continue
            matched.append((k, snap))

        matched.sort(key=lambda item: item[0])
        has_more = len(matched) > limit
        page = matched[:limit]

        exposures = []
        for (did, aid), (ver, via_t, opened, fix_by) in page:
            adv = self.advisories[aid]
            exposures.append(
                {
                    "deployment_id": did,
                    "advisory_id": aid,
                    "ecosystem": adv["ecosystem"],
                    "package": adv["package"],
                    "version": ver,
                    "via": list(via_t),
                    "opened_day": opened,
                    "fix_by": fix_by,
                    "exploited": adv["exploited_day"] is not None and adv["exploited_day"] <= as_of,
                    "overdue": as_of > fix_by,
                }
            )
        return {"exposures": exposures, "has_more": has_more}

    def summary(self, query: dict[str, str] | None = None) -> dict:
        q = query or {}
        as_of = self._parse_as_of(q)
        if as_of is None or as_of == self.high_day:
            day = self.high_day
            open_exposures = len(self.exposures)
            overdue = 0
            exploited_open = 0
            risk = 0
            for exp in self.exposures.values():
                if day > exp["fix_by"]:
                    overdue += 1
                adv = self.advisories[exp["advisory_id"]]
                if adv["exploited_day"] is not None and adv["exploited_day"] <= day:
                    exploited_open += 1
                risk += self.weight(exp, day)
            return {
                "day": day,
                "open_exposures": open_exposures,
                "overdue": overdue,
                "exploited_open": exploited_open,
                "risk": risk,
            }

        # Historical summary at end of day `as_of`
        crit_at: dict[str, int] = {}
        for did, dep in self.deployments.items():
            snap = _lookup_hist(self._dep_history, did, as_of)
            crit_at[did] = snap[0] if snap is not None else dep["criticality"]

        open_exposures = 0
        overdue = 0
        exploited_open = 0
        risk = 0
        for (did, aid), (days, vals) in self._exp_history.items():
            idx = bisect.bisect_right(days, as_of) - 1
            if idx < 0:
                continue
            snap = vals[idx]
            if snap is None:
                continue
            _ver, _via_t, _opened, fix_by = snap
            open_exposures += 1
            adv = self.advisories[aid]
            is_exp = adv["exploited_day"] is not None and adv["exploited_day"] <= as_of
            is_over = as_of > fix_by
            if is_over:
                overdue += 1
            if is_exp:
                exploited_open += 1
            risk += crit_at[did] * adv["severity"] * (10 if is_exp else 1) * (5 if is_over else 1)

        return {
            "day": as_of,
            "open_exposures": open_exposures,
            "overdue": overdue,
            "exploited_open": exploited_open,
            "risk": risk,
        }


validate_release = State.validate_release
validate_yank = State.validate_yank
validate_freeze = State.validate_freeze
validate_advisory = State.validate_advisory
validate_exploited = State.validate_exploited
validate_scan = State.validate_scan
validate_change = State.validate_change
validate_token = State.validate_token
validate_plan = State.validate_plan
