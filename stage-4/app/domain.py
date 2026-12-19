"""Domain state, validation, state transitions, timelines, history, and serialization for Exposure Stage 4."""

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
#   exposure snapshot: (version, via_tuple, opened_day, fix_by_at_record_time)
#     Note: fix_by is ALWAYS recomputed at read time from severity on the day read.
#   deployment snapshot: (criticality, windows_tuple, ((eco, pkg, ver), ...), last_scan_day)
ExpSnap = tuple[str, tuple[str, ...], int, int]
DepSnap = tuple[int, tuple[int, ...], tuple[tuple[str, str, str], ...], int | None]
# Advisory event: (day, seq, kind, ranges_or_none, severity_or_none)
#   kind in ("pub", "amend", "withdraw")
AdvEvent = tuple[int, int, str, list[dict] | None, int | None]
# Scan entry: (day, seq, packages_dict)
ScanEntry = tuple[int, int, dict[PkgKey, str]]
# Deployment change entry: (day, seq, criticality_or_none, windows_or_none)
ChangeEntry = tuple[int, int, int | None, tuple[int, ...] | None]
# Acceptance entry: (from_day, until_day, seq)
AccEntry = tuple[int, int, int]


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


def _copy_ranges(ranges: list[dict]) -> list[dict]:
    return [{"introduced": r["introduced"], "fixed": r["fixed"]} for r in ranges]


def _copy_advisory(adv: dict) -> dict:
    return {
        "advisory_id": adv["advisory_id"],
        "ecosystem": adv["ecosystem"],
        "package": adv["package"],
        "ranges": _copy_ranges(adv["ranges"]),
        "severity": adv["severity"],
        "likelihood": adv["likelihood"],
        "published_day": adv["published_day"],
        "exploited_day": adv["exploited_day"],
        "amended_day": adv["amended_day"],
        "withdrawn_day": adv["withdrawn_day"],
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


def _make_dep_snap_raw(crit: int, windows: list[int] | tuple[int, ...], pkgs: dict[PkgKey, str], last_scan: int | None) -> DepSnap:
    pks = sorted(pkgs)
    pkgs_tuple = tuple([(pk[0], pk[1], pkgs[pk]) for pk in pks])
    return (crit, tuple(windows), pkgs_tuple, last_scan)


def _make_dep_snap(dep: dict) -> DepSnap:
    return _make_dep_snap_raw(dep["criticality"], dep["windows"], dep["packages"], dep["last_scan_day"])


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


def _validate_ranges_shape(ranges) -> None:
    """Validate ranges structure without needing the advisory's ecosystem."""
    if type(ranges) is not list or not (1 <= len(ranges) <= 10):
        raise fail("ranges must be a list of 1 to 10 items")
    for item in ranges:
        require_dict_keys(item, {"introduced", "fixed"}, name="range")
        intro = item["introduced"]
        fixed = item["fixed"]
        if intro is not None and type(intro) is not str:
            raise fail("introduced must be a string or null")
        if fixed is not None and type(fixed) is not str:
            raise fail("fixed must be a string or null")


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
    elif day > days[-1]:
        days.append(day)
        vals.append(val)
    else:
        idx = bisect.bisect_left(days, day)
        if idx < len(days) and days[idx] == day:
            vals[idx] = val
        else:
            days.insert(idx, day)
            vals.insert(idx, val)


def _lookup_hist(hist: dict, key, day: int):
    entry = hist.get(key)
    if entry is None:
        return None
    days, vals = entry
    idx = bisect.bisect_right(days, day) - 1
    if idx < 0:
        return None
    return vals[idx]


def _truncate_hist_before(hist: dict, key, day: int) -> None:
    entry = hist.get(key)
    if entry is None:
        return
    days, vals = entry
    idx = bisect.bisect_left(days, day)
    if idx == 0:
        del hist[key]
    elif idx < len(days):
        del days[idx:]
        del vals[idx:]


def _adv_state_at(events: list[AdvEvent], day: int, cut_seq: int | None) -> tuple[bool, list[dict] | None, int | None]:
    """Return (active, ranges, severity) for advisory at end of day under cut_seq."""
    active = False
    ranges: list[dict] | None = None
    severity: int | None = None
    for eday, eseq, kind, eranges, esev in events:
        if eday > day:
            break
        if cut_seq is not None and eseq >= cut_seq:
            continue
        if kind == "pub":
            active = True
            ranges = eranges
            severity = esev
        elif kind == "amend":
            if eranges is not None:
                ranges = eranges
            if esev is not None:
                severity = esev
        elif kind == "withdraw":
            active = False
            ranges = None
    return active, ranges, severity


def _pkgs_from_dep_snap(snap: DepSnap | None) -> dict[PkgKey, str]:
    if snap is None:
        return {}
    return {(eco, pkg): ver for eco, pkg, ver in snap[2]}


def _adv_events_to_json(events: list[AdvEvent]) -> list[list]:
    out = []
    for eday, eseq, kind, eranges, esev in events:
        out.append([
            eday,
            eseq,
            kind,
            _copy_ranges(eranges) if eranges is not None else None,
            esev,
        ])
    return out


def _validate_exp_hist_raw(exp_hist_raw: list, state: "State", high_day: int, name: str = "exp_history") -> dict[tuple[str, str], tuple[list[int], list[ExpSnap | None]]]:
    result: dict[tuple[str, str], tuple[list[int], list[ExpSnap | None]]] = {}
    for item in exp_hist_raw:
        require_dict_keys(item, {"deployment_id", "advisory_id", "entries"}, name=f"{name} entry")
        did = require_id(item["deployment_id"], "deployment_id")
        aid = require_id(item["advisory_id"], "advisory_id")
        if did not in state.deployments or aid not in state.advisories:
            raise fail(f"{name} references unknown deployment or advisory")
        key = (did, aid)
        if key in result:
            raise fail(f"duplicate {name} key")
        entries = item["entries"]
        if type(entries) is not list or len(entries) == 0:
            raise fail(f"{name} entries must be a non-empty list")
        eco = state.advisories[aid]["ecosystem"]
        days: list[int] = []
        vals: list[ExpSnap | None] = []
        prev_day = -1
        for pair in entries:
            if type(pair) is not list or len(pair) != 2:
                raise fail(f"invalid {name} entry")
            eday = require_int(pair[0], f"{name} day", 0, high_day)
            if eday <= prev_day:
                raise fail(f"{name} days must be strictly increasing")
            prev_day = eday
            raw_val = pair[1]
            if raw_val is None:
                vals.append(None)
            else:
                if type(raw_val) is not list or len(raw_val) != 4:
                    raise fail(f"invalid {name} value")
                ver = require_version(raw_val[0], eco, f"{name} version")
                if type(raw_val[1]) is not list:
                    raise fail(f"{name} via must be a list")
                via_t = tuple(require_package(v, f"{name} via") for v in raw_val[1])
                opened = require_int(raw_val[2], f"{name} opened_day", 0, eday)
                fix_by = require_int(raw_val[3], f"{name} fix_by", 0)
                vals.append((ver, via_t, opened, fix_by))
            days.append(eday)
        result[key] = (days, vals)
    return result


def _validate_dep_hist_raw(dep_hist_raw: list, state: "State", high_day: int, name: str = "dep_history") -> dict[str, tuple[list[int], list[DepSnap]]]:
    result: dict[str, tuple[list[int], list[DepSnap]]] = {}
    for item in dep_hist_raw:
        require_dict_keys(item, {"deployment_id", "entries"}, name=f"{name} entry")
        did = require_id(item["deployment_id"], "deployment_id")
        if did not in state.deployments:
            raise fail(f"{name} references unknown deployment")
        if did in result:
            raise fail(f"duplicate {name} deployment_id")
        entries = item["entries"]
        if type(entries) is not list or len(entries) == 0:
            raise fail(f"{name} entries must be a non-empty list")
        days: list[int] = []
        dep_vals: list[DepSnap] = []
        prev_day = -1
        for pair in entries:
            if type(pair) is not list or len(pair) != 2:
                raise fail(f"invalid {name} entry")
            dday = require_int(pair[0], f"{name} day", 0, high_day)
            if dday <= prev_day:
                raise fail(f"{name} days must be strictly increasing")
            prev_day = dday
            raw_val = pair[1]
            if type(raw_val) is not list or len(raw_val) != 4:
                raise fail(f"invalid {name} value")
            crit = require_int(raw_val[0], f"{name} criticality", 1, 5)
            wins = tuple(require_windows(raw_val[1], f"{name} windows"))
            pkgs_raw = raw_val[2]
            if type(pkgs_raw) is not list:
                raise fail(f"{name} packages must be a list")
            pkgs_list: list[tuple[str, str, str]] = []
            for pe in pkgs_raw:
                if type(pe) is not list or len(pe) != 3:
                    raise fail(f"invalid {name} package entry")
                peco = require_ecosystem(pe[0], f"{name} ecosystem")
                ppkg = require_package(pe[1], f"{name} package")
                pver = require_version(pe[2], peco, f"{name} version")
                pkgs_list.append((peco, ppkg, pver))
            last_scan = raw_val[3]
            if last_scan is not None:
                require_int(last_scan, f"{name} last_scan_day", 0, dday)
            days.append(dday)
            dep_vals.append((crit, wins, tuple(pkgs_list), last_scan))
        result[did] = (days, dep_vals)
    return result


def _dump_exp_hist(hist: dict[tuple[str, str], tuple[list[int], list[ExpSnap | None]]]) -> list[dict]:
    out = []
    for k in sorted(hist):
        days, vals = hist[k]
        entries = []
        for d, v in zip(days, vals):
            if v is None:
                entries.append([d, None])
            else:
                ver, via_t, opened, fix_by = v
                entries.append([d, [ver, list(via_t), opened, fix_by]])
        out.append({"deployment_id": k[0], "advisory_id": k[1], "entries": entries})
    return out


def _dump_dep_hist(hist: dict[str, tuple[list[int], list[DepSnap]]]) -> list[dict]:
    out = []
    for did in sorted(hist):
        days, vals = hist[did]
        entries = []
        for d, v in zip(days, vals):
            crit, wins, pkgs_t, last_scan = v
            entries.append([d, [crit, list(wins), [list(p) for p in pkgs_t], last_scan]])
        out.append({"deployment_id": did, "entries": entries})
    return out


class State:
    """In-memory state for the Exposure Stage 4 service."""

    def __init__(self) -> None:
        self.high_day: int = 0
        self.history_floor: int = 0
        self.scan_floor: int = 0
        self.known_floor: int = 0
        self.seq: int = 0
        self._pending_seq: int | None = None
        # Strictly increasing day values where high_day rose, paired with the
        # seq of the FIRST accepted request with that day.
        self._day_cut_days: list[int] = []
        self._day_cut_seqs: list[int] = []

        # Baseline day when imported from a stage-1/2/3 export, else None.
        self._base_day: int | None = None
        self._base_exp_history: dict[tuple[str, str], tuple[list[int], list[ExpSnap | None]]] = {}
        self._base_dep_history: dict[str, tuple[list[int], list[DepSnap]]] = {}

        self.deployments: dict[str, dict] = {}
        self.releases: dict[PkgKey, list[str]] = {}
        self._release_canons: dict[PkgKey, dict[object, str]] = {}
        self.requires: dict[tuple[PkgKey, object], ReqList] = {}
        self.yanked: dict[PkgKey, set[object]] = {}
        self.freezes: dict[str, list[tuple[int, int]]] = {}
        self.advisories: dict[str, dict] = {}
        # Active (non-withdrawn) advisories by package — planner reads this.
        self.advisories_by_package: dict[PkgKey, list[str]] = {}
        # All advisories ever published (including withdrawn) for timeline/history rebuilds.
        self._all_advs_by_package: dict[PkgKey, list[str]] = {}
        self._adv_events: dict[str, list[AdvEvent]] = {}
        self._adv_meta: dict[str, tuple[int, int | None, int | None]] = {}  # aid -> (pub_seq, exp_seq, withdrawn_seq)

        # Per-deployment timelines ordered by (day, seq)
        self._dep_scans: dict[str, list[ScanEntry]] = {}
        self._dep_scan_keys: dict[str, list[tuple[int, int]]] = {}
        self._dep_changes: dict[str, list[ChangeEntry]] = {}
        self._dep_init: dict[str, tuple[int, tuple[int, ...]]] = {}

        # Acceptances: (deployment_id, advisory_id) -> [(from_day, until_day, seq), ...]
        self._acceptances: dict[tuple[str, str], list[AccEntry]] = {}

        self.exposures: dict[tuple[str, str], dict] = {}
        self._dep_exposures: dict[str, set[str]] = {}
        self._dep_exp_hist_aids: dict[str, set[str]] = {}
        self.plans: dict[int, dict] = {}

        # Incremental end-of-day history for the current view (cut_seq=None):
        #   key -> (days_list, vals_list)
        self._exp_history: dict[tuple[str, str], tuple[list[int], list[ExpSnap | None]]] = {}
        self._dep_history: dict[str, tuple[list[int], list[DepSnap]]] = {}

        self.teams: set[str] = set()
        self.team_tokens: dict[str, str] = {}
        self.feed_token: str | None = None
        self.scanner_token: str | None = None
        self.ops_token: str | None = None
        self.token_to_caller: dict[str, str] = {}
        self.used_tokens: set[str] = set()

    # --- Sequence and cut bookkeeping ---

    def _claim_seq(self) -> int:
        self.seq += 1
        self._pending_seq = self.seq
        return self.seq

    def note_accepted(self, day: int) -> None:
        """Record an accepted 200/201 keyed write on day for seq/cut/high_day tracking."""
        if self._pending_seq is not None:
            s = self._pending_seq
            self._pending_seq = None
        else:
            self.seq += 1
            s = self.seq
        if day > self.high_day:
            self._day_cut_days.append(day)
            self._day_cut_seqs.append(s)
            self.high_day = day

    def _cut_for_known(self, known: int | None) -> int | None:
        if known is None:
            return None
        idx = bisect.bisect_right(self._day_cut_days, known)
        if idx >= len(self._day_cut_seqs):
            return None
        return self._day_cut_seqs[idx]

    def _dep_has_late_scan_after(self, did: str, read_day: int, cut_seq: int) -> bool:
        keys = self._dep_scan_keys.get(did)
        if not keys:
            return False
        idx = bisect.bisect_right(keys, (read_day, 1 << 62))
        for i in range(idx - 1, -1, -1):
            if keys[i][1] >= cut_seq:
                return True
        return False

    def _dep_pkgs_at(self, did: str, read_day: int, cut_seq: int | None) -> dict[PkgKey, str]:
        if cut_seq is None or not self._dep_has_late_scan_after(did, read_day, cut_seq):
            snap = _lookup_hist(self._dep_history, did, read_day)
            return _pkgs_from_dep_snap(snap)
        if self._base_day is not None and read_day < self._base_day:
            snap = _lookup_hist(self._base_dep_history, did, read_day)
            return _pkgs_from_dep_snap(snap)
        pkgs: dict[PkgKey, str] = {}
        if self._base_day is not None:
            base_snap = _lookup_hist(self._base_dep_history, did, self._base_day)
            pkgs = _pkgs_from_dep_snap(base_snap)
        scans = self._dep_scans.get(did)
        if scans:
            for sday, sseq, spkgs in scans:
                if sday > read_day:
                    break
                if sseq < cut_seq:
                    pkgs = spkgs
        return pkgs

    def _dep_crit_at(self, did: str, read_day: int, cut_seq: int | None) -> int:
        if cut_seq is None:
            snap = _lookup_hist(self._dep_history, did, read_day)
            return snap[0] if snap is not None else self.deployments[did]["criticality"]
        crit = self._dep_init[did][0] if did in self._dep_init else self.deployments[did]["criticality"]
        for cday, cseq, ccrit, _cwins in self._dep_changes.get(did, ()):
            if cday > read_day:
                break
            if cseq < cut_seq and ccrit is not None:
                crit = ccrit
        return crit

    def _register_exp_hist_key(self, did: str, aid: str) -> None:
        self._dep_exp_hist_aids.setdefault(did, set()).add(aid)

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
            state._dep_init[did] = (crit, tuple(windows))
            _record_hist(state._dep_history, did, 0, _make_dep_snap(dep))

        return state

    def _rebuild_dep_history_all(self) -> None:
        """Reconstruct _dep_history for every deployment from base_dep_history, dep_init, dep_scans, and dep_changes."""
        dep_history = self._dep_history
        dep_history.clear()
        base_day = self._base_day
        base_dep_history = self._base_dep_history
        dep_init = self._dep_init
        dep_scans = self._dep_scans
        dep_changes = self._dep_changes

        for did in self.deployments:
            if base_day is not None and did in base_dep_history:
                bds, bvs = base_dep_history[did]
                dep_history[did] = (list(bds), list(bvs))
                last_snap = bvs[-1]
                cur_crit = last_snap[0]
                cur_wins = last_snap[1]
                cur_pkgs = _pkgs_from_dep_snap(last_snap)
                cur_last_scan = last_snap[3]
            else:
                cur_crit, cur_wins = dep_init[did]
                cur_pkgs = {}
                cur_last_scan = None
                _record_hist(dep_history, did, 0, _make_dep_snap_raw(cur_crit, cur_wins, cur_pkgs, cur_last_scan))

            scans = dep_scans.get(did)
            changes = dep_changes.get(did)
            if not scans and not changes:
                continue
            if not changes:
                # Fast path: only scans (already sorted by (day, seq))
                days, vals = dep_history[did]
                for sday, _sseq, spkgs in scans:
                    if cur_last_scan is None or sday > cur_last_scan:
                        cur_last_scan = sday
                    snap = _make_dep_snap_raw(cur_crit, cur_wins, spkgs, cur_last_scan)
                    if days[-1] == sday:
                        vals[-1] = snap
                    elif sday > days[-1]:
                        days.append(sday)
                        vals.append(snap)
                    else:
                        idx = bisect.bisect_left(days, sday)
                        if idx < len(days) and days[idx] == sday:
                            vals[idx] = snap
                        else:
                            days.insert(idx, sday)
                            vals.insert(idx, snap)
                continue

            ev_list: list[tuple[int, int, int, object]] = []
            if scans:
                for sday, sseq, spkgs in scans:
                    ev_list.append((sday, sseq, 0, spkgs))
            for cday, cseq, ccrit, cwins in changes:
                ev_list.append((cday, cseq, 1, (ccrit, cwins)))
            ev_list.sort(key=lambda e: (e[0], e[1]))
            for eday, _eseq, kind, payload in ev_list:
                if kind == 0:
                    cur_pkgs = payload  # type: ignore[assignment]
                    if cur_last_scan is None or eday > cur_last_scan:
                        cur_last_scan = eday
                else:
                    ccrit, cwins = payload  # type: ignore[misc]
                    if ccrit is not None:
                        cur_crit = ccrit
                    if cwins is not None:
                        cur_wins = cwins
                _record_hist(dep_history, did, eday, _make_dep_snap_raw(cur_crit, cur_wins, cur_pkgs, cur_last_scan))

    def to_dict(self) -> dict:
        """Serialize complete stage-4 state into a compact, lossless JSON-safe dictionary."""
        dep_ids = sorted(self.deployments)
        adv_ids = sorted(self.advisories)
        pkg_set: set[PkgKey] = set(self.releases.keys())
        for scans in self._dep_scans.values():
            for _sd, _ss, spkgs in scans:
                pkg_set.update(spkgs.keys())
        pkg_ids = sorted(pkg_set)

        dep_to_idx = {did: i for i, did in enumerate(dep_ids)}
        adv_to_idx = {aid: i for i, aid in enumerate(adv_ids)}
        pkg_to_idx = {pk: i for i, pk in enumerate(pkg_ids)}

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

        adv_meta_out = []
        adv_meta = self._adv_meta
        adv_events = self._adv_events
        for aid in adv_ids:
            pseq, eseq, wseq = adv_meta[aid]
            adv_meta_out.append({
                "advisory_id": aid,
                "published_seq": pseq,
                "exploited_seq": eseq,
                "withdrawn_seq": wseq,
                "events": _adv_events_to_json(adv_events[aid]),
            })

        # Delta-encoded per-deployment scan timelines using pkg_ids integer indices.
        dep_scans_out = []
        dep_scans = self._dep_scans
        for did in dep_ids:
            scans = dep_scans.get(did)
            if not scans:
                continue
            encoded_scans = []
            prev_pkgs: dict[PkgKey, str] | None = None
            for sday, sseq, spkgs in scans:
                if prev_pkgs is None:
                    removed: list[int] = []
                    changed: list = []
                    for pk in sorted(spkgs):
                        changed.append(pkg_to_idx[pk])
                        changed.append(spkgs[pk])
                elif spkgs is prev_pkgs:
                    removed = []
                    changed = []
                else:
                    removed = sorted(pkg_to_idx[pk] for pk in prev_pkgs if pk not in spkgs)
                    changed_pairs = [
                        (pkg_to_idx[pk], ver)
                        for pk, ver in spkgs.items()
                        if prev_pkgs.get(pk) != ver
                    ]
                    if len(changed_pairs) > 1:
                        changed_pairs.sort()
                    changed = []
                    for pidx, ver in changed_pairs:
                        changed.append(pidx)
                        changed.append(ver)
                encoded_scans.append([sday, sseq, removed, changed])
                prev_pkgs = spkgs
            dep_scans_out.append([dep_to_idx[did], encoded_scans])

        dep_changes_out = []
        dep_changes = self._dep_changes
        for did in dep_ids:
            changes = dep_changes.get(did)
            if not changes:
                continue
            dep_changes_out.append([
                dep_to_idx[did],
                [
                    [cday, cseq, ccrit, list(cwins) if cwins is not None else None]
                    for cday, cseq, ccrit, cwins in changes
                ],
            ])

        dep_init_out = [
            [dep_to_idx[did], self._dep_init[did][0], list(self._dep_init[did][1])]
            for did in dep_ids
        ]

        acceptances_out = []
        for k in sorted(self._acceptances):
            entries = self._acceptances[k]
            if not entries:
                continue
            acceptances_out.append([
                dep_to_idx[k[0]],
                adv_to_idx[k[1]],
                [[frm, until, eseq] for frm, until, eseq in entries],
            ])

        # Intern unique via tuples into via_pool (typically ~100-300 entries vs ~150k rows).
        via_to_idx: dict[tuple[str, ...], int] = {}
        via_pool: list[list[str]] = []

        def _intern_via(vt: tuple[str, ...]) -> int:
            idx = via_to_idx.get(vt)
            if idx is None:
                idx = len(via_pool)
                via_to_idx[vt] = idx
                via_pool.append(list(vt))
            return idx

        # Compact flat exposure rows: [dep_idx, adv_idx, ver, via_id, opened_day, fix_by]
        exposures_dict = self.exposures
        exposures_out = []
        exp_out_append = exposures_out.append
        for k in sorted(exposures_dict):
            exp = exposures_dict[k]
            vt = tuple(exp["via"])
            vid = via_to_idx.get(vt)
            if vid is None:
                vid = _intern_via(vt)
            exp_out_append([
                dep_to_idx[k[0]],
                adv_to_idx[k[1]],
                exp["version"],
                vid,
                exp["opened_day"],
                exp["fix_by"],
            ])

        # Compact palette-indexed exp_history: [dep_idx, adv_idx, [day0, val0, day1, val1, ...]]
        # where val is None or [ver, via_id, opened_day].
        exp_hist = self._exp_history
        exp_hist_out = []
        eh_append = exp_hist_out.append
        for k in sorted(exp_hist):
            days, vals = exp_hist[k]
            flat: list = []
            flat_append = flat.append
            for d, v in zip(days, vals):
                flat_append(d)
                if v is None:
                    flat_append(None)
                else:
                    vt = v[1]
                    vid = via_to_idx.get(vt)
                    if vid is None:
                        vid = _intern_via(vt)
                    flat_append([v[0], vid, v[2]])
            eh_append([dep_to_idx[k[0]], adv_to_idx[k[1]], flat])

        return {
            "version": 4,
            "high_day": self.high_day,
            "history_floor": self.history_floor,
            "scan_floor": self.scan_floor,
            "known_floor": self.known_floor,
            "seq": self.seq,
            "base_day": self._base_day,
            "day_cuts": [[d, s] for d, s in zip(self._day_cut_days, self._day_cut_seqs)],
            "feed_token": self.feed_token,
            "scanner_token": self.scanner_token,
            "ops_token": self.ops_token,
            "teams": [
                {"team_id": tid, "token": self.team_tokens[tid]}
                for tid in sorted(self.teams)
            ],
            "used_tokens": sorted(self.used_tokens),
            "dep_ids": dep_ids,
            "adv_ids": adv_ids,
            "pkg_ids": [[pk[0], pk[1]] for pk in pkg_ids],
            "via_pool": via_pool,
            "deployments": [
                _format_deployment(self.deployments[did])
                for did in dep_ids
            ],
            "dep_init": dep_init_out,
            "dep_scans": dep_scans_out,
            "dep_changes": dep_changes_out,
            "releases": [
                {"ecosystem": pk[0], "package": pk[1], "versions": list(self.releases[pk])}
                for pk in sorted(self.releases)
            ],
            "requires": requires_out,
            "yanked": yanked_out,
            "freezes": freezes_out,
            "advisories": [
                _copy_advisory(self.advisories[aid])
                for aid in adv_ids
            ],
            "adv_meta": adv_meta_out,
            "acceptances": acceptances_out,
            "exposures": exposures_out,
            "plans": [
                {
                    "day": p["day"],
                    "slots": p["slots"],
                    "upgrades": [dict(u) for u in p["upgrades"]],
                }
                for p in (self.plans[d] for d in sorted(self.plans))
            ],
            "exp_history": exp_hist_out,
            "base_exp_history": _dump_exp_hist(self._base_exp_history),
            "base_dep_history": _dump_dep_hist(self._base_dep_history),
        }

    @classmethod
    def from_dict(cls, d) -> "State":
        """Reconstruct and validate a stage-4 State from a compact to_dict() payload."""
        require_dict_keys(
            d,
            {
                "version",
                "high_day",
                "history_floor",
                "scan_floor",
                "known_floor",
                "seq",
                "base_day",
                "day_cuts",
                "feed_token",
                "scanner_token",
                "ops_token",
                "teams",
                "used_tokens",
                "dep_ids",
                "adv_ids",
                "pkg_ids",
                "via_pool",
                "deployments",
                "dep_init",
                "dep_scans",
                "dep_changes",
                "releases",
                "requires",
                "yanked",
                "freezes",
                "advisories",
                "adv_meta",
                "acceptances",
                "exposures",
                "plans",
                "exp_history",
                "base_exp_history",
                "base_dep_history",
            },
            name="state",
        )
        if require_int(d["version"], "version", 4, 4) != 4:
            raise fail("unsupported state version")
        high_day = require_int(d["high_day"], "high_day", 0)
        history_floor = require_int(d["history_floor"], "history_floor", 0, high_day)
        scan_floor = require_int(d["scan_floor"], "scan_floor", 0, high_day)
        known_floor = require_int(d["known_floor"], "known_floor", 0, high_day)
        seq = require_int(d["seq"], "seq", 0)
        base_day = d["base_day"]
        if base_day is not None:
            base_day = require_int(base_day, "base_day", 0, high_day)

        state = cls()
        state.high_day = high_day
        state.history_floor = history_floor
        state.scan_floor = scan_floor
        state.known_floor = known_floor
        state.seq = seq
        state._base_day = base_day

        feed_tok = d["feed_token"]
        scanner_tok = d["scanner_token"]
        ops_tok = d["ops_token"]
        list_fields = (
            "day_cuts", "teams", "used_tokens", "dep_ids", "adv_ids", "pkg_ids", "via_pool",
            "deployments", "dep_init", "dep_scans", "dep_changes", "releases",
            "requires", "yanked", "freezes", "advisories", "adv_meta",
            "acceptances", "exposures", "plans", "exp_history",
            "base_exp_history", "base_dep_history",
        )
        for name in list_fields:
            if type(d[name]) is not list:
                raise fail(f"{name} must be a list")

        if feed_tok is None and scanner_tok is None and ops_tok is None:
            if (
                high_day != 0 or history_floor != 0 or scan_floor != 0
                or known_floor != 0 or seq != 0 or base_day is not None
                or any(d[name] for name in list_fields)
            ):
                raise fail("empty token state cannot have data")
            return state

        prev_cut_day = -1
        prev_cut_seq = 0
        for pair in d["day_cuts"]:
            if type(pair) is not list or len(pair) != 2:
                raise fail("invalid day_cuts entry")
            cd = require_int(pair[0], "day_cuts day", 0, high_day)
            cs = require_int(pair[1], "day_cuts seq", 1, max(seq, 1))
            if cd <= prev_cut_day or cs < prev_cut_seq:
                raise fail("day_cuts must be strictly increasing in day")
            prev_cut_day = cd
            prev_cut_seq = cs
            state._day_cut_days.append(cd)
            state._day_cut_seqs.append(cs)

        dep_ids: list[str] = []
        for did in d["dep_ids"]:
            dep_ids.append(require_id(did, "dep_ids entry"))
        adv_ids: list[str] = []
        for aid in d["adv_ids"]:
            adv_ids.append(require_id(aid, "adv_ids entry"))
        pkg_ids: list[PkgKey] = []
        for pair in d["pkg_ids"]:
            if type(pair) is not list or len(pair) != 2:
                raise fail("invalid pkg_ids entry")
            pkg_ids.append((require_ecosystem(pair[0], "pkg_ids eco"), require_package(pair[1], "pkg_ids pkg")))
        n_deps = len(dep_ids)
        n_advs = len(adv_ids)
        n_pkgs = len(pkg_ids)

        cls._load_tokens_and_teams(state, feed_tok, scanner_tok, ops_tok, d["used_tokens"], d["teams"])
        cls._load_releases_stage2(state, d["releases"])
        cls._load_requires_stage3(state, d["requires"])
        cls._load_yanked_stage2(state, d["yanked"])
        cls._load_deployments_stage2(state, d["deployments"], high_day)
        cls._load_freezes_stage2(state, d["freezes"])
        cls._load_advisories_stage4(state, d["advisories"], high_day)

        if len(state.deployments) != n_deps or any(did not in state.deployments for did in dep_ids):
            raise fail("dep_ids mismatch with deployments")
        if len(state.advisories) != n_advs or any(aid not in state.advisories for aid in adv_ids):
            raise fail("adv_ids mismatch with advisories")

        # Fast validation caches for repeated version & package strings
        valid_pkg_names: set[str] = set()
        via_pool_tuples: list[tuple[str, ...]] = []
        via_pool_lists: list[list[str]] = []
        for vr in d["via_pool"]:
            if type(vr) is not list:
                raise fail("via_pool entry must be a list")
            for v in vr:
                if v not in valid_pkg_names:
                    require_package(v, "via entry")
                    valid_pkg_names.add(v)
            via_pool_lists.append(vr)
            via_pool_tuples.append(tuple(vr))
        n_via = len(via_pool_tuples)

        valid_ver_by_pk: dict[PkgKey, dict[str, bool]] = {}
        rel_canons = state._release_canons
        adv_win_by_idx: list[int] = [_fix_window(state.advisories[aid]["severity"]) for aid in adv_ids]
        adv_eco_by_idx: list[str] = [state.advisories[aid]["ecosystem"] for aid in adv_ids]
        adv_pk_by_idx: list[PkgKey] = [(state.advisories[aid]["ecosystem"], state.advisories[aid]["package"]) for aid in adv_ids]

        def _check_ver_released(pk: PkgKey, ver) -> str:
            if type(ver) is not str:
                raise fail("version must be a string")
            vcache = valid_ver_by_pk.get(pk)
            if vcache is not None and ver in vcache:
                return ver
            eco = pk[0]
            require_version(ver, eco, "version")
            if versions.canon(eco, ver) not in rel_canons.get(pk, ()):
                raise fail("references unreleased version")
            if vcache is None:
                vcache = {}
                valid_ver_by_pk[pk] = vcache
            vcache[ver] = True
            return ver

        for item in d["dep_init"]:
            if type(item) is not list or len(item) != 3:
                raise fail("invalid dep_init entry")
            didx = item[0]
            if type(didx) is not int or not (0 <= didx < n_deps):
                raise fail("invalid dep_init dep_idx")
            did = dep_ids[didx]
            if did in state._dep_init:
                raise fail("duplicate dep_init entry")
            crit = require_int(item[1], "dep_init criticality", 1, 5)
            wins = tuple(require_windows(item[2], "dep_init windows"))
            state._dep_init[did] = (crit, wins)
        for did, dep in state.deployments.items():
            if did not in state._dep_init:
                state._dep_init[did] = (dep["criticality"], tuple(dep["windows"]))

        for item in d["dep_scans"]:
            if type(item) is not list or len(item) != 2:
                raise fail("invalid dep_scans entry")
            didx = item[0]
            if type(didx) is not int or not (0 <= didx < n_deps):
                raise fail("invalid dep_scans dep_idx")
            did = dep_ids[didx]
            if did in state._dep_scans:
                raise fail("duplicate dep_scans entry")
            raw_scans = item[1]
            if type(raw_scans) is not list:
                raise fail("scans must be a list")
            scans: list[ScanEntry] = []
            skeys: list[tuple[int, int]] = []
            prev_key: tuple[int, int] = (-1, -1)
            prev_pkgs: dict[PkgKey, str] = {}
            for se in raw_scans:
                if type(se) is not list or len(se) != 4:
                    raise fail("invalid scan entry")
                sday = se[0]
                sseq = se[1]
                if type(sday) is not int or sday < 0 or sday > high_day:
                    raise fail("invalid scan day")
                if type(sseq) is not int or sseq < 0 or sseq > seq:
                    raise fail("invalid scan seq")
                sk = (sday, sseq)
                if sk <= prev_key:
                    raise fail("dep_scans must be strictly increasing by (day, seq)")
                prev_key = sk
                removed = se[2]
                changed = se[3]
                if type(removed) is not list or type(changed) is not list or (len(changed) & 1):
                    raise fail("invalid scan delta")
                if not removed and not changed and prev_pkgs is not None:
                    cur_pkgs = prev_pkgs
                else:
                    cur_pkgs = prev_pkgs.copy()
                    for ridx in removed:
                        if type(ridx) is not int or not (0 <= ridx < n_pkgs):
                            raise fail("invalid scan removed pkg_idx")
                        cur_pkgs.pop(pkg_ids[ridx], None)
                    for i in range(0, len(changed), 2):
                        pidx = changed[i]
                        if type(pidx) is not int or not (0 <= pidx < n_pkgs):
                            raise fail("invalid scan changed pkg_idx")
                        pk = pkg_ids[pidx]
                        cur_pkgs[pk] = _check_ver_released(pk, changed[i + 1])
                scans.append((sday, sseq, cur_pkgs))
                skeys.append(sk)
                prev_pkgs = cur_pkgs
            state._dep_scans[did] = scans
            state._dep_scan_keys[did] = skeys

        for item in d["dep_changes"]:
            if type(item) is not list or len(item) != 2:
                raise fail("invalid dep_changes entry")
            didx = item[0]
            if type(didx) is not int or not (0 <= didx < n_deps):
                raise fail("invalid dep_changes dep_idx")
            did = dep_ids[didx]
            if did in state._dep_changes:
                raise fail("duplicate dep_changes entry")
            raw_changes = item[1]
            if type(raw_changes) is not list:
                raise fail("changes must be a list")
            changes: list[ChangeEntry] = []
            prev_key = (-1, -1)
            for ce in raw_changes:
                if type(ce) is not list or len(ce) != 4:
                    raise fail("invalid change entry")
                cday = require_int(ce[0], "change day", 0, high_day)
                cseq = require_int(ce[1], "change seq", 0, seq)
                if (cday, cseq) <= prev_key:
                    raise fail("dep_changes must be strictly increasing by (day, seq)")
                prev_key = (cday, cseq)
                ccrit = ce[2]
                if ccrit is not None:
                    ccrit = require_int(ccrit, "change criticality", 1, 5)
                cwins = ce[3]
                if cwins is not None:
                    cwins = tuple(require_windows(cwins, "change windows"))
                changes.append((cday, cseq, ccrit, cwins))
            state._dep_changes[did] = changes

        seen_meta: set[str] = set()
        for item in d["adv_meta"]:
            require_dict_keys(
                item,
                {"advisory_id", "published_seq", "exploited_seq", "withdrawn_seq", "events"},
                name="adv_meta entry",
            )
            aid = require_id(item["advisory_id"], "advisory_id")
            if aid not in state.advisories or aid in seen_meta:
                raise fail("invalid adv_meta advisory_id")
            seen_meta.add(aid)
            eco = state.advisories[aid]["ecosystem"]
            pseq = require_int(item["published_seq"], "published_seq", 0, seq)
            eseq = item["exploited_seq"]
            if eseq is not None:
                eseq = require_int(eseq, "exploited_seq", 0, seq)
            wseq = item["withdrawn_seq"]
            if wseq is not None:
                wseq = require_int(wseq, "withdrawn_seq", 0, seq)
            raw_events = item["events"]
            if type(raw_events) is not list or len(raw_events) == 0:
                raise fail("adv_meta events must be a non-empty list")
            events: list[AdvEvent] = []
            prev_ek: tuple[int, int] = (-1, -1)
            for ev in raw_events:
                if type(ev) is not list or len(ev) != 5:
                    raise fail("invalid adv_meta event")
                eday = require_int(ev[0], "event day", 0, high_day)
                eseq_ev = require_int(ev[1], "event seq", 0, seq)
                if (eday, eseq_ev) <= prev_ek:
                    raise fail("adv_meta events must be strictly increasing by (day, seq)")
                prev_ek = (eday, eseq_ev)
                kind = ev[2]
                if kind not in ("pub", "amend", "withdraw"):
                    raise fail("invalid adv_meta event kind")
                eranges = ev[3]
                if eranges is not None:
                    eranges = _validate_ranges(eranges, eco)
                esev = ev[4]
                if esev is not None:
                    esev = require_int(esev, "event severity", 0, 100)
                if kind == "pub" and (eranges is None or esev is None):
                    raise fail("pub event requires ranges and severity")
                if kind == "amend" and eranges is None and esev is None:
                    raise fail("amend event requires ranges or severity")
                if kind == "withdraw" and (eranges is not None or esev is not None):
                    raise fail("withdraw event cannot have ranges or severity")
                events.append((eday, eseq_ev, kind, eranges, esev))
            state._adv_meta[aid] = (pseq, eseq, wseq)
            state._adv_events[aid] = events

        if len(seen_meta) != len(state.advisories):
            raise fail("missing adv_meta entries")

        for item in d["acceptances"]:
            if type(item) is not list or len(item) != 3:
                raise fail("invalid acceptance group")
            didx, aidx, raw_entries = item
            if type(didx) is not int or not (0 <= didx < n_deps):
                raise fail("invalid acceptance dep_idx")
            if type(aidx) is not int or not (0 <= aidx < n_advs):
                raise fail("invalid acceptance adv_idx")
            key = (dep_ids[didx], adv_ids[aidx])
            if key in state._acceptances:
                raise fail("duplicate acceptance group")
            if type(raw_entries) is not list:
                raise fail("acceptance entries must be a list")
            accs: list[AccEntry] = []
            for ae in raw_entries:
                if type(ae) is not list or len(ae) != 3:
                    raise fail("invalid acceptance entry")
                frm = require_int(ae[0], "acceptance from", 0, high_day)
                until = require_int(ae[1], "acceptance until", frm)
                aseq = require_int(ae[2], "acceptance seq", 0, seq)
                accs.append((frm, until, aseq))
            state._acceptances[key] = accs

        exposures_map = state.exposures
        dep_exposures = state._dep_exposures
        deployments = state.deployments
        advisories = state.advisories
        for item in d["exposures"]:
            if type(item) is not list or len(item) != 6:
                raise fail("invalid exposure row")
            didx, aidx, ver, vid, opened, fix_by = item
            if type(didx) is not int or not (0 <= didx < n_deps):
                raise fail("invalid exposure dep_idx")
            if type(aidx) is not int or not (0 <= aidx < n_advs):
                raise fail("invalid exposure adv_idx")
            if type(vid) is not int or not (0 <= vid < n_via):
                raise fail("invalid exposure via_id")
            did = dep_ids[didx]
            aid = adv_ids[aidx]
            key = (did, aid)
            if key in exposures_map:
                raise fail("duplicate exposure")
            adv = advisories[aid]
            if adv["withdrawn_day"] is not None:
                raise fail("exposure references withdrawn advisory")
            pk = adv_pk_by_idx[aidx]
            eco, pkg = pk
            ver_s = _check_ver_released(pk, ver)
            if deployments[did]["packages"].get(pk) != ver_s:
                raise fail("exposure version does not match deployment")
            if not versions.in_ranges(eco, ver_s, adv["ranges"]):
                raise fail("exposure version is not in advisory ranges")
            if type(opened) is not int or opened < 0 or opened > high_day:
                raise fail("invalid exposure opened_day")
            if type(fix_by) is not int or fix_by != opened + adv_win_by_idx[aidx]:
                raise fail("exposure fix_by mismatch")
            exposures_map[key] = {
                "deployment_id": did,
                "advisory_id": aid,
                "ecosystem": eco,
                "package": pkg,
                "version": ver_s,
                "via": list(via_pool_lists[vid]),
                "opened_day": opened,
                "fix_by": fix_by,
            }
            dep_exposures.setdefault(did, set()).add(aid)

        cls._load_plans_stage2(state, d["plans"], high_day)

        exp_history = state._exp_history
        dep_exp_hist_aids = state._dep_exp_hist_aids
        for item in d["exp_history"]:
            if type(item) is not list or len(item) != 3:
                raise fail("invalid exp_history entry")
            didx, aidx, flat = item
            if type(didx) is not int or not (0 <= didx < n_deps):
                raise fail("invalid exp_history dep_idx")
            if type(aidx) is not int or not (0 <= aidx < n_advs):
                raise fail("invalid exp_history adv_idx")
            if type(flat) is not list or len(flat) == 0 or (len(flat) & 1):
                raise fail("exp_history entries must be a non-empty even-length list")
            did = dep_ids[didx]
            aid = adv_ids[aidx]
            key = (did, aid)
            if key in exp_history:
                raise fail("duplicate exp_history key")
            pk = adv_pk_by_idx[aidx]
            vcache = valid_ver_by_pk.get(pk)
            win_a = adv_win_by_idx[aidx]
            days: list[int] = []
            vals: list[ExpSnap | None] = []
            d_app = days.append
            v_app = vals.append
            prev_day = -1
            for i in range(0, len(flat), 2):
                eday = flat[i]
                if type(eday) is not int or eday < 0 or eday > high_day or eday <= prev_day:
                    raise fail("exp_history days must be strictly increasing ints in [0, high_day]")
                prev_day = eday
                raw_val = flat[i + 1]
                if raw_val is None:
                    v_app(None)
                else:
                    if type(raw_val) is not list or len(raw_val) != 3:
                        raise fail("invalid exp_history value")
                    ver_raw, vid, opened = raw_val
                    if vcache is not None and ver_raw in vcache:
                        ver_s = ver_raw
                    else:
                        ver_s = _check_ver_released(pk, ver_raw)
                        vcache = valid_ver_by_pk[pk]
                    if type(vid) is not int or not (0 <= vid < n_via):
                        raise fail("invalid exp_history via_id")
                    if type(opened) is not int or opened < 0 or opened > eday:
                        raise fail("invalid exp_history opened_day")
                    v_app((ver_s, via_pool_tuples[vid], opened, opened + win_a))
                d_app(eday)
            exp_history[key] = (days, vals)
            dep_exp_hist_aids.setdefault(did, set()).add(aid)

        state._base_exp_history = _validate_exp_hist_raw(d["base_exp_history"], state, high_day, "base_exp_history")
        state._base_dep_history = _validate_dep_hist_raw(d["base_dep_history"], state, high_day, "base_dep_history")
        state._rebuild_dep_history_all()

        return state

    @classmethod
    def from_stage3_dict(cls, d) -> "State":
        """Build a stage-4 State from a stage-3 to_dict() payload."""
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
            name="stage-3 state",
        )
        if require_int(d["version"], "version", 3, 3) != 3:
            raise fail("unsupported stage-3 state version")
        high_day = require_int(d["high_day"], "high_day", 0)
        history_floor = require_int(d["history_floor"], "history_floor", 0, high_day)

        state = cls()
        state.high_day = high_day
        state.history_floor = history_floor
        state.scan_floor = high_day
        state.known_floor = high_day
        state._base_day = high_day

        feed_tok = d["feed_token"]
        scanner_tok = d["scanner_token"]
        ops_tok = d["ops_token"]
        for name in (
            "teams", "used_tokens", "deployments", "releases", "requires",
            "yanked", "freezes", "advisories", "exposures", "plans",
            "exp_history", "dep_history",
        ):
            if type(d[name]) is not list:
                raise fail(f"{name} must be a list")

        if feed_tok is None and scanner_tok is None and ops_tok is None:
            if (
                high_day != 0 or history_floor != 0
                or any(d[name] for name in (
                    "teams", "used_tokens", "deployments", "releases", "requires",
                    "yanked", "freezes", "advisories", "exposures", "plans",
                    "exp_history", "dep_history",
                ))
            ):
                raise fail("empty token state cannot have data")
            state._base_day = None
            return state

        cls._load_tokens_and_teams(state, feed_tok, scanner_tok, ops_tok, d["used_tokens"], d["teams"])
        cls._load_releases_stage2(state, d["releases"])
        cls._load_requires_stage3(state, d["requires"])
        cls._load_yanked_stage2(state, d["yanked"])
        cls._load_deployments_stage2(state, d["deployments"], high_day)
        cls._load_freezes_stage2(state, d["freezes"])
        cls._load_advisories_stage2(state, d["advisories"], high_day)

        for did, dep in state.deployments.items():
            state._dep_init[did] = (dep["criticality"], tuple(dep["windows"]))

        for item in d["exposures"]:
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

        cls._load_plans_stage2(state, d["plans"], high_day)
        state._exp_history = _validate_exp_hist_raw(d["exp_history"], state, high_day, "exp_history")
        state._dep_history = _validate_dep_hist_raw(d["dep_history"], state, high_day, "dep_history")
        state._base_exp_history = {k: (list(ds), list(vs)) for k, (ds, vs) in state._exp_history.items()}
        state._base_dep_history = {k: (list(ds), list(vs)) for k, (ds, vs) in state._dep_history.items()}
        for did, aid in state._exp_history:
            state._register_exp_hist_key(did, aid)

        return state

    @classmethod
    def from_stage2_dict(cls, d) -> "State":
        """Build a stage-4 State from a stage-2 to_dict() payload."""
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
        state.scan_floor = high_day
        state.known_floor = high_day
        state._base_day = high_day

        feed_tok = d["feed_token"]
        scanner_tok = d["scanner_token"]
        ops_tok = d["ops_token"]
        for name in (
            "teams", "used_tokens", "deployments", "releases", "yanked",
            "freezes", "advisories", "exposures", "plans",
        ):
            if type(d[name]) is not list:
                raise fail(f"{name} must be a list")

        if feed_tok is None and scanner_tok is None and ops_tok is None:
            if high_day != 0 or any(d[name] for name in (
                "teams", "used_tokens", "deployments", "releases", "yanked",
                "freezes", "advisories", "exposures", "plans",
            )):
                raise fail("empty token state cannot have data")
            state._base_day = None
            return state

        cls._load_tokens_and_teams(state, feed_tok, scanner_tok, ops_tok, d["used_tokens"], d["teams"])
        cls._load_releases_stage2(state, d["releases"])
        cls._load_yanked_stage2(state, d["yanked"])
        cls._load_deployments_stage2(state, d["deployments"], high_day)
        cls._load_freezes_stage2(state, d["freezes"])
        cls._load_advisories_stage2(state, d["advisories"], high_day)

        for did, dep in state.deployments.items():
            state._dep_init[did] = (dep["criticality"], tuple(dep["windows"]))

        for item in d["exposures"]:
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

        cls._load_plans_stage2(state, d["plans"], high_day)
        state._seed_history_at(high_day)
        return state

    @classmethod
    def from_stage1_dict(cls, d) -> "State":
        """Build a stage-4 State from a stage-1 to_dict() payload (all packages in plain)."""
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
        state.scan_floor = high_day
        state.known_floor = high_day
        state._base_day = high_day

        feed_tok = d["feed_token"]
        scanner_tok = d["scanner_token"]
        ops_tok = d["ops_token"]
        for name in ("teams", "used_tokens", "deployments", "advisories", "exposures", "plans"):
            if type(d[name]) is not list:
                raise fail(f"{name} must be a list")
        if type(d["releases"]) is not dict:
            raise fail("releases must be an object")

        if feed_tok is None and scanner_tok is None and ops_tok is None:
            if high_day != 0 or d["releases"] or any(d[name] for name in ("teams", "used_tokens", "deployments", "advisories", "exposures", "plans")):
                raise fail("empty token state cannot have data")
            state._base_day = None
            return state

        cls._load_tokens_and_teams(state, feed_tok, scanner_tok, ops_tok, d["used_tokens"], d["teams"])

        for pkg, vers in d["releases"].items():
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

        for item in d["deployments"]:
            require_dict_keys(
                item,
                {"deployment_id", "team_id", "criticality", "windows", "packages", "last_scan_day"},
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
            state._dep_init[did] = (crit, tuple(windows))

        for item in d["advisories"]:
            require_dict_keys(
                item,
                {"advisory_id", "package", "ranges", "severity", "likelihood", "published_day", "exploited_day"},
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
            adv = {
                "advisory_id": aid,
                "ecosystem": "plain",
                "package": pkg,
                "ranges": ranges,
                "severity": sev,
                "likelihood": lik,
                "published_day": pub_day,
                "exploited_day": exp_day,
                "amended_day": None,
                "withdrawn_day": None,
            }
            state.advisories[aid] = adv
            pk = ("plain", pkg)
            state.advisories_by_package.setdefault(pk, []).append(aid)
            state._all_advs_by_package.setdefault(pk, []).append(aid)
            state._adv_meta[aid] = (0, 0 if exp_day is not None else None, None)
            state._adv_events[aid] = [(pub_day, 0, "pub", _copy_ranges(ranges), sev)]

        for item in d["exposures"]:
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

        for item in d["plans"]:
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
            snap = _make_dep_snap(dep)
            _record_hist(self._dep_history, did, day, snap)
            _record_hist(self._base_dep_history, did, day, snap)
        for k, exp in self.exposures.items():
            snap = _make_exp_snap(exp)
            _record_hist(self._exp_history, k, day, snap)
            _record_hist(self._base_exp_history, k, day, snap)
            self._register_exp_hist_key(k[0], k[1])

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
    def _load_requires_stage3(state: "State", requires_raw: list) -> None:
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
                {"deployment_id", "team_id", "criticality", "windows", "packages", "last_scan_day"},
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
                    "advisory_id", "ecosystem", "package", "ranges",
                    "severity", "likelihood", "published_day", "exploited_day",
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
                "amended_day": None,
                "withdrawn_day": None,
            }
            pk = (eco, pkg)
            state.advisories_by_package.setdefault(pk, []).append(aid)
            state._all_advs_by_package.setdefault(pk, []).append(aid)
            state._adv_meta[aid] = (0, 0 if exp_day is not None else None, None)
            state._adv_events[aid] = [(pub_day, 0, "pub", _copy_ranges(ranges), sev)]

    @staticmethod
    def _load_advisories_stage4(state: "State", advs_raw: list, high_day: int) -> None:
        for item in advs_raw:
            require_dict_keys(
                item,
                {
                    "advisory_id", "ecosystem", "package", "ranges",
                    "severity", "likelihood", "published_day", "exploited_day",
                    "amended_day", "withdrawn_day",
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
            amended_day = item["amended_day"]
            if amended_day is not None:
                require_int(amended_day, "amended_day", pub_day, high_day)
            withdrawn_day = item["withdrawn_day"]
            if withdrawn_day is not None:
                require_int(withdrawn_day, "withdrawn_day", pub_day, high_day)
            state.advisories[aid] = {
                "advisory_id": aid,
                "ecosystem": eco,
                "package": pkg,
                "ranges": ranges,
                "severity": sev,
                "likelihood": lik,
                "published_day": pub_day,
                "exploited_day": exp_day,
                "amended_day": amended_day,
                "withdrawn_day": withdrawn_day,
            }
            pk = (eco, pkg)
            state._all_advs_by_package.setdefault(pk, []).append(aid)
            if withdrawn_day is None:
                state.advisories_by_package.setdefault(pk, []).append(aid)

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

    def accepted_on(self, dep_id: str, adv_id: str, day: int) -> int | None:
        """Return the highest acceptance `until` covering (dep_id, adv_id) on day, or None."""
        return self._accepted_on_cut(dep_id, adv_id, day, None)

    def _accepted_on_cut(self, dep_id: str, adv_id: str, day: int, cut_seq: int | None) -> int | None:
        accs = self._acceptances.get((dep_id, adv_id))
        if not accs:
            return None
        best: int | None = None
        for frm, until, aseq in accs:
            if frm <= day <= until and (cut_seq is None or aseq < cut_seq):
                if best is None or until > best:
                    best = until
        return best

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

    def _via_for_packages(self, dep_pkgs: dict[PkgKey, str]) -> dict[PkgKey, list[str]]:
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

    def via(self, deployment_id: str) -> dict[PkgKey, list[str]]:
        """Compute top-level package names reaching each running package on deployment_id."""
        dep = self.deployments.get(deployment_id)
        if dep is None:
            return {}
        return self._via_for_packages(dep["packages"])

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
                self._register_exp_hist_key(deployment_id, aid)

    def _is_exploited_at(self, aid: str, read_day: int, cut_seq: int | None) -> bool:
        adv = self.advisories[aid]
        exp_day = adv["exploited_day"]
        if exp_day is None or exp_day > read_day:
            return False
        if cut_seq is None:
            return True
        eseq = self._adv_meta[aid][1]
        return eseq is not None and eseq < cut_seq

    def weight(self, exposure: dict, day: int) -> int:
        """Compute an open exposure's risk weight on day per spec section 11 / stage 4."""
        if self.accepted_on(exposure["deployment_id"], exposure["advisory_id"], day) is not None:
            return 0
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

    def _parse_known(self, q: dict, as_of: int | None) -> int | None:
        if "known" not in q:
            return None
        if as_of is None:
            raise fail("known requires as_of")
        raw = q["known"]
        if type(raw) is not str or ASCII_DIGITS_RE.match(raw) is None:
            raise fail("known must be an integer")
        val = int(raw)
        min_known = max(as_of, self.known_floor)
        if val < min_known or val > self.high_day:
            raise fail(f"known must be between {min_known} and {self.high_day}")
        return val

    # --- Timeline reconstruction ---

    def _adv_exposed_ver_and_opened(
        self,
        did: str,
        aid: str,
        read_day: int,
        cut_seq: int | None,
    ) -> tuple[bool, str | None, int | None, int | None]:
        """Walk (day, seq) moments for (did, aid) up to (read_day, cut_seq).

        Returns (exposed, version, opened_day, severity_at_read_day).
        """
        adv = self.advisories[aid]
        eco = adv["ecosystem"]
        pk = (eco, adv["package"])
        events = self._adv_events[aid]
        scans = self._dep_scans.get(did) or ()

        # Starting state at baseline (if imported from /1, /2, /3) or empty.
        cur_ver: str | None = None
        adv_active = False
        adv_ranges: list[dict] | None = None
        adv_sev: int | None = None
        open_day: int | None = None
        exposed = False

        base_day = self._base_day
        if base_day is not None and read_day >= base_day:
            base_dep = _lookup_hist(self._base_dep_history, did, base_day)
            if base_dep is not None:
                for peco, ppkg, pver in base_dep[2]:
                    if (peco, ppkg) == pk:
                        cur_ver = pver
                        break
            base_exp = _lookup_hist(self._base_exp_history, (did, aid), base_day)
            if base_exp is not None:
                exposed = True
                open_day = base_exp[2]

        # Collect post-base moments up to read_day and cut_seq
        ev_idx = 0
        ev_len = len(events)
        sc_idx = 0
        sc_len = len(scans)

        while ev_idx < ev_len or sc_idx < sc_len:
            take_ev = False
            if ev_idx < ev_len and sc_idx < sc_len:
                ek = (events[ev_idx][0], events[ev_idx][1])
                sk = (scans[sc_idx][0], scans[sc_idx][1])
                take_ev = ek < sk
            elif ev_idx < ev_len:
                take_ev = True

            if take_ev:
                eday, eseq, kind, eranges, esev = events[ev_idx]
                ev_idx += 1
                if eday > read_day:
                    ev_idx = ev_len
                    continue
                if cut_seq is not None and eseq >= cut_seq:
                    continue
                if kind == "pub":
                    adv_active = True
                    adv_ranges = eranges
                    adv_sev = esev
                elif kind == "amend":
                    if eranges is not None:
                        adv_ranges = eranges
                    if esev is not None:
                        adv_sev = esev
                else:  # withdraw
                    adv_active = False
                    adv_ranges = None
                moment_day = eday
            else:
                sday, sseq, spkgs = scans[sc_idx]
                sc_idx += 1
                if sday > read_day:
                    sc_idx = sc_len
                    continue
                if cut_seq is not None and sseq >= cut_seq:
                    continue
                cur_ver = spkgs.get(pk)
                moment_day = sday

            now_exp = (
                adv_active
                and adv_ranges is not None
                and cur_ver is not None
                and versions.in_ranges(eco, cur_ver, adv_ranges)
            )
            if now_exp and not exposed:
                exposed = True
                open_day = moment_day
            elif not now_exp and exposed:
                exposed = False
                open_day = None

        return exposed, cur_ver, open_day, adv_sev

    def _compute_dep_rows_from_timelines(
        self,
        did: str,
        read_day: int,
        cut_seq: int | None,
    ) -> dict[str, tuple[str, tuple[str, ...], int, int]]:
        """Compute {aid: (ver, via_t, opened_day, fix_by)} for deployment did at (read_day, cut_seq) directly from timelines."""
        if self._base_day is not None and read_day < self._base_day:
            out: dict[str, tuple[str, tuple[str, ...], int, int]] = {}
            for aid in self._dep_exp_hist_aids.get(did, ()):
                snap = _lookup_hist(self._base_exp_history, (did, aid), read_day)
                if snap is None:
                    continue
                ver, via_t, opened, _old_fix = snap
                adv = self.advisories[aid]
                _act, _rng, sev = _adv_state_at(self._adv_events[aid], read_day, cut_seq)
                eff_sev = sev if sev is not None else adv["severity"]
                out[aid] = (ver, via_t, opened, opened + _fix_window(eff_sev))
            return out

        dep_pkgs = self._dep_pkgs_at(did, read_day, cut_seq)
        if not dep_pkgs:
            return {}

        via_map: dict[PkgKey, list[str]] | None = None
        out = {}
        for pk, cur_ver in dep_pkgs.items():
            eco = pk[0]
            aids = self._all_advs_by_package.get(pk)
            if not aids:
                continue
            for aid in aids:
                events = self._adv_events[aid]
                active, rngs, sev = _adv_state_at(events, read_day, cut_seq)
                if not active or rngs is None or sev is None:
                    continue
                if not versions.in_ranges(eco, cur_ver, rngs):
                    continue
                exposed, ver_at, opened, eff_sev = self._adv_exposed_ver_and_opened(did, aid, read_day, cut_seq)
                if not exposed or ver_at is None or opened is None or eff_sev is None:
                    continue
                if via_map is None:
                    via_map = self._via_for_packages(dep_pkgs)
                out[aid] = (ver_at, tuple(via_map.get(pk, ())), opened, opened + _fix_window(eff_sev))
        return out

    def rows_at(self, read_day: int, cut_seq: int | None = None) -> list[dict]:
        """Return all open exposure rows at end of read_day under cut_seq (None = known now), sorted by (dep_id, adv_id)."""
        dirty_deps: set[str] | None = None
        if cut_seq is not None and self._dep_scans:
            dirty_deps = {did for did in self._dep_scans if self._dep_has_late_scan_after(did, read_day, cut_seq)}

        advisories = self.advisories
        adv_events = self._adv_events
        acceptances = self._acceptances
        has_acc = bool(acceptances)
        adv_meta = self._adv_meta
        bisect_right = bisect.bisect_right

        sev_cache: dict[str, int] = {}
        win_cache: dict[str, int] = {}
        exp_cache: dict[str, bool] = {}
        for aid, adv in advisories.items():
            if cut_seq is None and adv["amended_day"] is None:
                s = adv["severity"]
            else:
                _act, _rng, esev = _adv_state_at(adv_events[aid], read_day, cut_seq)
                s = esev if esev is not None else adv["severity"]
            sev_cache[aid] = s
            win_cache[aid] = _fix_window(s)
            ed = adv["exploited_day"]
            if ed is None or ed > read_day:
                exp_cache[aid] = False
            elif cut_seq is None:
                exp_cache[aid] = True
            else:
                eseq = adv_meta[aid][1]
                exp_cache[aid] = eseq is not None and eseq < cut_seq

        rows: list[tuple[tuple[str, str], dict]] = []
        for k, (days, vals) in self._exp_history.items():
            did, aid = k
            if dirty_deps is not None and did in dirty_deps:
                continue
            idx = bisect_right(days, read_day) - 1
            if idx < 0:
                continue
            snap = vals[idx]
            if snap is None:
                continue
            ver, via_t, opened, _old_fix = snap
            adv = advisories[aid]
            fix_by = opened + win_cache[aid]
            acc_until = self._accepted_on_cut(did, aid, read_day, cut_seq) if has_acc else None
            rows.append((
                k,
                {
                    "deployment_id": did,
                    "advisory_id": aid,
                    "ecosystem": adv["ecosystem"],
                    "package": adv["package"],
                    "version": ver,
                    "via": list(via_t),
                    "opened_day": opened,
                    "fix_by": fix_by,
                    "exploited": exp_cache[aid],
                    "overdue": (read_day > fix_by) and (acc_until is None),
                    "accepted_until": acc_until,
                },
            ))

        if dirty_deps:
            for did in dirty_deps:
                dep_rows = self._compute_dep_rows_from_timelines(did, read_day, cut_seq)
                for aid, (ver, via_t, opened, fix_by) in dep_rows.items():
                    adv = advisories[aid]
                    acc_until = self._accepted_on_cut(did, aid, read_day, cut_seq) if has_acc else None
                    rows.append((
                        (did, aid),
                        {
                            "deployment_id": did,
                            "advisory_id": aid,
                            "ecosystem": adv["ecosystem"],
                            "package": adv["package"],
                            "version": ver,
                            "via": list(via_t),
                            "opened_day": opened,
                            "fix_by": fix_by,
                            "exploited": exp_cache[aid],
                            "overdue": (read_day > fix_by) and (acc_until is None),
                            "accepted_until": acc_until,
                        },
                    ))

        rows.sort(key=lambda item: item[0])
        return [r for _k, r in rows]

    def _rebuild_deployment_from(self, did: str, from_day: int) -> None:
        """Rebuild _dep_history, _exp_history, and current exposures for deployment did from from_day onward."""
        dep = self.deployments[did]
        scans = self._dep_scans.get(did) or ()
        changes = self._dep_changes.get(did) or ()

        # 1. Rebuild _dep_history[did] from from_day onward.
        _truncate_hist_before(self._dep_history, did, from_day)
        prev_dep_snap = _lookup_hist(self._dep_history, did, from_day - 1) if from_day > 0 else None
        if prev_dep_snap is not None:
            cur_crit = prev_dep_snap[0]
            cur_wins = prev_dep_snap[1]
            cur_pkgs = _pkgs_from_dep_snap(prev_dep_snap)
            cur_last_scan = prev_dep_snap[3]
        elif self._base_day is not None and from_day == self._base_day:
            base_snap = _lookup_hist(self._base_dep_history, did, self._base_day)
            if base_snap is not None:
                cur_crit = base_snap[0]
                cur_wins = base_snap[1]
                cur_pkgs = _pkgs_from_dep_snap(base_snap)
                cur_last_scan = base_snap[3]
            else:
                cur_crit, cur_wins = self._dep_init[did]
                cur_pkgs = {}
                cur_last_scan = None
        else:
            cur_crit, cur_wins = self._dep_init[did]
            cur_pkgs = {}
            cur_last_scan = None

        dep_events: list[tuple[int, int, str, object]] = []
        for sday, sseq, spkgs in scans:
            if sday >= from_day:
                dep_events.append((sday, sseq, "scan", spkgs))
        for cday, cseq, ccrit, cwins in changes:
            if cday >= from_day:
                dep_events.append((cday, cseq, "change", (ccrit, cwins)))
        dep_events.sort(key=lambda e: (e[0], e[1]))

        scan_pkg_history: list[tuple[int, int, dict[PkgKey, str]]] = []
        for eday, eseq, kind, payload in dep_events:
            if kind == "scan":
                cur_pkgs = payload  # type: ignore[assignment]
                if cur_last_scan is None or eday > cur_last_scan:
                    cur_last_scan = eday
                scan_pkg_history.append((eday, eseq, cur_pkgs))
            else:
                ccrit, cwins = payload  # type: ignore[misc]
                if ccrit is not None:
                    cur_crit = ccrit
                if cwins is not None:
                    cur_wins = cwins
            _record_hist(self._dep_history, did, eday, _make_dep_snap_raw(cur_crit, cur_wins, cur_pkgs, cur_last_scan))

        # 2. Gather candidate advisories for did: all ever-recorded plus any matching packages seen at/after from_day.
        cand_aids: set[str] = set(self._dep_exp_hist_aids.get(did, ()))
        cand_aids.update(self._dep_exposures.get(did, ()))
        seen_pks: set[PkgKey] = set(cur_pkgs.keys())
        for _sday, _sseq, spkgs in scan_pkg_history:
            seen_pks.update(spkgs.keys())
        # Also include packages running right before from_day
        if prev_dep_snap is not None:
            for peco, ppkg, _pver in prev_dep_snap[2]:
                seen_pks.add((peco, ppkg))
        elif self._base_day is not None and from_day == self._base_day:
            base_snap = _lookup_hist(self._base_dep_history, did, self._base_day)
            if base_snap is not None:
                for peco, ppkg, _pver in base_snap[2]:
                    seen_pks.add((peco, ppkg))
        for pk in seen_pks:
            aids = self._all_advs_by_package.get(pk)
            if aids:
                cand_aids.update(aids)

        if not cand_aids:
            return

        # Precompute via_map for each scan moment at/after from_day, and for initial pkgs before from_day.
        init_pkgs = _pkgs_from_dep_snap(prev_dep_snap)
        if prev_dep_snap is None and self._base_day is not None and from_day == self._base_day:
            init_pkgs = _pkgs_from_dep_snap(_lookup_hist(self._base_dep_history, did, self._base_day))
        via_cache_by_id: dict[int, dict[PkgKey, list[str]]] = {}

        def _get_via(pkgs_obj: dict[PkgKey, str]) -> dict[PkgKey, list[str]]:
            oid = id(pkgs_obj)
            vm = via_cache_by_id.get(oid)
            if vm is None:
                vm = self._via_for_packages(pkgs_obj)
                via_cache_by_id[oid] = vm
            return vm

        # Collect distinct scan moments at/after from_day for fast merge
        scans_from = [(sday, sseq, spkgs) for sday, sseq, spkgs in scans if sday >= from_day]
        dep_aids = self._dep_exposures.setdefault(did, set())

        for aid in cand_aids:
            adv = self.advisories[aid]
            eco = adv["ecosystem"]
            pkg = adv["package"]
            pk = (eco, pkg)
            key = (did, aid)
            events = self._adv_events[aid]

            _truncate_hist_before(self._exp_history, key, from_day)
            prev_exp = _lookup_hist(self._exp_history, key, from_day - 1) if from_day > 0 else None

            # Initial exposure state entering from_day
            if prev_exp is not None:
                exposed = True
                exp_ver: str | None = prev_exp[0]
                exp_via: tuple[str, ...] = prev_exp[1]
                open_day: int | None = prev_exp[2]
            elif self._base_day is not None and from_day == self._base_day:
                base_exp = _lookup_hist(self._base_exp_history, key, self._base_day)
                if base_exp is not None:
                    exposed = True
                    exp_ver = base_exp[0]
                    exp_via = base_exp[1]
                    open_day = base_exp[2]
                else:
                    exposed = False
                    exp_ver = None
                    exp_via = ()
                    open_day = None
            else:
                exposed = False
                exp_ver = None
                exp_via = ()
                open_day = None

            # Advisory state entering from_day (strictly before from_day)
            adv_active, adv_ranges, adv_sev = _adv_state_at(events, from_day - 1, None) if from_day > 0 else (False, None, None)
            if self._base_day is not None and from_day == self._base_day:
                # Events at (base_day, 0) are already part of the baseline state
                for eday, eseq, kind, eranges, esev in events:
                    if eday == from_day and eseq == 0:
                        if kind == "pub":
                            adv_active = True
                            adv_ranges = eranges
                            adv_sev = esev
                        elif kind == "amend":
                            if eranges is not None:
                                adv_ranges = eranges
                            if esev is not None:
                                adv_sev = esev
                        else:
                            adv_active = False
                            adv_ranges = None

            cur_pkgs_dict = init_pkgs
            cur_ver: str | None = cur_pkgs_dict.get(pk)

            # Merge adv events (>= from_day, skipping baseline (base_day, 0)) and scans (>= from_day)
            ev_list = [
                ev for ev in events
                if ev[0] >= from_day and not (self._base_day is not None and ev[0] == self._base_day and ev[1] == 0)
            ]
            ev_i = 0
            ev_n = len(ev_list)
            sc_i = 0
            sc_n = len(scans_from)

            # Track last recorded snapshot on each day so we don't emit duplicate unchanged entries
            last_rec_is_none = not exposed
            last_rec_snap: ExpSnap | None = (exp_ver, exp_via, open_day, 0) if (exposed and exp_ver is not None and open_day is not None) else None

            while ev_i < ev_n or sc_i < sc_n:
                take_ev = False
                if ev_i < ev_n and sc_i < sc_n:
                    ek = (ev_list[ev_i][0], ev_list[ev_i][1])
                    sk = (scans_from[sc_i][0], scans_from[sc_i][1])
                    take_ev = ek < sk
                elif ev_i < ev_n:
                    take_ev = True

                if take_ev:
                    eday, _eseq, kind, eranges, esev = ev_list[ev_i]
                    ev_i += 1
                    if kind == "pub":
                        adv_active = True
                        adv_ranges = eranges
                        adv_sev = esev
                    elif kind == "amend":
                        if eranges is not None:
                            adv_ranges = eranges
                        if esev is not None:
                            adv_sev = esev
                    else:
                        adv_active = False
                        adv_ranges = None
                    moment_day = eday
                else:
                    sday, _sseq, spkgs = scans_from[sc_i]
                    sc_i += 1
                    cur_pkgs_dict = spkgs
                    cur_ver = spkgs.get(pk)
                    moment_day = sday

                now_exp = (
                    adv_active
                    and adv_ranges is not None
                    and cur_ver is not None
                    and versions.in_ranges(eco, cur_ver, adv_ranges)
                )
                if now_exp:
                    new_via_t = tuple(_get_via(cur_pkgs_dict).get(pk, ()))
                    if not exposed:
                        exposed = True
                        open_day = moment_day
                    exp_ver = cur_ver
                    exp_via = new_via_t
                    assert adv_sev is not None and open_day is not None
                    snap: ExpSnap = (exp_ver, exp_via, open_day, open_day + _fix_window(adv_sev))
                    if last_rec_is_none or last_rec_snap != snap:
                        _record_hist(self._exp_history, key, moment_day, snap)
                        self._register_exp_hist_key(did, aid)
                        last_rec_is_none = False
                        last_rec_snap = snap
                elif exposed:
                    exposed = False
                    exp_ver = None
                    exp_via = ()
                    open_day = None
                    _record_hist(self._exp_history, key, moment_day, None)
                    self._register_exp_hist_key(did, aid)
                    last_rec_is_none = True
                    last_rec_snap = None

            # Clean up tracking if key has no entries at all
            if key not in self._exp_history:
                hist_set = self._dep_exp_hist_aids.get(did)
                if hist_set is not None:
                    hist_set.discard(aid)

            # Sync current self.exposures[key]
            if exposed and exp_ver is not None and open_day is not None:
                cur_fix_by = open_day + _fix_window(adv["severity"])
                self.exposures[key] = {
                    "deployment_id": did,
                    "advisory_id": aid,
                    "ecosystem": eco,
                    "package": pkg,
                    "version": exp_ver,
                    "via": list(exp_via),
                    "opened_day": open_day,
                    "fix_by": cur_fix_by,
                }
                dep_aids.add(aid)
            else:
                self.exposures.pop(key, None)
                dep_aids.discard(aid)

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
    def validate_amendment(body) -> None:
        require_dict_keys(
            body,
            {"day"},
            optional={"ranges", "severity"},
            name="amendment",
        )
        require_int(body["day"], "day", 0)
        has_ranges = "ranges" in body
        has_sev = "severity" in body
        if not has_ranges and not has_sev:
            raise fail("amendment must include ranges or severity")
        if has_ranges:
            _validate_ranges_shape(body["ranges"])
        if has_sev:
            require_int(body["severity"], "severity", 0, 100)

    @staticmethod
    def validate_withdrawal(body) -> None:
        require_dict_keys(body, {"day"}, name="withdrawal")
        require_int(body["day"], "day", 0)

    @staticmethod
    def validate_exploited(body) -> None:
        require_dict_keys(body, {"day"}, optional={"since"}, name="exploited")
        day = require_int(body["day"], "day", 0)
        if "since" in body:
            require_int(body["since"], "since", 0, day)

    @staticmethod
    def validate_acceptance(body) -> None:
        require_dict_keys(
            body,
            {"deployment_id", "advisory_id", "until", "day"},
            name="acceptance",
        )
        require_id(body["deployment_id"], "deployment_id")
        require_id(body["advisory_id"], "advisory_id")
        day = require_int(body["day"], "day", 0)
        require_int(body["until"], "until", day)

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

        self._claim_seq()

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

        self._claim_seq()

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
        self._claim_seq()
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
        ranges = _copy_ranges(body["ranges"])

        seq = self._claim_seq()

        adv = {
            "advisory_id": aid,
            "ecosystem": eco,
            "package": pkg,
            "ranges": ranges,
            "severity": severity,
            "likelihood": body["likelihood"],
            "published_day": day,
            "exploited_day": None,
            "amended_day": None,
            "withdrawn_day": None,
        }
        self.advisories[aid] = adv
        self.advisories_by_package.setdefault(pk, []).append(aid)
        self._all_advs_by_package.setdefault(pk, []).append(aid)
        self._adv_meta[aid] = (seq, None, None)
        self._adv_events[aid] = [(day, seq, "pub", _copy_ranges(ranges), severity)]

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
                self._register_exp_hist_key(did, aid)

        return (201, {"advisory": _copy_advisory(adv)})

    def apply_amendment(self, advisory_id: str, body: dict) -> tuple[int, dict]:
        adv = self.advisories.get(advisory_id)
        if adv is None:
            raise ApiError(404, "not_found", f"advisory {advisory_id} not found")

        eco = adv["ecosystem"]
        new_ranges: list[dict] | None = None
        if "ranges" in body:
            new_ranges = _validate_ranges(body["ranges"], eco)
        new_sev: int | None = body.get("severity")
        if new_ranges is None and new_sev is None:
            raise fail("amendment must include ranges or severity")

        if adv["withdrawn_day"] is not None:
            raise ApiError(409, "withdrawn", f"advisory {advisory_id} withdrawn")

        day = body["day"]
        seq = self._claim_seq()

        if new_ranges is not None:
            adv["ranges"] = _copy_ranges(new_ranges)
        if new_sev is not None:
            adv["severity"] = new_sev
        adv["amended_day"] = day
        self._adv_events[advisory_id].append(
            (day, seq, "amend", _copy_ranges(new_ranges) if new_ranges is not None else None, new_sev)
        )

        pkg = adv["package"]
        pk = (eco, pkg)
        cur_ranges = adv["ranges"]
        cur_sev = adv["severity"]
        win = _fix_window(cur_sev)

        for did, dep in self.deployments.items():
            key = (did, advisory_id)
            existing = self.exposures.get(key)
            running_ver = dep["packages"].get(pk)
            exposed = running_ver is not None and versions.in_ranges(eco, running_ver, cur_ranges)
            if exposed:
                if existing is None:
                    via_map = self.via(did)
                    exp = {
                        "deployment_id": did,
                        "advisory_id": advisory_id,
                        "ecosystem": eco,
                        "package": pkg,
                        "version": running_ver,
                        "via": via_map.get(pk, []),
                        "opened_day": day,
                        "fix_by": day + win,
                    }
                    self.exposures[key] = exp
                    self._dep_exposures.setdefault(did, set()).add(advisory_id)
                    _record_hist(self._exp_history, key, day, _make_exp_snap(exp))
                    self._register_exp_hist_key(did, advisory_id)
                else:
                    existing["fix_by"] = existing["opened_day"] + win
            elif existing is not None:
                del self.exposures[key]
                dep_aids = self._dep_exposures.get(did)
                if dep_aids is not None:
                    dep_aids.discard(advisory_id)
                _record_hist(self._exp_history, key, day, None)
                self._register_exp_hist_key(did, advisory_id)

        return (200, {"advisory": _copy_advisory(adv)})

    def apply_withdrawal(self, advisory_id: str, body: dict) -> tuple[int, dict]:
        adv = self.advisories.get(advisory_id)
        if adv is None:
            raise ApiError(404, "not_found", f"advisory {advisory_id} not found")
        if adv["withdrawn_day"] is not None:
            raise ApiError(409, "withdrawn", f"advisory {advisory_id} withdrawn")

        day = body["day"]
        seq = self._claim_seq()

        adv["withdrawn_day"] = day
        pseq, eseq, _wseq = self._adv_meta[advisory_id]
        self._adv_meta[advisory_id] = (pseq, eseq, seq)
        self._adv_events[advisory_id].append((day, seq, "withdraw", None, None))

        pk = (adv["ecosystem"], adv["package"])
        active_list = self.advisories_by_package.get(pk)
        if active_list is not None:
            try:
                active_list.remove(advisory_id)
            except ValueError:
                pass

        to_close = [k for k in self.exposures if k[1] == advisory_id]
        for key in to_close:
            did, _aid = key
            del self.exposures[key]
            dep_aids = self._dep_exposures.get(did)
            if dep_aids is not None:
                dep_aids.discard(advisory_id)
            _record_hist(self._exp_history, key, day, None)
            self._register_exp_hist_key(did, advisory_id)

        return (200, {"advisory": _copy_advisory(adv)})

    def apply_exploited(self, advisory_id: str, body: dict) -> tuple[int, dict]:
        adv = self.advisories.get(advisory_id)
        if adv is None:
            raise ApiError(404, "not_found", f"advisory {advisory_id} not found")
        if adv["withdrawn_day"] is not None:
            raise ApiError(409, "withdrawn", f"advisory {advisory_id} withdrawn")
        if adv["exploited_day"] is not None:
            raise ApiError(409, "already_exploited", f"advisory {advisory_id} already exploited")
        eff_since = body["since"] if "since" in body else body["day"]
        if eff_since < adv["published_day"]:
            raise ApiError(409, "before_publication", f"since {eff_since} is before publication {adv['published_day']}")

        seq = self._claim_seq()
        adv["exploited_day"] = eff_since
        pseq, _eseq, wseq = self._adv_meta[advisory_id]
        self._adv_meta[advisory_id] = (pseq, seq, wseq)
        return (200, {"advisory": _copy_advisory(adv)})

    def apply_acceptance(self, caller: str, body: dict) -> tuple[int, dict]:
        did = body["deployment_id"]
        if not self.deployment_visible(did, caller):
            raise ApiError(404, "not_found", f"deployment {did} not found")
        aid = body["advisory_id"]
        if (did, aid) not in self.exposures:
            raise ApiError(409, "not_exposed", f"deployment {did} is not exposed to {aid}")
        day = body["day"]
        until = body["until"]
        seq = self._claim_seq()
        self._acceptances.setdefault((did, aid), []).append((day, until, seq))
        return (
            201,
            {
                "acceptance": {
                    "deployment_id": did,
                    "advisory_id": aid,
                    "from": day,
                    "until": until,
                }
            },
        )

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

        day = body["day"]
        seq = self._claim_seq()

        scans = self._dep_scans.setdefault(deployment_id, [])
        skeys = self._dep_scan_keys.setdefault(deployment_id, [])
        new_key = (day, seq)
        ins_idx = bisect.bisect_left(skeys, new_key)
        is_latest_for_dep = ins_idx == len(scans)
        scans.insert(ins_idx, (day, seq, new_packages))
        skeys.insert(ins_idx, new_key)

        if not is_latest_for_dep or day < self.high_day:
            # Late scan (either before another scan of this deployment, or dated
            # before high_day where advisories/changes may already exist later).
            if is_latest_for_dep:
                dep["packages"] = new_packages
                if dep["last_scan_day"] is None or day > dep["last_scan_day"]:
                    dep["last_scan_day"] = day
            self._rebuild_deployment_from(deployment_id, day)
            return (200, {"deployment": _format_deployment(dep)})

        old_packages = dep["packages"]
        dep["packages"] = new_packages
        if dep["last_scan_day"] is None or day > dep["last_scan_day"]:
            dep["last_scan_day"] = day
        _record_hist(self._dep_history, deployment_id, day, _make_dep_snap(dep))

        via_map = self._via_for_packages(new_packages)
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
                        self._register_exp_hist_key(deployment_id, aid)
                        updated_keys.add(key)
                    elif existing["version"] != new_ver or existing["via"] != new_via:
                        existing["version"] = new_ver
                        existing["via"] = list(new_via)
                        _record_hist(self._exp_history, key, day, _make_exp_snap(existing))
                        self._register_exp_hist_key(deployment_id, aid)
                        updated_keys.add(key)
                elif existing is not None:
                    del self.exposures[key]
                    dep_aids.discard(aid)
                    _record_hist(self._exp_history, key, day, None)
                    self._register_exp_hist_key(deployment_id, aid)
                    updated_keys.add(key)

        for aid in list(dep_aids):
            key = (deployment_id, aid)
            if key in updated_keys:
                continue
            exp = self.exposures[key]
            new_via = via_map.get((exp["ecosystem"], exp["package"]), [])
            if exp["via"] != new_via:
                exp["via"] = list(new_via)
                _record_hist(self._exp_history, key, day, _make_exp_snap(exp))
                self._register_exp_hist_key(deployment_id, aid)

        return (200, {"deployment": _format_deployment(dep)})

    def apply_change(self, deployment_id: str, body: dict) -> tuple[int, dict]:
        dep = self.deployments.get(deployment_id)
        if dep is None:
            raise ApiError(404, "not_found", f"deployment {deployment_id} not found")
        day = body["day"]
        seq = self._claim_seq()
        ccrit: int | None = None
        cwins: tuple[int, ...] | None = None
        if "criticality" in body:
            ccrit = body["criticality"]
            dep["criticality"] = ccrit
        if "windows" in body:
            wins_sorted = sorted(body["windows"])
            dep["windows"] = wins_sorted
            cwins = tuple(wins_sorted)
        self._dep_changes.setdefault(deployment_id, []).append((day, seq, ccrit, cwins))
        _record_hist(self._dep_history, deployment_id, day, _make_dep_snap(dep))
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
            self._claim_seq()
            old_token = self.team_tokens[tid]
            self.token_to_caller.pop(old_token, None)
            self.team_tokens[tid] = new_token
            self.token_to_caller[new_token] = f"team:{tid}"
            self.used_tokens.add(new_token)
            return (200, {"token": {"team_id": tid, "day": day}})

        role = body["role"]
        if new_token in self.used_tokens:
            raise ApiError(409, "token_taken", "token already used")
        self._claim_seq()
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
        self._claim_seq()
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
        known = self._parse_known(q, as_of)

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

        if (as_of is None or as_of == self.high_day) and (known is None or known == self.high_day):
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
                acc_until = self.accepted_on(exp["deployment_id"], exp["advisory_id"], day)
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
                        "overdue": (day > exp["fix_by"]) and (acc_until is None),
                        "accepted_until": acc_until,
                    }
                )
            return {"exposures": exposures, "has_more": has_more}

        read_day = as_of if as_of is not None else self.high_day
        cut_seq = self._cut_for_known(known)
        dirty_deps: set[str] | None = None
        if cut_seq is not None and self._dep_scans:
            dirty_deps = {did for did in self._dep_scans if self._dep_has_late_scan_after(did, read_day, cut_seq)}

        advisories = self.advisories
        deployments = self.deployments
        has_acc = bool(self._acceptances)
        bisect_right = bisect.bisect_right

        matched_keys: list[tuple[str, str]] = []
        dirty_rows_by_key: dict[tuple[str, str], tuple[str, tuple[str, ...], int]] | None = None
        no_filter = dep_filter is None and team_filter is None and after_key is None and eco_filter is None
        if no_filter and not dirty_deps:
            for k, (days, vals) in self._exp_history.items():
                idx = bisect_right(days, read_day) - 1
                if idx >= 0 and vals[idx] is not None:
                    matched_keys.append(k)
        else:
            for k, (days, vals) in self._exp_history.items():
                did, aid = k
                if dirty_deps is not None and did in dirty_deps:
                    continue
                if dep_filter is not None and did != dep_filter:
                    continue
                if team_filter is not None and deployments[did]["team_id"] != team_filter:
                    continue
                if after_key is not None and k <= after_key:
                    continue
                if eco_filter is not None and advisories[aid]["ecosystem"] != eco_filter:
                    continue
                idx = bisect_right(days, read_day) - 1
                if idx >= 0 and vals[idx] is not None:
                    matched_keys.append(k)

        if dirty_deps:
            dirty_rows_by_key = {}
            for did in dirty_deps:
                if dep_filter is not None and did != dep_filter:
                    continue
                if team_filter is not None and deployments[did]["team_id"] != team_filter:
                    continue
                dep_rows = self._compute_dep_rows_from_timelines(did, read_day, cut_seq)
                for aid, (ver, via_t, opened, _fix_by) in dep_rows.items():
                    k = (did, aid)
                    if after_key is not None and k <= after_key:
                        continue
                    if eco_filter is not None and advisories[aid]["ecosystem"] != eco_filter:
                        continue
                    dirty_rows_by_key[k] = (ver, via_t, opened)
                    matched_keys.append(k)

        matched_keys.sort()
        has_more = len(matched_keys) > limit
        page_keys = matched_keys[:limit]

        exposures = []
        sev_cache: dict[str, int] = {}
        exp_history = self._exp_history
        for k in page_keys:
            did, aid = k
            if dirty_rows_by_key is not None and k in dirty_rows_by_key:
                ver, via_t, opened = dirty_rows_by_key[k]
            else:
                days, vals = exp_history[k]
                snap = vals[bisect_right(days, read_day) - 1]
                assert snap is not None
                ver, via_t, opened, _old_fix = snap
            adv = advisories[aid]
            sev = sev_cache.get(aid)
            if sev is None:
                if cut_seq is None and adv["amended_day"] is None:
                    sev = adv["severity"]
                else:
                    _act, _rng, esev = _adv_state_at(self._adv_events[aid], read_day, cut_seq)
                    sev = esev if esev is not None else adv["severity"]
                sev_cache[aid] = sev
            fix_by = opened + _fix_window(sev)
            acc_until = self._accepted_on_cut(did, aid, read_day, cut_seq) if has_acc else None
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
                    "exploited": self._is_exploited_at(aid, read_day, cut_seq),
                    "overdue": (read_day > fix_by) and (acc_until is None),
                    "accepted_until": acc_until,
                }
            )
        return {"exposures": exposures, "has_more": has_more}

    def summary(self, query: dict[str, str] | None = None) -> dict:
        q = query or {}
        as_of = self._parse_as_of(q)
        known = self._parse_known(q, as_of)

        if (as_of is None or as_of == self.high_day) and (known is None or known == self.high_day):
            day = self.high_day
            open_exposures = len(self.exposures)
            overdue = 0
            exploited_open = 0
            risk = 0
            has_acc = bool(self._acceptances)
            for exp in self.exposures.values():
                acc_until = self.accepted_on(exp["deployment_id"], exp["advisory_id"], day) if has_acc else None
                is_over = (day > exp["fix_by"]) and (acc_until is None)
                if is_over:
                    overdue += 1
                adv = self.advisories[exp["advisory_id"]]
                is_exp = adv["exploited_day"] is not None and adv["exploited_day"] <= day
                if is_exp:
                    exploited_open += 1
                if acc_until is None:
                    dep = self.deployments[exp["deployment_id"]]
                    risk += dep["criticality"] * adv["severity"] * (10 if is_exp else 1) * (5 if is_over else 1)
            return {
                "day": day,
                "open_exposures": open_exposures,
                "overdue": overdue,
                "exploited_open": exploited_open,
                "risk": risk,
            }

        read_day = as_of if as_of is not None else self.high_day
        cut_seq = self._cut_for_known(known)
        dirty_deps: set[str] | None = None
        if cut_seq is not None and self._dep_scans:
            dirty_deps = {did for did in self._dep_scans if self._dep_has_late_scan_after(did, read_day, cut_seq)}

        advisories = self.advisories
        adv_events = self._adv_events
        adv_meta = self._adv_meta
        has_acc = bool(self._acceptances)
        bisect_right = bisect.bisect_right

        crit_at: dict[str, int] = {
            did: self._dep_crit_at(did, read_day, cut_seq)
            for did in self.deployments
        }
        sev_at: dict[str, int] = {}
        win_at: dict[str, int] = {}
        exp_at: dict[str, bool] = {}
        for aid, adv in advisories.items():
            if cut_seq is None and adv["amended_day"] is None:
                s = adv["severity"]
            else:
                _act, _rng, esev = _adv_state_at(adv_events[aid], read_day, cut_seq)
                s = esev if esev is not None else adv["severity"]
            sev_at[aid] = s
            win_at[aid] = _fix_window(s)
            ed = adv["exploited_day"]
            if ed is None or ed > read_day:
                exp_at[aid] = False
            elif cut_seq is None:
                exp_at[aid] = True
            else:
                eseq = adv_meta[aid][1]
                exp_at[aid] = eseq is not None and eseq < cut_seq

        open_exposures = 0
        overdue = 0
        exploited_open = 0
        risk = 0
        for (did, aid), (days, vals) in self._exp_history.items():
            if dirty_deps is not None and did in dirty_deps:
                continue
            idx = bisect_right(days, read_day) - 1
            if idx < 0:
                continue
            snap = vals[idx]
            if snap is None:
                continue
            open_exposures += 1
            acc_until = self._accepted_on_cut(did, aid, read_day, cut_seq) if has_acc else None
            is_exp = exp_at[aid]
            is_over = (read_day > snap[2] + win_at[aid]) and (acc_until is None)
            if is_over:
                overdue += 1
            if is_exp:
                exploited_open += 1
            if acc_until is None:
                risk += crit_at[did] * sev_at[aid] * (10 if is_exp else 1) * (5 if is_over else 1)

        if dirty_deps:
            for did in dirty_deps:
                crit = crit_at[did]
                dep_rows = self._compute_dep_rows_from_timelines(did, read_day, cut_seq)
                for aid, (_ver, _via_t, _opened, fix_by) in dep_rows.items():
                    open_exposures += 1
                    acc_until = self._accepted_on_cut(did, aid, read_day, cut_seq) if has_acc else None
                    is_exp = exp_at[aid]
                    is_over = (read_day > fix_by) and (acc_until is None)
                    if is_over:
                        overdue += 1
                    if is_exp:
                        exploited_open += 1
                    if acc_until is None:
                        risk += crit * sev_at[aid] * (10 if is_exp else 1) * (5 if is_over else 1)

        return {
            "day": read_day,
            "open_exposures": open_exposures,
            "overdue": overdue,
            "exploited_open": exploited_open,
            "risk": risk,
        }


validate_release = State.validate_release
validate_yank = State.validate_yank
validate_freeze = State.validate_freeze
validate_advisory = State.validate_advisory
validate_amendment = State.validate_amendment
validate_withdrawal = State.validate_withdrawal
validate_exploited = State.validate_exploited
validate_acceptance = State.validate_acceptance
validate_scan = State.validate_scan
validate_change = State.validate_change
validate_token = State.validate_token
validate_plan = State.validate_plan
