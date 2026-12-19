"""Patch planner for Exposure Stage 4.

Supports multi-ecosystem packages (plain, wren, heron, crane), shared upgrade
slots for non-plain packages (grouped by (ecosystem, package, canon version)),
yanked releases, deployment freezes, release dependency requirements
(`state.needs` / `state.holds`), simultaneous multi-package co-upgrades,
amended/withdrawn advisories, late exploit flags (`since`), accepted risk
(`state.accepted_on`), and failed upgrades (always plans from current state).

Uses:
  - per-package sweep-line over non-yanked release plateaus,
  - freeze-aware maintenance-window urgency (`wait_days ** 0.35`),
  - acceptance-aware 7-day horizon loss (weight 0 through `until`, normal after),
  - MRV dependency-mending search for compatible co-upgrade sets,
  - bundle-grouped ratio greedy (`marginal_gain / new_slots`) recognizing
    multi-deployment shared groups and bundle waves,
  - free-join completion (even when slots are full) and exact Rule 4 finalizer
    (excluding exposures accepted on the plan's day),
  - 250 ms monotonic wall-clock guard.

Pure with respect to `state`; no cross-call mutable state.
"""

from __future__ import annotations

import bisect
import heapq
import math
import time

from app import versions

_VER_LOOKAHEAD_DAYS = 7
_VER_DISCOUNT = 0.96
_WAIT_HORIZON_DAYS = 14
_WAIT_POWER = 0.35
_TIME_BUDGET_S = 0.250
_GREEDY_MEND_NODES = 64
_GREEDY_MEND_MAX_SLOTS = 6
_RULE4_MEND_NODES = 2500
_POLICY_BFS_NODES = 5000


def _wait_days(dep: dict, state, day: int) -> int:
    """Return days (>= 1) until the deployment's next unfrozen maintenance window."""
    wset = set(dep["windows"])
    dep_id = dep["deployment_id"]
    has_freezes = bool(state.freezes.get(dep_id))
    for k in range(1, _WAIT_HORIZON_DAYS):
        if (day + k) % 7 in wset and (not has_freezes or not state.frozen(dep_id, day + k)):
            return k
    return _WAIT_HORIZON_DAYS


def _ef_curve(adv: dict, day: int, horizon: int) -> list[float]:
    """Conditional expected exploit multiplier for k = 0..horizon-1."""
    exploited_day = adv["exploited_day"]
    if exploited_day is not None:
        return [10.0 if exploited_day <= day + k else 1.0 for k in range(horizon)]
    likelihood = adv["likelihood"]
    if likelihood <= 0:
        return [1.0] * horizon
    prob = likelihood / 1000.0
    pub = adv["published_day"]
    s_cur = math.exp(-max(0, day - pub) / 10.0)
    denom = (1.0 - prob) + prob * s_cur
    if denom <= 0.0:
        return [1.0] * horizon
    step = math.exp(-1.0 / 10.0)
    s_tgt = s_cur
    out = [1.0]
    for k in range(1, horizon):
        if day + k > pub:
            s_tgt *= step
        cp = prob * (s_cur - s_tgt) / denom
        if cp <= 0.0:
            out.append(1.0)
        elif cp >= 1.0:
            out.append(10.0)
        else:
            out.append(1.0 + 9.0 * cp)
    return out


def _discount_weights(horizon: int, discount: float) -> tuple[list[float], float]:
    powers = []
    p = 1.0
    total = 0.0
    for _ in range(horizon):
        powers.append(p)
        total += p
        p *= discount
    return powers, total


_DISC_POWERS, _DISC_SUM = _discount_weights(_VER_LOOKAHEAD_DAYS, _VER_DISCOUNT)


def _adv_unit_avgs(adv: dict, day: int) -> tuple[float, ...]:
    """Unit (crit=1) horizon-average loss indexed by clamped (fix_by - day) + 1 in [0..7]."""
    sev = adv["severity"]
    efs = _ef_curve(adv, day, _VER_LOOKAHEAD_DAYS)
    disc = _DISC_POWERS
    weighted = [disc[k] * efs[k] for k in range(_VER_LOOKAHEAD_DAYS)]
    total = sum(weighted)
    scale = sev / _DISC_SUM

    out = [0.0] * (_VER_LOOKAHEAD_DAYS + 1)
    out[0] = 5.0 * total * scale
    prefix = 0.0
    for off in range(_VER_LOOKAHEAD_DAYS):
        prefix += weighted[off]
        out[off + 1] = (prefix + 5.0 * (total - prefix)) * scale
    return tuple(out)


def _accepted_exp_avg(adv: dict, day: int, fix_by: int, rem: int) -> float:
    """Unit (crit=1) horizon-average loss for an exposure accepted through day + rem."""
    if rem >= _VER_LOOKAHEAD_DAYS - 1:
        return 0.0
    efs = _ef_curve(adv, day, _VER_LOOKAHEAD_DAYS)
    disc = _DISC_POWERS
    total = 0.0
    for k in range(max(0, rem + 1), _VER_LOOKAHEAD_DAYS):
        mult = 5.0 if day + k > fix_by else 1.0
        total += disc[k] * efs[k] * mult
    return total * (adv["severity"] / _DISC_SUM)


def _adv_release_intervals(
    eco: str,
    ranges: list[dict],
    rel_keys: list,
    sk_cache: dict[tuple[str, str], object],
) -> list[tuple[int, int]]:
    """Merged half-open release index intervals [lo, hi) covered by ranges."""
    n = len(rel_keys)
    if n == 0:
        return []
    raw: list[tuple[int, int]] = []
    for r in ranges:
        intro = r["introduced"]
        fixed = r["fixed"]
        if intro is None:
            lo = 0
        else:
            k = (eco, intro)
            ik = sk_cache.get(k)
            if ik is None:
                ik = versions.sort_key(eco, intro)
                sk_cache[k] = ik
            lo = bisect.bisect_left(rel_keys, ik)
        if fixed is None:
            hi = n
        else:
            k = (eco, fixed)
            fk = sk_cache.get(k)
            if fk is None:
                fk = versions.sort_key(eco, fixed)
                sk_cache[k] = fk
            hi = bisect.bisect_left(rel_keys, fk)
        if lo < hi:
            raw.append((lo, hi))
    if len(raw) <= 1:
        return raw
    raw.sort()
    merged = [raw[0]]
    for lo, hi in raw[1:]:
        prev_lo, prev_hi = merged[-1]
        if lo <= prev_hi:
            if hi > prev_hi:
                merged[-1] = (prev_lo, hi)
        else:
            merged.append((lo, hi))
    return merged


def _precompute_packages(
    state,
    needed_pkgs: set[tuple[str, str]],
    day: int,
    sk_cache: dict[tuple[str, str], object],
    canon_cache: dict[tuple[str, str], object],
) -> dict[tuple[str, str], tuple]:
    """Precompute non-yanked release arrays, sweep-line plateaus, and unit risk tables."""
    pkg_cache: dict[tuple[str, str], tuple] = {}
    adv_avg_cache: dict[str, tuple[float, ...]] = {}
    max_slot = _VER_LOOKAHEAD_DAYS

    for pk in needed_pkgs:
        eco, _ = pk
        yanked_set = state.yanked.get(pk) or ()
        rels_raw = state.releases.get(pk, ())

        keyed_rels = []
        for ver in rels_raw:
            ck = (eco, ver)
            cv = canon_cache.get(ck)
            if cv is None:
                cv = versions.canon(eco, ver)
                canon_cache[ck] = cv
            if cv in yanked_set:
                continue
            sk = sk_cache.get(ck)
            if sk is None:
                sk = versions.sort_key(eco, ver)
                sk_cache[ck] = sk
            keyed_rels.append((sk, ver, cv))
        keyed_rels.sort(key=lambda x: x[0])

        n = len(keyed_rels)
        rel_keys = [x[0] for x in keyed_rels]
        rel_vers = [x[1] for x in keyed_rels]
        rel_canons = [x[2] for x in keyed_rels]

        adv_ids = state.advisories_by_package.get(pk, ())
        adv_avgs: list[tuple[float, ...]] = []
        adv_new_avgs: list[float] = []
        adv_index: dict[str, int] = {}
        transitions: list[list[tuple[int, int]]] = [[] for _ in range(n + 1)]
        new_score_delta = [0.0] * (n + 1)

        for idx, aid in enumerate(adv_ids):
            adv = state.advisories[aid]
            if adv.get("withdrawn_day") is not None:
                continue
            adv_index[aid] = idx
            unit_avgs = adv_avg_cache.get(aid)
            if unit_avgs is None:
                unit_avgs = _adv_unit_avgs(adv, day)
                adv_avg_cache[aid] = unit_avgs
            adv_avgs.append(unit_avgs)
            nv = unit_avgs[max_slot]
            adv_new_avgs.append(nv)

            for lo, hi in _adv_release_intervals(eco, adv["ranges"], rel_keys, sk_cache):
                transitions[lo].append((idx, 1))
                transitions[hi].append((idx, -1))
                new_score_delta[lo] -= nv
                new_score_delta[hi] += nv

        rel_new_score = [0.0] * n
        cur_ns = 0.0
        for r in range(n):
            cur_ns += new_score_delta[r]
            rel_new_score[r] = cur_ns

        event_indices = [r for r in range(n) if transitions[r]]
        plateaus: list[tuple[int, int, list[tuple[int, int]], int]] = []
        if n > 0:
            starts = event_indices
            if not starts or starts[0] != 0:
                starts = [0] + starts
            running_mask = 0
            for pos, sr in enumerate(starts):
                events = transitions[sr]
                for adv_idx, _ in events:
                    running_mask ^= 1 << adv_idx
                er = starts[pos + 1] if pos + 1 < len(starts) else n
                plateaus.append((sr, er, events, running_mask))

        pkg_cache[pk] = (
            adv_avgs,
            adv_new_avgs,
            adv_index,
            rel_keys,
            rel_vers,
            rel_canons,
            rel_new_score,
            plateaus,
            n,
        )

    return pkg_cache


def _find_plateau(plateaus: list[tuple], idx: int) -> int:
    lo = 0
    hi = len(plateaus) - 1
    while lo <= hi:
        mid = (lo + hi) >> 1
        sr, er, _, _ = plateaus[mid]
        if sr <= idx < er:
            return mid
        if idx < sr:
            hi = mid - 1
        else:
            lo = mid + 1
    return 0


def _slot_key(pk: tuple[str, str], ver_canon, dep_id: str) -> tuple:
    if pk[0] == "plain":
        return ("plain", dep_id, pk[1], ver_canon)
    return (pk[0], pk[1], ver_canon)


def _marginal_slot_cost(
    chosen: dict[tuple[str, str], str],
    used_groups: set[tuple],
    dep_id: str,
    state,
    canon_cache: dict[tuple[str, str], object],
) -> int:
    added = 0
    for pk, ver in chosen.items():
        eco = pk[0]
        if eco == "plain":
            added += 1
        else:
            ck = (eco, ver)
            cv = canon_cache.get(ck)
            if cv is None:
                cv = versions.canon(eco, ver)
                canon_cache[ck] = cv
            if (eco, pk[1], cv) not in used_groups:
                added += 1
    return added


class _DepContext:
    """Per-call helper for dependency checks and MRV co-upgrade mending."""

    def __init__(self, state, canon_cache, sk_cache) -> None:
        self.state = state
        self.canon_cache = canon_cache
        self.sk_cache = sk_cache
        self._sorted_non_yanked: dict[tuple[str, str], list[tuple[object, str, object]]] = {}
        self._sorted_non_yanked_reqs: dict[tuple[str, str], list[tuple[object, str, object, frozenset]]] = {}
        self._ver_req_pks: dict[tuple[tuple[str, str], str], frozenset] = {}
        self._newer_cache: dict[tuple[str, tuple[str, str]], list[tuple[object, str, object]]] = {}
        self._running_sk: dict[str, dict[tuple[str, str], object]] = {}
        self._running_keys: dict[str, set] = {}
        self._already_sk: dict[str, dict[tuple[str, str], object]] = {}
        self._dep_rev: dict[str, dict[tuple[str, str], list[tuple[tuple[str, str], object, object]]]] = {}
        self._needs_cache: dict[tuple[tuple[str, str], str], list[tuple[tuple[str, str], object, object]]] = {}

    def canon(self, eco: str, ver: str):
        ck = (eco, ver)
        cv = self.canon_cache.get(ck)
        if cv is None:
            cv = versions.canon(eco, ver)
            self.canon_cache[ck] = cv
        return cv

    def sk(self, eco: str, ver: str):
        ck = (eco, ver)
        s = self.sk_cache.get(ck)
        if s is None:
            s = versions.sort_key(eco, ver)
            self.sk_cache[ck] = s
        return s

    def needs_sk(self, pk: tuple[str, str], ver: str) -> list[tuple[tuple[str, str], object, object]]:
        """Precomputed [(target_pk, intro_sk_or_None, fixed_sk_or_None), ...] for (pk, ver)."""
        key = (pk, ver)
        res = self._needs_cache.get(key)
        if res is None:
            raw = self.state.needs(pk, ver)
            if not raw:
                res = []
            else:
                res = [
                    (
                        tpk,
                        None if rng["introduced"] is None else self.sk(tpk[0], rng["introduced"]),
                        None if rng["fixed"] is None else self.sk(tpk[0], rng["fixed"]),
                    )
                    for tpk, rng in raw
                ]
            self._needs_cache[key] = res
        return res

    def running_sk_map(self, dep_id: str) -> dict[tuple[str, str], object]:
        res = self._running_sk.get(dep_id)
        if res is None:
            running = self.state.deployments[dep_id]["packages"]
            res = {pk: self.sk(pk[0], ver) for pk, ver in running.items()}
            self._running_sk[dep_id] = res
            self._running_keys[dep_id] = set(res.keys())
        return res

    def running_keys(self, dep_id: str) -> set:
        rk = self._running_keys.get(dep_id)
        if rk is None:
            self.running_sk_map(dep_id)
            rk = self._running_keys[dep_id]
        return rk

    def already_sk_map(self, dep_id: str) -> dict[tuple[str, str], object]:
        res = self._already_sk.get(dep_id)
        if res is None:
            res = {}
            self._already_sk[dep_id] = res
        return res

    def record_committed(self, dep_id: str, pk: tuple[str, str], ver: str) -> None:
        self.already_sk_map(dep_id)[pk] = self.sk(pk[0], ver)

    def req_pks_for(self, pk: tuple[str, str], ver: str) -> frozenset:
        key = (pk, ver)
        res = self._ver_req_pks.get(key)
        if res is None:
            ns = self.needs_sk(pk, ver)
            res = frozenset(tpk for tpk, _, _ in ns) if ns else frozenset()
            self._ver_req_pks[key] = res
        return res

    def non_yanked_sorted(self, pk: tuple[str, str]) -> list[tuple[object, str, object]]:
        res = self._sorted_non_yanked.get(pk)
        if res is None:
            eco = pk[0]
            yanked = self.state.yanked.get(pk) or ()
            built = []
            for ver in self.state.releases.get(pk, ()):
                cv = self.canon(eco, ver)
                if cv in yanked:
                    continue
                built.append((self.sk(eco, ver), ver, cv))
            built.sort(key=lambda x: x[0])
            res = built
            self._sorted_non_yanked[pk] = res
        return res

    def non_yanked_sorted_with_reqs(
        self, pk: tuple[str, str]
    ) -> list[tuple[object, str, object, frozenset]]:
        res = self._sorted_non_yanked_reqs.get(pk)
        if res is None:
            res = [
                (rsk, rver, rcv, self.req_pks_for(pk, rver))
                for rsk, rver, rcv in self.non_yanked_sorted(pk)
            ]
            self._sorted_non_yanked_reqs[pk] = res
        return res

    def newer_releases(
        self,
        pk: tuple[str, str],
        running_ver: str,
    ) -> list[tuple[str, object]]:
        """Non-yanked releases of pk strictly newer than running_ver, oldest first."""
        rels = self.non_yanked_sorted(pk)
        if not rels:
            return []
        cur_sk = self.sk(pk[0], running_ver)
        return [(rver, rcv) for rsk, rver, rcv in rels if rsk > cur_sk]

    def newer_releases_for_dep(
        self,
        dep_id: str,
        pk: tuple[str, str],
    ) -> list[tuple[object, str, object]]:
        """Cached [(rsk, rver, rcv), ...] strictly newer than dep_id's running version of pk,
        excluding any release that requires a package dep_id does not run (always invalid under Rule 3)."""
        ck = (dep_id, pk)
        res = self._newer_cache.get(ck)
        if res is None:
            rels = self.non_yanked_sorted_with_reqs(pk)
            if not rels:
                res = []
            else:
                running_sk = self.running_sk_map(dep_id)
                rkeys = self._running_keys[dep_id]
                cur_sk = running_sk[pk]
                res = [
                    (rsk, rver, rcv)
                    for rsk, rver, rcv, req_pks in rels
                    if rsk > cur_sk and (not req_pks or req_pks <= rkeys)
                ]
            self._newer_cache[ck] = res
        return res

    def rev_deps(self, dep_id: str) -> dict[tuple[str, str], list[tuple[tuple[str, str], object, object]]]:
        """Reverse requirements map among packages originally running on dep_id."""
        res = self._dep_rev.get(dep_id)
        if res is None:
            res = {}
            running = self.state.deployments[dep_id]["packages"]
            for holder_pk, holder_ver in running.items():
                for target_pk, isk, fsk in self.needs_sk(holder_pk, holder_ver):
                    if target_pk in running:
                        res.setdefault(target_pk, []).append((holder_pk, isk, fsk))
            self._dep_rev[dep_id] = res
        return res

    def broken_list_sk(
        self,
        dep_id: str,
        chosen: dict[tuple[str, str], str],
        chosen_sk: dict[tuple[str, str], object],
        already_on_d: dict[tuple[str, str], str],
        already_sk: dict[tuple[str, str], object],
        running_sk: dict[tuple[str, str], object],
        rev: dict[tuple[str, str], list[tuple[tuple[str, str], object, object]]],
    ) -> list[tuple[tuple[str, str], tuple[str, str], object, object]]:
        """Return all broken requirements (holder, dep_pk, intro_sk, fixed_sk) using precomputed sort keys."""
        broken: list[tuple[tuple[str, str], tuple[str, str], object, object]] = []
        has_already = bool(already_on_d)

        # 1. Outgoing requirements of every package in chosen.
        for holder_pk, holder_ver in chosen.items():
            for target_pk, isk, fsk in self.needs_sk(holder_pk, holder_ver):
                tsk = chosen_sk.get(target_pk)
                if tsk is None:
                    if has_already:
                        tsk = already_sk.get(target_pk)
                    if tsk is None:
                        tsk = running_sk.get(target_pk)
                if tsk is None or (isk is not None and tsk < isk) or (fsk is not None and tsk >= fsk):
                    broken.append((holder_pk, target_pk, isk, fsk))

        # 2. Incoming requirements onto every package in chosen from holders NOT in chosen.
        checked_already_holders: set[tuple[str, str]] | None = None
        for target_pk, tsk in chosen_sk.items():
            rlist = rev.get(target_pk)
            if not rlist:
                continue
            for holder_pk, isk, fsk in rlist:
                if holder_pk in chosen:
                    continue
                if has_already and holder_pk in already_on_d:
                    if checked_already_holders is None:
                        checked_already_holders = set()
                    checked_already_holders.add(holder_pk)
                    continue
                if (isk is not None and tsk < isk) or (fsk is not None and tsk >= fsk):
                    broken.append((holder_pk, target_pk, isk, fsk))

        # 3. Any already-upgraded holder whose upgraded requirement targets a package in chosen.
        if has_already:
            for holder_pk, holder_ver in already_on_d.items():
                if holder_pk in chosen:
                    continue
                for target_pk, isk, fsk in self.needs_sk(holder_pk, holder_ver):
                    tsk = chosen_sk.get(target_pk)
                    if tsk is not None and ((isk is not None and tsk < isk) or (fsk is not None and tsk >= fsk)):
                        broken.append((holder_pk, target_pk, isk, fsk))

        return broken

    def has_broken_sk(
        self,
        dep_id: str,
        chosen: dict[tuple[str, str], str],
        chosen_sk: dict[tuple[str, str], object],
        already_on_d: dict[tuple[str, str], str],
        already_sk: dict[tuple[str, str], object],
        running_sk: dict[tuple[str, str], object],
        rev: dict[tuple[str, str], list[tuple[tuple[str, str], object, object]]],
    ) -> bool:
        """Zero-allocation boolean check for any broken requirement caused by chosen + already_on_d."""
        has_already = bool(already_on_d)
        for holder_pk, holder_ver in chosen.items():
            for target_pk, isk, fsk in self.needs_sk(holder_pk, holder_ver):
                tsk = chosen_sk.get(target_pk)
                if tsk is None:
                    if has_already:
                        tsk = already_sk.get(target_pk)
                    if tsk is None:
                        tsk = running_sk.get(target_pk)
                if tsk is None or (isk is not None and tsk < isk) or (fsk is not None and tsk >= fsk):
                    return True

        for target_pk, tsk in chosen_sk.items():
            rlist = rev.get(target_pk)
            if not rlist:
                continue
            for holder_pk, isk, fsk in rlist:
                if holder_pk in chosen or (has_already and holder_pk in already_on_d):
                    continue
                if (isk is not None and tsk < isk) or (fsk is not None and tsk >= fsk):
                    return True

        if has_already:
            for holder_pk, holder_ver in already_on_d.items():
                if holder_pk in chosen:
                    continue
                for target_pk, isk, fsk in self.needs_sk(holder_pk, holder_ver):
                    tsk = chosen_sk.get(target_pk)
                    if tsk is not None and ((isk is not None and tsk < isk) or (fsk is not None and tsk >= fsk)):
                        return True
        return False

    def is_compatible(
        self,
        dep_id: str,
        extra: dict[tuple[str, str], str],
        already_on_d: dict[tuple[str, str], str],
    ) -> bool:
        for pk in extra:
            if pk in already_on_d:
                return False
        running_sk = self.running_sk_map(dep_id)
        rev = self.rev_deps(dep_id)
        extra_sk = {pk: self.sk(pk[0], ver) for pk, ver in extra.items()}
        already_sk = self.already_sk_map(dep_id) if already_on_d else {}
        return not self.has_broken_sk(dep_id, extra, extra_sk, already_on_d, already_sk, running_sk, rev)

    def is_single_compatible(
        self,
        dep_id: str,
        pk: tuple[str, str],
        ver: str,
        already_on_d: dict[tuple[str, str], str],
    ) -> bool:
        """Fast allocation-free compatibility check for a single upgrade (pk -> ver)."""
        if pk in already_on_d:
            return False
        running_sk = self.running_sk_map(dep_id)
        tsk = self.sk(pk[0], ver)
        has_already = bool(already_on_d)
        already_sk = self.already_sk_map(dep_id) if has_already else None
        for dep_pk, isk, fsk in self.needs_sk(pk, ver):
            dsk = already_sk.get(dep_pk) if has_already else None
            if dsk is None:
                dsk = running_sk.get(dep_pk)
            if dsk is None or (isk is not None and dsk < isk) or (fsk is not None and dsk >= fsk):
                return False
        rlist = self.rev_deps(dep_id).get(pk)
        if rlist:
            for holder_pk, isk, fsk in rlist:
                if has_already and holder_pk in already_on_d:
                    continue
                if (isk is not None and tsk < isk) or (fsk is not None and tsk >= fsk):
                    return False
        if has_already:
            for holder_pk, holder_ver in already_on_d.items():
                for dep_pk, isk, fsk in self.needs_sk(holder_pk, holder_ver):
                    if dep_pk == pk and ((isk is not None and tsk < isk) or (fsk is not None and tsk >= fsk)):
                        return False
        return True

    def mend_set(
        self,
        dep_id: str,
        initial: dict[tuple[str, str], str],
        already_on_d: dict[tuple[str, str], str],
        used_groups: set[tuple],
        budget: int,
        max_nodes: int,
        deadline: float | None = None,
        prefer_existing_groups: bool = True,
    ) -> tuple[dict[tuple[str, str], str] | None, bool]:
        """Find a valid completion of `initial` on `dep_id` within marginal slot `budget`."""
        running = self.state.deployments[dep_id]["packages"]
        for pk in initial:
            if pk in already_on_d or pk not in running:
                return None, False

        init_cost = _marginal_slot_cost(initial, used_groups, dep_id, self.state, self.canon_cache)
        if init_cost > budget:
            return None, False

        running_sk = self.running_sk_map(dep_id)
        rev = self.rev_deps(dep_id)
        already_sk = {pk: self.sk(pk[0], ver) for pk, ver in already_on_d.items()} if already_on_d else {}
        init_sk = {pk: self.sk(pk[0], ver) for pk, ver in initial.items()}

        seen: set[frozenset] = set()
        nodes = 0
        hit_limit = False

        def search(
            chosen: dict[tuple[str, str], str],
            chosen_sk: dict[tuple[str, str], object],
            cost: int,
        ) -> dict[tuple[str, str], str] | None:
            nonlocal nodes, hit_limit
            if nodes >= max_nodes or (deadline is not None and (nodes & 15) == 15 and time.monotonic() >= deadline):
                hit_limit = True
                return None
            sk = frozenset((pk, self.canon(pk[0], ver)) for pk, ver in chosen.items())
            if sk in seen:
                return None
            seen.add(sk)
            nodes += 1

            broken = self.broken_list_sk(dep_id, chosen, chosen_sk, already_on_d, already_sk, running_sk, rev)
            if not broken:
                return chosen

            best_options: list[tuple[int, int, tuple[str, str], str, object]] | None = None
            for holder_pk, target_pk, isk, fsk in broken:
                opts: list[tuple[int, int, tuple[str, str], str, object]] = []
                if (
                    target_pk in running_sk
                    and target_pk not in chosen
                    and target_pk not in already_on_d
                ):
                    for rsk, rver, rcv in self.newer_releases_for_dep(dep_id, target_pk):
                        if (isk is None or rsk >= isk) and (fsk is None or rsk < fsk):
                            is_free = (
                                target_pk[0] != "plain"
                                and (target_pk[0], target_pk[1], rcv) in used_groups
                            )
                            step_cost = 0 if is_free else 1
                            if cost + step_cost <= budget:
                                prio = 0 if (prefer_existing_groups and is_free) else 1
                                opts.append((prio, step_cost, target_pk, rver, rsk))
                if (
                    holder_pk in running_sk
                    and holder_pk not in chosen
                    and holder_pk not in already_on_d
                ):
                    for rsk, rver, rcv in self.newer_releases_for_dep(dep_id, holder_pk):
                        is_free = (
                            holder_pk[0] != "plain"
                            and (holder_pk[0], holder_pk[1], rcv) in used_groups
                        )
                        step_cost = 0 if is_free else 1
                        if cost + step_cost <= budget:
                            prio = 0 if (prefer_existing_groups and is_free) else 1
                            opts.append((prio, step_cost, holder_pk, rver, rsk))
                if not opts:
                    return None
                if best_options is None or len(opts) < len(best_options):
                    best_options = opts

            assert best_options is not None
            best_options.sort(key=lambda x: (x[0], x[1]))
            for _, step_cost, pk, rver, rsk in best_options:
                nxt = dict(chosen)
                nxt[pk] = rver
                nxt_sk = dict(chosen_sk)
                nxt_sk[pk] = rsk
                found = search(nxt, nxt_sk, cost + step_cost)
                if found is not None:
                    return found
                if hit_limit:
                    return None
            return None

        return search(dict(initial), init_sk, init_cost), hit_limit

    def find_min_size_closing_set(
        self,
        dep_id: str,
        pk: tuple[str, str],
        targets: list[str],
        already_on_d: dict[tuple[str, str], str],
        used_groups: set[tuple],
        budget: int,
        max_nodes: int,
    ) -> dict[tuple[str, str], str] | None:
        """Iterative-deepening search returning a valid closing set with fewest upgrades."""
        running_sk = self.running_sk_map(dep_id)
        if pk in already_on_d or pk not in running_sk:
            return None
        rev = self.rev_deps(dep_id)
        already_sk = {p: self.sk(p[0], v) for p, v in already_on_d.items()} if already_on_d else {}
        max_size = min(len(running_sk) - len(already_on_d), budget + len(used_groups) + 1)
        nodes = 0

        for size_limit in range(2, max_size + 1):
            seen: set[frozenset] = set()

            def iddfs(
                chosen: dict[tuple[str, str], str],
                chosen_sk: dict[tuple[str, str], object],
                cost: int,
            ) -> dict[tuple[str, str], str] | None:
                nonlocal nodes
                if nodes >= max_nodes or len(chosen) > size_limit or cost > budget:
                    return None
                sk = frozenset((p, self.canon(p[0], v)) for p, v in chosen.items())
                if sk in seen:
                    return None
                seen.add(sk)
                nodes += 1

                broken = self.broken_list_sk(dep_id, chosen, chosen_sk, already_on_d, already_sk, running_sk, rev)
                if not broken:
                    return chosen
                if len(chosen) == size_limit:
                    return None

                best_options = None
                for holder_pk, target_pk, isk, fsk in broken:
                    opts = []
                    if (
                        target_pk in running_sk
                        and target_pk not in chosen
                        and target_pk not in already_on_d
                    ):
                        for rsk, rver, rcv in self.newer_releases_for_dep(dep_id, target_pk):
                            if (isk is None or rsk >= isk) and (fsk is None or rsk < fsk):
                                sc = (
                                    0
                                    if (
                                        target_pk[0] != "plain"
                                        and (target_pk[0], target_pk[1], rcv) in used_groups
                                    )
                                    else 1
                                )
                                if cost + sc <= budget:
                                    opts.append((sc, target_pk, rver, rsk))
                    if (
                        holder_pk in running_sk
                        and holder_pk not in chosen
                        and holder_pk not in already_on_d
                    ):
                        for rsk, rver, rcv in self.newer_releases_for_dep(dep_id, holder_pk):
                            sc = (
                                0
                                if (
                                    holder_pk[0] != "plain"
                                    and (holder_pk[0], holder_pk[1], rcv) in used_groups
                                )
                                else 1
                            )
                            if cost + sc <= budget:
                                opts.append((sc, holder_pk, rver, rsk))
                    if not opts:
                        return None
                    if best_options is None or len(opts) < len(best_options):
                        best_options = opts
                assert best_options is not None
                for sc, npk, nver, nrsk in best_options:
                    nxt = dict(chosen)
                    nxt[npk] = nver
                    nxt_sk = dict(chosen_sk)
                    nxt_sk[npk] = nrsk
                    found = iddfs(nxt, nxt_sk, cost + sc)
                    if found is not None:
                        return found
                return None

            for tver in targets:
                tcv = self.canon(pk[0], tver)
                init_cost = (
                    0 if (pk[0] != "plain" and (pk[0], pk[1], tcv) in used_groups) else 1
                )
                if init_cost > budget:
                    continue
                found = iddfs({pk: tver}, {pk: self.sk(pk[0], tver)}, init_cost)
                if found is not None:
                    return found
            if nodes >= max_nodes:
                return None
        return None


def _pair_open_state(
    eco: str,
    cur_ver: str,
    exps: list[dict],
    pkg_entry: tuple,
    day: int,
    sk_cache: dict[tuple[str, str], object],
    all_exps: list[dict] | None = None,
    advisories: dict[str, dict] | None = None,
    acc_rem: dict[tuple[str, str], int] | None = None,
):
    adv_avgs, adv_new_avgs, adv_index, rel_keys, _, _, _, plateaus, n = pkg_entry
    if n == 0:
        return None
    ck = (eco, cur_ver)
    cur_sk = sk_cache.get(ck)
    if cur_sk is None:
        cur_sk = versions.sort_key(eco, cur_ver)
        sk_cache[ck] = cur_sk

    first_newer = bisect.bisect_right(rel_keys, cur_sk)
    if first_newer >= n:
        return None
    cur_in_rel = first_newer > 0 and rel_keys[first_newer - 1] == cur_sk
    p_start = (
        _find_plateau(plateaus, first_newer - 1) + 1
        if cur_in_rel
        else _find_plateau(plateaus, first_newer)
    )
    if p_start >= len(plateaus):
        return None

    open_unit_by_idx: dict[int, float] = {}
    open_extra_by_idx: dict[int, float] = {}
    closable_idxs: set[int] = set()
    max_slot = _VER_LOOKAHEAD_DAYS
    open_total = 0.0
    source_exps = exps if all_exps is None else all_exps
    has_acc = bool(acc_rem)

    for exp in exps:
        idx = adv_index.get(exp["advisory_id"])
        if idx is not None:
            closable_idxs.add(idx)

    if not closable_idxs:
        return None

    for exp in source_exps:
        aid = exp["advisory_id"]
        idx = adv_index.get(aid)
        if idx is None:
            continue
        rem = acc_rem.get((exp["deployment_id"], aid)) if has_acc else None
        if rem is None:
            off = exp["fix_by"] - day
            slot = 0 if off < -1 else (max_slot if off >= max_slot - 1 else off + 1)
            val = adv_avgs[idx][slot]
        elif rem >= max_slot - 1:
            val = 0.0
        else:
            val = _accepted_exp_avg(advisories[aid], day, exp["fix_by"], rem)
        open_unit_by_idx[idx] = val
        open_total += val
        extra = val - adv_new_avgs[idx]
        if extra != 0.0:
            open_extra_by_idx[idx] = extra

    if not open_unit_by_idx:
        return None
    return p_start, cur_in_rel, open_unit_by_idx, open_extra_by_idx, open_total, closable_idxs


def _evaluate_plateaus_for_pair(
    eco: str,
    crit: int,
    cur_ver: str,
    exps: list[dict],
    pkg_entry: tuple,
    day: int,
    sk_cache: dict[tuple[str, str], object],
    all_exps: list[dict] | None = None,
    advisories: dict[str, dict] | None = None,
    acc_rem: dict[tuple[str, str], int] | None = None,
) -> list[tuple[float, int, str]]:
    """Return closing plateaus as [(score, p_idx, rep_ver), ...] sorted descending by score."""
    prep = _pair_open_state(
        eco, cur_ver, exps, pkg_entry, day, sk_cache, all_exps, advisories, acc_rem
    )
    if prep is None:
        return []
    p_start, cur_in_rel, open_unit_by_idx, open_extra_by_idx, open_total, closable_idxs = prep
    rel_vers = pkg_entry[4]
    rel_new_score = pkg_entry[6]
    plateaus = pkg_entry[7]
    out: list[tuple[float, int, str]] = []

    if cur_in_rel:
        active_extra = sum(open_extra_by_idx.values())
        closed_count = 0
        for p_idx in range(p_start, len(plateaus)):
            _, er, events, _ = plateaus[p_idx]
            for adv_idx, sign in events:
                if adv_idx in closable_idxs:
                    closed_count += -sign
                if adv_idx in open_extra_by_idx:
                    if sign == -1:
                        active_extra -= open_extra_by_idx[adv_idx]
                    else:
                        active_extra += open_extra_by_idx[adv_idx]
            if closed_count > 0:
                r = er - 1
                score = crit * (open_total + rel_new_score[r] - active_extra)
                out.append((score, p_idx, rel_vers[r]))
    else:
        for p_idx in range(p_start, len(plateaus)):
            _, er, _, p_mask = plateaus[p_idx]
            closes = False
            active_extra = 0.0
            for adv_idx in open_unit_by_idx:
                if p_mask & (1 << adv_idx):
                    extra = open_extra_by_idx.get(adv_idx)
                    if extra is not None:
                        active_extra += extra
                elif adv_idx in closable_idxs:
                    closes = True
            if closes:
                r = er - 1
                score = crit * (open_total + rel_new_score[r] - active_extra)
                out.append((score, p_idx, rel_vers[r]))

    out.sort(key=lambda x: (-x[0], -x[1]))
    return out


def _pair_score_at_version(
    eco: str,
    crit: int,
    cur_ver: str,
    target_ver: str,
    exps: list[dict],
    pkg_entry: tuple,
    day: int,
    sk_cache: dict[tuple[str, str], object],
    all_exps: list[dict] | None = None,
    advisories: dict[str, dict] | None = None,
    acc_rem: dict[tuple[str, str], int] | None = None,
) -> tuple[float, bool]:
    """Return (score, closes_at_least_one_closable_exposure) for upgrading pk to target_ver.

    Works even if pk has NO currently open exposures (scores newly opened advisories).
    """
    adv_avgs, adv_new_avgs, adv_index, rel_keys, _, _, rel_new_score, plateaus, n = pkg_entry
    if n == 0:
        return 0.0, False
    ck = (eco, target_ver)
    tsk = sk_cache.get(ck)
    if tsk is None:
        tsk = versions.sort_key(eco, target_ver)
        sk_cache[ck] = tsk
    pos = bisect.bisect_left(rel_keys, tsk)
    if pos >= n or rel_keys[pos] != tsk:
        return 0.0, False
    p_idx = _find_plateau(plateaus, pos)
    p_mask = plateaus[p_idx][3]

    source_exps = exps if all_exps is None else all_exps
    if not source_exps:
        return crit * rel_new_score[pos], False

    closable_idxs = None
    if all_exps is not None:
        closable_idxs = {adv_index[e["advisory_id"]] for e in exps if e["advisory_id"] in adv_index}

    open_total = 0.0
    active_extra = 0.0
    closes = False
    max_slot = _VER_LOOKAHEAD_DAYS
    has_acc = bool(acc_rem)
    for exp in source_exps:
        aid = exp["advisory_id"]
        idx = adv_index.get(aid)
        if idx is None:
            continue
        rem = acc_rem.get((exp["deployment_id"], aid)) if has_acc else None
        if rem is None:
            off = exp["fix_by"] - day
            slot = 0 if off < -1 else (max_slot if off >= max_slot - 1 else off + 1)
            val = adv_avgs[idx][slot]
        elif rem >= max_slot - 1:
            val = 0.0
        else:
            val = _accepted_exp_avg(advisories[aid], day, exp["fix_by"], rem)
        open_total += val
        if p_mask & (1 << idx):
            active_extra += val - adv_new_avgs[idx]
        elif closable_idxs is None or idx in closable_idxs:
            closes = True
    return crit * (open_total + rel_new_score[pos] - active_extra), closes


def make_plan_policy(state, day: int, slots: int) -> list[dict]:
    """Generate a patch plan following the Stage 4 starting policy."""
    if slots <= 0:
        return []
    wd = day % 7
    sk_cache: dict[tuple[str, str], object] = {}
    canon_cache: dict[tuple[str, str], object] = {}
    ctx = _DepContext(state, canon_cache, sk_cache)
    accepted_on = state.accepted_on

    candidates: list[tuple[int, str, str, str, str]] = []
    for (dep_id, adv_id), exp in state.exposures.items():
        dep = state.deployments.get(dep_id)
        if dep is None or wd not in dep["windows"] or state.frozen(dep_id, day):
            continue
        adv = state.advisories.get(adv_id)
        if adv is None or adv.get("withdrawn_day") is not None:
            continue
        if accepted_on(dep_id, adv_id, day) is not None:
            continue
        eco = exp["ecosystem"]
        pkg = exp["package"]
        pk = (eco, pkg)
        if pk not in dep["packages"]:
            continue
        weight = state.weight(exp, day)
        candidates.append((-weight, dep_id, adv_id, eco, pkg))
    candidates.sort()

    upgrades: list[dict] = []
    chosen_by_dep: dict[str, dict[tuple[str, str], str]] = {}
    used_groups: set[tuple] = set()
    used_slots = 0

    def commit(dep_id: str, extra: dict[tuple[str, str], str]) -> None:
        nonlocal used_slots
        dmap = chosen_by_dep.setdefault(dep_id, {})
        for pk, ver in extra.items():
            dmap[pk] = ver
            ctx.record_committed(dep_id, pk, ver)
            upgrades.append(
                {
                    "deployment_id": dep_id,
                    "ecosystem": pk[0],
                    "package": pk[1],
                    "version": ver,
                }
            )
            if pk[0] == "plain":
                used_slots += 1
            else:
                gkey = (pk[0], pk[1], ctx.canon(pk[0], ver))
                if gkey not in used_groups:
                    used_groups.add(gkey)
                    used_slots += 1

    while True:
        added_single = False
        # Single-upgrade walk: oldest closing release that fits in slots and satisfies Rule 3.
        for _, dep_id, adv_id, eco, pkg in candidates:
            pk = (eco, pkg)
            dmap = chosen_by_dep.get(dep_id) or {}
            if pk in dmap:
                continue
            cur_ver = state.deployments[dep_id]["packages"][pk]
            ranges = state.advisories[adv_id]["ranges"]
            for rel_ver, rel_canon in ctx.newer_releases(pk, cur_ver):
                is_free = eco != "plain" and (eco, pkg, rel_canon) in used_groups
                if not is_free and used_slots >= slots:
                    continue
                if versions.in_ranges(eco, rel_ver, ranges):
                    continue
                if ctx.is_compatible(dep_id, {pk: rel_ver}, dmap):
                    commit(dep_id, {pk: rel_ver})
                    added_single = True
                    break
            if added_single:
                break

        if added_single:
            continue

        # No single upgrade worked: find the first exposure closable by a Rule-3-valid set
        # with the fewest upgrades.
        added_set = False
        if used_slots < slots:
            rem = slots - used_slots
            for _, dep_id, adv_id, eco, pkg in candidates:
                pk = (eco, pkg)
                dmap = chosen_by_dep.get(dep_id) or {}
                if pk in dmap:
                    continue
                cur_ver = state.deployments[dep_id]["packages"][pk]
                ranges = state.advisories[adv_id]["ranges"]
                targets = [
                    rel_ver
                    for rel_ver, _ in ctx.newer_releases(pk, cur_ver)
                    if not versions.in_ranges(eco, rel_ver, ranges)
                ]
                if not targets:
                    continue
                found = ctx.find_min_size_closing_set(
                    dep_id, pk, targets, dmap, used_groups, rem, _POLICY_BFS_NODES
                )
                if found is not None:
                    commit(dep_id, found)
                    added_set = True
                    break

        if not added_set:
            break

    return upgrades


def _footprint(
    dep_id: str,
    chosen: dict[tuple[str, str], str],
    ctx: _DepContext,
) -> frozenset[tuple]:
    return frozenset(_slot_key(pk, ctx.canon(pk[0], ver), dep_id) for pk, ver in chosen.items())


def _fill_free_and_rule4(
    state,
    day: int,
    slots: int,
    chosen_by_dep: dict[str, dict[tuple[str, str], str]],
    used_groups: set[tuple],
    used_slots: int,
    elig_by_pair: dict[tuple[str, tuple[str, str]], list[dict]],
    rule4_elig_by_pair: dict[tuple[str, tuple[str, str]], list[dict]],
    all_exps_by_pair: dict[tuple[str, tuple[str, str]], list[dict]],
    acc_rem: dict[tuple[str, str], int],
    pkg_cache: dict[tuple[str, str], tuple],
    ctx: _DepContext,
    deadline: float,
) -> list[dict]:
    """Add all free net-nonnegative upgrades (even when full), then enforce Rule 4."""
    def commit(dep_id: str, extra: dict[tuple[str, str], str]) -> None:
        nonlocal used_slots
        dmap = chosen_by_dep.setdefault(dep_id, {})
        for pk, ver in extra.items():
            dmap[pk] = ver
            ctx.record_committed(dep_id, pk, ver)
            if pk[0] == "plain":
                used_slots += 1
            else:
                gkey = (pk[0], pk[1], ctx.canon(pk[0], ver))
                if gkey not in used_groups:
                    used_groups.add(gkey)
                    used_slots += 1

    # Build mapping (pk -> [(ver_as_released, canon)]) for currently used non-plain groups.
    groups_by_pk: dict[tuple[str, str], list[tuple[str, object]]] = {}
    for eco, pkg_name, cv in used_groups:
        pk = (eco, pkg_name)
        for _, rver, rcv in ctx.non_yanked_sorted(pk):
            if rcv == cv:
                groups_by_pk.setdefault(pk, []).append((rver, cv))
                break

    advisories = state.advisories
    changed = True
    while changed and time.monotonic() < deadline:
        changed = False
        for (dep_id, pk), exps in elig_by_pair.items():
            if pk[0] == "plain":
                continue
            dmap = chosen_by_dep.get(dep_id) or {}
            if pk in dmap:
                continue
            opts = groups_by_pk.get(pk)
            if not opts:
                continue
            dep = state.deployments[dep_id]
            cur_ver = dep["packages"][pk]
            cur_sk = ctx.sk(pk[0], cur_ver)
            is_r4 = (dep_id, pk) in rule4_elig_by_pair
            min_sc = -1e-12 if is_r4 else 1e-12
            best_sc = min_sc
            best_ver: str | None = None
            all_exps = all_exps_by_pair.get((dep_id, pk)) or exps
            for rver, _ in opts:
                if ctx.sk(pk[0], rver) <= cur_sk:
                    continue
                if not ctx.is_single_compatible(dep_id, pk, rver, dmap):
                    continue
                sc, closes = _pair_score_at_version(
                    pk[0],
                    dep["criticality"],
                    cur_ver,
                    rver,
                    exps,
                    pkg_cache[pk],
                    day,
                    ctx.sk_cache,
                    all_exps=all_exps,
                    advisories=advisories,
                    acc_rem=acc_rem,
                )
                if closes and sc > best_sc:
                    best_sc = sc
                    best_ver = rver
            if best_ver is not None:
                commit(dep_id, {pk: best_ver})
                changed = True

    # Pass 2: if slots remain, enforce exact Rule 4 (single upgrades first, then mending sets).
    # Accepted exposures are excluded from Rule 4 (`rule4_elig_by_pair`).
    if used_slots < slots and rule4_elig_by_pair:
        # 2a: try single-package closing upgrades first (fast & keeps slot usage minimal).
        for (dep_id, pk), exps in sorted(rule4_elig_by_pair.items()):
            if used_slots >= slots:
                break
            dmap = chosen_by_dep.get(dep_id) or {}
            if pk in dmap:
                continue
            dep = state.deployments[dep_id]
            cur_ver = dep["packages"][pk]
            all_exps = all_exps_by_pair.get((dep_id, pk)) or exps
            plat_list = _evaluate_plateaus_for_pair(
                pk[0],
                dep["criticality"],
                cur_ver,
                exps,
                pkg_cache[pk],
                day,
                ctx.sk_cache,
                all_exps=all_exps,
                advisories=advisories,
                acc_rem=acc_rem,
            )
            found_single = None
            for _, _, rep_ver in plat_list:
                if ctx.is_single_compatible(dep_id, pk, rep_ver, dmap):
                    found_single = rep_ver
                    break
            if found_single is not None:
                commit(dep_id, {pk: found_single})

        # 2b: for any still-unpatched eligible exposure, run MRV mending search over all closing targets.
        for (dep_id, pk), exps in sorted(rule4_elig_by_pair.items()):
            if used_slots >= slots:
                break
            dmap = chosen_by_dep.get(dep_id) or {}
            if pk in dmap:
                continue
            dep = state.deployments[dep_id]
            cur_ver = dep["packages"][pk]
            rem = slots - used_slots
            # Also pre-filter closing targets using dep_id's valid newer releases (skips releases
            # requiring a package not running on dep_id — guaranteed invalid under Rule 3!).
            valid_newer_vers = {rver for _, rver, _ in ctx.newer_releases_for_dep(dep_id, pk)}
            if not valid_newer_vers:
                continue
            all_exps = all_exps_by_pair.get((dep_id, pk)) or exps
            plat_list = _evaluate_plateaus_for_pair(
                pk[0],
                dep["criticality"],
                cur_ver,
                exps,
                pkg_cache[pk],
                day,
                ctx.sk_cache,
                all_exps=all_exps,
                advisories=advisories,
                acc_rem=acc_rem,
            )
            seen_targets: list[str] = [v for _, _, v in plat_list if v in valid_newer_vers]
            added_set = set(seen_targets)
            # Also include any non-representative release inside a closing plateau (in case its `requires` differ!).
            for _, rver, _ in ctx.newer_releases_for_dep(dep_id, pk):
                if rver in added_set:
                    continue
                if any(
                    not versions.in_ranges(pk[0], rver, state.advisories[e["advisory_id"]]["ranges"])
                    for e in exps
                ):
                    seen_targets.append(rver)
                    added_set.add(rver)

            for tver in seen_targets:
                found, _ = ctx.mend_set(
                    dep_id,
                    {pk: tver},
                    dmap,
                    used_groups,
                    rem,
                    _RULE4_MEND_NODES,
                    deadline=None,  # Rule 4 correctness takes priority if we still have slots.
                    prefer_existing_groups=True,
                )
                if found is not None:
                    commit(dep_id, found)
                    break

    out: list[dict] = []
    for dep_id in sorted(chosen_by_dep):
        dmap = chosen_by_dep[dep_id]
        for pk in sorted(dmap):
            out.append(
                {
                    "deployment_id": dep_id,
                    "ecosystem": pk[0],
                    "package": pk[1],
                    "version": dmap[pk],
                }
            )
    return out


def make_plan(state, day: int, slots: int) -> list[dict]:
    """Generate a Stage 4 patch plan maximizing expected loss reduction per slot."""
    if slots <= 0:
        return []

    deadline = time.monotonic() + _TIME_BUDGET_S
    wd = day % 7
    sk_cache: dict[tuple[str, str], object] = {}
    canon_cache: dict[tuple[str, str], object] = {}
    ctx = _DepContext(state, canon_cache, sk_cache)

    elig_by_pair: dict[tuple[str, tuple[str, str]], list[dict]] = {}
    rule4_elig_by_pair: dict[tuple[str, tuple[str, str]], list[dict]] = {}
    all_exps_by_pair: dict[tuple[str, tuple[str, str]], list[dict]] = {}
    acc_rem: dict[tuple[str, str], int] = {}
    needed_pkgs: set[tuple[str, str]] = set()
    dep_eligible: dict[str, bool] = {}
    deps = state.deployments
    advisories = state.advisories
    accepted_on = state.accepted_on
    max_horizon_rem = _VER_LOOKAHEAD_DAYS - 1
    timed_out = False

    for exp_num, exp in enumerate(state.exposures.values()):
        if not timed_out and (exp_num & 4095) == 4095 and time.monotonic() >= deadline:
            timed_out = True
        dep_id = exp["deployment_id"]
        elig = dep_eligible.get(dep_id)
        if elig is None:
            dep = deps.get(dep_id)
            elig = dep is not None and wd in dep["windows"] and not state.frozen(dep_id, day)
            dep_eligible[dep_id] = elig
        if not elig:
            continue
        aid = exp["advisory_id"]
        adv = advisories.get(aid)
        if adv is None or adv.get("withdrawn_day") is not None:
            continue
        eco = exp["ecosystem"]
        pkg = exp["package"]
        pk = (eco, pkg)
        if pk not in deps[dep_id]["packages"]:
            continue
        pair = (dep_id, pk)
        all_exps_by_pair.setdefault(pair, []).append(exp)
        acc_until = accepted_on(dep_id, aid, day)
        if acc_until is None:
            needed_pkgs.add(pk)
            rule4_elig_by_pair.setdefault(pair, []).append(exp)
            elig_by_pair.setdefault(pair, []).append(exp)
        else:
            rem = acc_until - day
            acc_rem[(dep_id, aid)] = rem
            if rem < max_horizon_rem:
                needed_pkgs.add(pk)
                elig_by_pair.setdefault(pair, []).append(exp)

    if not elig_by_pair:
        return []

    # Also precompute package cache entries for any package that might be touched as a mending dependency.
    for dep_id in dep_eligible:
        if dep_eligible[dep_id]:
            for pk in deps[dep_id]["packages"]:
                needed_pkgs.add(pk)

    pkg_cache = _precompute_packages(state, needed_pkgs, day, sk_cache, canon_cache)
    if not timed_out and time.monotonic() >= deadline:
        timed_out = True

    # Freeze-aware maintenance-window urgency multiplier per eligible deployment.
    wait_mult: dict[str, float] = {}
    for dep_id, _ in elig_by_pair:
        if dep_id not in wait_mult:
            wait_mult[dep_id] = _wait_days(deps[dep_id], state, day) ** _WAIT_POWER

    chosen_by_dep: dict[str, dict[tuple[str, str], str]] = {}
    used_groups: set[tuple] = set()
    used_slots = 0

    # Step 1: Build candidate co-upgrade sets per eligible (dep_id, pk).
    # Each candidate on dep_id is (footprint, chosen_dict, weighted_score).
    # Group candidates sharing the exact same non-plain slot footprint `F` so bundle waves
    # pool their expected loss reduction across all matching deployments!
    bundles: dict[frozenset[tuple], list[tuple[str, dict[tuple[str, str], str], float]]] = {}
    neg_candidates: list[tuple[float, str, dict[tuple[str, str], str]]] = []
    # Track best single/mended candidate per (dep_id, pk) to avoid adding duplicates.
    pair_num = 0

    for (dep_id, pk), exps in elig_by_pair.items():
        if timed_out or ((pair_num & 15) == 15 and time.monotonic() >= deadline):
            timed_out = True
            break
        pair_num += 1
        dep = deps[dep_id]
        cur_ver = dep["packages"][pk]
        crit = dep["criticality"]
        wm = wait_mult[dep_id]
        all_exps = all_exps_by_pair.get((dep_id, pk)) or exps
        plat_list = _evaluate_plateaus_for_pair(
            pk[0],
            crit,
            cur_ver,
            exps,
            pkg_cache[pk],
            day,
            sk_cache,
            all_exps=all_exps,
            advisories=advisories,
            acc_rem=acc_rem,
        )
        if not plat_list:
            continue

        seen_fp_for_pair: set[frozenset[tuple]] = set()
        # Plain packages cannot share slots, so 1 valid positive plateau suffices.
        # Non-plain packages evaluate up to 4 top plateaus so cohorts align on shared groups.
        max_tries = 4 if pk[0] != "plain" else 1
        tries = 0
        best_single_neg: tuple[float, dict[tuple[str, str], str]] | None = None
        mend_budget = min(slots, _GREEDY_MEND_MAX_SLOTS)
        rkeys = ctx.running_keys(dep_id)

        for raw_sc, _, rep_ver in plat_list:
            if tries >= max_tries and seen_fp_for_pair:
                break
            if raw_sc <= 0.0 and seen_fp_for_pair:
                break
            if (tries & 3) == 3 and time.monotonic() >= deadline:
                timed_out = True
                break
            req_pks = ctx.req_pks_for(pk, rep_ver)
            if req_pks and not (req_pks <= rkeys):
                continue
            tries += 1

            # Fast check: single upgrade with no broken requirements.
            if ctx.is_single_compatible(dep_id, pk, rep_ver, {}):
                chosen = {pk: rep_ver}
                total_sc = raw_sc
            else:
                # Co-upgrade mending search.
                found, _ = ctx.mend_set(
                    dep_id,
                    {pk: rep_ver},
                    {},
                    used_groups,
                    mend_budget,
                    _GREEDY_MEND_NODES,
                    deadline=deadline,
                    prefer_existing_groups=True,
                )
                if found is None:
                    continue
                chosen = found
                total_sc = 0.0
                for mpk, mver in chosen.items():
                    if mpk == pk:
                        total_sc += raw_sc
                    else:
                        m_exps = all_exps_by_pair.get((dep_id, mpk)) or []
                        msc, _ = _pair_score_at_version(
                            mpk[0],
                            crit,
                            dep["packages"][mpk],
                            mver,
                            m_exps,
                            pkg_cache[mpk],
                            day,
                            sk_cache,
                            all_exps=m_exps,
                            advisories=advisories,
                            acc_rem=acc_rem,
                        )
                        total_sc += msc

            fp = _footprint(dep_id, chosen, ctx)
            if fp in seen_fp_for_pair:
                continue
            seen_fp_for_pair.add(fp)

            if total_sc > 0.0:
                bundles.setdefault(fp, []).append((dep_id, chosen, total_sc * wm))
            elif best_single_neg is None or total_sc > best_single_neg[0]:
                best_single_neg = (total_sc, chosen)

        if not seen_fp_for_pair and best_single_neg is not None and (dep_id, pk) in rule4_elig_by_pair:
            neg_candidates.append((-best_single_neg[0], dep_id, best_single_neg[1]))

    # Step 2: Unified ratio-greedy selection across all candidate bundles (shared groups,
    # multi-package bundle waves, and individual plain upgrades).
    # Track currently assigned weighted score per (dep_id, pk) so overlapping bundles count only marginal gain.
    assigned_score: dict[tuple[str, tuple[str, str]], float] = {}
    bundle_keys = list(bundles.keys())
    bundle_active: set[frozenset[tuple]] = set(bundle_keys)

    def eval_bundle(fp: frozenset[tuple]) -> tuple[int, float, list[tuple[str, dict[tuple[str, str], str], float]]]:
        # Marginal slot cost = number of slots in fp not yet in used_groups.
        new_cost = 0
        for sk in fp:
            if sk[0] == "plain" or sk not in used_groups:
                new_cost += 1
        members = bundles[fp]
        valid: list[tuple[str, dict[tuple[str, str], str], float]] = []
        gain = 0.0
        for dep_id, chosen, wsc in members:
            dmap = chosen_by_dep.get(dep_id) or {}
            # Skip if any package in chosen is already upgraded on dep_id.
            if any(mpk in dmap for mpk in chosen):
                continue
            prev_sum = sum(assigned_score.get((dep_id, mpk), 0.0) for mpk in chosen)
            marg = wsc - prev_sum
            if marg <= 0.0:
                continue
            if dmap and not ctx.is_compatible(dep_id, chosen, dmap):
                continue
            valid.append((dep_id, chosen, marg))
            gain += marg
        return new_cost, gain, valid

    # Build initial max-heap of (-(gain / max(1, cost)), -gain, cost, idx).
    heap: list[tuple[float, float, int, int]] = []
    fp_by_idx: dict[int, frozenset[tuple]] = {}
    for idx, fp in enumerate(bundle_keys):
        fp_by_idx[idx] = fp
        cost, gain, valid = eval_bundle(fp)
        if not valid or gain <= 0.0:
            bundle_active.discard(fp)
            continue
        if cost == 0:
            ratio = float("inf")
        else:
            ratio = gain / cost
        heapq.heappush(heap, (-ratio, -gain, cost, idx))

    # Track group_epoch and per-dep_id epoch so unrelated plain bundles aren't needlessly re-evaluated.
    grp_epoch = 0
    dep_epoch: dict[str, int] = {}
    entry_grp_epoch: dict[int, int] = {idx: 0 for idx in fp_by_idx}
    entry_dep_epochs: dict[int, dict[str, int]] = {}
    for idx, fp in fp_by_idx.items():
        entry_dep_epochs[idx] = {d: 0 for d, _, _ in bundles[fp]}

    def is_stale(idx: int) -> bool:
        if entry_grp_epoch[idx] != grp_epoch:
            return True
        de = entry_dep_epochs[idx]
        for d, prev_ep in de.items():
            if dep_epoch.get(d, 0) != prev_ep:
                return True
        return False

    while not timed_out and used_slots < slots and heap:
        if time.monotonic() >= deadline:
            timed_out = True
            break
        _, _, _, idx = heapq.heappop(heap)
        fp = fp_by_idx[idx]
        if fp not in bundle_active:
            continue
        if is_stale(idx):
            cost, gain, valid = eval_bundle(fp)
            if not valid or gain <= 0.0:
                bundle_active.discard(fp)
                continue
            if cost > slots - used_slots:
                entry_grp_epoch[idx] = grp_epoch
                entry_dep_epochs[idx] = {d: dep_epoch.get(d, 0) for d, _, _ in valid}
                continue
            ratio = float("inf") if cost == 0 else (gain / cost)
            entry_grp_epoch[idx] = grp_epoch
            entry_dep_epochs[idx] = {d: dep_epoch.get(d, 0) for d, _, _ in valid}
            heapq.heappush(heap, (-ratio, -gain, cost, idx))
            continue

        # Re-verify current budget & compatibility right before committing.
        cost, gain, valid = eval_bundle(fp)
        if not valid or gain <= 0.0 or cost > slots - used_slots:
            bundle_active.discard(fp)
            continue

        bundle_active.discard(fp)
        group_grew = False
        for dep_id, chosen, marg in valid:
            dmap = chosen_by_dep.setdefault(dep_id, {})
            if any(mpk in dmap for mpk in chosen):
                continue
            if dmap and not ctx.is_compatible(dep_id, chosen, dmap):
                continue
            mcost = _marginal_slot_cost(chosen, used_groups, dep_id, state, canon_cache)
            if mcost > slots - used_slots:
                continue
            for mpk, mver in chosen.items():
                dmap[mpk] = mver
                ctx.record_committed(dep_id, mpk, mver)
                assigned_score[(dep_id, mpk)] = marg / len(chosen)
                if mpk[0] == "plain":
                    used_slots += 1
                else:
                    gkey = (mpk[0], mpk[1], ctx.canon(mpk[0], mver))
                    if gkey not in used_groups:
                        used_groups.add(gkey)
                        used_slots += 1
                        group_grew = True
            dep_epoch[dep_id] = dep_epoch.get(dep_id, 0) + 1

        if group_grew:
            grp_epoch += 1

    # Step 3: Fill any remaining slots with negative-net-benefit candidates before Rule 4 fallback.
    if used_slots < slots and neg_candidates:
        neg_candidates.sort(key=lambda x: x[0])
        for _, dep_id, chosen in neg_candidates:
            if used_slots >= slots:
                break
            dmap = chosen_by_dep.get(dep_id) or {}
            if any(mpk in dmap for mpk in chosen):
                continue
            mcost = _marginal_slot_cost(chosen, used_groups, dep_id, state, canon_cache)
            if mcost > slots - used_slots:
                continue
            if not ctx.is_compatible(dep_id, chosen, dmap):
                continue
            dmap = chosen_by_dep.setdefault(dep_id, {})
            for mpk, mver in chosen.items():
                dmap[mpk] = mver
                ctx.record_committed(dep_id, mpk, mver)
                if mpk[0] == "plain":
                    used_slots += 1
                else:
                    gkey = (mpk[0], mpk[1], ctx.canon(mpk[0], mver))
                    if gkey not in used_groups:
                        used_groups.add(gkey)
                        used_slots += 1

    # Step 4: Free joins (even when slots are full) + exact Rule 4 finalizer.
    return _fill_free_and_rule4(
        state,
        day,
        slots,
        chosen_by_dep,
        used_groups,
        used_slots,
        elig_by_pair,
        rule4_elig_by_pair,
        all_exps_by_pair,
        acc_rem,
        pkg_cache,
        ctx,
        deadline,
    )
