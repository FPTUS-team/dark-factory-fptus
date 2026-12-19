"""Patch planner for Exposure Stage 2.

Supports multi-ecosystem packages (plain, wren, heron, crane), shared upgrade
slots for non-plain packages (grouped by (ecosystem, package, canon version)),
yanked releases, and deployment freezes. Uses a per-package sweep-line over
non-yanked release plateaus, freeze-aware window urgency weighting, and lazy
submodular greedy slot selection across plain upgrades and shared groups.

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
_TIME_BUDGET_S = 0.400


def _wait_days(dep: dict, state, day: int) -> int:
    """Return days (>= 1) until the deployment's next unfrozen maintenance window."""
    wset = set(dep["windows"])
    has_freezes = bool(state.freezes.get(dep["deployment_id"]))
    dep_id = dep["deployment_id"]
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

        # Keep only non-yanked releases, sorted ascending by ecosystem sort_key.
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
            keyed_rels.append((sk, ver))
        keyed_rels.sort(key=lambda x: x[0])

        n = len(keyed_rels)
        rel_keys = [x[0] for x in keyed_rels]
        rel_vers = [x[1] for x in keyed_rels]

        adv_ids = state.advisories_by_package.get(pk, ())
        adv_avgs: list[tuple[float, ...]] = []
        adv_new_avgs: list[float] = []
        adv_index: dict[str, int] = {}
        transitions: list[list[tuple[int, int]]] = [[] for _ in range(n + 1)]
        new_score_delta = [0.0] * (n + 1)

        for idx, aid in enumerate(adv_ids):
            adv_index[aid] = idx
            adv = state.advisories[aid]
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


def _pair_open_state(
    eco: str,
    cur_ver: str,
    exps: list[dict],
    pkg_entry: tuple,
    day: int,
    sk_cache: dict[tuple[str, str], object],
):
    """Prepare open exposure tables and first candidate plateau index for a (dep, pk) pair."""
    adv_avgs, adv_new_avgs, adv_index, rel_keys, _, _, plateaus, n = pkg_entry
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
    if cur_in_rel:
        p_start = _find_plateau(plateaus, first_newer - 1) + 1
    else:
        p_start = _find_plateau(plateaus, first_newer)
    if p_start >= len(plateaus):
        return None

    open_unit_by_idx: dict[int, float] = {}
    open_extra_by_idx: dict[int, float] = {}
    max_slot = _VER_LOOKAHEAD_DAYS
    open_total = 0.0
    for exp in exps:
        idx = adv_index[exp["advisory_id"]]
        off = exp["fix_by"] - day
        if off < -1:
            slot = 0
        elif off >= max_slot - 1:
            slot = max_slot
        else:
            slot = off + 1
        val = adv_avgs[idx][slot]
        open_unit_by_idx[idx] = val
        open_total += val
        extra = val - adv_new_avgs[idx]
        if extra != 0.0:
            open_extra_by_idx[idx] = extra

    if not open_unit_by_idx:
        return None
    return p_start, cur_in_rel, open_unit_by_idx, open_extra_by_idx, open_total


def _evaluate_plateaus_for_pair(
    eco: str,
    crit: int,
    cur_ver: str,
    exps: list[dict],
    pkg_entry: tuple,
    day: int,
    sk_cache: dict[tuple[str, str], object],
    collect_all: bool,
) -> tuple[int, str, float, list[tuple[int, float]]] | None:
    """Evaluate closing plateaus for a (dep, pk) pair via sweep-line.

    Returns (best_p_idx, best_ver, best_score, plat_scores) or None if no closing release exists.
    When `collect_all` is True, `plat_scores` contains all positive-score (p_idx, score) pairs
    (or [(best_p_idx, best_score)] if none are positive).
    """
    prep = _pair_open_state(eco, cur_ver, exps, pkg_entry, day, sk_cache)
    if prep is None:
        return None
    p_start, cur_in_rel, open_unit_by_idx, open_extra_by_idx, open_total = prep
    rel_vers = pkg_entry[4]
    rel_new_score = pkg_entry[5]
    plateaus = pkg_entry[6]

    best_score: float | None = None
    best_mask = -1
    best_p_idx = -1
    best_ver = ""
    positives: list[tuple[int, float]] = []

    if cur_in_rel:
        active_extra = 0.0
        for extra in open_extra_by_idx.values():
            active_extra += extra
        closed_count = 0
        for p_idx in range(p_start, len(plateaus)):
            _, er, events, p_mask = plateaus[p_idx]
            for adv_idx, sign in events:
                if adv_idx in open_unit_by_idx:
                    if sign == -1:
                        closed_count += 1
                        if adv_idx in open_extra_by_idx:
                            active_extra -= open_extra_by_idx[adv_idx]
                    else:
                        closed_count -= 1
                        if adv_idx in open_extra_by_idx:
                            active_extra += open_extra_by_idx[adv_idx]
            if closed_count > 0:
                r = er - 1
                score = crit * (open_total + rel_new_score[r] - active_extra)
                if collect_all and score > 0.0:
                    positives.append((p_idx, score))
                if best_score is None or score > best_score + 1e-12:
                    best_score = score
                    best_mask = p_mask
                    best_p_idx = p_idx
                    best_ver = rel_vers[r]
                elif abs(score - best_score) <= 1e-12 and p_mask == best_mask:
                    best_p_idx = p_idx
                    best_ver = rel_vers[r]
    else:
        # cur_ver is absent from non-yanked rel_vers (e.g. yanked); check p_mask directly.
        for p_idx in range(p_start, len(plateaus)):
            _, er, _, p_mask = plateaus[p_idx]
            closes = False
            active_extra = 0.0
            for adv_idx in open_unit_by_idx:
                if p_mask & (1 << adv_idx):
                    extra = open_extra_by_idx.get(adv_idx)
                    if extra is not None:
                        active_extra += extra
                else:
                    closes = True
            if closes:
                r = er - 1
                score = crit * (open_total + rel_new_score[r] - active_extra)
                if collect_all and score > 0.0:
                    positives.append((p_idx, score))
                if best_score is None or score > best_score + 1e-12:
                    best_score = score
                    best_mask = p_mask
                    best_p_idx = p_idx
                    best_ver = rel_vers[r]
                elif abs(score - best_score) <= 1e-12 and p_mask == best_mask:
                    best_p_idx = p_idx
                    best_ver = rel_vers[r]

    if best_p_idx < 0 or best_score is None:
        return None
    if collect_all and not positives:
        positives = [(best_p_idx, best_score)]
    return best_p_idx, best_ver, best_score, positives


def _cheap_upgrade_for_pair(
    eco: str,
    crit: int,
    cur_ver: str,
    exps: list[dict],
    pkg_entry: tuple,
    day: int,
    sk_cache: dict[tuple[str, str], object],
) -> tuple[str, int, float] | None:
    """Fast fallback returning (release_ver, plateau_idx, approx_score) preserving Rules 3 and 4."""
    prep = _pair_open_state(eco, cur_ver, exps, pkg_entry, day, sk_cache)
    if prep is None:
        return None
    p_start, cur_in_rel, open_unit_by_idx, _, open_total = prep
    rel_vers = pkg_entry[4]
    plateaus = pkg_entry[6]

    if cur_in_rel:
        for p_idx in range(p_start, len(plateaus)):
            _, er, events, _ = plateaus[p_idx]
            if any(sign == -1 and adv_idx in open_unit_by_idx for adv_idx, sign in events):
                return rel_vers[er - 1], p_idx, crit * open_total
    else:
        for p_idx in range(p_start, len(plateaus)):
            _, er, _, p_mask = plateaus[p_idx]
            if any(not (p_mask & (1 << adv_idx)) for adv_idx in open_unit_by_idx):
                return rel_vers[er - 1], p_idx, crit * open_total
    return None


def _pair_score_at_plateau(
    eco: str,
    crit: int,
    cur_ver: str,
    exps: list[dict],
    pkg_entry: tuple,
    p_idx: int,
    day: int,
    sk_cache: dict[tuple[str, str], object],
) -> float | None:
    """Exact crit*unit score if upgrading (cur_ver -> plateau p_idx) is valid & closes >=1 exp."""
    adv_avgs, adv_new_avgs, adv_index, rel_keys, _, rel_new_score, plateaus, _ = pkg_entry
    _, er, _, p_mask = plateaus[p_idx]
    target_r = er - 1

    ck = (eco, cur_ver)
    cur_sk = sk_cache.get(ck)
    if cur_sk is None:
        cur_sk = versions.sort_key(eco, cur_ver)
        sk_cache[ck] = cur_sk
    if not (cur_sk < rel_keys[target_r]):
        return None

    open_total = 0.0
    active_extra = 0.0
    closes = False
    max_slot = _VER_LOOKAHEAD_DAYS
    for exp in exps:
        idx = adv_index[exp["advisory_id"]]
        off = exp["fix_by"] - day
        slot = 0 if off < -1 else (max_slot if off >= max_slot - 1 else off + 1)
        val = adv_avgs[idx][slot]
        open_total += val
        if p_mask & (1 << idx):
            active_extra += val - adv_new_avgs[idx]
        else:
            closes = True
    if not closes:
        return None
    return crit * (open_total + rel_new_score[target_r] - active_extra)


def make_plan_policy(state, day: int, slots: int) -> list[dict]:
    """Generate a patch plan following the Stage 2 starting policy."""
    if slots <= 0:
        return []
    wd = day % 7
    sorted_releases: dict[tuple[str, str], list[tuple[object, str, object]]] = {}
    candidates: list[tuple[int, str, str, str, str]] = []

    for (dep_id, adv_id), exp in state.exposures.items():
        dep = state.deployments.get(dep_id)
        if dep is None or wd not in dep["windows"] or state.frozen(dep_id, day):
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
    done: set[tuple[str, tuple[str, str]]] = set()
    used_groups: set[tuple[tuple[str, str], object]] = set()
    used_slots = 0

    for _, dep_id, adv_id, eco, pkg in candidates:
        pk = (eco, pkg)
        pair = (dep_id, pk)
        if pair in done:
            continue
        if used_slots >= slots and eco == "plain":
            continue
        rels = sorted_releases.get(pk)
        if rels is None:
            yanked_set = state.yanked.get(pk) or ()
            built = []
            for ver in state.releases.get(pk, ()):
                cv = versions.canon(eco, ver)
                if cv in yanked_set:
                    continue
                built.append((versions.sort_key(eco, ver), ver, cv))
            built.sort(key=lambda x: x[0])
            rels = built
            sorted_releases[pk] = rels
        if not rels:
            continue
        cur_ver = state.deployments[dep_id]["packages"][pk]
        cur_sk = versions.sort_key(eco, cur_ver)
        ranges = state.advisories[adv_id]["ranges"]
        chosen_ver = None
        chosen_canon = None
        chosen_is_free = False
        for rel_sk, rel_ver, rel_canon in rels:
            if rel_sk <= cur_sk:
                continue
            is_free = eco != "plain" and (pk, rel_canon) in used_groups
            if not is_free and used_slots >= slots:
                continue
            if not versions.in_ranges(eco, rel_ver, ranges):
                chosen_ver = rel_ver
                chosen_canon = rel_canon
                chosen_is_free = is_free
                break
        if chosen_ver is not None:
            done.add(pair)
            upgrades.append(
                {
                    "deployment_id": dep_id,
                    "ecosystem": eco,
                    "package": pkg,
                    "version": chosen_ver,
                }
            )
            if not chosen_is_free:
                used_slots += 1
                if eco != "plain":
                    used_groups.add((pk, chosen_canon))
    return upgrades


def _fill_free_and_rule4(
    state,
    day: int,
    slots: int,
    chosen_upgrades: dict[tuple[str, tuple[str, str]], tuple[str, int]],
    used_groups: dict[tuple[str, str], set[int]],
    used_slots: int,
    elig_by_pair: dict[tuple[str, tuple[str, str]], list[dict]],
    pkg_cache: dict[tuple[str, str], tuple],
    sk_cache: dict[tuple[str, str], object],
) -> list[dict]:
    """Add all free net-nonnegative group upgrades, then enforce Rule 4 if slots remain."""
    # Pass 1: always add every free upgrade into an existing non-plain group with net benefit >= 0.
    for (dep_id, pk), exps in elig_by_pair.items():
        if (dep_id, pk) in chosen_upgrades:
            continue
        eco, _ = pk
        if eco == "plain":
            continue
        group_p_idxs = used_groups.get(pk)
        if not group_p_idxs:
            continue
        dep = state.deployments[dep_id]
        cur_ver = dep["packages"][pk]
        pkg_entry = pkg_cache[pk]
        best_sc = -1e-12
        best_p = -1
        for p_idx in group_p_idxs:
            sc = _pair_score_at_plateau(
                eco, dep["criticality"], cur_ver, exps, pkg_entry, p_idx, day, sk_cache
            )
            if sc is not None and sc > best_sc:
                best_sc = sc
                best_p = p_idx
        if best_p >= 0:
            er = pkg_entry[6][best_p][1]
            chosen_upgrades[(dep_id, pk)] = (pkg_entry[4][er - 1], best_p)

    # Pass 2: if slots remain, fill any remaining eligible pair with a closing release (Rule 4).
    if used_slots < slots:
        for (dep_id, pk), exps in sorted(elig_by_pair.items()):
            if (dep_id, pk) in chosen_upgrades:
                continue
            eco, _ = pk
            dep = state.deployments[dep_id]
            cur_ver = dep["packages"][pk]
            pkg_entry = pkg_cache[pk]

            best_free_sc: float | None = None
            best_free_p = -1
            if eco != "plain":
                group_p_idxs = used_groups.get(pk)
                if group_p_idxs:
                    for p_idx in group_p_idxs:
                        sc = _pair_score_at_plateau(
                            eco, dep["criticality"], cur_ver, exps, pkg_entry, p_idx, day, sk_cache
                        )
                        if sc is not None and (best_free_sc is None or sc > best_free_sc):
                            best_free_sc = sc
                            best_free_p = p_idx

            if used_slots < slots:
                if best_free_p >= 0 and best_free_sc is not None and best_free_sc >= 0.0:
                    er = pkg_entry[6][best_free_p][1]
                    chosen_upgrades[(dep_id, pk)] = (pkg_entry[4][er - 1], best_free_p)
                    continue
                res = _cheap_upgrade_for_pair(
                    eco, dep["criticality"], cur_ver, exps, pkg_entry, day, sk_cache
                )
                if res is None:
                    continue
                rel_ver, p_idx, _ = res
                chosen_upgrades[(dep_id, pk)] = (rel_ver, p_idx)
                if eco == "plain":
                    used_slots += 1
                else:
                    gs = used_groups.setdefault(pk, set())
                    if p_idx not in gs:
                        gs.add(p_idx)
                        used_slots += 1
            elif best_free_p >= 0 and best_free_sc is not None and best_free_sc >= 0.0:
                er = pkg_entry[6][best_free_p][1]
                chosen_upgrades[(dep_id, pk)] = (pkg_entry[4][er - 1], best_free_p)

    return [
        {
            "deployment_id": dep_id,
            "ecosystem": pk[0],
            "package": pk[1],
            "version": ver,
        }
        for (dep_id, pk), (ver, _) in sorted(chosen_upgrades.items())
    ]


def make_plan(state, day: int, slots: int) -> list[dict]:
    """Generate a Stage 2 patch plan maximizing expected loss reduction per slot."""
    if slots <= 0:
        return []

    deadline = time.monotonic() + _TIME_BUDGET_S
    wd = day % 7

    elig_by_pair: dict[tuple[str, tuple[str, str]], list[dict]] = {}
    needed_pkgs: set[tuple[str, str]] = set()
    elig_nonplain_by_pk: dict[tuple[str, str], list[str]] = {}
    elig_plain_pairs: list[tuple[str, tuple[str, str]]] = []
    seen_nonplain: dict[tuple[str, str], set[str]] = {}

    for exp in state.exposures.values():
        dep_id = exp["deployment_id"]
        dep = state.deployments.get(dep_id)
        if dep is None or wd not in dep["windows"] or state.frozen(dep_id, day):
            continue
        eco = exp["ecosystem"]
        pkg = exp["package"]
        pk = (eco, pkg)
        if pk not in dep["packages"]:
            continue
        needed_pkgs.add(pk)
        pair = (dep_id, pk)
        if pair not in elig_by_pair:
            elig_by_pair[pair] = []
            if eco == "plain":
                elig_plain_pairs.append(pair)
            else:
                s = seen_nonplain.setdefault(pk, set())
                if dep_id not in s:
                    s.add(dep_id)
                    elig_nonplain_by_pk.setdefault(pk, []).append(dep_id)
        elig_by_pair[pair].append(exp)

    if not elig_by_pair:
        return []

    sk_cache: dict[tuple[str, str], object] = {}
    canon_cache: dict[tuple[str, str], object] = {}
    pkg_cache = _precompute_packages(state, needed_pkgs, day, sk_cache, canon_cache)

    chosen_upgrades: dict[tuple[str, tuple[str, str]], tuple[str, int]] = {}
    used_groups: dict[tuple[str, str], set[int]] = {}
    used_slots = 0
    timed_out = False

    # Fast path: every eligible pair fits individually (no slot contention at all).
    if len(elig_by_pair) <= slots:
        for num, ((dep_id, pk), exps) in enumerate(elig_by_pair.items()):
            if not timed_out and (num & 63) == 63 and time.monotonic() >= deadline:
                timed_out = True
            dep = state.deployments[dep_id]
            cur_ver = dep["packages"][pk]
            pkg_entry = pkg_cache[pk]
            if timed_out:
                res_c = _cheap_upgrade_for_pair(
                    pk[0], dep["criticality"], cur_ver, exps, pkg_entry, day, sk_cache
                )
                if res_c is None:
                    continue
                ver, p_idx, _ = res_c
            else:
                res = _evaluate_plateaus_for_pair(
                    pk[0], dep["criticality"], cur_ver, exps, pkg_entry, day, sk_cache, collect_all=False
                )
                if res is None:
                    continue
                p_idx, ver, _, _ = res
            chosen_upgrades[(dep_id, pk)] = (ver, p_idx)
            if pk[0] == "plain":
                used_slots += 1
            else:
                gs = used_groups.setdefault(pk, set())
                if p_idx not in gs:
                    gs.add(p_idx)
                    used_slots += 1
        return _fill_free_and_rule4(
            state, day, slots, chosen_upgrades, used_groups, used_slots, elig_by_pair, pkg_cache, sk_cache
        )

    # Compute freeze-aware maintenance-window urgency multiplier per eligible deployment.
    wait_mult: dict[str, float] = {}
    for dep_id, _ in elig_by_pair:
        if dep_id not in wait_mult:
            wait_mult[dep_id] = _wait_days(state.deployments[dep_id], state, day) ** _WAIT_POWER

    # Build candidate pool: non-plain shared groups (pk, p_idx) and individual plain upgrades.
    assigned_score: dict[tuple[str, tuple[str, str]], float] = {}
    group_members: dict[tuple[str, str], dict[int, list[tuple[str, float]]]] = {}
    pkg_ver: dict[tuple[str, str], int] = {}
    neg_fallbacks: list[tuple[float, str, tuple[str, str], str, int]] = []
    heap: list[tuple] = []
    pair_num = 0

    for pk, dep_ids in elig_nonplain_by_pk.items():
        eco, _ = pk
        pkg_entry = pkg_cache[pk]
        pm: dict[int, list[tuple[str, float]]] = {}
        pkg_ver[pk] = 0
        for dep_id in dep_ids:
            if not timed_out and (pair_num & 31) == 31 and time.monotonic() >= deadline:
                timed_out = True
            pair_num += 1
            dep = state.deployments[dep_id]
            cur_ver = dep["packages"][pk]
            exps = elig_by_pair[(dep_id, pk)]
            if timed_out:
                res_c = _cheap_upgrade_for_pair(
                    eco, dep["criticality"], cur_ver, exps, pkg_entry, day, sk_cache
                )
                if res_c is not None:
                    rel_ver, p_idx, sc = res_c
                    if sc > 0.0:
                        pm.setdefault(p_idx, []).append((dep_id, sc * wait_mult[dep_id]))
                    else:
                        neg_fallbacks.append((-sc, dep_id, pk, rel_ver, p_idx))
                continue
            res = _evaluate_plateaus_for_pair(
                eco, dep["criticality"], cur_ver, exps, pkg_entry, day, sk_cache, collect_all=True
            )
            if res is None:
                continue
            best_p_idx, best_ver, best_score, plat_scores = res
            if best_score <= 0.0:
                neg_fallbacks.append((-best_score, dep_id, pk, best_ver, best_p_idx))
                continue
            wm = wait_mult[dep_id]
            for p_idx, sc in plat_scores:
                pm.setdefault(p_idx, []).append((dep_id, sc * wm))
        if pm:
            group_members[pk] = pm
            for p_idx, members in pm.items():
                gain = sum(sc for _, sc in members)
                if gain > 0.0:
                    heapq.heappush(heap, (-gain, 0, pk, p_idx, 0))

    for dep_id, pk in elig_plain_pairs:
        if not timed_out and (pair_num & 63) == 63 and time.monotonic() >= deadline:
            timed_out = True
        pair_num += 1
        dep = state.deployments[dep_id]
        cur_ver = dep["packages"][pk]
        exps = elig_by_pair[(dep_id, pk)]
        pkg_entry = pkg_cache[pk]
        if timed_out:
            res_c = _cheap_upgrade_for_pair(
                "plain", dep["criticality"], cur_ver, exps, pkg_entry, day, sk_cache
            )
            if res_c is not None:
                rel_ver, p_idx, sc = res_c
                if sc > 0.0:
                    heapq.heappush(heap, (-(sc * wait_mult[dep_id]), 1, dep_id, pk, rel_ver, p_idx))
                else:
                    neg_fallbacks.append((-sc, dep_id, pk, rel_ver, p_idx))
            continue
        res = _evaluate_plateaus_for_pair(
            "plain", dep["criticality"], cur_ver, exps, pkg_entry, day, sk_cache, collect_all=False
        )
        if res is None:
            continue
        best_p_idx, best_ver, best_score, _ = res
        if best_score <= 0.0:
            neg_fallbacks.append((-best_score, dep_id, pk, best_ver, best_p_idx))
            continue
        heapq.heappush(heap, (-(best_score * wait_mult[dep_id]), 1, dep_id, pk, best_ver, best_p_idx))

    # Lazy submodular greedy slot selection (shared groups vs individual plain upgrades).
    while used_slots < slots and heap:
        if not timed_out and time.monotonic() >= deadline:
            timed_out = True
            break
        entry = heapq.heappop(heap)
        if entry[1] == 1:
            _, _, dep_id, pk, ver, p_idx = entry
            if (dep_id, pk) in chosen_upgrades:
                continue
            chosen_upgrades[(dep_id, pk)] = (ver, p_idx)
            used_slots += 1
        else:
            _, _, pk, p_idx, stamp = entry
            if p_idx in used_groups.get(pk, ()):
                continue
            cur_stamp = pkg_ver[pk]
            members = group_members[pk][p_idx]
            if stamp != cur_stamp:
                new_gain = 0.0
                for dep_id, sc in members:
                    prev = assigned_score.get((dep_id, pk), 0.0)
                    if sc > prev:
                        new_gain += sc - prev
                if new_gain > 0.0:
                    heapq.heappush(heap, (-new_gain, 0, pk, p_idx, cur_stamp))
                continue
            pkg_entry = pkg_cache[pk]
            er = pkg_entry[6][p_idx][1]
            ver = pkg_entry[4][er - 1]
            used_groups.setdefault(pk, set()).add(p_idx)
            used_slots += 1
            pkg_ver[pk] = cur_stamp + 1
            for dep_id, sc in members:
                pair = (dep_id, pk)
                prev = assigned_score.get(pair, 0.0)
                if sc > prev:
                    assigned_score[pair] = sc
                    chosen_upgrades[pair] = (ver, p_idx)

    # Fill any remaining slots with least-negative closing upgrades if needed.
    if used_slots < slots and neg_fallbacks:
        neg_fallbacks.sort()
        for _, dep_id, pk, ver, p_idx in neg_fallbacks:
            if used_slots >= slots:
                break
            pair = (dep_id, pk)
            if pair in chosen_upgrades:
                continue
            if pk[0] == "plain":
                chosen_upgrades[pair] = (ver, p_idx)
                used_slots += 1
            else:
                gs = used_groups.setdefault(pk, set())
                if p_idx not in gs:
                    gs.add(p_idx)
                    used_slots += 1
                chosen_upgrades[pair] = (ver, p_idx)

    # Always add free upgrades into existing groups (net benefit >= 0), and enforce Rule 4.
    return _fill_free_and_rule4(
        state, day, slots, chosen_upgrades, used_groups, used_slots, elig_by_pair, pkg_cache, sk_cache
    )
