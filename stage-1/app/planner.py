"""Patch planner for Exposure Stage 1.

Uses a 14-day rolling-horizon b-matching formulation (solving dual slot prices
P[0..H-1] via damped Gauss-Seidel coordinate ascent) combined with a per-package
sweep-line over release plateaus for exact, fast version selection within §1
rules 3 and 4. Pure with respect to `state`; no cross-call mutable state.
"""

import bisect
import math
import time

from app.validate import in_ranges, vkey

_VER_LOOKAHEAD_DAYS = 7
_VER_DISCOUNT = 0.96
_MATCH_HORIZON_DAYS = 14
_MATCH_SWEEPS = 12
_MATCH_DAMPING = 0.65
_CAP_FACTOR = 0.8
_TOP_K_MULT = 2.5
_TIME_BUDGET_S = 0.300


def _band_days(severity: int) -> int:
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180


def _expected_exploit_factor(adv: dict, day: int, target_day: int) -> float:
    """Expected exploitation multiplier on target_day given state as of day."""
    exploited_day = adv["exploited_day"]
    if exploited_day is not None:
        return 10.0 if exploited_day <= target_day else 1.0
    if target_day <= day:
        return 1.0
    likelihood = adv["likelihood"]
    if likelihood <= 0:
        return 1.0
    prob = likelihood / 1000.0
    pub = adv["published_day"]
    s_cur = math.exp(-max(0, day - pub) / 10.0)
    denom = (1.0 - prob) + prob * s_cur
    if denom <= 0.0:
        return 1.0
    s_target = math.exp(-max(0, target_day - pub) / 10.0)
    cond_prob = prob * (s_cur - s_target) / denom
    if cond_prob <= 0.0:
        return 1.0
    if cond_prob >= 1.0:
        return 10.0
    return 1.0 + 9.0 * cond_prob


def _ef_curve(adv: dict, day: int, horizon: int) -> list[float]:
    """Compute conditional expected exploit multiplier for k = 0..horizon-1."""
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


_VER_DISC_POWERS, _VER_DISC_SUM = _discount_weights(_VER_LOOKAHEAD_DAYS, _VER_DISCOUNT)


def _adv_tables(adv: dict, day: int) -> tuple[tuple[float, ...], tuple[float, ...], tuple[float, ...]]:
    """Precompute unit (crit=1) version-selection averages and 14-day suffix risk tables.

    Returns:
      - unit_avg7: 8-tuple indexed by clamped (fix_by - day) + 1 in [0..7] for version choice.
      - base_daily: 14-tuple of sev * ef[k] (1x overdue factor).
      - new_suffix: 14-tuple of suffix sums for a newly opened exposure (fix_by = day + band_days).
    """
    sev = adv["severity"]
    efs = _ef_curve(adv, day, _MATCH_HORIZON_DAYS)
    disc = _VER_DISC_POWERS
    weighted7 = [disc[k] * efs[k] for k in range(_VER_LOOKAHEAD_DAYS)]
    total7 = sum(weighted7)
    scale7 = sev / _VER_DISC_SUM

    avg7 = [0.0] * (_VER_LOOKAHEAD_DAYS + 1)
    avg7[0] = 5.0 * total7 * scale7
    prefix = 0.0
    for off in range(_VER_LOOKAHEAD_DAYS):
        prefix += weighted7[off]
        avg7[off + 1] = (prefix + 5.0 * (total7 - prefix)) * scale7

    base_daily = tuple(sev * efs[k] for k in range(_MATCH_HORIZON_DAYS))
    new_band = _band_days(sev)
    new_suffix = [0.0] * _MATCH_HORIZON_DAYS
    acc = 0.0
    for k in range(_MATCH_HORIZON_DAYS - 1, -1, -1):
        mult = 5.0 if k > new_band else 1.0
        acc += base_daily[k] * mult
        new_suffix[k] = acc

    return tuple(avg7), base_daily, tuple(new_suffix)


def _adv_release_intervals(
    ranges: list[dict],
    rel_keys: list[tuple[int, int, int]],
    vkey_cache: dict[str, tuple[int, int, int]],
) -> list[tuple[int, int]]:
    """Return merged half-open release index intervals [lo, hi) covered by an advisory's ranges."""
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
            ik = vkey_cache.get(intro)
            if ik is None:
                ik = vkey(intro)
                vkey_cache[intro] = ik
            lo = bisect.bisect_left(rel_keys, ik)
        if fixed is None:
            hi = n
        else:
            fk = vkey_cache.get(fixed)
            if fk is None:
                fk = vkey(fixed)
                vkey_cache[fixed] = fk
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


def _precompute_packages(state, needed_pkgs: set[str], day: int) -> dict:
    """Precompute sweep-line plateaus, unit risk tables, and per-plateau suffix totals."""
    pkg_cache: dict[str, tuple] = {}
    adv_table_cache: dict[str, tuple] = {}
    vkey_cache: dict[str, tuple[int, int, int]] = {}
    max_slot = _VER_LOOKAHEAD_DAYS
    h = _MATCH_HORIZON_DAYS

    for pkg in needed_pkgs:
        rels_raw = state.releases.get(pkg, ())
        keyed_rels = []
        for ver in rels_raw:
            vk = vkey_cache.get(ver)
            if vk is None:
                vk = vkey(ver)
                vkey_cache[ver] = vk
            keyed_rels.append((vk, ver))
        keyed_rels.sort()
        n = len(keyed_rels)
        rel_keys = [vk for vk, _ in keyed_rels]
        rel_vers = [ver for _, ver in keyed_rels]
        ver_to_idx = {ver: i for i, ver in enumerate(rel_vers)}

        adv_ids = state.advisories_by_package.get(pkg, ())
        adv_avg7: list[tuple[float, ...]] = []
        adv_new7: list[float] = []
        adv_base_daily: list[tuple[float, ...]] = []
        adv_new_suffix: list[tuple[float, ...]] = []
        adv_new_suffix_prefix: list[tuple[float, ...]] = []
        adv_index: dict[str, int] = {}
        transitions: list[list[tuple[int, int]]] = [[] for _ in range(n + 1)]
        new_score_delta = [0.0] * (n + 1)

        for idx, aid in enumerate(adv_ids):
            adv_index[aid] = idx
            adv = state.advisories[aid]
            tbl = adv_table_cache.get(aid)
            if tbl is None:
                tbl = _adv_tables(adv, day)
                adv_table_cache[aid] = tbl
            avg7, base_daily, new_suffix = tbl
            adv_avg7.append(avg7)
            nv = avg7[max_slot]
            adv_new7.append(nv)
            adv_base_daily.append(base_daily)
            adv_new_suffix.append(new_suffix)

            # Prefix sums of 4 * base_daily[k] from k=0..h-1 for O(1) overdue-suffix construction.
            # Actually compute reverse suffix of 4 * base_daily[k] so overdue_extra[k] is O(1).
            extra_suf = [0.0] * (h + 1)
            acc = 0.0
            for k in range(h - 1, -1, -1):
                acc += 4.0 * base_daily[k]
                extra_suf[k] = acc
            adv_new_suffix_prefix.append(tuple(extra_suf))

            for lo, hi in _adv_release_intervals(adv["ranges"], rel_keys, vkey_cache):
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

        # Precompute per-plateau negative sum of new_suffix[0..h-1] incrementally in O(plateaus + A*h).
        p_new_suffix: list[list[float]] = []
        if plateaus:
            cur_suf = [0.0] * h
            for _, _, events, _ in plateaus:
                for adv_idx, sign in events:
                    ns = adv_new_suffix[adv_idx]
                    if sign == 1:
                        for k in range(h):
                            cur_suf[k] -= ns[k]
                    else:
                        for k in range(h):
                            cur_suf[k] += ns[k]
                p_new_suffix.append(list(cur_suf))

        adv_new_bands = [_band_days(state.advisories[aid]["severity"]) for aid in adv_ids]

        pkg_cache[pkg] = (
            adv_avg7,
            adv_new7,
            adv_base_daily,
            adv_new_suffix,
            adv_new_suffix_prefix,
            adv_new_bands,
            adv_index,
            rel_vers,
            ver_to_idx,
            rel_new_score,
            plateaus,
            p_new_suffix,
            n,
        )

    return pkg_cache


def _find_plateau(plateaus: list[tuple], cur_idx: int) -> int:
    lo = 0
    hi = len(plateaus) - 1
    while lo <= hi:
        mid = (lo + hi) >> 1
        sr, er, _, _ = plateaus[mid]
        if sr <= cur_idx < er:
            return mid
        if cur_idx < sr:
            hi = mid - 1
        else:
            lo = mid + 1
    return 0


def _best_upgrade_and_suffix(
    crit: int,
    cur_ver: str,
    exps: list[dict],
    pkg_entry: tuple,
    day: int,
    need_suffix: bool = True,
) -> tuple[str, list[float], float, float] | None:
    """Select best newer closing version via sweep-line and compute its 14-day suffix vector.

    Returns (best_ver, suffix[0..H-1], w0, nd0) scaled by crit, or None if no closing upgrade exists.
    """
    (
        adv_avg7,
        adv_new7,
        adv_base_daily,
        adv_new_suffix,
        adv_extra_suf,
        adv_new_bands,
        adv_index,
        rel_vers,
        ver_to_idx,
        rel_new_score,
        plateaus,
        p_new_suffix,
        n,
    ) = pkg_entry

    cur_idx = ver_to_idx.get(cur_ver)
    if cur_idx is None or cur_idx + 1 >= n:
        return None

    open_unit_by_idx: dict[int, float] = {}
    open_extra_by_idx: dict[int, float] = {}
    open_fix_by: dict[int, int] = {}
    max_slot = _VER_LOOKAHEAD_DAYS
    for exp in exps:
        idx = adv_index[exp["advisory_id"]]
        fb = exp["fix_by"]
        open_fix_by[idx] = fb
        off = fb - day
        if off < -1:
            slot = 0
        elif off >= max_slot - 1:
            slot = max_slot
        else:
            slot = off + 1
        val = adv_avg7[idx][slot]
        open_unit_by_idx[idx] = val
        extra = val - adv_new7[idx]
        if extra != 0.0:
            open_extra_by_idx[idx] = extra

    if not open_unit_by_idx:
        return None

    p_cur = _find_plateau(plateaus, cur_idx)

    open_total = 0.0
    for val in open_unit_by_idx.values():
        open_total += val
    active_extra = 0.0
    for extra in open_extra_by_idx.values():
        active_extra += extra

    closed_count = 0
    best_score: float | None = None
    best_mask = -1
    best_ver: str | None = None
    best_p_idx = -1

    for p_idx in range(p_cur + 1, len(plateaus)):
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
            unit_score = open_total + rel_new_score[r] - active_extra
            if best_score is None or unit_score > best_score + 1e-12:
                best_score = unit_score
                best_mask = p_mask
                best_ver = rel_vers[r]
                best_p_idx = p_idx
            elif abs(unit_score - best_score) <= 1e-12 and p_mask == best_mask:
                best_ver = rel_vers[r]
                best_p_idx = p_idx

    if best_ver is None or best_score is None:
        return None

    h = _MATCH_HORIZON_DAYS
    if not need_suffix:
        s = crit * best_score
        return best_ver, [], s, s

    # Compute exact 14-day suffix vector for (cur_ver -> best_ver) using the algebraic identity:
    #   suffix[t] = sum_{i in open} open_suffix[i][t]
    #             + p_new_suffix[p_best][t]
    #             - sum_{i in open & active_at_best} (open_suffix[i][t] - new_suffix[i][t]).
    # Notice (open_suffix[i][t] - new_suffix[i][t]) == 0 whenever open fix_by and new fix_by
    # have the same overdue days in [day, day+13] (i.e. both >= day+13).
    best_new_suf = p_new_suffix[best_p_idx]
    suf = [best_new_suf[k] for k in range(h)]
    nd0 = 0.0
    for adv_idx, fb in open_fix_by.items():
        new_suf = adv_new_suffix[adv_idx]
        extra_suf = adv_extra_suf[adv_idx]
        is_still_open = bool(best_mask & (1 << adv_idx))
        open_start = max(0, fb - day + 1)
        new_start = adv_new_bands[adv_idx] + 1
        if not is_still_open:
            # Closed exposure: contributes +open_suffix[t] = new_suf[t] + extra(open_start) - extra(new_start)
            ex_open = extra_suf[open_start] if open_start < h else 0.0
            ex_new = extra_suf[new_start] if new_start < h else 0.0
            bd0 = adv_base_daily[adv_idx][0]
            nd0 += bd0 * (5.0 if 0 >= open_start else 1.0)
            if open_start == new_start:
                for k in range(h):
                    suf[k] += new_suf[k]
            else:
                for k in range(h):
                    # Exact remaining extra from open_start minus new_start starting at k.
                    eo = extra_suf[max(k, open_start)] if open_start < h else 0.0
                    en = extra_suf[max(k, new_start)] if new_start < h else 0.0
                    suf[k] += new_suf[k] + eo - en
        else:
            # Still open at best_ver: cancels new_suf[t] completely!
            # Only its difference in overdue schedule matters:
            #   +new_suf[k] (to cancel best_new_suf[k]) stays 0 when added here.
            for k in range(h):
                suf[k] += new_suf[k]

    # Add newly opened advisories' day-0 impact to nd0 (negative).
    # For accurate nd0: open advisories closed contribute +base_daily[0]*(5 if overdue else 1);
    # newly opened advisories (in best_mask & ~open_mask) contribute -base_daily[0].
    # Notice suf[0] - suf[1] already equals nd[0] (exact!) when no future change differs.
    nd0 = suf[0] - suf[1] if h > 1 else suf[0]
    if crit != 1:
        suf = [crit * x for x in suf]
        nd0 *= crit
    return best_ver, suf, suf[0], nd0


def _cheap_upgrade_for_pair(
    crit: int,
    cur_ver: str,
    exps: list[dict],
    pkg_entry: tuple,
    day: int,
) -> tuple[str, list[float], float, float] | None:
    """Fast fallback preserving §1 rules 3 and 4 under wall-clock pressure."""
    adv_avg7 = pkg_entry[0]
    adv_index = pkg_entry[6]
    rel_vers = pkg_entry[7]
    ver_to_idx = pkg_entry[8]
    plateaus = pkg_entry[10]
    n = pkg_entry[12]

    cur_idx = ver_to_idx.get(cur_ver)
    if cur_idx is None or cur_idx + 1 >= n:
        return None
    p_cur = _find_plateau(plateaus, cur_idx)
    open_ids = {adv_index[e["advisory_id"]] for e in exps}
    for p_idx in range(p_cur + 1, len(plateaus)):
        _, er, events, _ = plateaus[p_idx]
        if any(sign == -1 and adv_idx in open_ids for adv_idx, sign in events):
            score = 0.0
            for e in exps:
                idx = adv_index[e["advisory_id"]]
                off = e["fix_by"] - day
                slot = (
                    0
                    if off < -1
                    else (_VER_LOOKAHEAD_DAYS if off >= _VER_LOOKAHEAD_DAYS - 1 else off + 1)
                )
                score += adv_avg7[idx][slot]
            sc = crit * score
            return rel_vers[er - 1], [], sc, sc
    return None


def _estimate_future_slots(state, day: int, slots: int, horizon: int) -> list[int]:
    """Estimate daily slot capacities for day..day+horizon-1 from state.plans history."""
    fslots = [slots] * horizon
    if state.plans:
        by_wd: dict[int, int] = {}
        for d, plan in sorted(state.plans.items()):
            by_wd[d % 7] = plan["slots"]
        for t in range(1, horizon):
            s_wd = by_wd.get((day + t) % 7)
            if s_wd is not None:
                fslots[t] = s_wd
    int_slots = [slots]
    for t in range(1, horizon):
        int_slots.append(max(0, int(round(fslots[t] * _CAP_FACTOR))))
    return int_slots


def make_plan_policy(state, day: int, slots: int) -> list[dict]:
    """Generate a patch plan following the spec §14 starting policy."""
    if slots <= 0:
        return []
    wd = day % 7
    sorted_releases: dict[str, list[str]] = {}
    candidates: list[tuple[int, str, str, str, str]] = []

    for (dep_id, adv_id), exp in state.exposures.items():
        dep = state.deployments.get(dep_id)
        if dep is None or wd not in dep["windows"]:
            continue
        pkg = exp["package"]
        cur_ver = dep["packages"].get(pkg)
        if cur_ver is None:
            continue
        cur_key = vkey(cur_ver)
        rels = sorted_releases.get(pkg)
        if rels is None:
            rels = sorted(state.releases.get(pkg, ()), key=vkey)
            sorted_releases[pkg] = rels
        ranges = state.advisories[adv_id]["ranges"]
        chosen_ver = None
        for rel_ver in rels:
            if vkey(rel_ver) > cur_key and not in_ranges(rel_ver, ranges):
                chosen_ver = rel_ver
                break
        if chosen_ver is not None:
            weight = state.weight(exp, day)
            candidates.append((-weight, dep_id, adv_id, pkg, chosen_ver))

    candidates.sort()
    upgrades: list[dict] = []
    done: set[tuple[str, str]] = set()
    for _, dep_id, _, pkg, chosen_ver in candidates:
        if len(upgrades) >= slots:
            break
        pair = (dep_id, pkg)
        if pair in done:
            continue
        done.add(pair)
        upgrades.append(
            {"deployment_id": dep_id, "package": pkg, "version": chosen_ver}
        )
    return upgrades


def make_plan(state, day: int, slots: int) -> list[dict]:
    """Generate a patch plan via 14-day rolling-horizon b-matching within §1 rules 3 and 4."""
    if slots <= 0:
        return []

    deadline = time.monotonic() + _TIME_BUDGET_S
    wd = day % 7
    h = _MATCH_HORIZON_DAYS

    by_pair: dict[tuple[str, str], list[dict]] = {}
    needed_pkgs: set[str] = set()
    for exp in state.exposures.values():
        dep_id = exp["deployment_id"]
        dep = state.deployments.get(dep_id)
        if dep is None:
            continue
        pkg = exp["package"]
        if pkg not in dep["packages"]:
            continue
        needed_pkgs.add(pkg)
        by_pair.setdefault((dep_id, pkg), []).append(exp)

    if not by_pair:
        return []

    pkg_cache = _precompute_packages(state, needed_pkgs, day)
    int_slots = _estimate_future_slots(state, day, slots, h)
    total_cap = sum(int_slots)

    all_items: list[tuple] = []
    elig_all: list[tuple] = []
    wset_cache: dict[tuple[int, ...], list[int]] = {}
    timed_out = False
    need_matching = len(by_pair) > slots

    for pair_num, ((dep_id, pkg), exps) in enumerate(by_pair.items()):
        if not timed_out and (pair_num & 63) == 63 and time.monotonic() >= deadline:
            timed_out = True
        dep = state.deployments[dep_id]
        cur_ver = dep["packages"].get(pkg)
        if cur_ver is None:
            continue

        wkey = tuple(dep["windows"])
        feas = wset_cache.get(wkey)
        if feas is None:
            ws = set(wkey)
            feas = [t for t in range(h) if (day + t) % 7 in ws]
            wset_cache[wkey] = feas
        is_today = bool(feas and feas[0] == 0)

        if not need_matching and not is_today:
            continue

        if timed_out:
            if not is_today:
                continue
            res = _cheap_upgrade_for_pair(
                dep["criticality"], cur_ver, exps, pkg_cache[pkg], day
            )
            if res is not None:
                best_ver, suffix, w0, nd0 = res
                elig_all.append((dep_id, pkg, best_ver, feas, suffix, w0, nd0))
            continue

        res = _best_upgrade_and_suffix(
            dep["criticality"],
            cur_ver,
            exps,
            pkg_cache[pkg],
            day,
            need_suffix=need_matching,
        )
        if res is None:
            continue
        best_ver, suffix, w0, nd0 = res
        item = (dep_id, pkg, best_ver, feas, suffix, w0, nd0)
        if is_today:
            elig_all.append(item)
        if feas and w0 > 0.0:
            all_items.append(item)

    if not elig_all:
        return []

    # Fast paths: if we hit the time budget, or every eligible pair fits in slots, skip matching.
    if timed_out or len(elig_all) <= slots:
        pos = [(-w0, d, p, v) for d, p, v, _, _, w0, nd0 in elig_all if w0 > 0.0 or nd0 > 0.0]
        fb = [(-w0, d, p, v) for d, p, v, _, _, w0, nd0 in elig_all if w0 <= 0.0 and nd0 <= 0.0]
        pos.sort()
        out = [{"deployment_id": d, "package": p, "version": v} for _, d, p, v in pos[:slots]]
        if len(out) < slots and fb:
            fb.sort()
            out.extend(
                {"deployment_id": d, "package": p, "version": v}
                for _, d, p, v in fb[: slots - len(out)]
            )
        return out

    # Prune matching pool to top-K items by w0 to bound dual solver work at max scale.
    # Cap at 2500 so extreme slots (e.g. slots=1000) stay fast while normal quarters keep 2.5× total_cap.
    max_pool = min(2500, int(max(slots * 2, total_cap * _TOP_K_MULT)))
    if len(all_items) > max_pool:
        all_items.sort(key=lambda x: x[5], reverse=True)
        pool = all_items[:max_pool]
    else:
        pool = all_items

    item_edges: list[list[tuple[int, float]]] = []
    day_edges: list[list[tuple[int, float]]] = [[] for _ in range(h)]
    for idx_i, (_, _, _, feas, suffix, _, _) in enumerate(pool):
        edges = []
        for t in feas:
            wt = suffix[t]
            if wt > 0.0:
                edges.append((t, wt))
                day_edges[t].append((idx_i, wt))
        item_edges.append(edges)

    # Solve dual slot prices P[0..H-1] via damped Gauss-Seidel coordinate ascent.
    prices = [0.0] * h
    damping = _MATCH_DAMPING
    for sw in range(_MATCH_SWEEPS):
        if time.monotonic() >= deadline:
            break
        order = range(h - 1, -1, -1) if (sw & 1) == 0 else range(h)
        for t in order:
            st = int_slots[t]
            de = day_edges[t]
            if len(de) <= st or st <= 0:
                prices[t] = 0.0 if sw == _MATCH_SWEEPS - 1 else prices[t] * (1.0 - damping)
                continue
            surpluses = []
            for idx_i, wt in de:
                best_other = 0.0
                for s_day, ws in item_edges[idx_i]:
                    if s_day != t:
                        v = ws - prices[s_day]
                        if v > best_other:
                            best_other = v
                surpluses.append(wt - best_other)
            surpluses.sort(reverse=True)
            hi = surpluses[st - 1]
            lo = surpluses[st] if st < len(surpluses) else 0.0
            target = max(0.0, 0.5 * (hi + max(0.0, lo)))
            prices[t] = (1.0 - damping) * prices[t] + damping * target

    pos = []
    fb = []
    for dep_id, pkg, ver, feas, suffix, w0, nd0 in elig_all:
        if w0 <= 0.0 and nd0 <= 0.0:
            fb.append((-w0, dep_id, pkg, ver))
            continue
        best_other = 0.0
        for s_day in feas:
            if s_day == 0:
                continue
            v = suffix[s_day] - prices[s_day]
            if v > best_other:
                best_other = v
        sc = w0 - best_other
        pos.append((-sc, dep_id, pkg, ver))

    pos.sort()
    upgrades = [
        {"deployment_id": dep_id, "package": pkg, "version": ver}
        for _, dep_id, pkg, ver in pos[:slots]
    ]
    if len(upgrades) < slots and fb:
        fb.sort()
        for _, dep_id, pkg, ver in fb[: slots - len(upgrades)]:
            upgrades.append({"deployment_id": dep_id, "package": pkg, "version": ver})
    return upgrades
