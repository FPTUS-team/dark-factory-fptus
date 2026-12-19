"""Patch planner for Exposure Stage 1."""

import bisect
import math
import time

from app.validate import in_ranges, vkey

_LOOKAHEAD_DAYS = 7
_DISCOUNT = 0.96
_WAIT_POWER = 0.35
_TIME_BUDGET_S = 0.400


def _band_days(severity: int) -> int:
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180


def _wait_days(windows: list[int], day: int) -> int:
    """Return days (>= 1) until the deployment's next maintenance window after day."""
    wset = set(windows)
    for k in range(1, 8):
        if (day + k) % 7 in wset:
            return k
    return 7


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


def _discount_weights(horizon: int, discount: float) -> tuple[list[float], float]:
    powers = []
    p = 1.0
    total = 0.0
    for _ in range(horizon):
        powers.append(p)
        total += p
        p *= discount
    return powers, total


_DISC_POWERS, _DISC_SUM = _discount_weights(_LOOKAHEAD_DAYS, _DISCOUNT)


def _adv_unit_avgs(adv: dict, day: int) -> tuple[float, ...]:
    """Return unit (crit=1) horizon-average loss indexed by clamped (fix_by - day) + 1 in [0..7].

    Index 0 corresponds to fix_by - day <= -1 (overdue every day in [day, day+6]).
    Index 7 corresponds to fix_by - day >= 6 (never overdue in [day, day+6]).
    """
    sev = adv["severity"]
    efs = [_expected_exploit_factor(adv, day, day + k) for k in range(_LOOKAHEAD_DAYS)]
    scale = sev / _DISC_SUM
    disc = _DISC_POWERS
    weighted = [disc[k] * efs[k] for k in range(_LOOKAHEAD_DAYS)]
    total = sum(weighted)
    # Build prefix sums so offset `off = k_boundary` has k <= off at 1x and k > off at 5x.
    out = [0.0] * (_LOOKAHEAD_DAYS + 1)
    # index 0 => off = -1 => all 7 days at 5x
    out[0] = 5.0 * total * scale
    prefix = 0.0
    for off in range(_LOOKAHEAD_DAYS):
        prefix += weighted[off]
        out[off + 1] = (prefix + 5.0 * (total - prefix)) * scale
    return tuple(out)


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
    """Precompute sweep-line advisory transitions, unit risk tables, and release indices per package."""
    pkg_cache: dict[str, tuple] = {}
    adv_avg_cache: dict[str, tuple[float, ...]] = {}
    vkey_cache: dict[str, tuple[int, int, int]] = {}
    max_slot = _LOOKAHEAD_DAYS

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
        adv_avgs: list[tuple[float, ...]] = []
        adv_new_avgs: list[float] = []
        adv_index: dict[str, int] = {}
        # transitions[r] holds (adv_idx, delta_sign) where delta_sign is +1 (enters) or -1 (leaves) at release r.
        transitions: list[list[tuple[int, int]]] = [[] for _ in range(n + 1)]
        # baseline_new_delta[r] sums new-exposure score changes from non-open advisories entering/leaving at r.
        new_score_delta = [0.0] * (n + 1)

        for idx, aid in enumerate(adv_ids):
            adv_index[aid] = idx
            adv = state.advisories[aid]
            unit_avgs = adv_avg_cache.get(aid)
            if unit_avgs is None:
                unit_avgs = _adv_unit_avgs(adv, day)
                adv_avg_cache[aid] = unit_avgs
            adv_avgs.append(unit_avgs)
            new_val = unit_avgs[max_slot]
            adv_new_avgs.append(new_val)

            for lo, hi in _adv_release_intervals(adv["ranges"], rel_keys, vkey_cache):
                transitions[lo].append((idx, 1))
                transitions[hi].append((idx, -1))
                new_score_delta[lo] -= new_val
                new_score_delta[hi] += new_val

        # Also track only active indices whose transition exists at r, and build per-release new_score_delta.
        # Compute prefix new_score for fast O(1) initialization at any starting release index.
        # rel_new_score[r] = -sum(adv_new_avgs[i] for active i at release r).
        rel_new_score = [0.0] * n
        cur_ns = 0.0
        for r in range(n):
            cur_ns += new_score_delta[r]
            rel_new_score[r] = cur_ns

        # Compact transitions for r in [0..n-1] that are non-empty, plus exact bitmask per release
        # only when needed for tie-breaking? Even simpler: keep non-empty step indices for fast sweep!
        # Wait: store compact list of (r, events) for r where transitions[r] is non-empty!
        # Maintain active advisory bitmask at each plateau boundary (exact because intervals are merged).
        event_indices = [r for r in range(n) if transitions[r]]
        plateaus: list[tuple[int, int, list[tuple[int, int]], int]] = []
        # Each tuple: (start_r, end_r_exclusive, events_entering_start_r, plateau_mask)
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

        pkg_cache[pkg] = (
            adv_avgs,
            adv_new_avgs,
            adv_index,
            rel_vers,
            ver_to_idx,
            rel_new_score,
            plateaus,
            n,
        )

    return pkg_cache


def _best_upgrade_for_pair(
    crit: int,
    cur_ver: str,
    exps: list[dict],
    pkg_entry: tuple,
    day: int,
) -> tuple[float, str] | None:
    """Choose the best newer released version closing at least one open exposure via sweep-line."""
    (
        adv_avgs,
        adv_new_avgs,
        adv_index,
        rel_vers,
        ver_to_idx,
        rel_new_score,
        plateaus,
        n,
    ) = pkg_entry

    cur_idx = ver_to_idx.get(cur_ver)
    if cur_idx is None or cur_idx + 1 >= n:
        return None

    open_unit_by_idx: dict[int, float] = {}
    open_extra_by_idx: dict[int, float] = {}
    max_slot = _LOOKAHEAD_DAYS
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
        extra = val - adv_new_avgs[idx]
        if extra != 0.0:
            open_extra_by_idx[idx] = extra

    if not open_unit_by_idx:
        return None

    # Find the plateau containing cur_idx.
    # Binary search on start_r would be tiny; linear scan or bisect on plateaus.
    # Compute open_mask_count currently active (closed_count starts at 0) and exact score delta
    # relative to rel_new_score[cur_idx] using only open advisories!
    # For any release r >= cur_idx:
    #   score(r) = sum(open_unit[i] for i in open) + rel_new_score[r] - sum(open_extra[i] for active i in open)
    # Wait: even cleaner, maintain `open_active_extra` and `closed_count` directly by walking transitions
    # from cur_idx + 1 to n - 1, where each plateau's newest release is `er - 1`.
    # First find the plateau index containing cur_idx.
    lo = 0
    hi = len(plateaus) - 1
    p_cur = 0
    while lo <= hi:
        mid = (lo + hi) >> 1
        sr, er, _, _ = plateaus[mid]
        if sr <= cur_idx < er:
            p_cur = mid
            break
        if cur_idx < sr:
            hi = mid - 1
        else:
            lo = mid + 1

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

    # Walk each plateau strictly after cur_idx's plateau.
    # (Inside cur_idx's own plateau, no advisory enters or leaves, so nothing can close!)
    for p_idx in range(p_cur + 1, len(plateaus)):
        sr, er, events, p_mask = plateaus[p_idx]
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
            elif abs(unit_score - best_score) <= 1e-12 and p_mask == best_mask:
                best_ver = rel_vers[r]

    if best_ver is None or best_score is None:
        return None
    return crit * best_score, best_ver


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


def _cheap_upgrade_for_pair(
    crit: int,
    cur_ver: str,
    exps: list[dict],
    pkg_entry: tuple,
    day: int,
) -> tuple[float, str] | None:
    """Fast O(open + plateau_jumps) fallback preserving §1 rules 3 and 4 under time pressure."""
    (
        adv_avgs,
        _,
        adv_index,
        rel_vers,
        ver_to_idx,
        _,
        plateaus,
        n,
    ) = pkg_entry
    cur_idx = ver_to_idx.get(cur_ver)
    if cur_idx is None or cur_idx + 1 >= n:
        return None
    # Locate cur_idx plateau and pick the newest release in the first later plateau that closes
    # any open exposure (guarantees Rule 3 and Rule 4 with minimal work).
    lo = 0
    hi = len(plateaus) - 1
    p_cur = 0
    while lo <= hi:
        mid = (lo + hi) >> 1
        sr, er, _, _ = plateaus[mid]
        if sr <= cur_idx < er:
            p_cur = mid
            break
        if cur_idx < sr:
            hi = mid - 1
        else:
            lo = mid + 1
    open_ids = {adv_index[e["advisory_id"]] for e in exps}
    for p_idx in range(p_cur + 1, len(plateaus)):
        _, er, events, _ = plateaus[p_idx]
        if any(sign == -1 and adv_idx in open_ids for adv_idx, sign in events):
            best_score = 0.0
            for e in exps:
                idx = adv_index[e["advisory_id"]]
                off = e["fix_by"] - day
                slot = 0 if off < -1 else (_LOOKAHEAD_DAYS if off >= _LOOKAHEAD_DAYS - 1 else off + 1)
                best_score += adv_avgs[idx][slot]
            return crit * best_score, rel_vers[er - 1]
    return None


def make_plan(state, day: int, slots: int) -> list[dict]:
    """Generate a patch plan minimizing expected quarter risk within §1 rules 3 and 4."""
    if slots <= 0:
        return []

    deadline = time.monotonic() + _TIME_BUDGET_S
    wd = day % 7
    by_pair: dict[tuple[str, str], list[dict]] = {}
    needed_pkgs: set[str] = set()
    dep_wait: dict[str, int] = {}

    for (_, _), exp in state.exposures.items():
        dep_id = exp["deployment_id"]
        dep = state.deployments.get(dep_id)
        if dep is None or wd not in dep["windows"]:
            continue
        pkg = exp["package"]
        if pkg not in dep["packages"]:
            continue
        needed_pkgs.add(pkg)
        by_pair.setdefault((dep_id, pkg), []).append(exp)
        if dep_id not in dep_wait:
            dep_wait[dep_id] = _wait_days(dep["windows"], day)

    if not by_pair:
        return []

    pkg_cache = _precompute_packages(state, needed_pkgs, day)
    wait_mult: dict[int, float] = {}

    positive_picks: list[tuple[float, str, str, str]] = []
    fallback_picks: list[tuple[float, str, str, str]] = []
    timed_out = False

    for pair_num, ((dep_id, pkg), exps) in enumerate(by_pair.items()):
        if not timed_out and (pair_num & 63) == 63 and time.monotonic() >= deadline:
            timed_out = True
        dep = state.deployments[dep_id]
        cur_ver = dep["packages"].get(pkg)
        if cur_ver is None:
            continue
        if timed_out:
            best = _cheap_upgrade_for_pair(
                dep["criticality"], cur_ver, exps, pkg_cache[pkg], day
            )
        else:
            best = _best_upgrade_for_pair(
                dep["criticality"], cur_ver, exps, pkg_cache[pkg], day
            )
        if best is None:
            continue
        net_daily_score, best_ver = best
        w = dep_wait[dep_id]
        wm = wait_mult.get(w)
        if wm is None:
            wm = w ** _WAIT_POWER
            wait_mult[w] = wm
        rank_score = net_daily_score * wm
        entry = (-rank_score, dep_id, pkg, best_ver)
        if rank_score > 0.0:
            positive_picks.append(entry)
        else:
            fallback_picks.append(entry)

    positive_picks.sort()
    upgrades = [
        {"deployment_id": dep_id, "package": pkg, "version": ver}
        for _, dep_id, pkg, ver in positive_picks[:slots]
    ]

    if len(upgrades) < slots and fallback_picks:
        fallback_picks.sort()
        remaining = slots - len(upgrades)
        for _, dep_id, pkg, ver in fallback_picks[:remaining]:
            upgrades.append(
                {"deployment_id": dep_id, "package": pkg, "version": ver}
            )

    return upgrades
