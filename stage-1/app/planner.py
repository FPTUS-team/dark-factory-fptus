"""Patch planner for Exposure Stage 1."""

import math

from app.validate import in_ranges, vkey

_LOOKAHEAD_DAYS = 7
_DISCOUNT = 0.96
_WAIT_POWER = 0.35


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


def _precompute_packages(state, needed_pkgs: set[str], day: int) -> dict:
    """Precompute advisory range bitmasks, unit risk tables, and sorted release keys per package."""
    pkg_cache: dict[str, tuple[list[tuple[float, ...]], dict[str, int], list[tuple[tuple[int, int, int], str, int]], dict]] = {}
    adv_avg_cache: dict[str, tuple[float, ...]] = {}
    vkey_cache: dict[str, tuple[int, int, int]] = {}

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

        adv_ids = state.advisories_by_package.get(pkg, ())
        adv_avgs: list[tuple[float, ...]] = []
        adv_index: dict[str, int] = {}
        adv_ranges: list[list[dict]] = []

        for idx, aid in enumerate(adv_ids):
            adv_index[aid] = idx
            adv = state.advisories[aid]
            unit_avgs = adv_avg_cache.get(aid)
            if unit_avgs is None:
                unit_avgs = _adv_unit_avgs(adv, day)
                adv_avg_cache[aid] = unit_avgs
            adv_avgs.append(unit_avgs)
            adv_ranges.append(adv["ranges"])

        ver_masks: list[tuple[tuple[int, int, int], str, int]] = []
        for vk, ver in keyed_rels:
            mask = 0
            for idx, ranges in enumerate(adv_ranges):
                if in_ranges(ver, ranges):
                    mask |= 1 << idx
            ver_masks.append((vk, ver, mask))

        pkg_cache[pkg] = (adv_avgs, adv_index, ver_masks, {})

    return pkg_cache


def _best_upgrade_for_pair(
    crit: int,
    cur_key: tuple[int, int, int],
    exps: list[dict],
    pkg_entry: tuple,
    day: int,
) -> tuple[float, str] | None:
    """Choose the best newer released version closing at least one open exposure."""
    adv_avgs, adv_index, ver_masks, cand_cache = pkg_entry

    open_mask = 0
    open_unit_by_idx: dict[int, float] = {}
    for exp in exps:
        idx = adv_index[exp["advisory_id"]]
        open_mask |= 1 << idx
        off = exp["fix_by"] - day
        if off < -1:
            slot = 0
        elif off >= _LOOKAHEAD_DAYS - 1:
            slot = _LOOKAHEAD_DAYS
        else:
            slot = off + 1
        open_unit_by_idx[idx] = adv_avgs[idx][slot]

    # Deduplicate candidate masks for (cur_key, open_mask), preferring newest version per mask.
    cache_key = (cur_key, open_mask)
    candidates = cand_cache.get(cache_key)
    if candidates is None:
        mask_best_ver: dict[int, tuple[tuple[int, int, int], str]] = {}
        for vk, ver, mask in ver_masks:
            if vk <= cur_key:
                continue
            if (open_mask & ~mask) == 0:
                continue
            prev = mask_best_ver.get(mask)
            if prev is None or vk > prev[0]:
                mask_best_ver[mask] = (vk, ver)
        candidates = [
            (open_mask & ~mask, mask & ~open_mask, vk, ver)
            for mask, (vk, ver) in mask_best_ver.items()
        ]
        cand_cache[cache_key] = candidates

    if not candidates:
        return None

    best_score: float | None = None
    best_vk: tuple[int, int, int] | None = None
    best_ver: str | None = None
    max_slot = _LOOKAHEAD_DAYS

    for closed_mask, opened_mask, vk, ver in candidates:
        unit_score = 0.0

        m = closed_mask
        while m:
            lsb = m & -m
            idx = lsb.bit_length() - 1
            m ^= lsb
            unit_score += open_unit_by_idx[idx]

        # Newly opened exposures always have fix_by = day + _band_days(sev) >= day + 7,
        # so they are never overdue during [day, day + 6] (index _LOOKAHEAD_DAYS).
        m = opened_mask
        while m:
            lsb = m & -m
            idx = lsb.bit_length() - 1
            m ^= lsb
            unit_score -= adv_avgs[idx][max_slot]

        if (
            best_score is None
            or unit_score > best_score
            or (unit_score == best_score and vk < best_vk)
        ):
            best_score = unit_score
            best_vk = vk
            best_ver = ver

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


def make_plan(state, day: int, slots: int) -> list[dict]:
    """Generate a patch plan minimizing expected quarter risk within §1 rules 3 and 4."""
    if slots <= 0:
        return []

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
    vkey_cache: dict[str, tuple[int, int, int]] = {}
    wait_mult: dict[int, float] = {}

    positive_picks: list[tuple[float, str, str, str]] = []
    fallback_picks: list[tuple[float, str, str, str]] = []

    for (dep_id, pkg), exps in by_pair.items():
        dep = state.deployments[dep_id]
        cur_ver = dep["packages"].get(pkg)
        if cur_ver is None:
            continue
        cur_key = vkey_cache.get(cur_ver)
        if cur_key is None:
            cur_key = vkey(cur_ver)
            vkey_cache[cur_ver] = cur_key
        best = _best_upgrade_for_pair(
            dep["criticality"], cur_key, exps, pkg_cache[pkg], day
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
