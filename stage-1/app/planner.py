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


def _precompute_packages(state, needed_pkgs: set[str], day: int) -> tuple[dict, dict]:
    """Precompute advisory range bitmasks per release and exploit curves per advisory."""
    pkg_cache: dict[str, tuple[list[dict], dict[str, int], list[tuple[tuple[int, int, int], str, int]]]] = {}
    adv_ef_cache: dict[str, list[float]] = {}

    for pkg in needed_pkgs:
        releases = sorted(state.releases.get(pkg, ()), key=vkey)
        adv_ids = state.advisories_by_package.get(pkg, ())
        adv_objs = [state.advisories[aid] for aid in adv_ids]
        adv_index = {aid: idx for idx, aid in enumerate(adv_ids)}

        for adv in adv_objs:
            aid = adv["advisory_id"]
            if aid not in adv_ef_cache:
                adv_ef_cache[aid] = [
                    _expected_exploit_factor(adv, day, day + k)
                    for k in range(_LOOKAHEAD_DAYS)
                ]

        ver_masks = []
        for ver in releases:
            mask = 0
            for idx, adv in enumerate(adv_objs):
                if in_ranges(ver, adv["ranges"]):
                    mask |= 1 << idx
            ver_masks.append((vkey(ver), ver, mask))

        pkg_cache[pkg] = (adv_objs, adv_index, ver_masks)

    return pkg_cache, adv_ef_cache


def _exposure_horizon_avg(
    crit: int,
    severity: int,
    fix_by: int,
    efs: list[float],
    day: int,
) -> float:
    base = crit * severity
    acc = 0.0
    for k in range(_LOOKAHEAD_DAYS):
        overdue_mult = 5.0 if (day + k) > fix_by else 1.0
        acc += _DISC_POWERS[k] * efs[k] * overdue_mult
    return base * (acc / _DISC_SUM)


def _best_upgrade_for_pair(
    dep: dict,
    cur_ver: str,
    exps: list[dict],
    pkg_entry: tuple,
    adv_ef_cache: dict[str, list[float]],
    day: int,
) -> tuple[float, str] | None:
    """Choose the best newer released version closing at least one open exposure."""
    cur_key = vkey(cur_ver)
    adv_objs, adv_index, ver_masks = pkg_entry

    open_mask = 0
    open_by_idx: dict[int, dict] = {}
    for exp in exps:
        idx = adv_index[exp["advisory_id"]]
        open_mask |= 1 << idx
        open_by_idx[idx] = exp

    # Deduplicate candidate versions with identical advisory coverage, preferring newer.
    mask_best_ver: dict[int, tuple[tuple[int, int, int], str]] = {}
    for vk, ver, mask in ver_masks:
        if vk <= cur_key:
            continue
        if (open_mask & ~mask) == 0:
            continue
        prev = mask_best_ver.get(mask)
        if prev is None or vk > prev[0]:
            mask_best_ver[mask] = (vk, ver)

    if not mask_best_ver:
        return None

    crit = dep["criticality"]
    best_score: float | None = None
    best_vk: tuple[int, int, int] | None = None
    best_ver: str | None = None

    for mask, (vk, ver) in mask_best_ver.items():
        closed_mask = open_mask & ~mask
        opened_mask = mask & ~open_mask
        score = 0.0

        m = closed_mask
        while m:
            lsb = m & -m
            idx = lsb.bit_length() - 1
            m ^= lsb
            exp = open_by_idx[idx]
            adv = adv_objs[idx]
            score += _exposure_horizon_avg(
                crit,
                adv["severity"],
                exp["fix_by"],
                adv_ef_cache[adv["advisory_id"]],
                day,
            )

        m = opened_mask
        while m:
            lsb = m & -m
            idx = lsb.bit_length() - 1
            m ^= lsb
            adv = adv_objs[idx]
            new_fix_by = day + _band_days(adv["severity"])
            score -= _exposure_horizon_avg(
                crit,
                adv["severity"],
                new_fix_by,
                adv_ef_cache[adv["advisory_id"]],
                day,
            )

        if (
            best_score is None
            or score > best_score
            or (score == best_score and vk < best_vk)
        ):
            best_score = score
            best_vk = vk
            best_ver = ver

    if best_ver is None or best_score is None:
        return None
    return best_score, best_ver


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

    pkg_cache, adv_ef_cache = _precompute_packages(state, needed_pkgs, day)

    positive_picks: list[tuple[float, str, str, str]] = []
    fallback_picks: list[tuple[float, str, str, str]] = []

    for (dep_id, pkg), exps in by_pair.items():
        dep = state.deployments[dep_id]
        cur_ver = dep["packages"].get(pkg)
        if cur_ver is None:
            continue
        best = _best_upgrade_for_pair(
            dep, cur_ver, exps, pkg_cache[pkg], adv_ef_cache, day
        )
        if best is None:
            continue
        net_daily_score, best_ver = best
        rank_score = net_daily_score * (dep_wait[dep_id] ** _WAIT_POWER)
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
