from __future__ import annotations

from functools import lru_cache
import re

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
_ECOSYSTEM_SET = frozenset(ECOSYSTEMS)

MAX_VERSION_LEN = 64

_NUM = r"(?:0|[1-9][0-9]{0,8})"
_PLAIN_RE = re.compile(rf"\A({_NUM})\.({_NUM})\.({_NUM})\Z")
_WREN_RE = re.compile(
    rf"\A({_NUM})\.({_NUM})\.({_NUM})"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?\Z"
)
_DIGITS_ONLY_RE = re.compile(r"\A[0-9]+\Z")
_NUM_RE = re.compile(rf"\A{_NUM}\Z")

_HERON_RE = re.compile(
    rf"\A(?:({_NUM})!)?({_NUM}(?:\.{_NUM}){{0,4}})(?:(a|b|rc|\.post|\.dev)({_NUM}))?\Z"
)
_HERON_SUFFIX_RANK = {
    ".dev": 0,
    "a": 1,
    "b": 2,
    "rc": 3,
    None: 4,
    ".post": 5,
}

_CRANE_RE = re.compile(
    rf"\A(?:({_NUM}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?\Z"
)
_CRANE_LONG_DIGITS_RE = re.compile(r"[0-9]{10}")
_CRANE_RUN_RE = re.compile(r"([^0-9]*)([0-9]*)")


def _crane_char_rank(ch: str) -> int:
    if ch == "~":
        return -1
    if ch == ".":
        return 200
    if ch == "+":
        return 201
    return ord(ch)


def _crane_part_key(part: str) -> tuple[tuple[tuple[int, ...], int], ...]:
    pairs: list[tuple[tuple[int, ...], int]] = []
    pos = 0
    length = len(part)
    while pos < length:
        m = _CRANE_RUN_RE.match(part, pos)
        if m is None or m.end() == pos:
            raise ValueError(f"invalid crane version part: {part!r}")
        nd, dg = m.group(1), m.group(2)
        nd_key = tuple(_crane_char_rank(c) for c in nd) + (0,)
        dg_val = int(dg) if dg else 0
        pairs.append((nd_key, dg_val))
        pos = m.end()
    # Sentinel for end-of-part: pair 0 is always present (even when it is ((0,), 0)),
    # and every pair i >= 1 has a non-empty non-digit run so its nd_key is never (0,).
    pairs.append(((0,), 0))
    return tuple(pairs)


@lru_cache(maxsize=65536)
def _sort_key_cached(eco: str, text: str) -> tuple:
    if eco not in _ECOSYSTEM_SET:
        raise ValueError(f"unknown ecosystem: {eco!r}")
    if len(text) == 0 or len(text) > MAX_VERSION_LEN:
        raise ValueError(f"invalid {eco} version length: {text!r}")

    if eco == "plain":
        m = _PLAIN_RE.match(text)
        if not m:
            raise ValueError(f"invalid plain version: {text!r}")
        return (int(m.group(1)), int(m.group(2)), int(m.group(3)))

    if eco == "wren":
        m = _WREN_RE.match(text)
        if not m:
            raise ValueError(f"invalid wren version: {text!r}")
        major, minor, patch = int(m.group(1)), int(m.group(2)), int(m.group(3))
        pre_raw = m.group(4)
        if pre_raw is None:
            return (major, minor, patch, 1, ())
        pre_items: list[tuple[int, int | str]] = []
        for ident in pre_raw.split("."):
            if _DIGITS_ONLY_RE.match(ident):
                if not _NUM_RE.match(ident):
                    raise ValueError(f"invalid wren numeric pre-release identifier: {ident!r}")
                pre_items.append((1, int(ident)))
            else:
                pre_items.append((0, ident))
        return (major, minor, patch, 0, tuple(pre_items))

    if eco == "heron":
        m = _HERON_RE.match(text)
        if not m:
            raise ValueError(f"invalid heron version: {text!r}")
        epoch = int(m.group(1)) if m.group(1) is not None else 0
        rel_parts = [int(p) for p in m.group(2).split(".")]
        while len(rel_parts) < 5:
            rel_parts.append(0)
        suf_kind = m.group(3)
        suf_num = int(m.group(4)) if m.group(4) is not None else 0
        return (epoch, tuple(rel_parts), _HERON_SUFFIX_RANK[suf_kind], suf_num)

    # eco == "crane"
    m = _CRANE_RE.match(text)
    if not m:
        raise ValueError(f"invalid crane version: {text!r}")
    epoch = int(m.group(1)) if m.group(1) is not None else 0
    upstream = m.group(2)
    revision = m.group(3) if m.group(3) is not None else "0"
    if _CRANE_LONG_DIGITS_RE.search(upstream) or _CRANE_LONG_DIGITS_RE.search(revision):
        raise ValueError(f"crane digit run exceeds 9 digits: {text!r}")
    return (epoch, _crane_part_key(upstream), _crane_part_key(revision))


def sort_key(eco: str, text: str) -> tuple:
    if not isinstance(eco, str) or not isinstance(text, str):
        raise ValueError("ecosystem and version must be strings")
    return _sort_key_cached(eco, text)


def parse(eco: str, text: str) -> tuple:
    return sort_key(eco, text)


def canon(eco: str, text: str) -> tuple:
    return sort_key(eco, text)


def compare(eco: str, a: str, b: str) -> int:
    ka = sort_key(eco, a)
    kb = sort_key(eco, b)
    if ka < kb:
        return -1
    if ka > kb:
        return 1
    return 0


def older(eco: str, a: str, b: str) -> bool:
    return sort_key(eco, a) < sort_key(eco, b)


def in_ranges(eco: str, version: str, ranges) -> bool:
    vk = sort_key(eco, version)
    for r in ranges:
        intro = r["introduced"]
        fixed = r["fixed"]
        if intro is not None and vk < sort_key(eco, intro):
            continue
        if fixed is not None and vk >= sort_key(eco, fixed):
            continue
        return True
    return False
