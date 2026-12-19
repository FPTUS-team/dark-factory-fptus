"""Version parsing, range matching, and shared validation helpers for Exposure Stage 3."""

from functools import lru_cache
import re

from app import versions

VERSION_RE = re.compile(r"\A(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\Z")
PACKAGE_RE = re.compile(r"\A[a-z0-9][a-z0-9-]{0,63}\Z")
ID_RE = re.compile(r"\A[A-Za-z0-9_.:-]{1,64}\Z")
ASCII_DIGITS_RE = re.compile(r"\A[0-9]+\Z")


def parse_version(text) -> tuple[int, int, int]:
    """Parse a plain MAJOR.MINOR.PATCH string or raise ValueError."""
    if type(text) is not str:
        raise ValueError("version must be a string")
    match = VERSION_RE.match(text)
    if match is None:
        raise ValueError(f"invalid version: {text!r}")
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


@lru_cache(maxsize=8192)
def vkey(text: str) -> tuple[int, int, int]:
    """Return comparable (major, minor, patch) tuple for a plain version string."""
    return parse_version(text)


def in_ranges(version: str, ranges: list[dict], ecosystem: str = "plain") -> bool:
    """Return True if version falls inside at least one range in ecosystem."""
    return versions.in_ranges(ecosystem, version, ranges)


def fail(message: str = "validation_failed"):
    """Construct a 422 validation_failed ApiError."""
    from app.errors import ApiError

    return ApiError(422, "validation_failed", message)


def is_valid_package(text) -> bool:
    """Return True if text matches the spec section 3 package name pattern."""
    return type(text) is str and PACKAGE_RE.match(text) is not None


def is_valid_id(text) -> bool:
    """Return True if text matches the spec section 3 identifier pattern."""
    return type(text) is str and ID_RE.match(text) is not None


def require_nonempty_str(val, field: str) -> str:
    """Validate that val is a non-empty str."""
    if type(val) is not str or len(val) == 0:
        raise fail(f"{field} must be a non-empty string")
    return val


def require_int(val, field: str, min_val: int | None = None, max_val: int | None = None) -> int:
    """Validate that val is an exact int (not bool) within optional bounds."""
    if type(val) is not int:
        raise fail(f"{field} must be an integer")
    if min_val is not None and val < min_val:
        raise fail(f"{field} must be >= {min_val}")
    if max_val is not None and val > max_val:
        raise fail(f"{field} must be <= {max_val}")
    return val


def require_dict_keys(obj, required: set[str], optional: set[str] = frozenset(), name: str = "body") -> dict:
    """Validate that obj is a dict with all required keys and no unknown keys."""
    if type(obj) is not dict:
        raise fail(f"{name} must be an object")
    keys = set(obj.keys())
    allowed = required | optional
    unknown = keys - allowed
    if unknown:
        raise fail(f"unknown fields in {name}: {sorted(unknown)}")
    missing = required - keys
    if missing:
        raise fail(f"missing fields in {name}: {sorted(missing)}")
    return obj


def require_ecosystem(val, field: str = "ecosystem") -> str:
    """Validate ecosystem name against versions.ECOSYSTEMS."""
    if type(val) is not str or val not in versions.ECOSYSTEMS:
        raise fail(f"invalid {field}")
    return val


def require_package(val, field: str = "package") -> str:
    """Validate package name against spec section 3."""
    if not is_valid_package(val):
        raise fail(f"invalid {field}")
    return val


def require_id(val, field: str = "id") -> str:
    """Validate identifier against spec section 3."""
    if not is_valid_id(val):
        raise fail(f"invalid {field}")
    return val


def require_version(val, eco: str = "plain", field: str = "version") -> str:
    """Validate version string in eco and return it, or raise 422."""
    try:
        versions.parse(eco, val)
    except ValueError as exc:
        raise fail(f"invalid {field}: {exc}") from exc
    return val


def require_range(val, eco: str = "plain", name: str = "range") -> dict:
    """Validate a single {introduced, fixed} range in eco."""
    require_dict_keys(val, {"introduced", "fixed"}, name=name)
    intro = val["introduced"]
    fixed = val["fixed"]
    if intro is not None:
        require_version(intro, eco, "introduced")
    if fixed is not None:
        require_version(fixed, eco, "fixed")
    if intro is not None and fixed is not None and not versions.older(eco, intro, fixed):
        raise fail("range introduced must be older than fixed")
    return {"introduced": intro, "fixed": fixed}


def require_windows(val, field: str = "windows") -> list[int]:
    """Validate non-empty list of distinct ints 0..6 and return sorted copy."""
    if type(val) is not list or len(val) == 0:
        raise fail(f"{field} must be a non-empty list")
    seen: set[int] = set()
    for item in val:
        day = require_int(item, f"{field} entry", 0, 6)
        if day in seen:
            raise fail(f"{field} must contain distinct days")
        seen.add(day)
    return sorted(seen)
