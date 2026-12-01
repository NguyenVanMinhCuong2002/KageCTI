"""Version comparison and affected-range evaluation.

Handles PEP 440 / semver-ish / vendor dotted versions (e.g. ``7.4.3-build2``,
``2.4.58``, ``1.1.1w``, ``10.0.19045``). When a version can't be parsed the
result is ``None`` (unknown) rather than a guess.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from packaging.version import InvalidVersion, Version

_TOKEN = re.compile(r"\d+|[a-z]+", re.IGNORECASE)
_PRE = {"dev": -4, "alpha": -3, "a": -3, "beta": -2, "b": -2, "pre": -2, "rc": -1, "cr": -1}
WILDCARDS = {"", "*", "-", "n/a", "unspecified", "all", "any"}


def _generic_key(v: str) -> tuple:
    v = v.lower().lstrip("v").replace("_", ".")
    parts: list[tuple[int, int | str]] = []
    for tok in _TOKEN.findall(v):
        if tok.isdigit():
            parts.append((2, int(tok)))
        elif tok in _PRE:
            parts.append((0, _PRE[tok]))
        else:
            # Letter suffix after a number (openssl "1.1.1w") sorts after the bare number.
            parts.append((1, tok))
    # Trailing zeros are insignificant: 1.0 == 1.0.0
    while parts and parts[-1] == (2, 0):
        parts.pop()
    return tuple(parts)


def compare(a: str, b: str) -> int | None:
    a, b = (a or "").strip(), (b or "").strip()
    if a.lower() in WILDCARDS or b.lower() in WILDCARDS:
        return None
    try:
        va, vb = Version(a), Version(b)
        return (va > vb) - (va < vb)
    except InvalidVersion:
        pass
    ka, kb = _generic_key(a), _generic_key(b)
    if not ka or not kb:
        return None
    try:
        return (ka > kb) - (ka < kb)
    except TypeError:
        return None


@dataclass
class VersionRange:
    """Normalised affected range. All bounds optional.

    ``exact`` set means a single affected version.
    ``fixed`` is informative (first fixed version) and also acts as an
    exclusive upper bound when no other upper bound is given.
    """
    start_including: str | None = None
    start_excluding: str | None = None
    end_including: str | None = None
    end_excluding: str | None = None
    exact: str | None = None
    fixed: str | None = None
    raw: str | None = None
    extras: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {k: v for k, v in self.__dict__.items() if v not in (None, {}, "")}

    @classmethod
    def from_dict(cls, d: dict) -> "VersionRange":
        return cls(**{k: d.get(k) for k in ("start_including", "start_excluding", "end_including",
                                              "end_excluding", "exact", "fixed", "raw")})


def in_range(version: str, r: VersionRange | dict) -> bool | None:
    """True = affected, False = not affected, None = cannot decide."""
    if isinstance(r, dict):
        r = VersionRange.from_dict(r)
    if r.exact:
        if r.exact.lower() in WILDCARDS:
            return None if not any([r.start_including, r.start_excluding, r.end_including,
                                    r.end_excluding, r.fixed]) else _bounds(version, r)
        c = compare(version, r.exact)
        return None if c is None else c == 0
    if not any([r.start_including, r.start_excluding, r.end_including, r.end_excluding, r.fixed]):
        return None
    return _bounds(version, r)


def _bounds(version: str, r: VersionRange) -> bool | None:
    checks = []
    if r.start_including:
        checks.append((r.start_including, lambda c: c >= 0))
    if r.start_excluding:
        checks.append((r.start_excluding, lambda c: c > 0))
    if r.end_including:
        checks.append((r.end_including, lambda c: c <= 0))
    if r.end_excluding:
        checks.append((r.end_excluding, lambda c: c < 0))
    elif r.fixed and not r.end_including:
        checks.append((r.fixed, lambda c: c < 0))
    for bound, ok in checks:
        c = compare(version, bound)
        if c is None:
            return None
        if not ok(c):
            return False
    return True


def parse_range_expression(expr: str) -> VersionRange:
    """Parse GHSA-style ranges: ``>= 1.0, < 1.4.2`` / ``<= 2.3`` / ``= 1.2.3``."""
    r = VersionRange(raw=expr)
    for part in [p.strip() for p in (expr or "").split(",") if p.strip()]:
        m = re.match(r"^(>=|<=|>|<|=|==)?\s*(.+)$", part)
        if not m:
            continue
        op, ver = m.group(1) or "=", m.group(2).strip()
        if op == ">=":
            r.start_including = ver
        elif op == ">":
            r.start_excluding = ver
        elif op == "<=":
            r.end_including = ver
        elif op == "<":
            r.end_excluding = ver
        else:
            r.exact = ver
    return r


def max_version(versions: list[str]) -> str | None:
    best = None
    for v in versions:
        if not v:
            continue
        if best is None or (compare(v, best) or 0) > 0:
            best = v
    return best
