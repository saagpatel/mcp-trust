"""Compare our count on a given instant with another tracker's published number.

Only numbers the other tracker states are used, each with its instant, source, wording
and unit. Our unit is stated with every result: distinct server names still listed at that
moment. Nothing saved here states the other tracker's unit, so it is recorded as "unit not
confirmed" and a close match is not read as the two counting the same thing.
A read that is not complete, current and ended at the end is refused before any number is
computed.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any

from mcp_trust.replay.history import (
    HISTORY_FLOOR,
    HistoryError,
    Life,
    build_lives,
    check_meta,
    count_at,
    parse_time,
    read_end,
    read_started,
)

OUR_UNIT = (
    "distinct server names still listed at that moment (gone only when every version is deleted)"
)
UNIT_NOT_CONFIRMED = "unit not confirmed"
TOLERANCE = 0.03
FALLBACK_LIMIT = 0.10


@dataclass(frozen=True)
class Check:
    label: str
    instant: datetime
    expected: int
    source: str
    their_wording: str = "figure as stated on the tracker's growth page"
    their_unit: str = UNIT_NOT_CONFIRMED


@dataclass(frozen=True)
class Result:
    check: Check
    ours: int
    difference: float
    within: bool
    variants: dict[str, int]
    our_unit: str = OUR_UNIT
    notes: dict[str, int] | None = None


def _variants(lives: list[Life], rows: list[dict[str, Any]], moment: datetime) -> dict[str, int]:
    """Other ways to count, shown beside the main one so a miss can be explained."""
    out: dict[str, int] = {}
    out["names, departures by recorded time only"] = count_at(
        [
            Life(x.name, x.birth, None if x.departure_estimated else x.departure, False, x.versions)
            for x in lives
        ],
        moment,
    )
    out["names born, never removed"] = sum(1 for x in lives if x.birth <= moment)
    published = 0
    for row in rows:
        when = parse_time(row.get("published"))
        if when is not None and HISTORY_FLOOR <= when <= moment:
            published += 1
    out["versions published"] = published
    return out


def compare(rows: list[dict[str, Any]], meta: dict[str, Any], checks: list[Check]) -> list[Result]:
    check_meta(meta)
    as_of = read_started(meta)
    if as_of is None:
        raise HistoryError("the read has no valid start time")
    built = build_lives(rows, as_of, read_end(meta))
    lives = built.lives
    if not lives:
        raise HistoryError("no server has a usable publish time")
    first = min(x.birth for x in lives)
    results: list[Result] = []
    for check in checks:
        if isinstance(check.expected, bool) or check.expected <= 0:
            raise HistoryError("the number to compare with must be positive")
        if not first <= check.instant <= as_of:
            raise HistoryError(f"{check.label} falls outside the read")
        ours = count_at(lives, check.instant)
        difference = (ours - check.expected) / check.expected
        results.append(
            Result(
                check,
                ours,
                difference,
                abs(difference) <= TOLERANCE,
                _variants(lives, rows, check.instant),
                OUR_UNIT,
                dict(sorted(built.notes.items())),
            )
        )
    return results
