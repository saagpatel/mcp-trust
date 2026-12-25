"""How firm is a grade? Re-grade each entry under small changes to the weights.

The grade of an entry is a function of its five dimension scores, a critical
flag, five weights, the letter bands and a cap. This module holds a copy of that
function that takes the weights as an argument, plus the fixed-seed nudge
experiment. ``assets/firmness.js`` is the JavaScript copy used by the page; the
tests run both on the same inputs.

The random generator is mulberry32 on 32-bit integers, written so the Python and
JavaScript versions give the same bits. A nudge factor is 0.8 + 0.4 * u with u in
[0, 1), one independent draw per weight, in dimension order.
"""

from __future__ import annotations

import math
from collections.abc import Mapping
from functools import lru_cache
from typing import Any

from mcp_trust.core.grading import DANGER_DIMENSIONS, rubric

DIMENSIONS: tuple[str, ...] = DANGER_DIMENSIONS
LETTERS: tuple[str, ...] = ("A", "B", "C", "D", "F")
NUDGE_DRAWS = 20_000
NUDGE_SPREAD = 0.2
NUDGE_SEED = 20260704
_MASK = 0xFFFFFFFF


def default_weights() -> dict[str, float]:
    weights = rubric()["dimension_weights"]
    assert isinstance(weights, dict)
    return {dim: float(weights[dim]) for dim in DIMENSIONS}


def _bands() -> list[tuple[float, str]]:
    bands = rubric()["grade_bands"]
    assert isinstance(bands, list)
    return [(float(upper), str(g)) for upper, g in bands]


def _number(value: Any, what: str, *, low: float, high: float | None = None) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise ValueError(f"{what} must be a number")
    number = float(value)
    if not math.isfinite(number) or number < low or (high is not None and number > high):
        raise ValueError(f"{what} is out of range")
    return number


def danger(dims: Mapping[str, Any], weights: Mapping[str, Any]) -> float:
    """Clamped 0 to 10 weighted sum, written exactly like ``grading.danger_score``."""
    values = {d: _number(dims.get(d), f"dimension {d}", low=0.0, high=10.0) for d in DIMENSIONS}
    w = {d: _number(weights.get(d), f"weight {d}", low=0.0) for d in DIMENSIONS}
    raw = sum(w[d] * values[d] for d in DIMENSIONS)
    return max(0.0, min(10.0, raw))


def letter(dims: Mapping[str, Any], critical: bool, weights: Mapping[str, Any]) -> str:
    if not isinstance(critical, bool):
        raise ValueError("critical must be true or false")
    score = danger(dims, weights)
    banded = "F"
    for upper, name in _bands():
        if score <= upper:
            banded = name
            break
    cap = str(rubric()["critical_cap"])
    if critical and LETTERS.index(banded) < LETTERS.index(cap):
        return cap
    return banded


class Mulberry32:
    def __init__(self, seed: int) -> None:
        self._a = seed & _MASK

    def next_u32(self) -> int:
        self._a = (self._a + 0x6D2B79F5) & _MASK
        t = self._a
        t = ((t ^ (t >> 15)) * (t | 1)) & _MASK
        t ^= (t + (((t ^ (t >> 7)) * (t | 61)) & _MASK)) & _MASK
        return (t ^ (t >> 14)) & _MASK

    def next_float(self) -> float:
        return self.next_u32() / 4294967296.0


def nudged_weight_sets(
    draws: int = NUDGE_DRAWS, seed: int = NUDGE_SEED, spread: float = NUDGE_SPREAD
) -> list[dict[str, float]]:
    base = default_weights()
    rng = Mulberry32(seed)
    sets = []
    for _ in range(draws):
        sets.append(
            {d: base[d] * ((1 - spread) + (2 * spread) * rng.next_float()) for d in DIMENSIONS}
        )
    return sets


def letter_counts(
    servers: list[Mapping[str, Any]], weight_sets: list[dict[str, float]]
) -> dict[str, dict[str, int]]:
    counts = {s["slug"]: dict.fromkeys(LETTERS, 0) for s in servers}
    for weights in weight_sets:
        for s in servers:
            counts[s["slug"]][letter(s["dimensions"], s["critical"], weights)] += 1
    return counts


@lru_cache(maxsize=8)
def _cached_sets(draws: int, seed: int, spread: float) -> tuple[dict[str, float], ...]:
    return tuple(nudged_weight_sets(draws, seed, spread))


def never_moving(servers: list[Mapping[str, Any]], spread: float) -> int:
    """How many entries keep their published letter in every draw at this spread."""
    key = tuple(
        (tuple(float(s["dimensions"][d]) for d in DIMENSIONS), bool(s["critical"])) for s in servers
    )
    return _never_moving(key, spread)


@lru_cache(maxsize=32)
def _never_moving(key: tuple[tuple[tuple[float, ...], bool], ...], spread: float) -> int:
    sets = _cached_sets(NUDGE_DRAWS, NUDGE_SEED, spread)
    base = default_weights()
    count = 0
    for values, critical in key:
        dims = dict(zip(DIMENSIONS, values, strict=True))
        published = letter(dims, critical, base)
        if all(letter(dims, critical, w) == published for w in sets):
            count += 1
    return count
