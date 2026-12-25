"""Colour answers: the WCAG 2 formulas, and the same quantities from first principles."""

from __future__ import annotations

import colorsys
from decimal import Decimal, localcontext
from fractions import Fraction
from typing import Any


def channels(color: str) -> list[int]:
    if len(color) != 7 or color[0] != "#":
        raise ValueError(f"not a #rrggbb color: {color}")
    return [int(color[i : i + 2], 16) for i in (1, 3, 5)]


def _wcag_luminance(color: str) -> float:
    """Relative luminance word for word as WCAG 2 defines it."""
    parts = []
    for channel in channels(color):
        c = channel / 255
        parts.append(c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4)
    return 0.2126 * parts[0] + 0.7152 * parts[1] + 0.0722 * parts[2]


def linear(channel: int) -> Decimal:
    """IEC 61966-2-1 decoding of one 8-bit channel, to 40 digits."""
    c = Decimal(channel) / 255
    if c <= Decimal("0.04045"):
        return c / Decimal("12.92")
    return ((c + Decimal("0.055")) / Decimal("1.055")) ** Decimal("2.4")


def _solve(matrix: list[list[Fraction]], right: list[Fraction]) -> list[Fraction]:
    rows = [[*row, value] for row, value in zip(matrix, right, strict=True)]
    for i in range(len(rows)):
        pivot = next(r for r in range(i, len(rows)) if rows[r][i])
        rows[i], rows[pivot] = rows[pivot], rows[i]
        rows[i] = [v / rows[i][i] for v in rows[i]]
        for r in range(len(rows)):
            if r != i:
                rows[r] = [v - rows[r][i] * p for v, p in zip(rows[r], rows[i], strict=True)]
    return [row[-1] for row in rows]


def primary_luminances() -> list[Fraction]:
    """How much each sRGB primary adds to white, from the BT.709 chromaticities and D65."""
    points = [("0.64", "0.33"), ("0.30", "0.60"), ("0.15", "0.06"), ("0.3127", "0.3290")]
    xyz = []
    for x, y in ((Fraction(x), Fraction(y)) for x, y in points):
        xyz.append([x / y, Fraction(1), (1 - x - y) / y])
    *primaries, white = xyz
    return _solve([[primary[i] for primary in primaries] for i in range(3)], white)


def _derived_luminance(color: str) -> Decimal:
    weights = [Decimal(w.numerator) / Decimal(w.denominator) for w in primary_luminances()]
    return sum((w * linear(c) for w, c in zip(weights, channels(color), strict=True)), Decimal(0))


def _ratio_wcag(args: dict[str, Any]) -> float:
    dark, light = sorted(_wcag_luminance(args[key]) for key in ("a", "b"))
    return (light + 0.05) / (dark + 0.05)


def _ratio_derived(args: dict[str, Any]) -> Decimal:
    with localcontext() as context:
        context.prec = 40
        dark, light = sorted(_derived_luminance(args[key]) for key in ("a", "b"))
        return (light + Decimal("0.05")) / (dark + Decimal("0.05"))


def _hsl_text(args: dict[str, Any]) -> str:
    hue, light, saturation = colorsys.rgb_to_hls(*(c / 255 for c in channels(args["input"])))
    return f"hsl({hue * 360:.2f}, {saturation * 100:.2f}%, {light * 100:.2f}%)"


def _hsl_fractions(args: dict[str, Any]) -> str:
    """The CSS Color 4 definition of HSL in exact fractions, rounded only at the end."""
    red, green, blue = (Fraction(c, 255) for c in channels(args["input"]))
    high, low = max(red, green, blue), min(red, green, blue)
    light, spread = (high + low) / 2, high - low
    hue = saturation = Fraction(0)
    if spread:
        saturation = (high - light) / min(light, 1 - light)
        if high == red:
            hue = (green - blue) / spread + (6 if green < blue else 0)
        elif high == green:
            hue = (blue - red) / spread + 2
        else:
            hue = (red - green) / spread + 4
    shown = [f"{float(round(value, 2)):.2f}" for value in (hue * 60, saturation * 100, light * 100)]
    return f"hsl({shown[0]}, {shown[1]}%, {shown[2]}%)"


A = "WCAG 2 relative luminance formula"
B = "luminance derived from the sRGB primaries and D65 white"


def _at_least(limit: str) -> tuple[Any, ...]:
    return (
        A,
        lambda args: _ratio_wcag(args) >= float(limit),
        B,
        lambda args: _ratio_derived(args) >= Decimal(limit),
    )


CHECKS = {
    # WCAG rounds the weights of the primaries to four decimals, so the sources differ a little.
    "contrast": (A, _ratio_wcag, B, lambda args: float(_ratio_derived(args)), 0.5),
    "contrast_3": _at_least("3"),
    "contrast_4.5": _at_least("4.5"),
    "contrast_7": _at_least("7"),
    "hsl": ("Python colorsys", _hsl_text, "CSS Color 4 definition in fractions", _hsl_fractions),
}
