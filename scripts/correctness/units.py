"""Unit conversions: derived from the definitions, and from the published NIST tables."""

from __future__ import annotations

from fractions import Fraction
from typing import Any

# Definitions: the inch is 25.4 mm, the pound is 0.45359237 kg, and the rest follows.
_INCH, _POUND = Fraction(254, 10000), Fraction(45359237, 10**8)
_FOOT = 12 * _INCH
DERIVED = {
    "mm": Fraction(1, 1000),
    "cm": Fraction(1, 100),
    "m": Fraction(1),
    "km": Fraction(1000),
    "in": _INCH,
    "ft": _FOOT,
    "yd": 3 * _FOOT,
    "mi": 5280 * _FOOT,
    "g": Fraction(1, 1000),
    "kg": Fraction(1),
    "oz": _POUND / 16,
    "lb": _POUND,
    "l": Fraction(1, 1000),
    "gal": 231 * _INCH**3,
    "gal_uk": Fraction(454609, 10**8),
    "m2": Fraction(1),
    "ac": 43560 * _FOOT**2,
}
# Exact values as printed in NIST Handbook 44 (2026), Appendix C, sections 4 and 5, and
# for the imperial gallon in NIST SP 811, Appendix B. Metric units by their prefix.
PUBLISHED = {
    "mm": "0.001",
    "cm": "0.01",
    "m": "1",
    "km": "1000",
    "in": "0.0254",
    "ft": "0.3048",
    "yd": "0.9144",
    "mi": "1609.344",
    "g": "0.001",
    "kg": "1",
    "oz": "0.028349523125",
    "lb": "0.45359237",
    "l": "0.001",
    "gal": "0.003785411784",
    "gal_uk": "0.00454609",
    "m2": "1",
    "ac": "4046.8564224",
}
# Each scale by its reading at the ice point and at 100 degrees Celsius.
_FIXED_POINTS = {"c": ("0", "100"), "f": ("32", "212"), "k": ("273.15", "373.15")}


def _value(args: dict[str, Any]) -> tuple[Fraction, str, str]:
    source, target = args.get("from", args.get("from_unit")), args.get("to", args.get("to_unit"))
    return Fraction(str(args["value"])), str(source).lower(), str(target).lower()


def _derived(args: dict[str, Any]) -> float:
    value, source, target = _value(args)
    return float(value * DERIVED[source] / DERIVED[target])


def _published(args: dict[str, Any]) -> float:
    value, source, target = _value(args)
    return float(value * Fraction(PUBLISHED[source]) / Fraction(PUBLISHED[target]))


def _temperature_formula(args: dict[str, Any]) -> float:
    value, source, target = _value(args)
    to_kelvin = {
        "k": lambda t: t,
        "c": lambda t: t + Fraction("273.15"),
        "f": lambda t: (t + Fraction("459.67")) / Fraction("1.8"),
    }
    from_kelvin = {
        "k": lambda t: t,
        "c": lambda t: t - Fraction("273.15"),
        "f": lambda t: t * Fraction("1.8") - Fraction("459.67"),
    }
    return float(from_kelvin[target](to_kelvin[source](value)))


def _temperature_fixed_points(args: dict[str, Any]) -> float:
    value, source, target = _value(args)
    low, high = map(Fraction, _FIXED_POINTS[source])
    new_low, new_high = map(Fraction, _FIXED_POINTS[target])
    return float(new_low + (value - low) * (new_high - new_low) / (high - low))


CHECKS = {
    "unit": (
        "derived from the definitions of inch, pound and gallon",
        _derived,
        "exact values printed in NIST Handbook 44 and SP 811",
        _published,
    ),
    "temperature": (
        "NIST SP 811 temperature formulas",
        _temperature_formula,
        "straight line through the ice point and 100 degrees Celsius",
        _temperature_fixed_points,
    ),
}
