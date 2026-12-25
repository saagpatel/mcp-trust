"""Unit conversions: derived from the definitions, and from the published NIST tables."""

from __future__ import annotations

from fractions import Fraction
from typing import Any

# Definitions: the inch is 25.4 mm and the pound is 7000 grains of 64.79891 mg.
_INCH, _GRAIN = Fraction(254, 10000), Fraction(6479891, 10**11)
_FOOT = 12 * _INCH
DERIVED = {
    "length": {
        "cm": Fraction(1, 100),
        "m": Fraction(1),
        "km": Fraction(1000),
        "in": _INCH,
        "ft": _FOOT,
        "mi": 5280 * _FOOT,
    },
    "mass": {
        "g": Fraction(1, 1000),
        "kg": Fraction(1),
        "oz": 7000 * _GRAIN / 16,
        "lb": 7000 * _GRAIN,
    },
    "volume": {"l": Fraction(1, 1000), "gal": 231 * _INCH**3},
}
# Exact values as printed in NIST Handbook 44 (2026), Appendix C. Metric units by prefix.
PUBLISHED = {
    "length": {
        "cm": "0.01",
        "m": "1",
        "km": "1000",
        "in": "0.0254",
        "ft": "0.3048",
        "mi": "1609.344",
    },
    "mass": {"g": "0.001", "kg": "1", "oz": "0.028349523125", "lb": "0.45359237"},
    "volume": {"l": "0.001", "gal": "0.003785411784"},
}
# The imperial gallon has only its definition, so its two sources are two publications.
UK_ACT_GALLON_DM3, SP_811_GALLON_M3 = Fraction("4.54609"), Fraction("4.54609E-03")
# Each scale by its reading at the ice point and at 100 degrees Celsius.
_FIXED_POINTS = {"c": ("0", "100"), "f": ("32", "212"), "k": ("273.15", "373.15")}


def _value(args: dict[str, Any]) -> tuple[Fraction, str, str]:
    source, target = args.get("from", args.get("from_unit")), args.get("to", args.get("to_unit"))
    return Fraction(str(args["value"])), str(source).lower(), str(target).lower()


def _category(args: dict[str, Any]) -> str:
    name = str(args.get("category", args.get("unit_type")))
    return "mass" if name == "weight" else name


def _derived(args: dict[str, Any]) -> float:
    value, source, target = _value(args)
    units = DERIVED[_category(args)]
    return float(value * units[source] / units[target])


def _published(args: dict[str, Any]) -> float:
    value, source, target = _value(args)
    units = PUBLISHED[_category(args)]
    return float(value * Fraction(units[source]) / Fraction(units[target]))


def _imperial_gallons(args: dict[str, Any], litres: Fraction) -> float:
    value, source, target = _value(args)
    if (_category(args), source, target) != ("volume", "gal_uk", "l"):
        raise ValueError("only imperial gallons to litres")
    return float(value * litres)


def _temperature(args: dict[str, Any]) -> tuple[Fraction, str, str]:
    if _category(args) != "temperature":
        raise ValueError("not a temperature")
    return _value(args)


def _temperature_formula(args: dict[str, Any]) -> float:
    value, source, target = _temperature(args)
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
    value, source, target = _temperature(args)
    low, high = map(Fraction, _FIXED_POINTS[source])
    new_low, new_high = map(Fraction, _FIXED_POINTS[target])
    return float(new_low + (value - low) * (new_high - new_low) / (high - low))


CHECKS = {
    "unit": (
        "derived from the inch, the grain and the 231 cubic inch gallon",
        _derived,
        "exact values printed in NIST Handbook 44, Appendix C",
        _published,
    ),
    "imperial_gallon": (
        "UK Weights and Measures Act 1985, Schedule 1",
        lambda args: _imperial_gallons(args, UK_ACT_GALLON_DM3),
        "NIST SP 811, Appendix B",
        lambda args: _imperial_gallons(args, SP_811_GALLON_M3 * 1000),
    ),
    "temperature": (
        "NIST SP 811 temperature formulas",
        _temperature_formula,
        "straight line through the ice point and 100 degrees Celsius",
        _temperature_fixed_points,
    ),
}
