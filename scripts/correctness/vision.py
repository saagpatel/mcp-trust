"""Colour-vision simulation (Machado, Oliveira and Fernandes, 2009) and OKLab distance.

The severity 1 matrices are written down twice: from the authors' page, row by row, and from
the source of Firefox's accessibility tools, which stores them column by column.
"""

from __future__ import annotations

import math
from collections.abc import Callable
from decimal import Decimal, localcontext
from fractions import Fraction
from itertools import combinations
from typing import Any

from scripts.correctness import colors

AUTHORS = {
    "protan": "0.152286 1.052583 -0.204868 0.114503 0.786281 0.099216 -0.003882 -0.048116 1.051998",
    "deutan": "0.367322 0.860646 -0.227968 0.280085 0.672501 0.047413 -0.011820 0.042940 0.968881",
    "tritan": "1.255528 -0.076749 -0.178779 -0.078411 0.930809 0.147602 0.004733 0.691367 0.303900",
}
FIREFOX = {
    "protan": "0.152286 0.114503 -0.003882 1.052583 0.786281 -0.048116 -0.204868 0.099216 1.051998",
    "deutan": "0.367322 0.280085 -0.01182 0.860646 0.672501 0.04294 -0.227968 0.047413 0.968881",
    "tritan": "1.255528 -0.078411 0.004733 -0.076749 0.930809 0.691367 -0.178779 0.147602 0.3039",
}
# Linear sRGB to cone response and on to OKLab, from the author's page (Ottosson, 2020).
_CONES = (
    (0.4122214708, 0.5363325363, 0.0514459929),
    (0.2119034982, 0.6806995451, 0.1073969566),
    (0.0883024619, 0.2817188376, 0.6299787005),
)
_LAB = (
    (0.2104542553, 0.7936177850, -0.0040720468),
    (1.9779984951, -2.4285922050, 0.4505937099),
    (0.0259040371, 0.7827717662, -0.8086757660),
)
# The same by way of CIE XYZ, from the sample code of W3C CSS Color 4.
_XYZ = (
    (Fraction(506752, 1228815), Fraction(87881, 245763), Fraction(12673, 70218)),
    (Fraction(87098, 409605), Fraction(175762, 245763), Fraction(12673, 175545)),
    (Fraction(7918, 409605), Fraction(87881, 737289), Fraction(1001167, 1053270)),
)
_XYZ_CONES = (
    ("0.8190224379967030", "0.3619062600528904", "-0.1288737815209879"),
    ("0.0329836539323885", "0.9292868615863434", "0.0361446663506424"),
    ("0.0481771893596242", "0.2642395317527308", "0.6335478284694309"),
)
_XYZ_LAB = (
    ("0.2104542683093140", "0.7936177747023054", "-0.0040720430116193"),
    ("1.9779985324311684", "-2.4285922420485799", "0.4505937096174110"),
    ("0.0259040424655478", "0.7827717124575296", "-0.8086757549230774"),
)


def _times(matrix: Any, vector: list[Any]) -> list[Any]:
    return [sum(a * b for a, b in zip(row, vector, strict=True)) for row in matrix]


# Source A: floating point, rows of the authors' matrices.
def _linear_float(color: str) -> list[float]:
    parts = [c / 255 for c in colors.channels(color)]
    return [c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in parts]


def _seen_float(color: str, vision: str) -> list[float]:
    light = _linear_float(color)
    if vision == "normal":
        return light
    if vision == "grey":
        return [0.2126 * light[0] + 0.7152 * light[1] + 0.0722 * light[2]] * 3
    values = list(map(float, AUTHORS[vision].split()))
    rows = [values[i : i + 3] for i in (0, 3, 6)]
    return [min(1.0, max(0.0, c)) for c in _times(rows, light)]


def _encode_float(c: float) -> float:
    return 255 * (12.92 * c if c <= 0.0031308 else 1.055 * c ** (1 / 2.4) - 0.055)


def _distance_float(first: str, second: str, vision: str) -> float:
    labs = [
        _times(_LAB, [math.cbrt(c) for c in _times(_CONES, _seen_float(color, vision))])
        for color in (first, second)
    ]
    return 100 * math.dist(*labs)


# Source B: decimals, columns of the matrices in Firefox, OKLab by way of XYZ.
def _seen_decimal(color: str, vision: str) -> list[Decimal]:
    light = [colors.linear(c) for c in colors.channels(color)]
    if vision == "normal":
        return light
    if vision == "grey":
        weights = [Decimal(w.numerator) / w.denominator for w in colors.primary_luminances()]
        return _times([weights] * 3, light)
    values = list(map(Decimal, FIREFOX[vision].split()))
    rows = [values[i::3] for i in range(3)]
    return [min(Decimal(1), max(Decimal(0), c)) for c in _times(rows, light)]


def _encode_decimal(c: Decimal) -> float:
    if c <= Decimal("0.0031308"):
        return float(255 * Decimal("12.92") * c)
    return float(255 * (Decimal("1.055") * c ** (1 / Decimal("2.4")) - Decimal("0.055")))


def _distance_decimal(first: str, second: str, vision: str) -> float:
    labs = []
    for color in (first, second):
        seen = _seen_decimal(color, vision)
        xyz = _times([[Decimal(x.numerator) / x.denominator for x in row] for row in _XYZ], seen)
        cones = _times([list(map(Decimal, row)) for row in _XYZ_CONES], xyz)
        roots = [c ** (1 / Decimal(3)) if c > 0 else -((-c) ** (1 / Decimal(3))) for c in cones]
        labs.append(_times([list(map(Decimal, row)) for row in _XYZ_LAB], roots))
    return float(100 * sum(((a - b) ** 2 for a, b in zip(*labs, strict=True)), Decimal()).sqrt())


type Seen = Callable[[str, str], list[Any]]
type Encode = Callable[[Any], float]
type Distance = Callable[[str, str, str], float]


def _hex(color: str, vision: str, seen: Seen, encode: Encode) -> str:
    result = "#"
    for value in map(encode, seen(color, vision)):
        # No server promises to round. Ask only where rounding and cutting off agree.
        if 0.49 < value % 1 < 0.9999:
            raise ValueError("rounding and cutting off give different colours")
        result += f"{round(value):02x}"
    return result


def _simulated(seen: Seen, encode: Encode) -> Callable[[dict[str, Any]], str]:
    def compute(args: dict[str, Any]) -> str:
        severity = args.get("severity", 1)
        if severity not in (0, 1):
            raise ValueError("only no deficiency or a full one")
        return _hex(args["color"], args["type"] if severity else "normal", seen, encode)

    return compute


def _all_three(seen: Seen, encode: Encode) -> Callable[[dict[str, Any]], list[list[str]]]:
    return lambda args: [
        [name, _hex(args["color"], name, seen, encode)] for name in ("protan", "deutan", "tritan")
    ]


def _closest(distance: Distance, vision: str) -> Callable[[dict[str, Any]], float]:
    return lambda args: min(distance(a, b, vision) for a, b in combinations(args["colors"], 2))


def _verdict(distance: Distance, ratio: Any) -> Callable[[dict[str, Any]], str]:
    """The documented default: every pair 2 or more apart in every vision, contrast 3 or more."""

    def compute(args: dict[str, Any]) -> str:
        if "mode" in args:
            raise ValueError("only the default mode")
        margins = [
            _closest(distance, vision)(args) - 2
            for vision in ("normal", "protan", "deutan", "tritan", "grey")
        ]
        margins += [float(ratio({"a": c, "b": args["background"]})) - 3 for c in args["colors"]]
        if any(abs(margin) < 0.05 for margin in margins):
            raise ValueError("too close to a limit to be a fair question")
        return "pass" if min(margins) > 0 else "fail"

    return compute


def _precise(compute: Callable[[dict[str, Any]], Any]) -> Callable[[dict[str, Any]], Any]:
    def run(args: dict[str, Any]) -> Any:
        with localcontext() as context:
            context.prec = 40
            return compute(args)

    return run


A = "matrices from the authors' page, floating point"
B = "matrices from Firefox, decimals, luminance and OKLab by way of XYZ"
_RATIO_A, _RATIO_B = colors.CHECKS["contrast"][1], colors.CHECKS["contrast"][3]
CHECKS = {
    "simulated": (
        A,
        _simulated(_seen_float, _encode_float),
        B,
        _precise(_simulated(_seen_decimal, _encode_decimal)),
    ),
    "all_three": (
        A,
        _all_three(_seen_float, _encode_float),
        B,
        _precise(_all_three(_seen_decimal, _encode_decimal)),
    ),
    # The two sets of OKLab matrices are rounded differently.
    **{
        f"closest_{vision}": (
            A,
            _closest(_distance_float, vision),
            B,
            _precise(_closest(_distance_decimal, vision)),
            0.1,
        )
        for vision in ("normal", "protan", "deutan", "tritan")
    },
    "palette_verdict": (
        A,
        _verdict(_distance_float, _RATIO_A),
        B,
        _precise(_verdict(_distance_decimal, _RATIO_B)),
    ),
    "first_contrast": (
        colors.A,
        lambda args: _RATIO_A({"a": args["colors"][0], "b": args["background"]}),
        colors.B,
        lambda args: _RATIO_B({"a": args["colors"][0], "b": args["background"]}),
        0.5,
    ),
}
