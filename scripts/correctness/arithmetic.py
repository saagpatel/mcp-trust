"""Expressions, statistics and matrices, each computed in two unrelated ways."""

from __future__ import annotations

import ast
import json
import math
import re
import statistics
from collections.abc import Callable
from decimal import Decimal, localcontext
from fractions import Fraction
from itertools import combinations, permutations
from typing import Any

from scripts.correctness import units

PRECISION = 60


# Constants and functions, two algorithms each.
def _machin_pi() -> Decimal:
    def arctan_inverse(x: int) -> Decimal:
        return sum(
            (Decimal((-1) ** k) / ((2 * k + 1) * x ** (2 * k + 1)) for k in range(60)), Decimal()
        )

    return 4 * (4 * arctan_inverse(5) - arctan_inverse(239))


def _gauss_legendre_pi() -> Decimal:
    a, b, t, p = Decimal(1), 1 / Decimal(2).sqrt(), Decimal("0.25"), 1
    for _ in range(7):
        a, b, t, p = (a + b) / 2, (a * b).sqrt(), t - p * ((a - b) / 2) ** 2, 2 * p
    return (a + b) ** 2 / (4 * t)


def _series_exp(x: Decimal) -> Decimal:
    return sum((x**k / math.factorial(k) for k in range(1, 150)), Decimal(1))


def _series_ln(x: Decimal) -> Decimal:
    """Twice the inverse hyperbolic tangent of (x-1)/(x+1), after taking square roots."""
    doublings = 1
    while abs(x - 1) > Decimal("0.1"):
        x, doublings = x.sqrt(), doublings * 2
    y = (x - 1) / (x + 1)
    return 2 * doublings * sum((y ** (2 * k + 1) / (2 * k + 1) for k in range(40)), Decimal())


def _series_sin(x: Decimal) -> Decimal:
    return sum(
        ((-1) ** k * x ** (2 * k + 1) / math.factorial(2 * k + 1) for k in range(60)), Decimal()
    )


def _integer_sqrt(x: Decimal) -> Decimal:
    ratio = Fraction(x)
    scaled = ratio.numerator * 10 ** (2 * PRECISION) // ratio.denominator
    return Decimal(math.isqrt(scaled)).scaleb(-PRECISION)


def _apery_zeta(x: Decimal) -> Decimal:
    if x != 3:
        raise ValueError("only zeta(3)")
    terms = (Decimal((-1) ** (k - 1)) / (k**3 * math.comb(2 * k, k)) for k in range(1, 110))
    return Decimal("2.5") * sum(terms, Decimal())


def _euler_maclaurin_zeta(x: Decimal) -> Decimal:
    if x != 3:
        raise ValueError("only zeta(3)")
    n = Decimal(1000)
    head = sum((1 / Decimal(k) ** 3 for k in range(1, 1000)), Decimal())
    tail = 1 / (2 * n**2) + 1 / (2 * n**3) + 1 / (4 * n**4) - 1 / (12 * n**6) + 1 / (12 * n**8)
    return head + tail - 3 / (20 * n**10) + 5 / (12 * n**12)


def _choose_product(n: Decimal, k: Decimal) -> Decimal:
    result = Fraction(1)
    for i in range(int(k)):
        result *= Fraction(int(n) - i, i + 1)
    return Decimal(int(result))


TABLE_A: dict[str, Callable[..., Decimal]] = {
    "pi": _machin_pi,
    "e": lambda: Decimal(1).exp(),
    "exp": lambda x: x.exp(),
    "log": lambda x: x.ln(),
    "sqrt": lambda x: x.sqrt(),
    "sin": lambda x: Decimal(math.sin(x)),
    "zeta": _apery_zeta,
    "factorial": lambda n: Decimal(math.factorial(int(n))),
    "combinations": lambda n, k: Decimal(math.comb(int(n), int(k))),
}
TABLE_B: dict[str, Callable[..., Decimal]] = {
    "pi": _gauss_legendre_pi,
    "e": lambda: _series_exp(Decimal(1)),
    "exp": _series_exp,
    "log": _series_ln,
    "sqrt": _integer_sqrt,
    "sin": _series_sin,
    "zeta": _euler_maclaurin_zeta,
    "factorial": lambda n: math.prod((Decimal(i) for i in range(1, int(n) + 1)), start=Decimal(1)),
    "combinations": _choose_product,
}


def by_python_parser(text: str, number: Callable[[str], Any] = Decimal) -> Any:
    """Source A: Python reads the expression."""
    source = re.sub(r"(\d+)!", r"factorial(\1)", text.replace("^", "**"))

    def value(node: ast.AST) -> Any:
        match node:
            case ast.Constant():
                return number(ast.get_source_segment(source, node) or "")
            case ast.UnaryOp(op=ast.USub(), operand=operand):
                return -value(operand)
            case ast.BinOp(left=left, op=ast.Add(), right=right):
                return value(left) + value(right)
            case ast.BinOp(left=left, op=ast.Sub(), right=right):
                return value(left) - value(right)
            case ast.BinOp(left=left, op=ast.Mult(), right=right):
                return value(left) * value(right)
            case ast.BinOp(left=left, op=ast.Div(), right=right):
                return value(left) / value(right)
            case ast.BinOp(left=left, op=ast.Pow(), right=right):
                return value(left) ** value(right)
            case ast.Name(id=name):
                return TABLE_A[name]()
            case ast.Call(func=ast.Name(id=name), args=args):
                return TABLE_A[name](*map(value, args))
        raise ValueError(f"not supported: {text}")

    return value(ast.parse(source, mode="eval").body)


def by_own_parser(text: str, number: Callable[[str], Any] = Decimal) -> Any:
    """Source B: a small recursive-descent parser."""
    tokens = re.findall(r"\d+(?:\.\d+)?|[a-z]\w*|\*\*|[-+*/^!(),]", text)
    if "".join(tokens) != text.replace(" ", ""):
        raise ValueError(f"not supported: {text}")
    tokens.append("")

    def accept(*wanted: str) -> str:
        return tokens.pop(0) if tokens[0] in wanted else ""

    def total() -> Any:
        result = product()
        while sign := accept("+", "-"):
            result = result + product() if sign == "+" else result - product()
        return result

    def product() -> Any:
        result = signed()
        while sign := accept("*", "/"):
            result = result * signed() if sign == "*" else result / signed()
        return result

    def signed() -> Any:
        return -signed() if accept("-") else power()

    def power() -> Any:
        base = atom()
        return base ** signed() if accept("^", "**") else base

    def atom() -> Any:
        token = tokens.pop(0)
        if token == "(":
            result = total()
            close()
        elif token[:1].isdigit():
            result = number(token)
        elif accept("("):
            args = [total()]
            while accept(","):
                args.append(total())
            close()
            result = TABLE_B[token](*args)
        else:
            result = TABLE_B[token]()
        return TABLE_B["factorial"](result) if accept("!") else result

    def close() -> None:
        if not accept(")"):
            raise ValueError(f"unbalanced: {text}")

    result = total()
    if tokens != [""]:
        raise ValueError(f"not supported: {text}")
    return result


Evaluate = Callable[..., Any]


def _number(evaluate: Evaluate, key: str) -> Callable[[dict[str, Any]], float]:
    def compute(args: dict[str, Any]) -> float:
        with localcontext() as context:
            context.prec = PRECISION
            return float(evaluate(args[key]))

    return compute


def _fraction(evaluate: Evaluate) -> Callable[[dict[str, Any]], str]:
    def compute(args: dict[str, Any]) -> str:
        if args["numericType"] != "Fraction":
            raise ValueError("only for exact fractions")
        result = evaluate(args["expression"], Fraction)
        return f"{result.numerator}/{result.denominator}"

    return compute


def _verified(evaluate: Evaluate) -> Callable[[dict[str, Any]], bool]:
    """The documented rule: at least 20 digits of the value and the closed form agree."""

    def compute(args: dict[str, Any]) -> bool:
        with localcontext() as context:
            context.prec = PRECISION
            value = Decimal(args["value"])
            gap = abs(evaluate(args["closed_form"]) - value) / max(abs(value), Decimal(1))
            digits = -gap.log10() if gap else Decimal(PRECISION)
        if 17 < digits < 23:
            raise ValueError("too close to the limit of 20 digits to be a fair question")
        return digits >= 20

    return compute


# Statistics.
def _numbers(args: dict[str, Any]) -> tuple[str, list[Fraction], bool]:
    """Operation, numbers and whether the divisor is n, from arguments or an expression."""
    if "expression" not in args:
        return args["operation"], [Fraction(str(x)) for x in args["numbers"]], False
    match = re.fullmatch(r'(\w+)\((\[[^\]]*\])(, "uncorrected")?\)', args["expression"])
    if not match:
        raise ValueError("not a statistics expression")
    return match[1], [Fraction(str(x)) for x in json.loads(match[2])], bool(match[3])


def _statistics_module(args: dict[str, Any]) -> float:
    name, numbers, population = _numbers(args)
    variance = statistics.pvariance if population else statistics.variance
    if name in ("variance", "std", "std_dev"):
        result = float(variance(numbers))
        return result if name == "variance" else math.sqrt(result)
    return float({"mean": statistics.mean, "median": statistics.median}[name](numbers))


def _statistics_definitions(args: dict[str, Any]) -> float:
    name, numbers, population = _numbers(args)
    n = len(numbers)
    if name == "mean":
        return float(sum(numbers) / n)
    if name == "median":
        # The middle: as many numbers below as above.
        low = min(x for x in numbers if 2 * sum(y <= x for y in numbers) >= n)
        high = max(x for x in numbers if 2 * sum(y >= x for y in numbers) >= n)
        return float((low + high) / 2)
    # Mean squared difference of all pairs, which needs no mean.
    pairs = sum(((x - y) ** 2 for x, y in combinations(numbers, 2)), Fraction())
    result = pairs / (n * (n if population else n - 1))
    if name == "variance":
        return float(result)
    if name not in ("std", "std_dev"):
        raise ValueError(name)
    return float(_integer_sqrt(Decimal(result.numerator) / result.denominator))


# Matrices.
Matrix = list[list[Fraction]]


def _matrix(args: dict[str, Any]) -> Matrix:
    rows = args.get("matrix")
    if rows is None:
        match = re.fullmatch(r"det\(\[([^\]]+)\]\)", args["expression"])
        if not match:
            raise ValueError("not a determinant")
        rows = [row.split(",") for row in match[1].split(";")]
    return [[Fraction(str(x).strip()) for x in row] for row in rows]


def _eliminate(matrix: Matrix) -> tuple[Fraction, Matrix]:
    """Gauss-Jordan elimination: determinant and inverse (empty when there is none)."""
    n = len(matrix)
    rows = [[*row, *(Fraction(i == j) for j in range(n))] for i, row in enumerate(matrix)]
    determinant = Fraction(1)
    for i in range(n):
        pivot = next((r for r in range(i, n) if rows[r][i]), None)
        if pivot is None:
            return Fraction(0), []
        if pivot != i:
            rows[i], rows[pivot], determinant = rows[pivot], rows[i], -determinant
        determinant *= rows[i][i]
        rows[i] = [x / rows[i][i] for x in rows[i]]
        for r in range(n):
            if r != i:
                rows[r] = [x - rows[r][i] * y for x, y in zip(rows[r], rows[i], strict=True)]
    return determinant, [row[n:] for row in rows]


def _leibniz(matrix: Matrix) -> Fraction:
    """The determinant as the signed sum over all permutations."""
    result = Fraction(0)
    for order in permutations(range(len(matrix))):
        swaps = sum(a > b for a, b in combinations(order, 2))
        result += (-1) ** swaps * math.prod(row[i] for row, i in zip(matrix, order, strict=True))
    return result


def _adjugate_inverse(args: dict[str, Any]) -> list[list[float]]:
    matrix = _matrix(args)
    n, determinant = len(matrix), _leibniz(matrix)

    def minor(i: int, j: int) -> Matrix:
        return [[x for c, x in enumerate(row) if c != j] for r, row in enumerate(matrix) if r != i]

    return [
        [float((-1) ** (i + j) * _leibniz(minor(j, i)) / determinant) for j in range(n)]
        for i in range(n)
    ]


def _interest(args: dict[str, Any]) -> tuple[Fraction, Fraction, int]:
    periods = Fraction(str(args["time"])) * args["compounds_per_year"]
    if periods.denominator != 1:
        raise ValueError("whole periods only")
    rate = Fraction(str(args["rate"])) / args["compounds_per_year"]
    return Fraction(str(args["principal"])), rate, int(periods)


def _interest_steps(args: dict[str, Any]) -> float:
    principal, rate, periods = _interest(args)
    balance, step = Decimal(int(principal)), Decimal(rate.numerator) / rate.denominator
    for _ in range(periods):
        balance += balance * step
    return float(balance)


_SPELLINGS = {
    **{"mile": "mi", "inch": "in", "lbs": "lb", "kelvin": "k"},
    **{"celsius": "c", "fahrenheit": "f"},
}


def _conversion(name: str, source: int) -> Callable[[dict[str, Any]], float]:
    compute = units.CHECKS[name][source]

    def convert(args: dict[str, Any]) -> float:
        match = re.fullmatch(r"(-?[\d.]+) (\w+) to (\w+)", args["expression"])
        if not match:
            raise ValueError("not a conversion")
        pair = [_SPELLINGS.get(unit, unit) for unit in (match[2], match[3])]
        found = [key for key, table in units.DERIVED.items() if set(pair) <= set(table)]
        category = found[0] if found else "temperature"
        return compute({"category": category, "value": match[1], "from": pair[0], "to": pair[1]})

    return convert


A = "Python's parser with decimal and math"
B = "own parser with separate series, 60 digits"
CHECKS = {
    "expression": (
        A,
        _number(by_python_parser, "expression"),
        B,
        _number(by_own_parser, "expression"),
    ),
    "fraction": (
        "Python's parser with fractions",
        _fraction(by_python_parser),
        "own parser with fractions",
        _fraction(by_own_parser),
    ),
    "verified": (A, _verified(by_python_parser), B, _verified(by_own_parser)),
    "closed_form": (
        A,
        _number(by_python_parser, "closed_form"),
        B,
        _number(by_own_parser, "closed_form"),
    ),
    "statistics": (
        "Python statistics",
        _statistics_module,
        "counting and pairwise differences",
        _statistics_definitions,
    ),
    "determinant": (
        "Gauss-Jordan elimination in fractions",
        lambda args: float(_eliminate(_matrix(args))[0]),
        "signed sum over all permutations",
        lambda args: float(_leibniz(_matrix(args))),
    ),
    "inverse": (
        "Gauss-Jordan elimination in fractions",
        lambda args: [[float(x) for x in row] for row in _eliminate(_matrix(args))[1]],
        "cofactors over the determinant",
        _adjugate_inverse,
    ),
    "compound_interest": (
        "the formula P(1 + r/n)^(nt) in fractions",
        lambda args: float((p := _interest(args))[0] * (1 + p[1]) ** p[2]),
        "adding interest period by period",
        _interest_steps,
    ),
    **{
        f"expression_{name}": (
            units.CHECKS[name][0],
            _conversion(name, 1),
            units.CHECKS[name][2],
            _conversion(name, 3),
        )
        for name in ("unit", "temperature")
    },
}
