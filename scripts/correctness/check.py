"""Check every correctness question: two sources must both give the expected answer.

Run ``python -m scripts.correctness.check`` from the repository root. It starts no
server and needs no network.
"""

from __future__ import annotations

import json
import math
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from scripts.correctness import arithmetic, colors, dates, hashes, patterns, tools, units, vision

ROOT = Path(__file__).resolve().parents[2]
QUESTIONS = ROOT / "correctness" / "questions"
CARDS = ROOT / "src" / "mcp_trust" / "catalog" / "trust_cards"
SCHEMA = "correctness-questions/1"
MAX_TOLERANCE = {"relative": 1e-6, "absolute": 0.05}


@dataclass(frozen=True)
class Check:
    """Two ways to compute one kind of answer from a tool's arguments."""

    source_a: str
    compute_a: Callable[[dict[str, Any]], Any]
    source_b: str
    compute_b: Callable[[dict[str, Any]], Any]
    # How far a source may be from the expected answer, as a share of the
    # question's tolerance. Only for sources that differ for a known reason.
    share: float = 0.01


CHECKS: dict[str, Check] = {
    name: Check(*spec)
    for module in (arithmetic, colors, dates, hashes, patterns, units, vision)
    for name, spec in module.CHECKS.items()
}


def agrees(value: Any, expected: Any, tolerance: dict[str, Any], share: float) -> bool:
    """Whether a source gives the expected answer. Types must match."""
    if isinstance(expected, list):
        return (
            isinstance(value, list)
            and len(value) == len(expected)
            and all(agrees(v, e, tolerance, share) for v, e in zip(value, expected, strict=True))
        )
    if tolerance["kind"] == "exact":
        return type(value) is type(expected) and value == expected
    if isinstance(value, bool) or isinstance(expected, bool) or not math.isfinite(value):
        return False
    scale = abs(expected) if tolerance["kind"] == "relative" else 1.0
    return abs(float(value) - expected) <= tolerance["value"] * scale * share


def _is_text(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def check_question(question: dict[str, Any], listed: set[str]) -> list[str]:
    """Problems with one question. An empty list means that it is sound."""
    if question.get("tool") not in listed:
        return ["the server's trust card does not list this tool"]
    if not _is_text(question.get("rule")):
        return ["names no documented rule"]
    if "thrown_out" in question:
        if "expected" in question:
            return ["a thrown-out question must not carry an expected answer"]
        return [] if _is_text(question["thrown_out"]) else ["does not say why it is thrown out"]
    check = CHECKS.get(question.get("check", ""))
    if check is None:
        return ["names no known check"]
    fit = tools.FITS.get((question["tool"], question["check"]))
    if fit is None:
        return ["the check does not fit the tool"]
    if set(question.get("arguments") or {}) - fit[0]:
        return ["has an argument that the check does not know"]
    problems = []
    if question.get("sources") != [check.source_a, check.source_b]:
        problems.append("sources do not name the two computations")
    tolerance = question.get("tolerance") or {}
    value = tolerance.get("value")
    if tolerance.get("kind") != "exact" and not (
        isinstance(value, float) and 0 < value <= MAX_TOLERANCE.get(str(tolerance.get("kind")), 0)
    ):
        return [*problems, "has no usable tolerance"]
    if tolerance["kind"] != "exact" and not _is_text(tolerance.get("source")):
        return [*problems, "does not say where the server documents this precision"]
    if question.get("expected") in (None, [], ""):
        return [*problems, "has no expected answer"]
    if question.get("read") != tools.expected_read(question):
        return [*problems, "reads another part or form of the reply than the check computes"]
    for source, compute in (
        (check.source_a, check.compute_a),
        (check.source_b, check.compute_b),
    ):
        try:
            answer = compute(question["arguments"])
        except (ArithmeticError, LookupError, TypeError, ValueError) as error:
            problems.append(f"{source} cannot use these arguments: {error!r}")
            continue
        if not agrees(answer, question["expected"], tolerance, check.share):
            problems.append(f"{source} gives {answer!r}, not {question['expected']!r}")
    return problems


def check_file(path: Path) -> list[str]:
    """Problems with one questions file, each with the file and question name."""
    data = json.loads(path.read_text(encoding="utf-8"))
    pin = json.loads((CARDS / f"{path.stem}.pin.json").read_text(encoding="utf-8"))
    problems = []
    if data.get("schema") != SCHEMA:
        problems.append("unknown schema")
    if data.get("server") != pin["target"] or data.get("version") != pin["version"]:
        problems.append("server or version differs from the trust card")
    if f"{data.get('registry')}:{data.get('package')}" != pin["package"]:
        problems.append("package differs from the trust card")
    questions = data.get("questions") or []
    if sum("thrown_out" not in question for question in questions) < 10:
        problems.append("fewer than 10 questions")
    ids = [question.get("id") for question in questions]
    if len(set(ids)) != len(ids) or not all(_is_text(name) for name in ids):
        problems.append("question ids are missing or repeated")
    listed = {tool["name"] for tool in pin["tools"]}
    for question in questions:
        found = check_question(question, listed)
        if not found and "thrown_out" not in question:
            if not question["rule"].endswith(". " + tools.form_sentence(question, pin["version"])):
                found = ["the rule does not say which form of the reply it expects"]
        problems += [f"{question.get('id')}: {text}" for text in found]
    return [f"{path.name}: {text}" for text in problems]


def main() -> int:
    paths = sorted(QUESTIONS.glob("*.json"))
    problems = [text for path in paths for text in check_file(path)]
    for text in problems:
        print(text, file=sys.stderr)
    if not paths:
        print("no questions found", file=sys.stderr)
    print(f"{len(paths)} question files, {len(problems)} problems")
    return 1 if problems or not paths else 0


if __name__ == "__main__":
    raise SystemExit(main())
