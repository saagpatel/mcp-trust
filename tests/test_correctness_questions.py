"""The correctness questions: both sources must give every expected answer."""

from __future__ import annotations

import copy
import json
import re
from datetime import date, timedelta
from typing import Any

import pytest

from scripts.correctness import arithmetic, check, colors, dates, hashes, patterns, vision

FILES = sorted(check.QUESTIONS.glob("*.json"))


def _question(slug: str, name: str) -> tuple[dict[str, Any], set[str]]:
    data = json.loads((check.QUESTIONS / f"{slug}.json").read_text(encoding="utf-8"))
    question = next(item for item in data["questions"] if item["id"] == name)
    return copy.deepcopy(question), {question["tool"]}


def test_there_are_questions() -> None:
    assert len(FILES) >= 11


@pytest.mark.parametrize("path", FILES, ids=lambda path: path.stem)
def test_both_sources_give_every_expected_answer(path: Any) -> None:
    assert check.check_file(path) == []


@pytest.mark.parametrize(
    ("change", "problem"),
    [
        ({"expected": "1900-02-29"}, "gives '1900-03-01'"),
        ({"expected": None}, "no expected answer"),
        ({"expected": True}, "gives '1900-03-01'"),
        ({"sources": ["one", "two"]}, "sources do not name"),
        ({"check": "unknown"}, "names no known check"),
        ({"tolerance": {"kind": "relative", "value": 0.5}}, "no usable tolerance"),
        ({"tolerance": {"kind": "relative", "value": True}}, "no usable tolerance"),
        ({"tolerance": {}}, "no usable tolerance"),
        ({"tolerance": {"kind": "relative", "value": 1e-9}}, "where the server documents"),
        ({"rule": " "}, "no documented rule"),
        ({"tool": "absent"}, "does not list this tool"),
        ({"arguments": {"start": "1900-02-28", "day": 1}}, "argument that the check does not know"),
        ({"arguments": {"start": "1900-02-28", "op": "subtract"}}, "cannot use these arguments"),
        ({"arguments": {}}, "cannot use these arguments"),
        ({"check": "contrast"}, "does not fit the tool"),
        ({"read": None}, "reads another part"),
        ({"read": {"from": "structured", "path": ["weekday"]}}, "reads another part"),
        ({"read": {"from": "structured", "path": ["result"]}}, "reads another part or form"),
        ({"thrown_out": "unclear"}, "must not carry an expected answer"),
    ],
)
def test_an_unsound_question_is_reported(change: dict[str, Any], problem: str) -> None:
    question, tools = _question("nanocalcs-calculators", "no-leap-day-1900")
    assert check.check_question(question, tools) == []
    question.update(change)
    assert problem in " ".join(check.check_question(question, tools))


def test_a_thrown_out_question_needs_a_reason() -> None:
    question, tools = _question("nanocalcs-calculators", "leap-birthday")
    question["thrown_out"] = ""
    assert check.check_question(question, tools)


def test_a_file_must_match_its_trust_card(tmp_path: Any) -> None:
    path = check.QUESTIONS / "nanocalcs-calculators.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["version"] = "9.9.9"
    data["questions"] = [data["questions"][0]] * 2
    data["questions"][0]["rule"] = "tool description"
    changed = tmp_path / path.name
    changed.write_text(json.dumps(data), encoding="utf-8")
    problems = " ".join(check.check_file(changed))
    assert "differs from the trust card" in problems
    assert "fewer than 10 questions" in problems
    assert "repeated" in problems
    assert "does not say which form" in problems


def test_no_questions_is_a_failure(tmp_path: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(check, "QUESTIONS", tmp_path)
    assert check.main() == 1


def test_julian_days_agree_with_datetime_over_many_dates() -> None:
    for number in range(0, 2_500_000, 997):
        day = date(1, 1, 1) + timedelta(days=number)
        julian = dates.julian_day(day.year, day.month, day.day)
        assert dates.from_julian_day(julian) == (day.year, day.month, day.day)
        assert julian % 7 == day.weekday()


def test_derived_luminance_weights_round_to_the_wcag_ones() -> None:
    assert [round(float(w), 4) for w in colors.primary_luminances()] == [0.2126, 0.7152, 0.0722]


def test_units_of_different_kinds_do_not_convert() -> None:
    question, tools = _question("nanocalcs-calculators", "us-gallon")
    question["arguments"]["to"] = "kg"
    assert "cannot use these arguments" in " ".join(check.check_question(question, tools))


def test_separate_sha256_gives_the_published_values() -> None:
    vectors = [vector for vector in hashes.VECTORS if vector["algorithm"] == "sha256"]
    assert len(vectors) == 3
    for vector in vectors:
        assert hashes.sha256(vector["message"].encode()) == vector["digest"]
    with pytest.raises(LookupError):
        hashes.published("sha256", "never published")


@pytest.mark.parametrize("text", ["2 - 3 - 4", "2 * (3 + 4) ** 2 / 7", "-2 ** 2", "3! + 2 ^ 3"])
def test_both_parsers_read_expressions_the_same_way(text: str) -> None:
    assert arithmetic.by_python_parser(text) == arithmetic.by_own_parser(text)


@pytest.mark.parametrize("text", ["2 +", "2 % 3", "(2", "2 3", "open(1)"])
def test_both_parsers_refuse_what_they_do_not_know(text: str) -> None:
    for parse in (arithmetic.by_python_parser, arithmetic.by_own_parser):
        with pytest.raises((SyntaxError, LookupError, ValueError)):
            parse(text)


def test_a_claim_near_the_digit_limit_is_not_a_question() -> None:
    question, tools = _question("archerkattri-mathlas", "euler-number")
    question["arguments"]["value"] = "2.7182818284590452354"
    assert "too close to the limit" in " ".join(check.check_question(question, tools))


def test_simulation_leaves_grey_alone_and_refuses_partial_severity() -> None:
    simulated = vision.CHECKS["simulated"]
    for compute in (simulated[1], simulated[3]):
        for kind in ("protan", "deutan", "tritan"):
            assert compute({"color": "#808080", "type": kind}) == "#808080"
        with pytest.raises(ValueError, match="full one"):
            compute({"color": "#808080", "type": "protan", "severity": 0.5})


def test_a_colour_that_depends_on_rounding_is_not_a_question() -> None:
    question, tools = _question("vince-gonzalez-colorblind", "red-protan")
    question["arguments"]["color"] = "#d7191c"
    assert "rounding and cutting off" in " ".join(check.check_question(question, tools))


def test_a_palette_near_a_limit_is_not_a_question() -> None:
    question, tools = _question("socraticstatic-chart-color-audit", "verdict-clear-pass")
    question["arguments"]["colors"][0] = "#949494"
    assert "too close to a limit" in " ".join(check.check_question(question, tools))


@pytest.mark.parametrize(
    ("pattern", "text"),
    [
        (r"(a*?)(b+|c)\2", "aabbcc abb"),
        (r"[^\s,]+(?!,)\b", "one, two three"),
        (r"(?:x|xy){2,3}?z", "xxyz xyxyxyz"),
        (r"\B\w|^", "ab c"),
        (r"[a-c\d-]+", "a-1 d-9"),
    ],
)
def test_the_separate_matcher_agrees_with_python(pattern: str, text: str) -> None:
    own = [(start, end) for start, end, _ in patterns.Matcher(pattern).all(text)]
    assert own == [match.span() for match in re.finditer(pattern, text)]


def test_the_separate_matcher_forgets_groups_on_every_round() -> None:
    assert next(patterns.Matcher("(?:(a)|b)+").all("ab")) == (0, 2, {})
    assert next(patterns.Matcher(r"(?:(a)|b\1)+").all("abaa"))[1] == 4
    question, tools = _question("ryudi84-regex-lab", "two-dates")
    question["arguments"].update(pattern="(?:(a)|b)+", test_string="ab")
    question["read"] = check.tools.expected_read(question)
    assert "cannot use these arguments" in " ".join(check.check_question(question, tools))


@pytest.mark.parametrize("pattern", ["(a", "a)", "*a", "a{2,1}", "[a", "(?<n>a)"])
def test_the_separate_matcher_refuses_broken_patterns(pattern: str) -> None:
    with pytest.raises(ValueError):
        patterns.Matcher(pattern)


@pytest.mark.parametrize("pattern", ["^a*a*a*b$", "^(a?)+$"])
def test_a_pattern_of_unclear_or_unsupported_growth_is_never_called_exponential(
    pattern: str,
) -> None:
    question, tools = _question("nolindnaidoo-regex-le", "plain-digits")
    question["arguments"]["content"] = f'import re\nP = re.compile(r"{pattern}")\n'
    question["expected"] = True
    assert check.check_question(question, tools)
