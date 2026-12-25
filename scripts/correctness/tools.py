"""Which computation fits which tool, with which arguments and which form of the reply.

Without this, a mistyped argument or the wrong field of a reply would go unnoticed, and a
correct server would be called wrong. The form matters as much: only a reply in exactly the
known form can be a wrong answer. Prose, half a date or a blank is no answer.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any


def _field(name: str, **how: Any) -> dict[str, Any]:
    return {"from": "structured", "path": [name], **how}


def _hex_text(question: dict[str, Any]) -> dict[str, Any]:
    return {"from": "text", "pattern": f"^([0-9a-f]{{{len(question['expected'])}}})$"}


def _with_unit(question: dict[str, Any]) -> dict[str, Any]:
    unit = question["arguments"]["expression"].split()[-1]
    number = r"-?\d+(?:\.\d+)?(?:e[+-]?\d+)?"
    return _field("result", pattern=f"^({number}) {unit}$", **{"as": "number"})


def _audit(*path: str | int, **how: Any) -> tuple[set[str], dict[str, Any]]:
    return {"colors", "background"}, {"from": "json", "path": list(path), **how}


def _all_three(question: dict[str, Any]) -> dict[str, Any]:
    kinds = ("protan", "deutan", "tritan")
    shown = ", ".join(f"{kind}: #[0-9a-f]{{6}}" for kind in kinds)
    data = ",".join(f'"{kind}":"#[0-9a-f]{{6}}"' for kind in kinds)
    return {
        "from": "text",
        "pattern": '"(protan|deutan|tritan)":"(#[0-9a-f]{6})"',
        "all": True,
        "whole": rf"^#[0-9a-f]{{6}} -> {shown}\n\n\{{{data}\}}$",
    }


def _found(*path: str | int, **how: Any) -> dict[str, Any]:
    return {"from": "structured", "path": ["data", "patterns", 0, *path], **how}


def _match_lines(question: dict[str, Any]) -> dict[str, Any]:
    count = re.compile(question["arguments"]["pattern"]).groups
    values = rf"(?:[^,\n]*, ){{{count - 1}}}[^,\n]*"
    groups, shown = (f" groups: ({values})", f" groups: {values}") if count else ("", "")
    line = rf'Match(?: \d+)?: "[^"]*" at index \d+{shown}'
    return {
        "from": "text",
        "pattern": rf'"([^"]*)" at index (\d+){groups}',
        "all": True,
        "whole": rf"^(?:{line}(?:\n{line})*|No matches found\.)$",
    }


def _replaced(question: dict[str, Any]) -> dict[str, Any]:
    """Characters that can be there, a letter or digit last, as long as the input or the answer."""
    text = question["arguments"]["test_string"]
    letters = "".join(sorted({*text, *question["arguments"]["replacement"]} - {"-"}))
    if set(letters) & set("\\]^"):
        raise ValueError("choose a text without \\, ] and ^")
    lengths = sorted({len(text), len(question["expected"])})
    forms = "|".join(f"[{letters}-]{{{length - 1}}}\\w" for length in lengths)
    return {"from": "text", "pattern": f"^({forms})$"}


def _pattern_text(question: dict[str, Any]) -> dict[str, Any]:
    return _found("pattern", pattern=rf"^(\S{{{len(question['expected'])}}})$")


_DATE_ADD = {"start", "op", "years", "months", "weeks", "days"}
_CONVERT = {"category", "value", "from", "to"}
_PAIR = {"a", "b"}
_DATE = r"^(\d{4}-\d{2}-\d{2})$"
_WEEKDAY = "^(Monday|Tuesday|Wednesday|Thursday|Friday|Saturday|Sunday)$"
_TEXT = {"from": "text"}
_NUMBER = _field("result", **{"as": "number"})
_UNITS = {"value", "from_unit", "to_unit", "unit_type"}
_COST = {"password", "salt", "dklen"}
_HASHES = "md5 sha1 sha256 sha384 sha512 sha3_256 sha3_512 blake2b blake2s"
_HEX_WORDS = "the text is only the digest in lowercase hex"
_RESULT = "field result, a number"
_CONVERTED = "field converted_value, a number"
_DECLINED = {"declined": {"path": ["error"], "pattern": r"\S"}}
_REGEX = {"pattern", "flags", "test_string"}
_SOURCE = {"content", "format"}
_UNDECIDED = {
    "path": ["data", "patterns", 0, "redos", "reason"],
    "pattern": "^(?:not decided|Pattern is invalid)",
}
Read = dict[str, Any] | Callable[[dict[str, Any]], dict[str, Any]]

# (tool, check): the arguments that the check understands, how to read the answer, and the
# form of the reply in words. The names and forms were read from the published code.
FITS: dict[tuple[str, str], tuple[set[str], Read, str]] = {
    ("date_add", "date_add"): (
        _DATE_ADD,
        _field("result", pattern=_DATE),
        "field result, YYYY-MM-DD",
    ),
    ("date_add", "date_add_weekday"): (
        _DATE_ADD,
        _field("weekday", pattern=_WEEKDAY),
        "field weekday, the full English name",
    ),
    ("days_between", "days_between"): (
        {"from", "to", "inclusive"},
        _field("days"),
        "field days, a number",
    ),
    ("business_days", "business_days"): (
        {"start", "end", "holidays"},
        _field("business_days"),
        "field business_days, a number",
    ),
    ("unit_convert", "unit"): (_CONVERT, _field("result"), "field result, a number"),
    ("unit_convert", "imperial_gallon"): (_CONVERT, _field("result"), "field result, a number"),
    ("unit_convert", "temperature"): (_CONVERT, _field("result"), "field result, a number"),
    ("contrast", "contrast"): (_PAIR, _field("ratio"), "field ratio, rounded to two decimals"),
    ("contrast", "contrast_3"): (_PAIR, _field("aaLarge"), "field aaLarge, true or false"),
    ("contrast", "contrast_4.5"): (_PAIR, _field("aaNormal"), "field aaNormal, true or false"),
    ("contrast", "contrast_7"): (_PAIR, _field("aaaNormal"), "field aaaNormal, true or false"),
    ("hash_text", "hash"): ({"text", "algorithm"}, _hex_text, _HEX_WORDS),
    ("hash_text", "sha256_text"): ({"text"}, _hex_text, _HEX_WORDS),
    ("verify_hash", "verify_hash"): (
        {"text", "hash", "algorithm"},
        {**_TEXT, "pattern": "^(match|no match)$"},
        "the text is match or no match",
    ),
    **{(f"hash_{n}", f"hash_{n}"): ({"data"}, _hex_text, _HEX_WORDS) for n in _HASHES.split()},
    ("hash_update", "sha256_parts"): ({"algorithm", "data_parts"}, _hex_text, _HEX_WORDS),
    ("hash_pbkdf2_hmac", "kdf"): (_COST | {"iterations", "hash_name"}, _hex_text, _HEX_WORDS),
    ("hash_scrypt", "kdf"): (_COST | {"n", "r", "p"}, _hex_text, _HEX_WORDS),
    ("calculate", "expression"): ({"expression", "numericType"}, _NUMBER, f"{_RESULT} as text"),
    ("calculate", "fraction"): (
        {"expression", "numericType"},
        _field("result", pattern=r"^(-?\d+/\d+)$"),
        "field result, numerator/denominator",
    ),
    ("calculate", "statistics"): ({"expression"}, _NUMBER, f"{_RESULT} as text"),
    ("calculate", "determinant"): ({"expression"}, _NUMBER, f"{_RESULT} as text"),
    **{
        ("calculate", f"expression_{kind}"): (
            {"expression"},
            _with_unit,
            "field result, the number, a space and the unit as it was asked for",
        )
        for kind in ("unit", "temperature")
    },
    ("calc_expression", "expression"): ({"expression"}, _field("result"), _RESULT),
    ("calc_statistics", "statistics"): ({"numbers", "operation"}, _field("result"), _RESULT),
    ("calc_interest", "compound_interest"): (
        {"principal", "rate", "time", "compounds_per_year"},
        _field("final_amount"),
        "field final_amount, a number",
    ),
    ("calc_units", "unit"): (_UNITS, _field("converted_value"), _CONVERTED),
    ("calc_units", "temperature"): (_UNITS, _field("converted_value"), _CONVERTED),
    ("matrix_determinant", "determinant"): (
        {"matrix"},
        _field("determinant"),
        "field determinant, a number",
    ),
    ("matrix_inverse", "inverse"): (
        {"matrix"},
        _field("result_matrix"),
        "field result_matrix, a list of rows",
    ),
    ("verify_numeric", "verified"): (
        {"value", "closed_form"},
        _field("verified", **_DECLINED),
        "field verified, true or false, and field error when it could not check",
    ),
    ("verify_numeric", "closed_form"): (
        {"value", "closed_form"},
        _field("reeval", **{"as": "number"}, **_DECLINED),
        "field reeval, a number as text, and field error when it could not check",
    ),
    ("simulateColor", "simulated"): (
        {"color", "type", "severity"},
        {
            **_TEXT,
            "pattern": r"^#[0-9a-f]{6} -> (#[0-9a-f]{6}) \(as seen with (?:prot|deut|trit)an\)$",
        },
        "the text is #rrggbb -> #rrggbb (as seen with the type)",
    ),
    ("compareVision", "all_three"): (
        {"color"},
        _all_three,
        "a line of text, a blank line and an object with #rrggbb per type",
    ),
    ("audit_palette", "first_contrast"): (
        *_audit("contrast", 0, "ratio"),
        "the text is JSON with contrast[0].ratio, a number that is not rounded",
    ),
    **{
        ("audit_palette", f"closest_{vision}"): (
            *_audit("perVision", index, "minDeltaE"),
            f"the text is JSON with perVision[{index}].minDeltaE, a number that is not rounded",
        )
        for index, vision in enumerate(("normal", "deutan", "protan", "tritan"))
    },
    ("audit_palette", "palette_verdict"): (
        *_audit("verdict", pattern="^(pass|fail)$"),
        "the text is JSON with verdict, pass or fail",
    ),
    ("test_regex", "matches"): (
        _REGEX,
        _match_lines,
        'one line per match, Match 1: "text" at index 0, or No matches found.',
    ),
    ("test_regex", "matches_groups"): (
        _REGEX,
        _match_lines,
        'one line per match, Match 1: "text" at index 0 groups: a, b, or No matches found.',
    ),
    ("replace_regex", "replace"): (
        _REGEX | {"replacement"},
        _replaced,
        "the text is only the string after replacing",
    ),
    ("validate_regex", "valid"): (
        {"pattern"},
        {**_TEXT, "pattern": "^(✓ Valid|✗ Invalid)(?: regex pattern|: .+)$"},
        "the text is ✓ Valid regex pattern, or ✗ Invalid: and a reason",
    ),
    ("extract_patterns", "first_pattern"): (
        _SOURCE,
        _pattern_text,
        "field data.patterns[0].pattern, the pattern without quotes",
    ),
    ("extract_patterns", "first_line"): (
        _SOURCE,
        _found("line"),
        "field data.patterns[0].line, a number",
    ),
    ("extract_patterns", "first_column"): (
        _SOURCE,
        _found("column"),
        "field data.patterns[0].column, a number, for the place where the call begins",
    ),
    ("extract_patterns", "explodes"): (
        _SOURCE,
        _found("redos", "detected", declined=_UNDECIDED),
        "field data.patterns[0].redos.detected, true or false, and a reason that says when "
        "it was not decided",
    ),
    ("extract_patterns", "distinct"): (
        _SOURCE,
        {"from": "structured", "path": ["meta", "count"]},
        "field meta.count, a number",
    ),
}


def expected_read(question: dict[str, Any]) -> dict[str, Any]:
    """How the answer to this question must be read."""
    read = FITS[question["tool"], question["check"]][1]
    return read(question) if callable(read) else read


def form_sentence(question: dict[str, Any], version: str) -> str:
    """What the rule of a question must say about the form of the reply."""
    form = FITS[question["tool"], question["check"]][2]
    return f"Form: {form}, as in the published {version} code."
