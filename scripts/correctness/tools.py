"""Which computation fits which tool, with which arguments and which form of the reply.

Without this, a mistyped argument or the wrong field of a reply would go unnoticed, and a
correct server would be called wrong. The form matters as much: only a reply in exactly the
known form can be a wrong answer. Prose, half a date or a blank is no answer.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any


def _field(name: str, **how: Any) -> dict[str, Any]:
    return {"from": "structured", "path": [name], **how}


_DATE_ADD = {"start", "op", "years", "months", "weeks", "days"}
_CONVERT = {"category", "value", "from", "to"}
_PAIR = {"a", "b"}
_DATE = r"^(\d{4}-\d{2}-\d{2})$"
_WEEKDAY = "^(Monday|Tuesday|Wednesday|Thursday|Friday|Saturday|Sunday)$"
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
}


def expected_read(question: dict[str, Any]) -> dict[str, Any]:
    """How the answer to this question must be read."""
    read = FITS[question["tool"], question["check"]][1]
    return read(question) if callable(read) else read


def form_sentence(question: dict[str, Any], version: str) -> str:
    """What the rule of a question must say about the form of the reply."""
    form = FITS[question["tool"], question["check"]][2]
    return f"Form: {form}, as in the published {version} code."
