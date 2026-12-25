"""Which computation fits which tool, with which arguments and which part of the reply.

Without this, a mistyped argument or the wrong field of a reply would go unnoticed, and a
correct server would be called wrong.
"""

from __future__ import annotations

from typing import Any


def _field(name: str) -> dict[str, Any]:
    return {"from": "structured", "path": [name]}


_DATE_ADD = {"start", "op", "years", "months", "weeks", "days"}
_CONVERT = {"category", "value", "from", "to"}
_PAIR = {"a", "b"}

# (tool, check): the arguments that the check understands, and where the answer is.
FITS: dict[tuple[str, str], tuple[set[str], dict[str, Any]]] = {
    ("date_add", "date_add"): (_DATE_ADD, _field("result")),
    ("date_add", "date_add_weekday"): (_DATE_ADD, _field("weekday")),
    ("days_between", "days_between"): ({"from", "to", "inclusive"}, _field("days")),
    ("business_days", "business_days"): ({"start", "end", "holidays"}, _field("business_days")),
    ("unit_convert", "unit"): (_CONVERT, _field("result")),
    ("unit_convert", "imperial_gallon"): (_CONVERT, _field("result")),
    ("unit_convert", "temperature"): (_CONVERT, _field("result")),
    ("contrast", "contrast"): (_PAIR, _field("ratio")),
    ("contrast", "contrast_3"): (_PAIR, _field("aaLarge")),
    ("contrast", "contrast_4.5"): (_PAIR, _field("aaNormal")),
    ("contrast", "contrast_7"): (_PAIR, _field("aaaNormal")),
}
