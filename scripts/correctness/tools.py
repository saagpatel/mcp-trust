"""Which computation fits which tool, with which arguments and which part of the reply.

Without this, a mistyped argument or the wrong field of a reply would go unnoticed, and a
correct server would be called wrong.
"""

from __future__ import annotations

from typing import Any


def _field(name: str, **how: str) -> dict[str, Any]:
    return {"from": "structured", "path": [name], **how}


_DATE_ADD = {"start", "op", "years", "months", "weeks", "days"}
_CONVERT = {"category", "value", "from", "to"}
_PAIR = {"a", "b"}
_TEXT = {"from": "text"}
_NUMBER = _field("result", **{"as": "number"})
_WITH_UNIT = _field("result", pattern=r"^(\S+) \S+$", **{"as": "number"})
_UNITS = {"value", "from_unit", "to_unit", "unit_type"}
_COST = {"password", "salt", "dklen"}
_HASHES = "md5 sha1 sha256 sha384 sha512 sha3_256 sha3_512 blake2b blake2s"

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
    ("hash_text", "hash"): ({"text", "algorithm"}, _TEXT),
    ("hash_text", "sha256_text"): ({"text"}, _TEXT),
    ("verify_hash", "verify_hash"): ({"text", "hash", "algorithm"}, _TEXT),
    **{(f"hash_{name}", f"hash_{name}"): ({"data"}, _TEXT) for name in _HASHES.split()},
    ("hash_update", "sha256_parts"): ({"algorithm", "data_parts"}, _TEXT),
    ("hash_pbkdf2_hmac", "kdf"): (_COST | {"iterations", "hash_name"}, _TEXT),
    ("hash_scrypt", "kdf"): (_COST | {"n", "r", "p"}, _TEXT),
    ("calculate", "expression"): ({"expression", "numericType"}, _NUMBER),
    ("calculate", "fraction"): ({"expression", "numericType"}, _field("result")),
    ("calculate", "statistics"): ({"expression"}, _NUMBER),
    ("calculate", "determinant"): ({"expression"}, _NUMBER),
    ("calculate", "expression_unit"): ({"expression"}, _WITH_UNIT),
    ("calculate", "expression_temperature"): ({"expression"}, _WITH_UNIT),
    ("calc_expression", "expression"): ({"expression"}, _field("result")),
    ("calc_statistics", "statistics"): ({"numbers", "operation"}, _field("result")),
    ("calc_interest", "compound_interest"): (
        {"principal", "rate", "time", "compounds_per_year"},
        _field("final_amount"),
    ),
    ("calc_units", "unit"): (_UNITS, _field("converted_value")),
    ("calc_units", "temperature"): (_UNITS, _field("converted_value")),
    ("matrix_determinant", "determinant"): ({"matrix"}, _field("determinant")),
    ("matrix_inverse", "inverse"): ({"matrix"}, _field("result_matrix")),
    ("verify_numeric", "verified"): ({"value", "closed_form"}, _field("verified")),
    ("verify_numeric", "closed_form"): (
        {"value", "closed_form"},
        _field("reeval", **{"as": "number"}),
    ),
}
