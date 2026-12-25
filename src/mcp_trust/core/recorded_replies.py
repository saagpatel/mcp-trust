"""Judge the recorded reply of one exam question again, apart from the exam runner.

The runner in mcp-kit (examples/correctness-exam/exam.mjs) judges in JavaScript. This follows
the same rules, so that a verdict that does not come from its recorded reply is noticed.
Where Python and JavaScript could differ, a result is refused, never published.
"""

from __future__ import annotations

import json
import math
import re
from typing import Any, NoReturn

_NUMBER = re.compile(r"[+-]?([0-9]+\.?[0-9]*|\.[0-9]+)(e[+-]?[0-9]+)?", re.IGNORECASE)
# What JavaScript's trim() removes. Python's strip() takes a few other characters.
_BLANK = (
    "\t\n\v\f\r \u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a"
    "\u2028\u2029\u202f\u205f\u3000\ufeff"
)


class _NoAnswer(Exception):
    """The reply holds no answer in the known form."""


def _no_constant(name: str) -> NoReturn:
    raise ValueError(f"{name} is not JSON")


def _match_whole(pattern: str, text: str) -> re.Match[str]:
    match = re.search(pattern, text, re.ASCII)
    if match is None or match.group() != text:
        raise _NoAnswer
    return match


def _follow(value: Any, path: list[Any]) -> Any:
    for key in path:
        if isinstance(value, dict):
            value = value.get(str(key))
        elif isinstance(value, list) and type(key) is int and 0 <= key < len(value):
            value = value[key]
        else:
            return None
    return value


def _read(reply: dict[str, Any], read: dict[str, Any]) -> Any:
    """Take the answer out of a raw tools/call result."""
    if read["from"] == "structured":
        value = reply.get("structuredContent")
    else:
        content = reply.get("content")
        parts = content if isinstance(content, list) else []
        texts = [part for part in parts if isinstance(part, dict) and part.get("type") == "text"]
        if len(texts) != 1 or not isinstance(texts[0].get("text"), str):
            raise _NoAnswer
        value = texts[0]["text"]
        if read["from"] == "json":
            try:
                value = json.loads(value, parse_constant=_no_constant)
            except (RecursionError, ValueError) as error:
                raise _NoAnswer from error
    if declined := read.get("declined"):
        said = _follow(value, declined["path"])
        if isinstance(said, str) and re.search(declined["pattern"], said, re.ASCII):
            raise _NoAnswer
    value = _follow(value, read.get("path", []))
    if isinstance(value, str):
        value = value.strip(_BLANK)
    if value is None or value == "":
        raise _NoAnswer
    if "pattern" in read:
        if not isinstance(value, str):
            raise _NoAnswer
        if read.get("all"):
            _match_whole(read["whole"], value)
            found = re.finditer(read["pattern"], value, re.ASCII)
            return [list(match.groups()) for match in found]
        value = _match_whole(read["pattern"], value)[1]
    if read.get("as") == "number" and isinstance(value, str):
        if _NUMBER.fullmatch(value) is None:
            raise _NoAnswer
        value = float(value)
    return value


def _same_kind(answer: Any, expected: Any, any_length: bool = False) -> bool:
    """Whether an answer is of the expected kind at all. True is not 1, and "14" is not 14."""
    if isinstance(expected, list):
        return (
            isinstance(answer, list)
            and (any_length or len(answer) == len(expected))
            and all(
                _same_kind(item, expected[min(i, len(expected) - 1)])
                for i, item in enumerate(answer)
            )
        )
    if isinstance(expected, (bool, str)):
        return type(answer) is type(expected)
    if type(answer) not in (int, float):
        return False
    try:
        return math.isfinite(answer)
    except OverflowError:
        return False


def _matches(answer: Any, expected: Any, tolerance: dict[str, Any]) -> bool:
    if isinstance(expected, list):
        return len(answer) == len(expected) and all(
            _matches(a, e, tolerance) for a, e in zip(answer, expected, strict=True)
        )
    if tolerance["kind"] == "exact":
        return answer == expected
    scale = abs(expected) if tolerance["kind"] == "relative" else 1.0
    return abs(answer - expected) <= tolerance["value"] * scale


def verdict_of(question: dict[str, Any], reply: Any) -> str:
    """The verdict that a raw tools/call result deserves: right, wrong or no answer."""
    if not isinstance(reply, dict) or reply.get("isError"):
        return "no answer"
    read, expected = question["read"], question["expected"]
    try:
        answer = _read(reply, read)
    except _NoAnswer:
        return "no answer"
    except re.error as error:
        raise ValueError(f"cannot use a pattern of the questions file: {error}") from error
    if not _same_kind(answer, expected, bool(read.get("all"))):
        return "no answer"
    return "right" if _matches(answer, expected, question["tolerance"]) else "wrong"
