"""Calendar answers: Python's datetime, and Julian day numbers in whole-number arithmetic."""

from __future__ import annotations

import calendar
from datetime import date, timedelta
from typing import Any

SIGN = {"add": 1, "sub": -1}
DAY_NAMES = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"]


def _add_datetime(args: dict[str, Any]) -> date:
    start = date.fromisoformat(args["start"])
    sign = SIGN[args.get("op", "add")]
    months = start.year * 12 + start.month - 1
    months += sign * (args.get("years", 0) * 12 + args.get("months", 0))
    year, month = months // 12, months % 12 + 1
    day = min(start.day, calendar.monthrange(year, month)[1])
    days = args.get("weeks", 0) * 7 + args.get("days", 0)
    return date(year, month, day) + timedelta(days=sign * days)


def _between_datetime(args: dict[str, Any]) -> int:
    days = (date.fromisoformat(args["to"]) - date.fromisoformat(args["from"])).days
    return days + bool(args.get("inclusive"))


def _business_datetime(args: dict[str, Any]) -> int:
    day, end = date.fromisoformat(args["start"]), date.fromisoformat(args["end"])
    count = 0
    while day <= end:
        count += day.weekday() < 5 and day.isoformat() not in args.get("holidays", [])
        day += timedelta(days=1)
    return count


def _split(text: str) -> tuple[int, int, int]:
    year, month, day = text.split("-")
    return int(year), int(month), int(day)


def julian_day(year: int, month: int, day: int) -> int:
    """Gregorian date to Julian day number (Fliegel and Van Flandern, 1968)."""
    shift = (14 - month) // 12
    y, m = year + 4800 - shift, month + 12 * shift - 3
    return day + (153 * m + 2) // 5 + 365 * y + y // 4 - y // 100 + y // 400 - 32045


def from_julian_day(number: int) -> tuple[int, int, int]:
    a = number + 32044
    b = (4 * a + 3) // 146097
    c = a - 146097 * b // 4
    d = (4 * c + 3) // 1461
    e = c - 1461 * d // 4
    m = (5 * e + 2) // 153
    return 100 * b + d - 4800 + m // 10, m + 3 - 12 * (m // 10), e - (153 * m + 2) // 5 + 1


def _add_julian(args: dict[str, Any]) -> int:
    year, month, day = _split(args["start"])
    sign = SIGN[args.get("op", "add")]
    month += sign * (args.get("years", 0) * 12 + args.get("months", 0))
    while month > 12:
        year, month = year + 1, month - 12
    while month < 1:
        year, month = year - 1, month + 12
    first = julian_day(year, month, 1)
    after = julian_day(year + month // 12, month % 12 + 1, 1)
    clamped = min(first + day - 1, after - 1)
    return clamped + sign * (7 * args.get("weeks", 0) + args.get("days", 0))


def _between_julian(args: dict[str, Any]) -> int:
    days = julian_day(*_split(args["to"])) - julian_day(*_split(args["from"]))
    return days + (1 if args.get("inclusive") else 0)


def _business_julian(args: dict[str, Any]) -> int:
    first, last = (julian_day(*_split(args[key])) for key in ("start", "end"))
    # Julian day 0 was a Monday.
    weekdays = sum(number % 7 < 5 for number in range(first, last + 1))
    holidays = {julian_day(*_split(text)) for text in args.get("holidays", [])}
    return weekdays - sum(first <= day <= last and day % 7 < 5 for day in holidays)


A, B = "Python datetime and calendar", "Julian day numbers in whole-number arithmetic"
CHECKS = {
    "date_add": (
        A,
        lambda args: _add_datetime(args).isoformat(),
        B,
        lambda args: "{:04}-{:02}-{:02}".format(*from_julian_day(_add_julian(args))),
    ),
    "date_add_weekday": (
        A,
        lambda args: _add_datetime(args).strftime("%A"),
        B,
        lambda args: DAY_NAMES[_add_julian(args) % 7],
    ),
    "days_between": (A, _between_datetime, B, _between_julian),
    "business_days": (A, _business_datetime, B, _business_julian),
}
