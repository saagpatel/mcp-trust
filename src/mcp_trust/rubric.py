"""Which scanner engine versions the public grading rubric is calibrated for.

mcp-audits 3.x scores the same tool list on a different scale than 2.x (missing
tool labels no longer count as danger, and a read-only label alone no longer
implies a file-read finding). Grades from the two lines are not comparable, so
nothing scanned by engine major 3 or later is published until the rubric is
recalibrated. Raise ``MAX_CALIBRATED_ENGINE_MAJOR`` only after that work.
"""

from __future__ import annotations

import re

MAX_CALIBRATED_ENGINE_MAJOR = 2
UNCALIBRATED_REASON = (
    "engine major version is 3 or later; its grades are not comparable with the "
    "calibrated 2.x rubric and are not published until the rubric is recalibrated"
)

_MAJOR = re.compile(r"^\s*v?(\d+)(?:\.|$)")


def engine_major(version: object) -> int | None:
    """Return the leading major number of an engine version, or None if unreadable."""
    if not isinstance(version, str):
        return None
    match = _MAJOR.match(version)
    return int(match.group(1)) if match else None


def is_uncalibrated_engine(version: object) -> bool:
    """True when *version* is a known engine major newer than the calibrated rubric."""
    major = engine_major(version)
    return major is not None and major > MAX_CALIBRATED_ENGINE_MAJOR
