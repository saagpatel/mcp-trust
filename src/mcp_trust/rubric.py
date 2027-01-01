"""Which scanner engine versions the public grading rubric is calibrated for.

mcp-audits 3.x scores the same tool list on a different scale than 2.x (missing
tool labels no longer count as danger, and a read-only label alone no longer
implies a file-read finding). Grades from the two lines are not comparable, so
nothing scanned by engine major 3 or later is published until the rubric is
recalibrated. Raise ``MAX_CALIBRATED_ENGINE_MAJOR`` only after that work.

Parsing is strict: only a clean release such as ``2.7.0`` counts as calibrated.
Anything else ("unknown", "3rc1", "mcp-audits 3.0.0") is treated as uncalibrated.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Protocol

from mcp_trust.core.provenance import is_real_engine

MAX_CALIBRATED_ENGINE_MAJOR = 2
UNCALIBRATED_REASON = (
    "engine version is 3 or later, or not a clean release number; its grades are "
    "not comparable with the calibrated 2.x rubric and are not published until the "
    "rubric is recalibrated"
)

# Bounded: a number longer than Python will convert is no release number either.
_CLEAN_RELEASE = re.compile(r"(\d{1,9})(?:\.\d+){0,2}")


def is_uncalibrated_engine(engine_name: object, version: object) -> bool:
    """True for an mcp-audits (``mcpaudit``) scan whose version is not a calibrated release.

    Other engines (the imported trust cards, the stub) have their own rubric and
    are not judged by this one.
    """
    if not isinstance(engine_name, str):
        return True
    if not is_real_engine(engine_name):
        return False
    if not isinstance(version, str):
        return True
    match = _CLEAN_RELEASE.fullmatch(version)
    if match is None:
        return True
    return int(match.group(1)) > MAX_CALIBRATED_ENGINE_MAJOR


class _HasEngine(Protocol):
    engine_name: str
    engine_version: str


def calibrated_history[S: _HasEngine](scans: Iterable[S]) -> list[S]:
    """Keep only scans whose engine the public rubric is calibrated for."""
    return [
        scan for scan in scans if not is_uncalibrated_engine(scan.engine_name, scan.engine_version)
    ]
