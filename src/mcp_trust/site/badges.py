"""shields.io endpoint badges for the static catalog.

A badge must never overstate confidence: a stub-derived grade is suffixed
``(demo)`` and an unscanned server reads ``unscanned``, so a badge embedded in a
README can't silently imply a real scan happened.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from mcp_trust.core.governance import MASKED_BADGE_MESSAGE
from mcp_trust.core.provenance import MADE_UP_NOTICE, ScanProvenance

# shields.io named colours per grade. Single source of truth: the live badge
# route (api.app) and the static badge files both build payloads here.
_BADGE_COLORS: dict[str, str] = {
    "A": "brightgreen",
    "B": "green",
    "C": "yellow",
    "D": "orange",
    "F": "red",
    "unscanned": "lightgrey",
}


def badge_payload(
    grade: str,
    provenance: ScanProvenance,
    *,
    stale: bool = False,
    masked: bool = False,
    masked_scan_succeeded: bool = False,
    historical_at: datetime | str | None = None,
    made_up: bool = False,
) -> dict[str, Any]:
    """Build a shields.io *endpoint* JSON payload for one server's grade.

    The ``message`` is honesty-gated by *provenance*: ``UNSCANNED`` → ``unscanned``,
    ``DEMO`` → ``"<grade> (demo)"``, ``REAL`` → the bare grade letter. A *stale*
    real grade is suffixed ``(stale)`` and greys out — a badge embedded in a
    README must never present an expired scan as a current verdict. A *masked*
    grade (operator-withheld pending governance review) shows no letter at all.
    ``masked_scan_succeeded`` is the narrow grade-free candidate-proof case:
    it may show the neutral review state even though no grade-bearing scan row
    remains.
    """
    grade_str = str(grade)

    if provenance is ScanProvenance.UNKNOWN:
        return {
            "schemaVersion": 1,
            "label": "mcp trust",
            "message": "unknown",
            "color": "lightgrey",
        }

    if masked and masked_scan_succeeded:
        return {
            "schemaVersion": 1,
            "label": "mcp trust",
            "message": MASKED_BADGE_MESSAGE,
            "color": "lightgrey",
        }

    if provenance is ScanProvenance.UNSCANNED:
        return {
            "schemaVersion": 1,
            "label": "mcp trust",
            "message": "unscanned",
            "color": "lightgrey",
        }

    if masked:
        return {
            "schemaVersion": 1,
            "label": "mcp trust",
            "message": MASKED_BADGE_MESSAGE,
            "color": "lightgrey",
        }

    color = _BADGE_COLORS.get(grade_str, "lightgrey")
    message = grade_str.upper()
    if provenance is ScanProvenance.DEMO:
        # "(demo)" stays: the release readback refuses a badge that carries it.
        message = f"{MADE_UP_NOTICE}: {message} (demo)" if made_up else f"{message} (demo)"
    elif stale:
        message = f"{message} (stale)"
        color = "lightgrey"
    elif historical_at is not None:
        historical_text = (
            historical_at.isoformat() if isinstance(historical_at, datetime) else historical_at
        )
        message = f"{message} (historical {historical_text[:10]})"

    return {"schemaVersion": 1, "label": "mcp trust", "message": message, "color": color}
