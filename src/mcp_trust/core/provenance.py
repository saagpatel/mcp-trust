"""Scan-mode provenance — the registry's honesty boundary.

A trust grade is only as trustworthy as the scan that produced it. The
deterministic ``StubEngine`` exists so the whole system runs and demos without
``mcp-audits`` installed, but its grades are *synthetic* — derived from a hash of
the source reference, not from inspecting a real server. Presenting a stub grade
as if it were a real scan would be a lie the public site must never tell.

This module is the single source of truth for that distinction. Both the live
API's scan-trigger authorization and the static-site renderer key off the same
``REAL_ENGINE_NAMES`` set, so "what counts as a real scan" can never drift
between the security path and the presentation path.

Classification is deliberately *conservative*: anything that is not a recognised
real engine collapses to :data:`ScanProvenance.DEMO`, never silently to ``REAL``.
A brand-new engine we have not vetted is treated as demo until it is added here.
"""

from __future__ import annotations

from collections.abc import Sequence
from enum import StrEnum

from mcp_trust.core.models import ScanRecord

# Canonical set of engine names whose output is a real scan, not a demo.
# Lowercased; matching is case-insensitive via :func:`is_real_engine`.
REAL_ENGINE_NAMES: frozenset[str] = frozenset({"mcpaudit"})

# Shared public wording for every HTML projection of demo-classified grades, which are
# the stand-in engine's and imported verdicts.
# Keeping this beside classification prevents live and static surfaces from
# drifting on the claim attached to the same synthetic record.
DEMO_DISCLOSURE = (
    "DEMO DATA — At least one grade here does not come from a scan by this registry: it was "
    "invented by the stand-in engine (stub) or imported from another tool. Do not rely on it."
)


# Verdicts of Trust Before Connect, brought in with `import-card`.
IMPORTED_ENGINE_NAME = "mcp-audit-trust"

# Said next to every grade the stand-in engine invented, on every output.
MADE_UP_NOTICE = "made up, for trying out only"


class ScanProvenance(StrEnum):
    """How much confidence a stored grade deserves.

    - ``REAL``: produced by a recognised real scan engine.
    - ``DEMO``: synthetic stub output (or any unrecognised engine) — not a real
      scan, must be labelled loudly.
    - ``UNSCANNED``: no scan on record.
    """

    REAL = "real"
    DEMO = "demo"
    UNSCANNED = "unscanned"
    UNKNOWN = "unknown"


def is_real_engine(name: str) -> bool:
    """Return ``True`` if *name* identifies a recognised real scan engine."""
    return name.strip().lower() in REAL_ENGINE_NAMES


def engine_key(name: str) -> str:
    """An engine name, or "name version", in the one form names are compared in."""
    return " ".join(name.split()).lower()


def is_made_up_engine(name: object) -> bool:
    """The one test of an engine name, so no surface can read it differently.

    SQL hands over whatever is stored. A name kept as raw bytes reads back as text,
    so it is judged as that text here too.
    """
    if isinstance(name, bytes):
        name = name.decode("utf-8", errors="replace")
    return isinstance(name, str) and engine_key(name) == "stub"


def is_made_up(record: ScanRecord | None) -> bool:
    """True when *record* came from the stand-in engine, which invents its numbers.

    Narrower than ``DEMO``: an imported verdict is demo-classified but was observed.
    """
    return record is not None and is_made_up_engine(record.engine_name)


def observed(records: Sequence[ScanRecord]) -> list[ScanRecord]:
    """*records* without the made-up ones, which nothing may be compared against."""
    return [record for record in records if not is_made_up(record)]


def classify(record: ScanRecord | None) -> ScanProvenance:
    """Classify the provenance of a server's latest scan record.

    ``None`` (no scan) → ``UNSCANNED``. A recognised real engine → ``REAL``.
    Everything else — the stub engine, an unknown engine — → ``DEMO``.
    """
    if record is None:
        return ScanProvenance.UNSCANNED
    if is_real_engine(record.engine_name):
        return ScanProvenance.REAL
    return ScanProvenance.DEMO
