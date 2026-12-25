"""Expose the MCP Trust catalog as a read-only MCP server (stdio).

Serves the baked catalog snapshot (``catalog_snapshot.json``) so an agent can
check a public MCP server's danger grade *before connecting* — "check before you
connect". No database or network is needed at runtime; the snapshot is a
projection of real scans with explicit per-record provenance (see
``scripts/build_snapshot.py``).

Launched as ``mcp-trust mcp-serve`` (or ``uvx mcp-trust mcp-serve``).
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from functools import lru_cache
from importlib.resources import files
from typing import Any

from mcp_trust import __version__
from mcp_trust.catalog.runtime_snapshot import (
    MAX_RAW_BYTES,
    CatalogSnapshotValidationError,
    parse_catalog_snapshot,
)
from mcp_trust.core.governance import (
    STALE_AFTER_DAYS,
    FreshnessState,
    assess_scan_freshness,
)

_METHODOLOGY = f"""\
MCP Trust grades public MCP servers on two orthogonal axes.

1. Danger grade (A-F). A local-process record is labeled network-off only when
   that Docker context was verified; otherwise its network or sandbox
   provenance is explicitly unknown. A remote endpoint is probed over its live
   network transport without a local process sandbox. Each public record
   discloses its scan mode and sandbox applicability. The real tool surface is
   scored across five
   weighted dimensions — file access, network access, shell execution,
   destructive capability, and exfiltration potential — into a 0-10 composite
   mapped to an A (lowest danger) to F (highest) band. A server with a
   high-confidence destructive or exfiltration capability is capped no better
   than D.

2. Transparency (high/medium/low). How much the server declares about its own
   behavior via tool annotations. Low transparency means "cannot verify safe",
   NOT "known dangerous" — for records scanned by engine versions before 3, the
   danger grade is then inferred from spec defaults rather than the server's
   own declarations. From engine 3 on, missing labels are not counted as danger
   and those grades are not comparable with earlier ones.

Honesty model:
- Grades are real, derived from a real scan. A server with no scan on record is
  never assigned a letter grade.
- Verified local-process scans are network-off in a locked-down sandbox;
  records without that proof say network or provenance unknown. Remote endpoint
  scanning necessarily uses live network transport and is labeled as such;
  none of these modes proves runtime behavior beyond the observed tool surface.
- Operators can enable dummy values for tool enumeration in eligible local
  scans. The record lists declared credential names. Its scan mode describes
  the recorded network evidence.
- A grade is an automated signal, not an endorsement or a certification.

Freshness:
- Every graded record carries its scan timestamp. list_servers and check_server
  report scanned_at, a scan_age_days value recomputed at response time, and a
  stale flag; a record with no scan on file reports null for all three.
- A grade whose scan is older than {STALE_AFTER_DAYS} days is marked stale and
  rendered as "pending re-scan" on the public pages and badges. Vendors ship
  fixes; a grade that outlives its scan stops being a supportable opinion.
  Treat a stale grade as historical context, not a current assessment.
"""


def _read_snapshot_text() -> str:
    with (files("mcp_trust") / "catalog_snapshot.json").open("rb") as resource:
        raw = resource.read(MAX_RAW_BYTES + 1)
    if len(raw) > MAX_RAW_BYTES:
        raise CatalogSnapshotValidationError({"JSON_TOO_LARGE"})
    return raw.decode("utf-8")


@lru_cache(maxsize=1)
def _snapshot() -> dict[str, Any]:
    try:
        raw = _read_snapshot_text()
    except (OSError, UnicodeError):
        raise CatalogSnapshotValidationError({"SNAPSHOT_RESOURCE_UNREADABLE"}) from None
    return parse_catalog_snapshot(raw)


def _servers() -> list[dict[str, Any]]:
    return _snapshot()["servers"]


def _catalog_snapshot_error_payload(error: CatalogSnapshotValidationError) -> str:
    return json.dumps(
        {
            "schema": "mcp-trust-mcp-error.v1",
            "status": "UNKNOWN",
            "error_code": "CATALOG_SNAPSHOT_INVALID",
            "reason_codes": list(error.reason_codes),
            "server_count_served": 0,
        },
        indent=2,
    )


def _current_server_record(
    server: dict[str, Any],
    *,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Return a copy with scan age recomputed at response time."""
    record = dict(server)
    scanned_at = record.get("scanned_at")
    if not isinstance(scanned_at, str):
        record["scan_age_days"] = None
        record["stale"] = None
        return record
    fixed_now = now or datetime.now(tz=UTC)
    freshness = assess_scan_freshness(scanned_at, fixed_now)
    record["freshness_state"] = str(freshness.state)
    record["freshness_reason"] = freshness.reason
    record["scan_age_days"] = freshness.scan_age_days
    record["stale_after"] = (
        freshness.stale_after.isoformat() if freshness.stale_after is not None else None
    )
    record["stale"] = (
        freshness.state is FreshnessState.STALE
        if freshness.state in {FreshnessState.FRESH, FreshnessState.STALE}
        else None
    )
    if freshness.state is FreshnessState.UNKNOWN:
        for field in (
            "grade",
            "transparency",
            "danger_score",
            "dimensions",
            "findings",
            "evidence",
            "grade_change",
        ):
            if field in record:
                record[field] = None
    return record


def list_servers_payload(*, now: datetime | None = None) -> str:
    """JSON summary of every graded server (slug, grade, transparency, score,
    freshness). Scan age and staleness are recomputed at response time so a
    long-lived process never serves the snapshot's baked-in age."""
    try:
        servers = _servers()
    except CatalogSnapshotValidationError as error:
        return _catalog_snapshot_error_payload(error)
    rows = []
    for s in servers:
        record = _current_server_record(s, now=now)
        rows.append(
            {
                "slug": record["slug"],
                "name": record["name"],
                "grade": record["grade"],
                "transparency": record["transparency"],
                "danger_score": record["danger_score"],
                "requires_credentials": record["requires_credentials"],
                "scanned_at": record.get("scanned_at"),
                "scan_age_days": record["scan_age_days"],
                "stale": record["stale"],
            }
        )
    return json.dumps({"server_count": len(rows), "servers": rows}, indent=2)


def check_server_payload(slug: str, *, now: datetime | None = None) -> str:
    """Full JSON record for one server by slug, or an error + the known slugs."""
    try:
        servers = _servers()
    except CatalogSnapshotValidationError as error:
        return _catalog_snapshot_error_payload(error)
    for s in servers:
        if s["slug"] == slug:
            return json.dumps(_current_server_record(s, now=now), indent=2)
    return json.dumps(
        {
            "error": f"No graded server with slug {slug!r}.",
            "known_slugs": [s["slug"] for s in servers],
        },
        indent=2,
    )


def build_server() -> Any:
    """Build the MCPServer server with the catalog tools registered."""
    from mcp.server import MCPServer

    app: Any = MCPServer(
        name="mcp-trust",
        version=__version__,
        instructions=(
            "Check the danger grade of a public MCP server before you connect. "
            "Read-only registry of real scan-derived A-F trust grades with "
            "explicit per-record sandbox and network provenance."
        ),
    )

    @app.tool()  # type: ignore[misc]
    def list_servers() -> str:
        """List every graded MCP server with its trust grade and scan freshness.

        Returns JSON; each row carries scanned_at, scan_age_days, and a stale
        flag alongside the grade.
        """
        return list_servers_payload()

    @app.tool()  # type: ignore[misc]
    def check_server(slug: str) -> str:
        """Look up the full trust grade, dimensions, and findings for one server by slug."""
        return check_server_payload(slug)

    @app.tool()  # type: ignore[misc]
    def get_methodology() -> str:
        """Explain how trust grades are computed and the honesty model behind them."""
        return _METHODOLOGY

    return app


def run() -> None:
    """Run the MCP server on stdio."""
    import asyncio
    import sys

    app = build_server()
    sys.stderr.write("mcp-trust MCP server starting on stdio...\n")
    asyncio.run(app.run_stdio_async())
