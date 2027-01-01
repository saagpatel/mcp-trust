"""Honest static projection of real, current registry scan records."""

from __future__ import annotations

import sqlite3
from collections.abc import Mapping
from datetime import UTC, datetime

from mcp_trust.core import grading
from mcp_trust.core.drift import latest_grade_change
from mcp_trust.core.governance import FreshnessState, assess_scan_freshness
from mcp_trust.core.models import SourceKind
from mcp_trust.core.provenance import is_real_engine, observed
from mcp_trust.rubric import UNCALIBRATED_REASON, calibrated_history, is_uncalibrated_engine
from mcp_trust.store.repository import ScanRepository, ServerRepository

_DIMS = ("file_access", "network_access", "shell_execution", "destructive", "exfiltration")


def build_snapshot(
    db_path: str,
    *,
    excluded_slugs: frozenset[str] = frozenset(),
    masked_slugs: frozenset[str] = frozenset(),
    verified_scan_modes: Mapping[str, str] | None = None,
    now: datetime | None = None,
) -> dict[str, object]:
    """Build the public-safe snapshot without stale fallback or masked grades.

    ``excluded_slugs`` is the refresh-candidate failure boundary: a server whose
    current scan failed or lacked evidence is omitted instead of silently
    retaining its previous letter grade. Operator-masked slugs are likewise
    withheld from this grade-bearing projection.
    """
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        return build_snapshot_from_connection(
            conn,
            excluded_slugs=excluded_slugs,
            masked_slugs=masked_slugs,
            verified_scan_modes=verified_scan_modes,
            now=now,
        )
    finally:
        conn.close()


def build_snapshot_from_connection(
    conn: sqlite3.Connection,
    *,
    excluded_slugs: frozenset[str] = frozenset(),
    masked_slugs: frozenset[str] = frozenset(),
    verified_scan_modes: Mapping[str, str] | None = None,
    now: datetime | None = None,
) -> dict[str, object]:
    """Build a snapshot from an already-open, caller-owned database image."""
    fixed_now = now or datetime.now(tz=UTC)
    if fixed_now.tzinfo is None:
        fixed_now = fixed_now.replace(tzinfo=UTC)

    conn.row_factory = sqlite3.Row
    server_repo = ServerRepository(conn)
    scan_repo = ScanRepository(conn)
    latest_readback = scan_repo.latest_all_readback()
    if latest_readback.unreadable_slugs:
        raise ValueError(
            "unreadable latest scan rows: " + ",".join(sorted(latest_readback.unreadable_slugs))
        )
    latest = latest_readback.records

    servers: list[dict[str, object]] = []
    newest = ""
    for server in sorted(server_repo.list(), key=lambda item: item.slug):
        if server.slug in excluded_slugs or server.slug in masked_slugs:
            continue
        scan = latest.get(server.slug)
        if scan is None or not is_real_engine(scan.engine_name):
            continue
        risk = scan.risk
        # Stand-in scans are left out, as on every other surface.
        history = observed(calibrated_history(scan_repo.history(server.slug)))
        grade_change = (
            latest_grade_change(history)
            if all(is_real_engine(item.engine_name) for item in history)
            else None
        )
        scanned_at = scan.scanned_at
        if scanned_at.tzinfo is None:
            scanned_at = scanned_at.replace(tzinfo=UTC)
        freshness = assess_scan_freshness(scanned_at, fixed_now)
        if freshness.state is FreshnessState.UNKNOWN:
            raise ValueError(f"scan freshness unknown for {server.slug}: {freshness.reason}")
        if is_uncalibrated_engine(scan.engine_name, scan.engine_version):
            raise ValueError(f"engine rubric uncalibrated for {server.slug}: {UNCALIBRATED_REASON}")
        assert freshness.scan_age_days is not None
        assert freshness.stale_after is not None
        scan_age_days = freshness.scan_age_days
        scanned_at_text = scan.scanned_at.isoformat()
        newest = max(newest, scanned_at_text)
        remote_live = server.source.kind == SourceKind.REMOTE and server.source.command is None
        if remote_live:
            scan_mode = "mcpaudit-remote-live-network"
            sandbox = {
                "mode": "not_applicable",
                "reason": "remote_endpoint_no_local_process",
            }
        verified_scan_mode = (
            verified_scan_modes.get(scan.id) if verified_scan_modes is not None else None
        )
        if (
            not remote_live
            and scan.sandbox_image
            and verified_scan_mode == "mcpaudit-local-network-off"
        ):
            scan_mode = "mcpaudit-local-network-off"
            sandbox = {
                "mode": "docker",
                "network": "none",
                "image": scan.sandbox_image,
            }
        elif not remote_live and scan.sandbox_image:
            scan_mode = "mcpaudit-local-network-unknown"
            sandbox = {
                "mode": "docker",
                "network": "unknown",
                "image": scan.sandbox_image,
            }
        elif not remote_live:
            scan_mode = "mcpaudit-local-provenance-unknown"
            sandbox = {
                "mode": "unknown",
                "network": "unknown",
                "image": None,
            }
        servers.append(
            {
                "slug": server.slug,
                "name": server.name,
                "description": server.description,
                "homepage": server.homepage,
                "grade": str(scan.grade),
                "transparency": str(scan.transparency),
                "danger_score": round(grading.danger_score(risk), 2),
                "dimensions": {
                    dimension: round(getattr(risk, dimension), 2) for dimension in _DIMS
                },
                "annotation_coverage": round(risk.annotation_coverage, 2),
                "findings": [
                    {
                        "rule_id": finding.rule_id,
                        "title": finding.title,
                        "severity": str(finding.severity),
                        "category": finding.category,
                    }
                    for finding in scan.findings
                ],
                "evidence": scan.evidence.model_dump(mode="json") if scan.evidence else None,
                "source": {
                    "kind": str(server.source.kind),
                    "reference": server.source.reference,
                    "env_keys": list(server.source.env_keys),
                },
                "engine": scan.engine_name,
                "engine_version": scan.engine_version,
                "scan_mode": scan_mode,
                "sandbox": sandbox,
                "scanned_at": scanned_at_text,
                "scan_age_days": round(scan_age_days, 6),
                "stale_after": freshness.stale_after.isoformat(),
                "grade_change": (grade_change.model_dump(mode="json") if grade_change else None),
                "requires_credentials": bool(server.source.env_keys),
            }
        )

    return {
        "schema_version": 2,
        "generated_at": fixed_now.isoformat(),
        "generated_from_scan_at": newest,
        "server_count": len(servers),
        "servers": servers,
    }
