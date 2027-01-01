"""Repository layer — typed access to the servers and scans tables."""

from __future__ import annotations

import hashlib
import json
import logging
import sqlite3
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from pydantic import ValidationError

from mcp_trust.core.models import ScanRecord, Server, ServerSource
from mcp_trust.core.provenance import is_made_up_engine

_log = logging.getLogger(__name__)
_MAX_STORED_JSON_BYTES = 1_048_576
_MAX_STORED_FINDINGS = 1_024
_MAX_STORED_TOOLS = 2_048

_IS_MADE_UP = "made_up_engine(CAST(engine_name AS BLOB))"
# What a record is built from. Nothing a table calls its columns goes into SQL.
_SCAN_COLUMNS = (
    "id",
    "server_slug",
    "engine_name",
    "engine_version",
    "grade",
    "transparency",
    "risk_json",
    "findings_json",
    "evidence_json",
    "scanned_at",
    "sandbox_image",
    "report_ref",
)
# Public names for writers that must check admission before persisting.
MAX_STORED_JSON_BYTES = _MAX_STORED_JSON_BYTES
MAX_STORED_FINDINGS = _MAX_STORED_FINDINGS
MAX_STORED_TOOLS = _MAX_STORED_TOOLS


def _load_stored_json(value: object) -> object:
    if not isinstance(value, str) or len(value) > _MAX_STORED_JSON_BYTES:
        raise ValueError("stored JSON exceeds the admission limit")
    if len(value.encode("utf-8")) > _MAX_STORED_JSON_BYTES:
        raise ValueError("stored JSON exceeds the admission limit")
    return json.loads(value)


def _row_digest(value: object) -> str:
    text = value if isinstance(value, str) else type(value).__name__
    return hashlib.sha256(text[:1_024].encode("utf-8", errors="replace")).hexdigest()[:12]


def _as_text(stored: object, encoding: str) -> Any:
    """A stored engine name as text, or as it is where it is not text."""
    if isinstance(stored, bytes):
        try:
            return stored.decode(encoding)
        except UnicodeDecodeError:
            return stored
    return stored


def _scan_time_key(value: object) -> str:
    """Order instants at microsecond precision; unknown timestamps sort first.

    An unreadable timestamp cannot safely be assumed older than a valid one.
    Naive legacy timestamps are interpreted as UTC, matching freshness handling.
    """
    try:
        if not isinstance(value, str):
            return "~"
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        parsed = parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)
        return parsed.isoformat(timespec="microseconds")
    except (ValueError, OverflowError):
        return "~"


@dataclass(frozen=True)
class LatestScanReadback:
    """Latest readable scans plus slugs whose newest row failed admission."""

    records: dict[str, ScanRecord]
    unreadable_slugs: frozenset[str]


class ServerRepository:
    """Typed CRUD over the ``servers`` table."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    def upsert(self, server: Server, *, commit: bool = True) -> None:
        """Insert or replace a server row; ``commit=False`` keeps the caller's transaction."""
        self._conn.execute(
            """
            INSERT INTO servers (slug, name, description, source_json, homepage, added_at)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(slug) DO UPDATE SET
                name        = excluded.name,
                description = excluded.description,
                source_json = excluded.source_json,
                homepage    = excluded.homepage,
                added_at    = excluded.added_at
            """,
            (
                server.slug,
                server.name,
                server.description,
                server.source.model_dump_json(),
                server.homepage,
                server.added_at.isoformat(),
            ),
        )
        if commit:
            self._conn.commit()

    def get(self, slug: str) -> Server | None:
        """Return the server with *slug*, or ``None`` if not found or corrupt."""
        row = self._conn.execute("SELECT * FROM servers WHERE slug = ?", (slug,)).fetchone()
        if row is None:
            return None
        return self._row_to_server(row)

    def list(self) -> list[Server]:
        """Return all valid servers, ordered by slug.

        A row that fails model validation (corrupt JSON or an out-of-band write
        that bypassed the model's slug guard) is skipped rather than crashing the
        whole read, so one bad row can never poison the catalog or a site build.
        """
        rows = self._conn.execute("SELECT * FROM servers ORDER BY slug").fetchall()
        servers = [self._row_to_server(r) for r in rows]
        return [s for s in servers if s is not None]

    @staticmethod
    def _row_to_server(row: sqlite3.Row) -> Server | None:
        try:
            source = ServerSource.model_validate(_load_stored_json(row["source_json"]))
            return Server(
                slug=row["slug"],
                name=row["name"],
                description=row["description"] or "",
                source=source,
                homepage=row["homepage"],
                added_at=row["added_at"],
            )
        except (json.JSONDecodeError, TypeError, UnicodeError, ValueError, ValidationError):
            # Corrupt or schema-drifted/hostile row — drop it and surface the slug
            # rather than letting an opaque error abort the entire read.
            _log.warning("skipping invalid server row [row:%s]", _row_digest(row["slug"]))
            return None


class ScanRepository:
    """Typed access to the ``scans`` table."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn
        # Engine names are read as stored bytes, which are in the database's encoding.
        self._encoding = str(conn.execute("PRAGMA encoding").fetchone()[0])
        self._conn.create_function("scan_time_key", 1, _scan_time_key, deterministic=True)
        # The function holds the encoding alone: holding this object would keep the
        # connection alive through its own function table.
        encoding = self._encoding
        self._conn.create_function(
            "made_up_engine",
            1,
            lambda stored: is_made_up_engine(_as_text(stored, encoding)),
            deterministic=True,
        )

    def _columns(self) -> str:
        """The record's columns, with the engine name as the bytes stored.

        SQLite cannot hand over text that is not valid UTF-8, and one such name
        would fail the whole query. An older database may lack the later columns.
        """
        held = {str(row[1]).lower() for row in self._conn.execute("PRAGMA table_info(scans)")}
        raw = "CAST(engine_name AS BLOB)"
        if self._encoding != "UTF-8":  # a blob there is not text in any known encoding
            raw = f"CASE typeof(engine_name) WHEN 'text' THEN {raw} END"
        return ", ".join(
            f"{raw} AS engine_name" if name == "engine_name" else name
            for name in _SCAN_COLUMNS
            if name in held
        )

    def record(self, scan: ScanRecord, *, commit: bool = True) -> None:
        """Persist a scan record; ``commit=False`` keeps the caller's transaction."""
        self._conn.execute(
            """
            INSERT INTO scans
                (id, server_slug, engine_name, engine_version, grade, transparency,
                 risk_json, findings_json, evidence_json, scanned_at, sandbox_image,
                 report_ref)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                scan.id,
                scan.server_slug,
                scan.engine_name,
                scan.engine_version,
                scan.grade,
                scan.transparency,
                scan.risk.model_dump_json(),
                json.dumps([f.model_dump(mode="json") for f in scan.findings]),
                scan.evidence.model_dump_json() if scan.evidence is not None else None,
                scan.scanned_at.isoformat(),
                scan.sandbox_image,
                scan.report_ref,
            ),
        )
        if commit:
            self._conn.commit()

    def latest(self, slug: str) -> ScanRecord | None:
        """Return the most recent scan for *slug*, or ``None``.

        ``id DESC`` breaks ``scanned_at`` ties deterministically, matching the
        highest-id winner ``latest_all()`` resolves ties to.
        """
        row = self._conn.execute(
            f"SELECT {self._columns()} FROM scans WHERE server_slug = ? "  # noqa: S608
            "ORDER BY scan_time_key(scanned_at) DESC, id DESC LIMIT 1",
            (slug,),
        ).fetchone()
        if row is None:
            return None
        return self._row_to_scan(row)

    def count_made_up(self, slug: str) -> int:
        """How many stand-in scans *slug* has, without reading any of them."""
        row = self._conn.execute(
            f"SELECT COUNT(*) FROM scans WHERE server_slug = ? AND {_IS_MADE_UP}",  # noqa: S608
            [slug],
        ).fetchone()
        return int(row[0])

    def history(
        self, slug: str, limit: int | None = None, *, made_up: bool = True
    ) -> list[ScanRecord]:
        """Return scans for *slug*, newest first (empty list when none).

        ``limit=2`` is the drift-comparison shape: latest scan plus the one
        before it. ``id DESC`` breaks ``scanned_at`` ties deterministically,
        consistent with ``latest()`` and ``latest_all()``.
        """
        where = "server_slug = ?"
        if not made_up:  # left out here, so a limit counts only what is shown
            where += f" AND NOT {_IS_MADE_UP}"
        sql = (
            f"SELECT {self._columns()} FROM scans WHERE {where} "  # noqa: S608
            "ORDER BY scan_time_key(scanned_at) DESC, id DESC"
        )
        params: list[object] = [slug]
        if limit is not None:
            sql += " LIMIT ?"
            params.append(limit)
        rows = self._conn.execute(sql, params).fetchall()
        return [self._row_to_scan(row) for row in rows]

    def newest_two(self, slug: str) -> list[ScanRecord]:
        """The two newest observed scans of *slug*, newest first, from one read.

        Where it has none, the two newest made-up ones: ``is_made_up`` on a record
        says which. No other row's contents are read, so an old unreadable one
        stands in nobody's way.
        """
        rows = self._conn.execute(
            f"SELECT {self._columns()} FROM scans "  # noqa: S608
            f"WHERE server_slug = ? AND {_IS_MADE_UP} = "
            f"(SELECT MIN({_IS_MADE_UP}) FROM scans WHERE server_slug = ?) "
            "ORDER BY scan_time_key(scanned_at) DESC, id DESC LIMIT 2",
            [slug, slug],
        ).fetchall()
        return [self._row_to_scan(row) for row in rows]

    def latest_all(self) -> dict[str, ScanRecord]:
        """Return a slug → latest ``ScanRecord`` mapping for all servers."""
        return self.latest_all_readback().records

    def latest_all_readback(self) -> LatestScanReadback:
        """Return latest scans without falling back past an unreadable newest row."""
        rows = self._conn.execute(
            f"""
            SELECT * FROM (
                SELECT {self._columns()}, ROW_NUMBER() OVER (
                    PARTITION BY server_slug ORDER BY scan_time_key(scanned_at) DESC, id DESC
                ) AS scan_rank
                FROM scans
            ) WHERE scan_rank = 1
            """  # noqa: S608
        ).fetchall()
        records: dict[str, ScanRecord] = {}
        unreadable: set[str] = set()
        for row in rows:
            slug = str(row["server_slug"])
            try:
                records[slug] = self._row_to_scan(row)
                unreadable.discard(slug)
            except (TypeError, ValueError):
                # Do not include exception text: corrupt JSON can contain
                # attacker-controlled or secret-bearing values. The newest row
                # remains authoritative, so never resurrect an older grade.
                _log.warning("latest scan row is unreadable [row:%s]", _row_digest(slug))
                records.pop(slug, None)
                unreadable.add(slug)
        return LatestScanReadback(records=records, unreadable_slugs=frozenset(unreadable))

    def _row_to_scan(self, row: sqlite3.Row) -> ScanRecord:
        from pydantic import ValidationError  # noqa: PLC0415

        from mcp_trust.core.models import (  # noqa: PLC0415
            Finding,
            RiskSummary,
            ScanEvidence,
            TransparencyLevel,
            TrustGrade,
        )

        if _scan_time_key(row["scanned_at"]) == "~":
            raise ValueError(f"Corrupt scan record [row:{_row_digest(row['id'])}]")
        try:
            risk = RiskSummary.model_validate(_load_stored_json(row["risk_json"]))
            findings_raw = _load_stored_json(row["findings_json"])
            if not isinstance(findings_raw, list) or len(findings_raw) > _MAX_STORED_FINDINGS:
                raise ValueError("stored findings exceed the admission limit")
            findings = [Finding.model_validate(f) for f in findings_raw]
        except (json.JSONDecodeError, TypeError, UnicodeError, ValueError, ValidationError) as exc:
            # Corrupt or schema-drifted row — surface the offending id rather
            # than letting an opaque error bubble up as a 500.
            raise ValueError(f"Corrupt scan record [row:{_row_digest(row['id'])}]") from exc
        # transparency column is back-compat (older rows default to 'high').
        keys = row.keys()
        transparency = (
            TransparencyLevel(row["transparency"])
            if "transparency" in keys and row["transparency"]
            else TransparencyLevel.HIGH
        )
        evidence = None
        if "evidence_json" in keys and row["evidence_json"]:
            try:
                evidence_raw = _load_stored_json(row["evidence_json"])
                if (
                    isinstance(evidence_raw, dict)
                    and isinstance(evidence_raw.get("tools"), list)
                    and len(evidence_raw["tools"]) > _MAX_STORED_TOOLS
                ):
                    raise ValueError("stored tools exceed the admission limit")
                evidence = ScanEvidence.model_validate(evidence_raw)
            except (
                json.JSONDecodeError,
                TypeError,
                UnicodeError,
                ValueError,
                ValidationError,
            ) as exc:
                raise ValueError(f"Corrupt scan evidence [row:{_row_digest(row['id'])}]") from exc
        # sandbox_image column is back-compat (older rows predate it → None).
        sandbox_image = row["sandbox_image"] if "sandbox_image" in keys else None
        return ScanRecord(
            id=row["id"],
            server_slug=row["server_slug"],
            engine_name=_as_text(row["engine_name"], self._encoding),
            engine_version=row["engine_version"],
            grade=TrustGrade(row["grade"]),
            transparency=transparency,
            risk=risk,
            findings=findings,
            evidence=evidence,
            scanned_at=row["scanned_at"],
            sandbox_image=sandbox_image,
            report_ref=row["report_ref"],
        )
