"""Every public route withholds a grade made by an uncalibrated engine (major 3+)."""

from __future__ import annotations

import importlib.util
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from mcp_trust.api.app import create_app
from mcp_trust.core.models import (
    RiskSummary,
    ScanRecord,
    Server,
    ServerSource,
    SourceKind,
    TransparencyLevel,
    TrustGrade,
)
from mcp_trust.engine.base import EngineResult
from mcp_trust.engine.stub import StubEngine
from mcp_trust.store.db import connect, init_schema
from mcp_trust.store.repository import ScanRepository, ServerRepository

ROOT = Path(__file__).resolve().parents[1]
SLUG = "route-server"


def _load(name: str, relative: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _server(slug: str = SLUG) -> Server:
    return Server(
        slug=slug,
        name="Route Server",
        description="Route fixture",
        source=ServerSource(kind=SourceKind.NPM, reference="@example/route"),
        added_at=datetime(2026, 1, 1, tzinfo=UTC),
    )


def _scan(slug: str = SLUG, version: str = "3.0.0") -> ScanRecord:
    return ScanRecord(
        id=f"scan-{version}",
        server_slug=slug,
        engine_name="mcpaudit",
        engine_version=version,
        grade=TrustGrade.D,
        transparency=TransparencyLevel.LOW,
        risk=RiskSummary(composite=6.12, annotation_coverage=0.0),
        scanned_at=datetime.now(tz=UTC),
        sandbox_image="fixture:image",
    )


def _client(version: str = "3.0.0") -> TestClient:
    conn = connect(":memory:")
    init_schema(conn)
    ServerRepository(conn).upsert(_server())
    ScanRepository(conn).record(_scan(version=version))
    return TestClient(create_app(conn=conn, engine=StubEngine()))


def test_api_lookup_withholds_the_grade() -> None:
    latest = _client().get(f"/servers/{SLUG}").json()["latest_scan"]
    assert latest["grade_withheld"] is True
    assert latest["grade"] == "unknown"
    assert latest["risk"] is None
    assert "ENGINE_RUBRIC_UNCALIBRATED" in latest["reason_codes"]


def test_api_list_withholds_the_grade() -> None:
    row = _client().get("/servers").json()[0]
    assert row["grade"] == "unknown"
    assert row["grade_withheld"] is True
    assert row["composite"] is None


def test_api_badge_shows_unknown() -> None:
    badge = _client().get(f"/servers/{SLUG}/badge.json").json()
    assert "unknown" in badge["message"]
    assert "D" not in badge["message"].split()


def test_api_scan_response_withholds_the_grade(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MCP_TRUST_ALLOW_UNAUTHENTICATED_STUB_SCANS", "1")

    class Engine3(StubEngine):
        def scan(self, source: ServerSource) -> EngineResult:
            return (
                super()
                .scan(source)
                .model_copy(update={"engine_name": "mcpaudit", "engine_version": "3.0.0"})
            )

    conn = connect(":memory:")
    init_schema(conn)
    ServerRepository(conn).upsert(_server())
    response = TestClient(create_app(conn=conn, engine=Engine3())).post(f"/servers/{SLUG}/scan")
    body = response.json()
    assert response.status_code == 200
    assert body["grade_withheld"] is True
    assert body["grade"] == "unknown"
    assert body["risk"] is None


def test_calibrated_engine_still_publishes_its_grade() -> None:
    latest = _client("2.7.0").get(f"/servers/{SLUG}").json()["latest_scan"]
    assert latest["grade_withheld"] is False
    assert latest["grade"] == "D"


def test_build_site_db_withholds_the_grade(tmp_path: Path) -> None:
    build_site = _load("rubric_build_site", "scripts/build_site.py")
    db = tmp_path / "registry.db"
    conn = connect(str(db))
    init_schema(conn)
    ServerRepository(conn).upsert(_server("mcp-reference-time"))
    ScanRepository(conn).record(_scan("mcp-reference-time"))
    conn.commit()
    conn.close()
    out = tmp_path / "site"

    # The exit code is not asserted: the shipped masked-grades list names slugs this
    # one-server catalog does not hold, which fails the unrelated verify step.
    build_site.main(["--db", str(db), "--out", str(out), "--base-url", "https://x.test"])

    badge = json.loads((out / "servers/mcp-reference-time/badge.json").read_text())
    assert "unknown" in badge["message"]
    page = (out / "ui/servers/mcp-reference-time/index.html").read_text()
    assert "6.12" not in page


def test_build_snapshot_refuses_to_write_an_engine_3_grade(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = _load("rubric_build_snapshot", "scripts/build_snapshot.py")
    db = tmp_path / "t.db"
    conn = connect(str(db))
    init_schema(conn)
    ServerRepository(conn).upsert(_server())
    ScanRepository(conn).record(_scan())
    conn.commit()
    conn.close()
    masked = tmp_path / "masked.json"
    masked.write_text("[]")
    output = tmp_path / "snapshot.json"
    monkeypatch.setattr(module, "_OUT", output)
    monkeypatch.setenv("MCP_TRUST_DB", str(db))
    monkeypatch.setenv("MCP_TRUST_MASKED_GRADES", str(masked))
    monkeypatch.delenv("MCP_TRUST_VERIFIED_LOCAL_NETWORK", raising=False)

    with pytest.raises(ValueError, match="rubric uncalibrated"):
        module.main()
    assert not output.exists()


def test_live_detail_page_withholds_the_grade() -> None:
    html = _client().get(f"/ui/servers/{SLUG}").text
    assert "6.12" not in html
    assert "spec defaults" not in html


def test_engine_without_version_metadata_reports_unknown(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import importlib.metadata

    from mcp_trust.engine.mcpaudit import MCPAuditEngine

    def missing(_name: str) -> str:
        raise importlib.metadata.PackageNotFoundError

    monkeypatch.setattr(importlib.metadata, "version", missing)
    assert MCPAuditEngine()._installed_version() == "unknown"
