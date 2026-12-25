"""Engine major 3 or later is not published until the rubric is recalibrated."""

from __future__ import annotations

import json

import pytest

from mcp_trust.api.web import _methodology_floor
from mcp_trust.catalog.runtime_snapshot import (
    CatalogSnapshotValidationError,
    parse_catalog_snapshot,
)
from mcp_trust.mcp_server import _METHODOLOGY
from mcp_trust.rubric import UNCALIBRATED_REASON, is_uncalibrated_engine
from tests.test_runtime_snapshot import _valid_snapshot


@pytest.mark.parametrize(
    ("version", "blocked"),
    [
        ("2.7.0", False),
        ("2", False),
        ("0.1.0", False),
        ("3.0.0", True),
        ("4.0.0", True),
        ("10.1", True),
        ("unknown", True),
        ("3rc1", True),
        ("mcp-audits 3.0.0", True),
        ("2.7.0rc1", True),
        (" 2.7.0", True),
        ("", True),
        (None, True),
        (3, True),
    ],
)
def test_only_clean_releases_at_or_below_the_calibrated_major_pass(
    version: object, blocked: bool
) -> None:
    assert is_uncalibrated_engine("mcpaudit", version) is blocked
    assert "not comparable" in UNCALIBRATED_REASON


def test_other_engines_are_not_judged_by_this_rubric() -> None:
    assert is_uncalibrated_engine("mcp-audit-trust", "3.0.0") is False
    assert is_uncalibrated_engine("stub", "unknown") is False


def test_snapshot_with_engine_3_record_is_refused() -> None:
    snapshot = _valid_snapshot()
    snapshot["servers"][0]["engine_version"] = "3.0.0"
    with pytest.raises(CatalogSnapshotValidationError) as raised:
        parse_catalog_snapshot(json.dumps(snapshot))
    assert "ENGINE_RUBRIC_UNCALIBRATED" in raised.value.reason_codes


def _floor(engine_version: str) -> str:
    return _methodology_floor(
        grade="D",
        engine_name="mcpaudit",
        engine_version=engine_version,
        scanned_str="2026-12-24",
        source_ref="@x/opaque",
        transparency_level="low",
    )


def test_spec_defaults_sentence_depends_on_engine_version() -> None:
    assert "inferred from spec defaults" in _floor("2.7.0")
    newer = _floor("3.0.0")
    assert "<strong>inferred from spec defaults</strong>" not in newer
    assert "not inferred from spec defaults" in newer
    assert "outside the calibrated rubric" in newer


def test_methodology_text_scopes_spec_defaults_to_older_engines() -> None:
    assert "before 3" in _METHODOLOGY
    assert "not counted as danger" in _METHODOLOGY


def test_whole_detail_page_makes_no_spec_default_claim_for_an_uncalibrated_record() -> None:
    from datetime import UTC, datetime

    from mcp_trust.api.web import render_detail
    from mcp_trust.core.models import (
        RiskSummary,
        ScanRecord,
        Server,
        ServerSource,
        SourceKind,
        TransparencyLevel,
        TrustGrade,
    )

    server = Server(
        slug="opaque",
        name="Opaque Server",
        description="",
        source=ServerSource(kind=SourceKind.NPM, reference="@x/opaque"),
        added_at=datetime.now(tz=UTC),
    )

    def page(version: str) -> str:
        record = ScanRecord(
            id="r",
            server_slug="opaque",
            engine_name="mcpaudit",
            engine_version=version,
            grade=TrustGrade.D,
            transparency=TransparencyLevel.LOW,
            risk=RiskSummary(composite=6.12, annotation_coverage=0.0),
            scanned_at=datetime.now(tz=UTC),
        )
        return render_detail(server, record, base_url="https://x.test", now=datetime.now(tz=UTC))

    for version in ("3.0.0", "unknown"):
        html = page(version).lower()
        assert "spec default" not in html.replace("not inferred from spec defaults", "")
        assert "inferred from defaults" not in html
        assert "inferred from spec defaults</strong>" not in html
    assert "inferred from defaults" in page("2.7.0").lower()


@pytest.mark.parametrize("name", ["MCPAudit", "mcpaudit ", " MCPAUDIT\t"])
def test_engine_name_spelling_does_not_slip_past_the_block(name: str) -> None:
    assert is_uncalibrated_engine(name, "3.0.0") is True
    assert is_uncalibrated_engine(name, "2.7.0") is False


@pytest.mark.parametrize("name", [None, 3, b"mcpaudit"])
def test_engine_name_that_is_not_text_counts_as_uncalibrated(name: object) -> None:
    assert is_uncalibrated_engine(name, "2.7.0") is True
