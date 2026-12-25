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
from mcp_trust.rubric import UNCALIBRATED_REASON, engine_major, is_uncalibrated_engine
from tests.test_runtime_snapshot import _valid_snapshot


@pytest.mark.parametrize(
    ("version", "major", "blocked"),
    [("2.7.0", 2, False), ("3.0.0", 3, True), ("4.0.0", 4, True), ("10.1", 10, True)],
)
def test_engine_major_and_block(version: str, major: int, blocked: bool) -> None:
    assert engine_major(version) == major
    assert is_uncalibrated_engine(version) is blocked


@pytest.mark.parametrize("version", ["unknown", "", None, 3])
def test_unreadable_engine_version_is_not_treated_as_a_known_major(version: object) -> None:
    assert engine_major(version) is None
    assert is_uncalibrated_engine(version) is False
    assert "not comparable" in UNCALIBRATED_REASON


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
    assert "inferred from spec defaults" not in newer
    assert "does not count missing labels as danger" in newer


def test_methodology_text_scopes_spec_defaults_to_older_engines() -> None:
    assert "before 3" in _METHODOLOGY
    assert "not counted as danger" in _METHODOLOGY
