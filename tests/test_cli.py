"""Tests for the Typer CLI."""

from __future__ import annotations

import json
from unittest.mock import patch

import pytest
from typer.testing import CliRunner

from mcp_trust.cli.main import app

runner = CliRunner()


@pytest.fixture()
def db_path(tmp_path):
    """Path to a fresh temp database file."""
    return str(tmp_path / "test.db")


# ---------------------------------------------------------------------------
# seed
# ---------------------------------------------------------------------------


def test_seed_happy_path(db_path) -> None:
    result = runner.invoke(app, ["seed", "--db", db_path])
    assert result.exit_code == 0, result.output
    assert "Seeded" in result.output
    # Seed bundles the reference + scannable-archived cohorts; assert the reported
    # count matches the catalog source of truth rather than a magic number.
    import json
    import re
    from pathlib import Path

    seed_path = Path(__file__).resolve().parents[1] / "src/mcp_trust/catalog/seed_servers.json"
    expected = len(json.loads(seed_path.read_text(encoding="utf-8")))
    match = re.search(r"Seeded (\d+) server", result.output)
    assert match is not None
    assert int(match.group(1)) == expected


def test_seed_idempotent(db_path) -> None:
    """Running seed twice must not raise."""
    result1 = runner.invoke(app, ["seed", "--db", db_path])
    result2 = runner.invoke(app, ["seed", "--db", db_path])
    assert result1.exit_code == 0
    assert result2.exit_code == 0


# ---------------------------------------------------------------------------
# scan
# ---------------------------------------------------------------------------


def test_scan_after_seed(db_path) -> None:
    runner.invoke(app, ["seed", "--db", db_path])
    result = runner.invoke(app, ["scan", "--made-up", "mcp-reference-time", "--db", db_path])
    assert result.exit_code == 0, result.output
    # Output must mention the slug and a grade letter.
    output = result.output
    assert "mcp-reference-time" in output
    import re

    assert re.search(r"\b[ABCDF]\b", output), f"No grade letter found in: {output!r}"


def test_scan_persists_computed_transparency(db_path) -> None:
    runner.invoke(app, ["seed", "--db", db_path])
    result = runner.invoke(app, ["scan", "--made-up", "mcp-reference-time", "--db", db_path])
    assert result.exit_code == 0, result.output

    from mcp_trust.core.models import TransparencyLevel
    from mcp_trust.store.db import connect
    from mcp_trust.store.repository import ScanRepository

    record = ScanRepository(connect(db_path)).latest("mcp-reference-time")
    assert record is not None
    assert record.transparency == TransparencyLevel.LOW


def test_scan_writes_receipt_when_configured(db_path, tmp_path) -> None:
    runner.invoke(app, ["seed", "--db", db_path])
    receipts_dir = tmp_path / "receipts"

    result = runner.invoke(
        app,
        ["scan", "--made-up", "mcp-reference-time", "--db", db_path],
        env={
            "MCP_TRUST_RECEIPTS_DIR": str(receipts_dir),
            "MCP_TRUST_SANDBOX": "docker",
            "MCP_TRUST_SANDBOX_NETWORK": "none",
            "MCP_TRUST_SANDBOX_IMAGE": "mcp-trust-scan:test",
        },
    )

    assert result.exit_code == 0, result.output

    from mcp_trust.store.db import connect
    from mcp_trust.store.repository import ScanRepository

    record = ScanRepository(connect(db_path)).latest("mcp-reference-time")
    assert record is not None
    assert record.report_ref is not None
    assert "/" not in record.report_ref
    receipt_path = receipts_dir / record.report_ref
    assert receipt_path.exists()

    receipt = json.loads(receipt_path.read_text())
    assert receipt["scan_id"] == record.id
    assert receipt["server_slug"] == "mcp-reference-time"
    # StubEngine runs no container, so the receipt must NOT stamp the configured env
    # image as an image the scan actually ran in (honest provenance); the coarse
    # sandbox config env is still captured.
    assert "MCP_TRUST_SANDBOX_IMAGE" not in receipt["sandbox"]
    assert receipt["sandbox"]["MCP_TRUST_SANDBOX"] == "docker"


def test_scan_unknown_slug_exits_nonzero(db_path) -> None:
    runner.invoke(app, ["seed", "--db", db_path])
    result = runner.invoke(app, ["scan", "--made-up", "no-such-slug", "--db", db_path])
    assert result.exit_code != 0


def test_scan_without_seed_exits_nonzero(db_path) -> None:
    result = runner.invoke(app, ["scan", "--made-up", "mcp-reference-time", "--db", db_path])
    assert result.exit_code != 0


def test_scan_engine_failure_is_concise_and_nonzero(db_path) -> None:
    runner.invoke(app, ["seed", "--db", db_path])

    class SecretErrorEngine:
        def scan(self, source):  # noqa: ANN001
            raise RuntimeError("sentinel-secret-from-engine")

    with patch("mcp_trust.engine.factory.select_engine", return_value=SecretErrorEngine()):
        result = runner.invoke(app, ["scan", "--made-up", "mcp-reference-time", "--db", db_path])

    assert result.exit_code != 0
    assert "scan failed" in result.output.lower()
    assert "sentinel-secret-from-engine" not in result.output
    assert "Traceback" not in result.output


# ---------------------------------------------------------------------------
# check
# ---------------------------------------------------------------------------


def test_check_after_scan(db_path) -> None:
    runner.invoke(app, ["seed", "--db", db_path])
    runner.invoke(app, ["scan", "--made-up", "mcp-reference-time", "--db", db_path])
    result = runner.invoke(app, ["check", "--made-up", "mcp-reference-time", "--db", db_path])
    assert result.exit_code == 0, result.output
    import re

    assert re.search(r"\b[ABCDF]\b", result.output), f"No grade letter found in: {result.output!r}"


def test_check_no_scan_on_record(db_path) -> None:
    runner.invoke(app, ["seed", "--db", db_path])
    result = runner.invoke(app, ["check", "--made-up", "mcp-reference-time", "--db", db_path])
    # Non-zero exit so CI gates can distinguish "no record" from "found".
    assert result.exit_code == 1
    assert "No scan" in result.output or "no scan" in result.output.lower()


def test_check_seed_scan_check_full_loop(db_path) -> None:
    """Full happy-path: seed → scan → check."""
    r1 = runner.invoke(app, ["seed", "--db", db_path])
    assert r1.exit_code == 0

    r2 = runner.invoke(app, ["scan", "--made-up", "mcp-reference-git", "--db", db_path])
    assert r2.exit_code == 0

    r3 = runner.invoke(app, ["check", "--made-up", "mcp-reference-git", "--db", db_path])
    assert r3.exit_code == 0

    # Grade in check output must match grade in scan output.
    import re

    scan_grade = re.search(r"\b([ABCDF])\b", r2.output)
    check_grade = re.search(r"\b([ABCDF])\b", r3.output)
    assert scan_grade is not None
    assert check_grade is not None
    assert scan_grade.group(1) == check_grade.group(1)


# ---------------------------------------------------------------------------
# history
# ---------------------------------------------------------------------------


def test_history_after_scans(db_path) -> None:
    runner.invoke(app, ["seed", "--db", db_path])
    runner.invoke(app, ["scan", "--made-up", "mcp-reference-time", "--db", db_path])
    runner.invoke(app, ["scan", "--made-up", "mcp-reference-time", "--db", db_path])

    result = runner.invoke(app, ["history", "--made-up", "mcp-reference-time", "--db", db_path])
    assert result.exit_code == 0, result.output
    assert "2 scan(s)" in result.output
    assert "grade=" in result.output
    assert "engine=" in result.output


def test_history_respects_limit(db_path) -> None:
    runner.invoke(app, ["seed", "--db", db_path])
    runner.invoke(app, ["scan", "--made-up", "mcp-reference-time", "--db", db_path])
    runner.invoke(app, ["scan", "--made-up", "mcp-reference-time", "--db", db_path])

    result = runner.invoke(
        app, ["history", "--made-up", "mcp-reference-time", "--db", db_path, "--limit", "1"]
    )
    assert result.exit_code == 0, result.output
    assert "1 scan(s)" in result.output


def test_history_no_scans_exits_nonzero(db_path) -> None:
    runner.invoke(app, ["seed", "--db", db_path])
    result = runner.invoke(app, ["history", "--made-up", "mcp-reference-time", "--db", db_path])
    assert result.exit_code == 1
    assert "No scan" in result.output


def test_history_rejects_nonpositive_limit(db_path) -> None:
    """--limit 0 must be a usage error, not a false 'No scan on record'."""
    runner.invoke(app, ["seed", "--db", db_path])
    runner.invoke(app, ["scan", "--made-up", "mcp-reference-time", "--db", db_path])
    result = runner.invoke(
        app, ["history", "--made-up", "mcp-reference-time", "--db", db_path, "--limit", "0"]
    )
    assert result.exit_code != 0
    assert "No scan" not in result.output


# ---------------------------------------------------------------------------
# drift
# ---------------------------------------------------------------------------


def test_drift_single_server_reports_no_change_on_identical_stub_scans(db_path) -> None:
    runner.invoke(app, ["seed", "--db", db_path])
    runner.invoke(app, ["scan", "--made-up", "mcp-reference-time", "--db", db_path])
    runner.invoke(app, ["scan", "--made-up", "mcp-reference-time", "--db", db_path])

    result = runner.invoke(app, ["drift", "--made-up", "mcp-reference-time", "--db", db_path])
    assert result.exit_code == 0, result.output
    assert "no-change" in result.output


def test_drift_single_server_needs_two_scans(db_path) -> None:
    runner.invoke(app, ["seed", "--db", db_path])
    runner.invoke(app, ["scan", "--made-up", "mcp-reference-time", "--db", db_path])
    result = runner.invoke(app, ["drift", "--made-up", "mcp-reference-time", "--db", db_path])
    assert result.exit_code == 1
    assert "two scans" in result.output


def test_drift_corpus_wide_skips_single_scan_servers(db_path) -> None:
    runner.invoke(app, ["seed", "--db", db_path])
    runner.invoke(app, ["scan", "--made-up", "mcp-reference-time", "--db", db_path])
    runner.invoke(app, ["scan", "--made-up", "mcp-reference-time", "--db", db_path])
    runner.invoke(app, ["scan", "--made-up", "mcp-reference-git", "--db", db_path])  # only one scan

    result = runner.invoke(app, ["drift", "--made-up", "--db", db_path])
    assert result.exit_code == 0, result.output
    assert "Compared 1 server(s)" in result.output


def test_drift_json_report_shape(db_path) -> None:
    runner.invoke(app, ["seed", "--db", db_path])
    runner.invoke(app, ["scan", "--made-up", "mcp-reference-time", "--db", db_path])
    runner.invoke(app, ["scan", "--made-up", "mcp-reference-time", "--db", db_path])

    result = runner.invoke(app, ["drift", "--made-up", "--db", db_path, "--json"])
    assert result.exit_code == 0, result.output

    report = json.loads(result.output)
    assert report["compared"] == 1
    assert "generated_at" in report
    assert "skipped_single_scan" in report
    assert report["skipped_invalid"] == 0
    (drift_entry,) = report["drifts"]
    assert drift_entry["server_slug"] == "mcp-reference-time"
    assert drift_entry["cause"] == "no-change"
    # The stub engine captures no readback evidence, so the surface comparison
    # must be reported as unknown — never as unchanged.
    assert drift_entry["surface_comparison"] == "unknown"
    assert "summary" in drift_entry


def test_drift_corpus_skips_unreadable_history_and_reports_it(db_path) -> None:
    """One corrupt scan row must not poison the corpus-wide report."""
    runner.invoke(app, ["seed", "--db", db_path])
    runner.invoke(app, ["scan", "--made-up", "mcp-reference-time", "--db", db_path])
    runner.invoke(app, ["scan", "--made-up", "mcp-reference-time", "--db", db_path])

    from mcp_trust.store.db import connect

    conn = connect(db_path)
    conn.execute(
        "INSERT INTO scans (id, server_slug, engine_name, engine_version, grade,"
        " transparency, risk_json, findings_json, scanned_at)"
        " VALUES ('synthetic-secret-one', 'mcp-reference-git', 'stub', '0.1.0', 'B', 'high',"
        " '{\"token\":\"synthetic-secret\"', '[]', '2026-07-01T00:00:00+00:00')"
    )
    conn.execute(
        "INSERT INTO scans (id, server_slug, engine_name, engine_version, grade,"
        " transparency, risk_json, findings_json, scanned_at)"
        " VALUES ('synthetic-secret-two', 'mcp-reference-git', 'stub', '0.1.0', 'B', 'high',"
        " '{\"token\":\"synthetic-secret\"', '[]', '2026-07-02T00:00:00+00:00')"
    )
    conn.commit()
    conn.close()

    result = runner.invoke(app, ["drift", "--made-up", "--db", db_path, "--json"])
    assert result.exit_code == 0, result.output

    # WARN goes to stderr; stdout must stay pure JSON.
    report = json.loads(result.stdout)
    assert report["compared"] == 1
    assert report["skipped_invalid"] == 1
    (drift_entry,) = report["drifts"]
    assert drift_entry["server_slug"] == "mcp-reference-time"
    assert "synthetic-secret" not in result.stdout
    assert "synthetic-secret" not in result.stderr


# ---------------------------------------------------------------------------
# build-site
# ---------------------------------------------------------------------------


def test_build_site_after_seed_and_scan(db_path, tmp_path) -> None:
    runner.invoke(app, ["seed", "--db", db_path])
    runner.invoke(app, ["scan", "--made-up", "mcp-reference-time", "--db", db_path])
    out = tmp_path / "site"

    result = runner.invoke(
        app,
        ["build-site", "--db", db_path, "--out", str(out), "--base-url", "https://example.test"],
    )
    assert result.exit_code == 0, result.output

    index = out / "index.html"
    assert index.is_file()
    assert (out / "ui" / "servers" / "mcp-reference-time" / "index.html").is_file()
    # Stub-scanned data must be labelled as demo on the generated site.
    assert "DEMO DATA" in index.read_text(encoding="utf-8")


def test_build_site_reports_counts(db_path, tmp_path) -> None:
    runner.invoke(app, ["seed", "--db", db_path])
    out = tmp_path / "site"
    result = runner.invoke(
        app,
        ["build-site", "--db", db_path, "--out", str(out), "--base-url", "https://example.test"],
    )
    assert result.exit_code == 0, result.output
    # Reports the seeded server count (catalog source of truth); none scanned here.
    from mcp_trust.catalog.seed import load_seed

    assert f"{len(load_seed())} server(s)" in result.output
    assert "0 scanned" in result.output


def test_build_site_warns_on_placeholder_base_url(db_path, tmp_path) -> None:
    runner.invoke(app, ["seed", "--db", db_path])
    out = tmp_path / "site"
    # No --base-url → falls back to the placeholder default, which must warn.
    result = runner.invoke(app, ["build-site", "--db", db_path, "--out", str(out)])
    assert result.exit_code == 0, result.output
    assert "placeholder" in result.output.lower()
