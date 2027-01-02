"""A stand-in grade must never look like a real one, on any output.

The stub engine derives its numbers from a hash of the source reference. Each test
here covers one place such a grade can come out: the command line refuses it
unless asked, and every output that carries it says so.
"""

from __future__ import annotations

import gc
import json
import sqlite3
import weakref
from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from mcp_trust.api.app import create_app
from mcp_trust.api.web import render_detail
from mcp_trust.cli import main as cli
from mcp_trust.cli.main import app
from mcp_trust.core.drift import (
    DriftCause,
    DriftReport,
    ScanDrift,
    corpus_history_totals,
    diff,
    grade_timeline,
    latest_grade_change,
)
from mcp_trust.core.models import (
    RiskSummary,
    ScanRecord,
    TransparencyLevel,
    TrustGrade,
)
from mcp_trust.receipts import build_scan_receipt
from mcp_trust.site.generator import generate_site
from mcp_trust.store.db import connect
from mcp_trust.store.repository import ScanRepository, ServerRepository

NOTICE = "made up, for trying out only"
SLUG = "mcp-reference-filesystem"
runner = CliRunner()


def _run(db: str, *args: str, env: dict[str, str] | None = None):
    env = {"MCP_TRUST_ENGINE": "", "MCP_TRUST_RECEIPTS_DIR": ""} | (env or {})
    return runner.invoke(app, [*args, "--db", db], env=env)


@pytest.fixture()
def db(tmp_path: Path) -> str:
    path = str(tmp_path / "test.db")
    assert _run(path, "seed").exit_code == 0
    return path


@pytest.fixture()
def scanned(db: str) -> str:
    """Two made-up scans on record, the least ``drift`` can compare."""
    for _ in range(2):
        result = _run(db, "scan", SLUG, "--made-up")
        assert result.exit_code == 0, result.output
    return db


def _rows(output: str) -> list[str]:
    return [line for line in output.splitlines() if line.strip()]


def _assert_refused(result) -> None:
    assert result.exit_code == 2, result.output
    assert "--made-up" in result.output
    assert "Grade" not in result.output and "grade=" not in result.output


def test_scan_refuses_without_a_real_engine(db: str) -> None:
    result = _run(db, "scan", SLUG)
    _assert_refused(result)
    assert "pip install 'mcp-trust[engine]'" in result.output
    assert len(_rows(result.output)) == 1
    assert _run(db, "check", SLUG).exit_code == 1  # nothing was stored


def test_an_environment_variable_is_not_asking(db: str) -> None:
    _assert_refused(_run(db, "scan", SLUG, env={"MCP_TRUST_ENGINE": "stub"}))


@pytest.mark.parametrize("flags", [["--made-up"], ["--engine", "stub"]])
def test_scan_text_says_made_up_on_every_row(db: str, flags: list[str]) -> None:
    result = _run(db, "scan", SLUG, *flags)
    assert result.exit_code == 0, result.output
    rows = _rows(result.output)
    assert len(rows) >= 2
    assert all(NOTICE in row for row in rows), result.output


def test_made_up_cannot_be_combined_with_the_real_engine(db: str) -> None:
    assert _run(db, "scan", SLUG, "--made-up", "--engine", "mcpaudit").exit_code != 0


def test_check_text(scanned: str) -> None:
    _assert_refused(_run(scanned, "check", SLUG))
    result = _run(scanned, "check", SLUG, "--made-up")
    assert result.exit_code == 0, result.output
    assert all(NOTICE in row for row in _rows(result.output)), result.output


def test_history_text(scanned: str) -> None:
    _assert_refused(_run(scanned, "history", SLUG))
    result = _run(scanned, "history", SLUG, "--made-up")
    assert result.exit_code == 0, result.output
    rows = _rows(result.output)
    assert len(rows) == 4  # notice, title, two scans
    assert NOTICE in rows[0]
    assert all(NOTICE in row for row in rows if "grade=" in row), result.output


def test_drift_text(scanned: str) -> None:
    _assert_refused(_run(scanned, "drift", SLUG))
    _assert_refused(_run(scanned, "drift"))
    result = _run(scanned, "drift", SLUG, "--made-up")
    assert result.exit_code == 0, result.output
    assert all(NOTICE in row for row in _rows(result.output)), result.output


def test_drift_json(scanned: str) -> None:
    _assert_refused(_run(scanned, "drift", "--json"))
    result = _run(scanned, "drift", "--json", "--made-up")
    assert result.exit_code == 0, result.output
    assert NOTICE in result.output.splitlines()[1]  # the line after "{"
    report = json.loads(result.output)
    assert report["notice"] == NOTICE
    assert [entry["notice"] for entry in report["drifts"]] == [NOTICE]


def test_receipt_json(db: str, tmp_path: Path) -> None:
    receipts = tmp_path / "receipts"
    result = _run(db, "scan", SLUG, "--made-up", env={"MCP_TRUST_RECEIPTS_DIR": str(receipts)})
    assert result.exit_code == 0, result.output
    [receipt] = receipts.glob("*.json")
    assert json.loads(receipt.read_text())["caveats"][0].startswith(NOTICE)
    # Refresh builds on the unchanged builder, so what it checks old files against is too.
    record = ScanRepository(connect(db)).latest(SLUG)
    server = ServerRepository(connect(db)).get(SLUG)
    assert record is not None and server is not None
    assert not any(NOTICE in said for said in build_scan_receipt(server, record)["caveats"])


def test_static_site_badge_and_pages(scanned: str, tmp_path: Path) -> None:
    out = tmp_path / "site"
    generate_site(connect(scanned), out, base_url="https://example.invalid")
    badge = json.loads((out / "servers" / SLUG / "badge.json").read_text())
    assert badge["message"].startswith(f"{NOTICE}: ")
    assert badge["message"].endswith("(demo)")  # the release readback forbids this
    row = (out / "index.html").read_text().split(f"/ui/servers/{SLUG}")[1]
    assert NOTICE in row.split("</tr>")[0]
    detail = (out / "ui" / "servers" / SLUG / "index.html").read_text()
    rows = detail.split("Grade history")[1].split("<tbody>")[1].split("</tbody>")[0]
    assert rows.count(NOTICE) == 2  # one per made-up scan


def test_api_json_and_live_badge(db: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MCP_TRUST_ALLOW_UNAUTHENTICATED_STUB_SCANS", "1")
    monkeypatch.delenv("MCP_TRUST_ENGINE", raising=False)
    monkeypatch.delenv("MCP_TRUST_PUBLIC_READONLY", raising=False)
    client = TestClient(create_app(conn=connect(db), masked_slugs=set()))

    assert client.post(f"/servers/{SLUG}/scan").json()["notice"] == NOTICE
    assert client.get(f"/servers/{SLUG}").json()["latest_scan"]["notice"] == NOTICE
    listed = {row["slug"]: row for row in client.get("/servers").json()}
    assert listed[SLUG]["notice"] == NOTICE
    assert "notice" not in listed["mcp-reference-time"]  # unscanned: nothing made up
    message = client.get(f"/servers/{SLUG}/badge.json").json()["message"]
    assert message.startswith(f"{NOTICE}: ")


def _record(slug: str, ident: str, engine: str, grade: TrustGrade, day: int) -> ScanRecord:
    return ScanRecord(
        id=ident,
        server_slug=slug,
        engine_name=engine,
        engine_version="2.7.0",  # a release the grading scale covers
        grade=grade,
        risk=RiskSummary(composite=1.0),
        scanned_at=datetime(2026, 12, day, tzinfo=UTC),
    )


@pytest.mark.parametrize(
    ("engines", "changed"),
    [
        (("stub", "mcpaudit"), False),
        (("mcpaudit", "stub"), False),
        (("stub", "mcpaudit", "mcpaudit"), False),
        (("mcpaudit", "stub", "mcpaudit"), True),
    ],
)
def test_no_grade_change_is_read_from_a_made_up_scan(
    db: str, engines: tuple[str, ...], changed: bool
) -> None:
    """Oldest first. Stand-in scans are graded A, real ones F then D."""
    repo = ScanRepository(connect(db))
    real = iter([TrustGrade.F, TrustGrade.D if changed else TrustGrade.F])
    for day, engine in enumerate(engines, start=1):
        grade = TrustGrade.A if engine == "stub" else next(real, TrustGrade.F)
        repo.record(_record(SLUG, f"s{day}", engine, grade, day))
    client = TestClient(create_app(conn=connect(db), masked_slugs=set()))
    change = client.get(f"/servers/{SLUG}").json()["grade_change"]
    assert (change is None) is not changed
    if change:
        assert (change["previous_grade"], change["current_grade"]) == ("F", "D")


def test_history_limit_reads_nothing_it_does_not_show(db: str) -> None:
    conn = connect(db)
    repo = ScanRepository(conn)
    repo.record(_record(SLUG, "old", "stub", TrustGrade.A, 1))
    repo.record(_record(SLUG, "new", "mcpaudit", TrustGrade.B, 2))
    with conn:
        conn.execute("UPDATE scans SET risk_json = 'broken' WHERE id = 'old'")
    for flags in ([], ["--made-up"]):
        result = _run(db, "history", SLUG, "--limit", "1", *flags)
        assert result.exit_code == 0, result.output
        assert "grade=B" in result.output


@pytest.mark.parametrize("name", ["stub", "STUB", "\tSTUB\t", "stub\u00a0"])
def test_every_surface_reads_the_engine_name_the_same_way(db: str, name: str) -> None:
    repo = ScanRepository(connect(db))
    repo.record(_record(SLUG, "padded", name, TrustGrade.A, 1))
    _assert_refused(_run(db, "check", SLUG))
    _assert_refused(_run(db, "history", SLUG))
    assert repo.count_made_up(SLUG) == 1
    assert grade_timeline(repo.history(SLUG))[0].made_up


def test_a_made_up_scan_is_listed_and_never_compared(db: str) -> None:
    repo = ScanRepository(connect(db))
    repo.record(_record(SLUG, "a", "mcpaudit", TrustGrade.F, 1))
    repo.record(_record(SLUG, "b", "stub", TrustGrade.A, 2))
    repo.record(_record(SLUG, "c", "mcpaudit", TrustGrade.D, 3))
    timeline = grade_timeline(repo.history(SLUG))
    assert [entry.grade_changed for entry in timeline] == [False, False, True]
    totals = corpus_history_totals([repo.history(SLUG)])
    assert (totals.scans, totals.compared_pairs, totals.grade_changes) == (2, 1, 1)
    assert totals.grade_changes_with_engine_change == 0


def test_a_made_up_page_claims_no_inspection(db: str) -> None:
    assert _run(db, "scan", SLUG, "--made-up").exit_code == 0
    record = ScanRepository(connect(db)).latest(SLUG)
    assert record is not None
    record = record.model_copy(
        update={"grade": TrustGrade.D, "transparency": TransparencyLevel.LOW}
    )
    server = ServerRepository(connect(db)).get(SLUG)
    assert server is not None
    page = render_detail(server, record, base_url="https://example.invalid")
    for claim in (
        "as distributed",
        "detected or inferred",
        "spec defaults",
        "automated scan",
        "Low transparency:",
    ):
        assert claim not in page
    assert f"Findings ({NOTICE})" in page and "no server was scanned" in page.casefold()
    masked = render_detail(server, record, base_url="https://example.invalid", masked=True)
    assert "as distributed" not in masked and f"This is {NOTICE}" in masked


def test_the_drift_report_keeps_its_notice_when_read_back(scanned: str) -> None:
    result = _run(scanned, "drift", SLUG, "--json", "--made-up")
    again = DriftReport.model_validate_json(result.output).model_dump_json()
    report = json.loads(again)
    assert report["notice"] == NOTICE and report["drifts"][0]["notice"] == NOTICE


@pytest.mark.parametrize("engines", [("stub", "mcpaudit"), ("mcpaudit", "stub")])
def test_one_observed_scan_is_not_called_stable(db: str, engines: tuple[str, str]) -> None:
    repo = ScanRepository(connect(db))
    for day, engine in enumerate(engines, start=1):
        repo.record(_record(SLUG, f"o{day}", engine, TrustGrade.B, day))
    server = ServerRepository(connect(db)).get(SLUG)
    assert server is not None
    history = repo.history(SLUG)
    page = render_detail(server, history[0], base_url="https://example.invalid", history=history)
    assert "too few observed scans to compare" in page
    assert "has not changed" not in page


# ---------------------------------------------------------------------------
# One place decides which scan is real; every command uses it
# ---------------------------------------------------------------------------


def _mixed(db: str) -> None:
    """Real F, then a stand-in A, then real D: the only true movement is F to D."""
    repo = ScanRepository(connect(db))
    repo.record(_record(SLUG, "a", "mcpaudit", TrustGrade.F, 1))
    repo.record(_record(SLUG, "b", "stub", TrustGrade.A, 2))
    repo.record(_record(SLUG, "c", "mcpaudit", TrustGrade.D, 3))


@pytest.mark.parametrize("flags", [[], ["--made-up"]])
@pytest.mark.parametrize("target", [[SLUG], []])
def test_drift_compares_the_two_latest_real_scans(
    db: str, target: list[str], flags: list[str]
) -> None:
    _mixed(db)
    result = _run(db, "drift", *target, "--json", *flags)
    assert result.exit_code == 0, result.output
    report = json.loads(result.output)
    [entry] = report["drifts"]
    assert (entry["previous_scan_id"], entry["current_scan_id"]) == ("a", "c")
    assert "notice" not in report and "notice" not in entry
    text = _run(db, "drift", *target, *flags)
    assert "F -> D" in text.output and NOTICE not in text.output


def test_one_real_scan_is_never_paired_with_a_made_up_one(db: str) -> None:
    repo = ScanRepository(connect(db))
    repo.record(_record(SLUG, "a", "mcpaudit", TrustGrade.F, 1))
    repo.record(_record(SLUG, "b", "stub", TrustGrade.A, 2))
    for flags in ([], ["--made-up"]):
        result = _run(db, "drift", SLUG, "--json", *flags)
        assert result.exit_code != 0, result.output
        assert "F -> A" not in result.output and "previous_grade" not in result.output


def test_a_newer_made_up_scan_does_not_move_a_real_comparison(db: str) -> None:
    repo = ScanRepository(connect(db))
    repo.record(_record(SLUG, "a", "mcpaudit", TrustGrade.F, 1))
    repo.record(_record(SLUG, "b", "mcpaudit", TrustGrade.D, 2))
    repo.record(_record(SLUG, "c", "stub", TrustGrade.A, 3))
    repo.record(_record(SLUG, "d", "stub", TrustGrade.B, 4))
    result = _run(db, "drift", SLUG, "--json", "--made-up")
    assert result.exit_code == 0, result.output
    [entry] = json.loads(result.output)["drifts"]
    assert (entry["previous_scan_id"], entry["current_scan_id"]) == ("a", "b")
    assert NOTICE not in result.output


def test_a_server_with_only_made_up_scans_compares_them_only_when_asked(db: str) -> None:
    repo = ScanRepository(connect(db))
    repo.record(_record(SLUG, "a", "stub", TrustGrade.F, 1))
    repo.record(_record(SLUG, "b", "stub", TrustGrade.A, 2))
    for target in ([SLUG], []):
        _assert_refused(_run(db, "drift", *target, "--json"))
        shown = _run(db, "drift", *target, "--json", "--made-up")
        assert shown.exit_code == 0, shown.output
        report = json.loads(shown.output)
        assert report["notice"] == NOTICE and report["drifts"][0]["notice"] == NOTICE


def test_an_engine_name_stored_as_bytes_is_still_made_up(db: str) -> None:
    conn = connect(db)
    repo = ScanRepository(conn)
    repo.record(_record(SLUG, "a", "stub", TrustGrade.A, 1))
    with conn:
        conn.execute("UPDATE scans SET engine_name = CAST(engine_name AS BLOB)")
    assert repo.count_made_up(SLUG) == 1
    assert repo.history(SLUG, made_up=False) == []
    _assert_refused(_run(db, "history", SLUG))
    _assert_refused(_run(db, "check", SLUG))


def test_the_refusal_promises_no_isolation_for_a_remote_server(db: str) -> None:
    said = _run(db, "scan", SLUG).output
    assert "local server you do not trust" in said
    assert "does not isolate a remote endpoint" in said


# ---------------------------------------------------------------------------
# One read, one test of whether two scans may be compared
# ---------------------------------------------------------------------------


def _at(version: str, record: ScanRecord) -> ScanRecord:
    return record.model_copy(update={"engine_version": version})


@pytest.mark.parametrize("flags", [[], ["--made-up"]])
def test_two_scales_are_never_compared(db: str, flags: list[str]) -> None:
    repo = ScanRepository(connect(db))
    repo.record(_record(SLUG, "a", "mcpaudit", TrustGrade.F, 1))
    repo.record(_record(SLUG, "b", "stub", TrustGrade.A, 2))
    repo.record(_at("3.0.0", _record(SLUG, "c", "mcpaudit", TrustGrade.D, 3)))
    named = _run(db, "drift", SLUG, "--json", *flags)
    assert named.exit_code == 1, named.output
    assert "3.0.0" in named.output and "not calibrated" in named.output
    assert "previous_grade" not in named.output
    report = json.loads(_run(db, "drift", "--json", *flags).output)
    assert report["drifts"] == [] and "3.0.0" in report["not_compared"][SLUG]
    assert "not compared" in _run(db, "drift", *flags).output


def test_a_real_scan_saved_mid_command_is_not_labelled_made_up(
    db: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = ScanRepository(connect(db))
    repo.record(_record(SLUG, "a", "stub", TrustGrade.F, 1))
    repo.record(_record(SLUG, "b", "stub", TrustGrade.A, 2))
    reads: list[str] = []
    opened = cli.connect

    def watched(path: str) -> sqlite3.Connection:
        conn = opened(path)

        def on_statement(sql: str) -> None:
            if sql.lstrip().startswith("SELECT") and "FROM scans" in sql:
                reads.append(sql)
                if len(reads) == 2:
                    late = _record(SLUG, "real", "mcpaudit", TrustGrade.D, 3)
                    ScanRepository(opened(path)).record(late)

        conn.set_trace_callback(on_statement)
        return conn

    monkeypatch.setattr(cli, "connect", watched)
    result = _run(db, "drift", SLUG, "--json", "--made-up")
    assert result.exit_code == 0, result.output
    assert len(reads) == 1 and '"real"' not in result.output


def test_an_unreadable_old_name_beside_two_good_scans_stops_nothing(db: str) -> None:
    conn = connect(db)
    repo = ScanRepository(conn)
    repo.record(_record(SLUG, "old", "mcpaudit", TrustGrade.A, 1))
    repo.record(_record(SLUG, "a", "mcpaudit", TrustGrade.F, 2))
    repo.record(_record(SLUG, "b", "mcpaudit", TrustGrade.D, 3))
    with conn:
        conn.execute("UPDATE scans SET engine_name = CAST(X'ff' AS TEXT) WHERE id = 'old'")
    for target in ([SLUG], []):
        result = _run(db, "drift", *target, "--json")
        assert result.exit_code == 0, result.output
        [entry] = json.loads(result.output)["drifts"]
        assert (entry["previous_scan_id"], entry["current_scan_id"]) == ("a", "b")
    assert repo.count_made_up(SLUG) == 0

    # Among the two newest it is that server's alone that cannot be read.
    with conn:
        conn.execute("UPDATE scans SET engine_name = CAST(X'ff' AS TEXT) WHERE id = 'b'")
    result = _run(db, "drift", "--json")
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["skipped_invalid"] == 1


@pytest.mark.parametrize("encoding", ["UTF-16le", "UTF-16be"])
def test_a_database_stored_as_utf_16_still_says_what_is_made_up(
    tmp_path: Path, encoding: str
) -> None:
    path = str(tmp_path / "wide.db")
    conn = sqlite3.connect(path)
    conn.execute(f"PRAGMA encoding = '{encoding}'")
    conn.execute("CREATE TABLE marker (x)")
    conn.commit()
    conn.close()
    assert _run(path, "seed").exit_code == 0
    assert _run(path, "scan", SLUG, "--made-up").exit_code == 0
    for command in (["check", SLUG], ["history", SLUG], ["drift", SLUG]):
        _assert_refused(_run(path, *command))
    client = TestClient(create_app(conn=connect(path), masked_slugs=set()))
    assert client.get(f"/servers/{SLUG}").json()["latest_scan"]["notice"] == NOTICE
    assert NOTICE in client.get(f"/servers/{SLUG}/badge.json").json()["message"]
    assert client.get("/servers").status_code == 200


def test_a_database_without_the_later_columns_is_still_read(db: str) -> None:
    conn = connect(db)
    repo = ScanRepository(conn)
    repo.record(_record(SLUG, "a", "mcpaudit", TrustGrade.F, 1))
    repo.record(_record(SLUG, "b", "mcpaudit", TrustGrade.D, 2))
    for column in ("evidence_json", "sandbox_image"):
        conn.execute(f"ALTER TABLE scans DROP COLUMN {column}")
    conn.commit()
    older = ScanRepository(conn)
    assert [scan.id for scan in older.history(SLUG)] == ["b", "a"]
    assert older.latest_all()[SLUG].id == "b"
    assert [scan.id for scan in older.newest_two(SLUG)] == ["b", "a"]


@pytest.mark.parametrize("column", ["engine_name", "risk_json", "grade"])
def test_an_unreadable_record_is_never_quoted(db: str, column: str) -> None:
    conn = connect(db)
    ScanRepository(conn).record(_record(SLUG, "a", "mcpaudit", TrustGrade.F, 1))
    ScanRepository(conn).record(_record(SLUG, "b", "mcpaudit", TrustGrade.D, 2))
    with conn:
        conn.execute(
            f"UPDATE scans SET {column} = CAST(X'7365637265742D6D61726BFF' AS TEXT) WHERE id = 'b'"
        )
    for target in ([SLUG], []):
        result = _run(db, "drift", *target)
        assert result.exit_code == (1 if target else 0), result.output
        assert "secret-mark" not in result.output and "unreadable" in result.output


def test_an_older_unreadable_column_stands_in_nobodys_way(db: str) -> None:
    conn = connect(db)
    repo = ScanRepository(conn)
    repo.record(_record(SLUG, "old", "mcpaudit", TrustGrade.A, 1))
    repo.record(_record(SLUG, "a", "mcpaudit", TrustGrade.F, 2))
    repo.record(_record(SLUG, "b", "mcpaudit", TrustGrade.D, 3))
    with conn:
        conn.execute("UPDATE scans SET findings_json = CAST(X'ff' AS TEXT) WHERE id = 'old'")
    result = _run(db, "drift", SLUG, "--json")
    assert result.exit_code == 0, result.output
    assert json.loads(result.output)["drifts"][0]["current_scan_id"] == "b"


def test_an_endless_version_number_costs_no_other_server_its_result(db: str) -> None:
    repo = ScanRepository(connect(db))
    repo.record(_record(SLUG, "a", "mcpaudit", TrustGrade.F, 1))
    repo.record(_record(SLUG, "b", "mcpaudit", TrustGrade.D, 2))
    other = "mcp-reference-time"
    repo.record(_record(other, "c", "mcpaudit", TrustGrade.A, 1))
    repo.record(_at("9" * 4301, _record(other, "d", "mcpaudit", TrustGrade.A, 2)))
    result = _run(db, "drift", "--json")
    assert result.exit_code == 0, result.output
    report = json.loads(result.output)
    assert report["compared"] == 1 and other in report["not_compared"]


def test_a_repository_does_not_keep_its_connection_alive(db: str) -> None:
    conn = connect(db)
    repo = ScanRepository(conn)
    held = weakref.ref(repo)
    del repo
    gc.collect()
    assert held() is None


def test_a_column_called_made_up_hides_nothing(scanned: str) -> None:
    conn = connect(scanned)
    with conn:
        conn.execute("ALTER TABLE scans ADD COLUMN made_up INTEGER DEFAULT 0")
    _assert_refused(_run(scanned, "drift", SLUG))
    assert NOTICE in _run(scanned, "drift", SLUG, "--made-up").output


def test_no_output_moves_a_grade_across_scales(db: str, tmp_path: Path) -> None:
    repo = ScanRepository(connect(db))
    repo.record(_record(SLUG, "a", "imported-card", TrustGrade.F, 1))
    repo.record(_record(SLUG, "b", "stub", TrustGrade.A, 2))
    repo.record(_record(SLUG, "c", "mcpaudit", TrustGrade.D, 3))
    history = repo.history(SLUG)
    assert latest_grade_change(history) is None
    assert grade_timeline(history)[-1].not_compared
    assert corpus_history_totals([history]).compared_pairs == 0
    assert _run(db, "drift", SLUG).exit_code == 1
    client = TestClient(create_app(conn=connect(db), masked_slugs=set()))
    assert client.get(f"/servers/{SLUG}").json()["grade_change"] is None
    page = client.get(f"/ui/servers/{SLUG}").text
    assert "Not compared" in page and "The grade changed" not in page
    assert "The grade has not changed" not in page


def test_no_change_is_laid_beside_a_newer_made_up_grade(db: str) -> None:
    repo = ScanRepository(connect(db))
    repo.record(_record(SLUG, "a", "mcpaudit", TrustGrade.D, 1))
    repo.record(_record(SLUG, "b", "mcpaudit", TrustGrade.F, 2))
    repo.record(_record(SLUG, "c", "stub", TrustGrade.A, 3))
    client = TestClient(create_app(conn=connect(db), masked_slugs=set()))
    assert client.get(f"/servers/{SLUG}").json()["grade_change"] is None


def test_spellings_of_one_engine_name_are_one_scale() -> None:
    older = _record(SLUG, "a", "mcpaudit", TrustGrade.F, 1)
    newer = _record(SLUG, "b", " MCPAudit ", TrustGrade.D, 2)
    result = diff(older, newer)
    assert isinstance(result, ScanDrift) and not result.engine_changed
    assert result.current_engine.startswith(" MCPAudit ")  # shown as stored


def test_a_column_with_a_quotation_mark_breaks_no_read(db: str) -> None:
    conn = connect(db)
    repo = ScanRepository(conn)
    repo.record(_record(SLUG, "a", "mcpaudit", TrustGrade.F, 1))
    with conn:
        conn.execute('ALTER TABLE scans ADD COLUMN "odd""name" TEXT')
    assert [scan.id for scan in repo.history(SLUG)] == ["a"]
    assert [scan.id for scan in repo.newest_two(SLUG)] == ["a"]
    assert repo.latest(SLUG) is not None and SLUG in repo.latest_all()


def test_a_comparison_of_made_up_scans_says_so_itself() -> None:
    older = _record(SLUG, "a", "stub", TrustGrade.F, 1)
    result = diff(older, _record(SLUG, "b", "stub", TrustGrade.A, 2))
    assert isinstance(result, ScanDrift) and result.notice == NOTICE
    report = DriftReport(
        generated_at=datetime(2026, 12, 3, tzinfo=UTC),
        compared=1,
        skipped_single_scan=0,
        drifts=[result],
    )
    assert report.notice == NOTICE


def test_engine_versions_are_compared_in_the_same_form_as_names() -> None:
    older = _at("v1", _record(SLUG, "a", "imported-card", TrustGrade.F, 1))
    newer = _at(" V1 ", _record(SLUG, "b", "Imported-Card", TrustGrade.D, 2))
    result = diff(older, newer)
    assert isinstance(result, ScanDrift) and not result.engine_changed
    assert result.cause is not DriftCause.ENGINE_CHANGED
    assert corpus_history_totals([[newer, older]]).grade_changes_with_engine_change == 0


@pytest.mark.parametrize(
    ("args", "env"),
    [
        (["--engine", "STUB"], {}),
        (["--engine", "mcpadit"], {}),
        ([], {"MCP_TRUST_ENGINE": "STUB"}),
    ],
)
def test_an_unknown_engine_leaves_no_database_behind(
    tmp_path: Path, args: list[str], env: dict[str, str]
) -> None:
    path = tmp_path / "new.db"
    result = _run(str(path), "scan", SLUG, *args, env=env)
    assert result.exit_code == 2, result.output
    assert "unknown engine" in result.output and not path.exists()
