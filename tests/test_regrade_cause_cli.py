"""The cause table command line."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from mcp_trust.regrade import baseline as bl
from mcp_trust.regrade import cause_cli

FIX = Path(__file__).parent / "fixtures" / "regrade"


def receipt(server: str) -> dict[str, Any]:
    return json.loads((FIX / "recorded" / f"{server}.json").read_text(encoding="utf-8"))


def test_command_builds_the_table_and_never_overwrites(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    recorded = str(FIX / "recorded")
    out = tmp_path / "table.md"
    args = ["--old-receipts", recorded, "--old-label", "v2_7"]
    args += ["--new-receipts", recorded, "--new-label", "v3_0", "--out", str(out)]
    assert cause_cli.main(args) == 0
    text = out.read_text(encoding="utf-8")
    assert (
        text.startswith("**Not for publication.**")
        and "| made-up-clock | B | not comparable" in text
    )
    assert cause_cli.main(args) == 1 and out.read_text(encoding="utf-8") == text


def test_command_with_the_july_baseline_shows_every_entry_as_not_tested(tmp_path: Path) -> None:
    out = tmp_path / "table.md"
    code = cause_cli.main(["--new-receipts", str(tmp_path), "--out", str(out)])
    rows = [r for r in out.read_text(encoding="utf-8").splitlines() if r.startswith("| ")][1:]
    assert code == 0 and len(rows) == 23
    assert all("| not tested |" in r and "Not tested:" in r for r in rows)


def test_command_fails_on_a_receipt_for_another_server(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    wrong = receipt("made-up-sql")
    (tmp_path / "made-up-clock.json").write_text(json.dumps(wrong), encoding="utf-8")
    out = tmp_path / "t.md"
    code = cause_cli.main(
        [
            "--old-receipts",
            str(FIX / "recorded"),
            "--old-label",
            "v2_7",
            "--new-receipts",
            str(tmp_path),
            "--new-label",
            "v2_7",
            "--out",
            str(out),
        ]
    )
    assert code == 1 and not out.exists() and "belongs to" in capsys.readouterr().out


def test_a_missing_folder_stops_the_command(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "t.md"
    assert cause_cli.main(["--new-receipts", str(tmp_path / "nope"), "--out", str(out)]) == 1
    assert "not a folder" in capsys.readouterr().out and not out.exists()


def test_receipts_that_match_no_earlier_entry_are_named(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "stray-entry.json").write_text("{}", encoding="utf-8")
    out = tmp_path / "t.md"
    assert cause_cli.main(["--new-receipts", str(tmp_path), "--out", str(out)]) == 1
    text = capsys.readouterr().out
    assert "stray-entry.json" in text and not out.exists()


def test_broken_receipts_give_a_message_not_a_traceback(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    recorded = str(FIX / "recorded")
    for broken in ("not json", "[]", '{"schema": 5}', "null"):
        folder = tmp_path / str(abs(hash(broken)))
        folder.mkdir()
        (folder / "made-up-clock.json").write_text(broken, encoding="utf-8")
        out = tmp_path / f"{folder.name}.md"
        args = ["--old-receipts", recorded, "--old-label", "v2_7", "--new-receipts", str(folder)]
        assert cause_cli.main([*args, "--new-label", "v2_7", "--out", str(out)]) == 1
        assert capsys.readouterr().out.startswith("FAILED") and not out.exists()


def test_the_july_file_is_checked_against_its_pinned_hash(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(bl, "FROZEN_SHA256", "0" * 64)
    out = tmp_path / "t.md"
    assert cause_cli.main(["--new-receipts", str(tmp_path), "--out", str(out)]) == 1
    assert "pinned hash" in capsys.readouterr().out and not out.exists()


def test_the_table_tells_a_failed_scan_from_nobody_scanning(tmp_path: Path) -> None:
    folder = tmp_path / "new"
    folder.mkdir()
    (folder / "ai-adeu-adeu-1-7-1.failed").write_text("no result: the scanner timed out\n")
    out = tmp_path / "t.md"
    assert cause_cli.main(["--new-receipts", str(folder), "--out", str(out)]) == 0
    rows = {
        line.split("|")[1].strip(): line
        for line in out.read_text("utf-8").splitlines()
        if "|" in line
    }
    assert "its scan failed (no result: the scanner timed out)" in rows["ai-adeu-adeu-1-7-1"]
    assert "no receipt and no failure note" in rows["ai-ravenmcp-raven-mcp-1-3-3"]
    assert "its scan failed" not in rows["ai-ravenmcp-raven-mcp-1-3-3"]


def test_failure_notes_that_match_no_row_stop_the_table(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "made-up-clock.failed").write_text("no result\n", encoding="utf-8")
    (tmp_path / "ai-adeu-adeu-1-7-1.faield").write_text("x", encoding="utf-8")
    out = tmp_path / "t.md"
    assert cause_cli.main(["--new-receipts", str(tmp_path), "--out", str(out)]) == 1
    text = capsys.readouterr().out
    assert "made-up-clock.failed" in text and "no earlier entry" in text and not out.exists()


def test_the_table_and_the_terminal_drop_control_and_direction_characters(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    folder = tmp_path / "new"
    folder.mkdir()
    note = "timed out\u202e\x1b[31m evil\nsecond line"
    (folder / "ai-adeu-adeu-1-7-1.failed").write_text(note, encoding="utf-8")
    out = tmp_path / "t.md"
    assert cause_cli.main(["--new-receipts", str(folder), "--out", str(out)]) == 0
    text = out.read_text(encoding="utf-8")
    assert all(ch.isprintable() or ch == "\n" for ch in text)
    assert "timed out\\[31m evil" in text and "second line" not in text


def test_a_failure_note_in_the_bridge_folder_stops_the_table(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bridge = tmp_path / "bridge"
    bridge.mkdir()
    (bridge / "made-up-clock.failed").write_text("the scanner timed out", encoding="utf-8")
    out = tmp_path / "t.md"
    recorded = str(FIX / "recorded")
    args = ["--old-receipts", recorded, "--old-label", "v2_7", "--new-receipts", recorded]
    code = cause_cli.main(
        [*args, "--new-label", "v3_0", "--bridge-receipts", str(bridge)] + ["--out", str(out)]
    )
    assert code == 1 and not out.exists()
    assert "made-up-clock.failed" in capsys.readouterr().out


def test_an_earlier_scan_that_failed_keeps_its_row(tmp_path: Path) -> None:
    old = tmp_path / "old"
    old.mkdir()
    (old / "made-up-clock.failed").write_text("the scanner timed out\n", encoding="utf-8")
    new = tmp_path / "new"
    new.mkdir()
    (new / "made-up-clock.json").write_text(json.dumps(receipt("made-up-clock")), "utf-8")
    out = tmp_path / "t.md"
    args = ["--old-receipts", str(old), "--new-receipts", str(new), "--new-label", "v2_7"]
    assert cause_cli.main([*args, "--out", str(out)]) == 0
    line = out.read_text(encoding="utf-8").splitlines()[-1]
    assert line.startswith("| made-up-clock | not tested | B |")
    assert "its scan failed (the scanner timed out)" in line


def test_a_folder_without_earlier_results_is_an_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "t.md"
    args = ["--old-receipts", str(tmp_path), "--new-receipts", str(tmp_path), "--out", str(out)]
    assert cause_cli.main(args) == 1 and not out.exists()
    assert "no earlier results" in capsys.readouterr().out
