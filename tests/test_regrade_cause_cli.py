"""The cause table command line."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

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
