"""The weekly job's note for a monitor: true for every ending the job can see."""

from __future__ import annotations

import importlib.util
import json
import os
import plistlib
import signal
from datetime import UTC, datetime
from pathlib import Path
from types import ModuleType

import pytest

from mcp_trust.replay.collector import Busy, CollectError

ROOT = Path(__file__).parents[1]


@pytest.fixture
def cli() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "registry_history_receipt", ROOT / "scripts" / "registry_history.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _ends(cli: ModuleType, monkeypatch: pytest.MonkeyPatch, how: object) -> None:
    def job(*_: object) -> int:
        if isinstance(how, BaseException):
            raise how
        if how == "stopped":
            os.kill(os.getpid(), signal.SIGTERM)
        assert isinstance(how, int)
        return how

    monkeypatch.setattr(cli, "run_weekly", job)


@pytest.mark.parametrize(
    ("how", "code"),
    [(0, 0), (3, 3), (Busy("x"), 6), (CollectError("x"), 5), (OSError("x"), 5)],
)
def test_the_receipt_says_how_the_run_ended(
    cli: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, how: object, code: int
) -> None:
    receipt = tmp_path / "new folder" / "receipt.json"
    before = signal.getsignal(signal.SIGTERM)
    _ends(cli, monkeypatch, how)
    assert cli.main(["weekly", "--dir", str(tmp_path), "--receipt", str(receipt)]) == code
    note = json.loads(receipt.read_text())
    age = datetime.now(UTC) - datetime.fromisoformat(note.pop("observed_at"))
    assert 0 <= age.total_seconds() < 60
    assert note == {
        "automation_id": "com.mcp-trust.registry-history",
        "completed": code == 0,
        "exit_code": code,
    }
    assert [p.name for p in receipt.parent.iterdir()] == ["receipt.json"]
    assert signal.getsignal(signal.SIGTERM) == before


@pytest.mark.parametrize(
    ("how", "error", "code"), [("stopped", SystemExit, 143), (RuntimeError("x"), RuntimeError, 1)]
)
def test_a_stopped_or_broken_run_replaces_an_older_good_receipt(
    cli: ModuleType,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    how: object,
    error: type[BaseException],
    code: int,
) -> None:
    receipt = tmp_path / "receipt.json"
    cli.write_receipt(receipt, 0)
    _ends(cli, monkeypatch, how)
    with pytest.raises(error):
        cli.main(["weekly", "--dir", str(tmp_path), "--receipt", str(receipt)])
    note = json.loads(receipt.read_text())
    assert (note["completed"], note["exit_code"]) == (False, code)


def test_a_receipt_that_cannot_be_written_fails_the_run(
    cli: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "file").write_text("")
    _ends(cli, monkeypatch, 0)
    target = tmp_path / "file" / "receipt.json"
    assert cli.main(["weekly", "--dir", str(tmp_path), "--receipt", str(target)]) == 5


def test_a_failed_write_leaves_no_half_finished_file(
    cli: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(*_: object) -> None:
        raise OSError("read-only")

    monkeypatch.setattr(cli.os, "replace", refuse)
    with pytest.raises(OSError, match="read-only"):
        cli.write_receipt(tmp_path / "receipt.json", 0)
    assert list(tmp_path.iterdir()) == []


def test_the_scheduled_job_asks_for_the_receipt_the_docs_name() -> None:
    template = ROOT / "deploy/launchd/com.mcp-trust.registry-history.plist.template"
    job = plistlib.loads(template.read_bytes())
    path = job["ProgramArguments"][job["ProgramArguments"].index("--receipt") + 1]
    docs = (ROOT / "docs/REGISTRY-HISTORY.md").read_text()
    assert path.replace("__HOME__", "~") in docs
