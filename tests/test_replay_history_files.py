"""History folder writing: row files, the atomic write and the command that builds it."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from mcp_trust.replay.compare import Check, compare
from mcp_trust.replay.history import HistoryError
from mcp_trust.replay.history_files import write_history
from tests.test_replay_history import META, row


def test_row_files_match_the_numbers(tmp_path: Path) -> None:

    rows = [
        row("a/x", "2026-01-01T00:00:00Z"),
        row("a/y", "2026-01-02T00:00:00Z", status="deleted", changed="2026-02-01T00:00:00Z"),
        row("b/z", "2026-01-20T00:00:00Z"),
    ]
    h = write_history(rows, META, tmp_path)
    week_a = sum(
        len(json.loads(p.read_text())["arrivals"]) for p in tmp_path.glob("rows/week-*.json")
    )
    week_d = sum(
        len(json.loads(p.read_text())["departures"]) for p in tmp_path.glob("rows/week-*.json")
    )
    assert week_a == sum(h["total"]["a"]) == 3 and week_d == sum(h["total"]["d"]) == 1
    pub = json.loads((tmp_path / "rows/pub-000.json").read_text())
    assert pub["publisher"] == "a" and {s[0] for s in pub["servers"]} == {"x", "y"}
    for _suffix, born, gone in pub["servers"]:
        assert born >= 0 and (gone == -1 or gone > born - 1)


def test_cli_refuses_a_truncated_read_and_builds_a_complete_one(tmp_path: Path) -> None:
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "registry_history_cli", Path(__file__).parents[1] / "scripts" / "registry_history.py"
    )
    assert spec and spec.loader
    cli = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cli)
    rows = [row("a/x", "2026-01-01T00:00:00Z")]
    import gzip

    run_dir = tmp_path / "registry-x"
    run_dir.mkdir()
    data = run_dir / "rows.jsonl.gz"
    with gzip.open(data, "wt") as handle:
        handle.write(json.dumps(rows[0]) + "\n")
    meta_path = run_dir / "meta.json"
    meta_path.write_text(json.dumps({**META, "rows": 1, "complete": False}))
    assert cli.main(["compare", "--run", str(run_dir)]) == 5
    assert cli.main(["build", "--run", str(run_dir), "--out", str(tmp_path / "o")]) == 5
    meta_path.write_text(json.dumps({**META, "rows": 1, "schema": 3, "stop_reason": "end"}))
    assert cli.main(["build", "--run", str(run_dir), "--out", str(tmp_path / "o")]) == 0
    assert (tmp_path / "o" / "history.json").exists()


def test_a_publisher_named_like_the_others_group_keeps_row_files_aligned(tmp_path: Path) -> None:

    rows = [row("(everyone else)/z", "2026-01-01T00:00:00Z")]
    rows += [row(f"p{i}/s{j}", "2026-01-02T00:00:00Z") for i in range(3) for j in range(i + 1)]
    h = write_history(rows, META, tmp_path)
    for i, group in enumerate(h["groups"][:-1]):
        assert (
            json.loads((tmp_path / f"rows/pub-{i:03d}.json").read_text())["publisher"]
            == group["id"]
        )


def test_fractional_start_lone_surrogate_and_boolean_expected(tmp_path: Path) -> None:
    meta = {**META, "started_at": "2026-03-04T12:00:00.500Z"}
    rows = [
        row("a/x", "2026-03-04T12:00:00.300Z"),
        row("\ud800/b", "2026-01-01T00:00:00Z"),
        row("a/y", "2026-01-01T00:00:00Z"),
    ]
    h = write_history(rows, meta, tmp_path)
    assert h["servers"] == 1
    with pytest.raises(HistoryError, match="positive"):
        compare(rows, meta, [Check("t", datetime(2026, 2, 1, tzinfo=UTC), True, "t")])  # type: ignore[arg-type]


def test_name_without_a_slash_has_an_empty_suffix(tmp_path: Path) -> None:

    write_history([row("solo", "2026-01-01T00:00:00Z")], META, tmp_path)
    assert json.loads((tmp_path / "rows/pub-000.json").read_text())["servers"][0][0] == ""


def test_an_existing_non_empty_output_is_refused_and_left_alone(tmp_path: Path) -> None:
    out = tmp_path / "history"
    out.mkdir()
    (out / "history.json").write_text("older good history")
    with pytest.raises(HistoryError, match="not empty"):
        write_history([row("a/x", "2026-01-01T00:00:00Z")], META, out)
    assert (out / "history.json").read_text() == "older good history"
    assert [p.name for p in tmp_path.iterdir()] == ["history"]
    file_out = tmp_path / "afile"
    file_out.write_text("x")
    with pytest.raises(HistoryError):
        write_history([row("a/x", "2026-01-01T00:00:00Z")], META, file_out)


def test_a_failure_partway_leaves_no_output_and_no_working_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from mcp_trust.replay import history_files

    real = history_files._write_synced
    calls = {"n": 0}

    def flaky(path: Path, text: str) -> None:
        calls["n"] += 1
        if calls["n"] > 3:
            raise OSError("disk full")
        real(path, text)

    monkeypatch.setattr(history_files, "_write_synced", flaky)
    out = tmp_path / "history"
    with pytest.raises(OSError):
        write_history([row("a/x", "2026-01-01T00:00:00Z")], META, out)
    assert list(tmp_path.iterdir()) == []


def test_a_failure_while_filling_an_empty_folder_removes_only_what_was_moved(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import os

    out = tmp_path / "history"
    out.mkdir()
    real, count = os.rename, {"n": 0}

    def rename(src: Path, dst: Path) -> None:
        count["n"] += 1
        if count["n"] == 2:
            raise OSError("boom")
        real(src, dst)

    monkeypatch.setattr(os, "rename", rename)
    with pytest.raises(OSError):
        write_history([row("a/x", "2026-01-01T00:00:00Z")], META, out)
    assert list(out.iterdir()) == [] and [p.name for p in tmp_path.iterdir()] == ["history"]


def test_an_empty_existing_output_folder_keeps_its_mode(tmp_path: Path) -> None:
    out = tmp_path / "history"
    out.mkdir()
    out.chmod(0o750)
    write_history([row("a/x", "2026-01-01T00:00:00Z")], META, out)
    assert (out / "history.json").exists() and [p.name for p in tmp_path.iterdir()] == ["history"]
    assert out.stat().st_mode & 0o7777 == 0o750


def test_a_relative_dot_output_works_in_an_empty_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.chdir(work)
    write_history([row("a/x", "2026-01-01T00:00:00Z")], META, Path("."))
    assert (work / "history.json").exists()
    with pytest.raises(HistoryError, match="not empty"):
        write_history([row("a/x", "2026-01-01T00:00:00Z")], META, Path("."))


def test_files_and_folders_are_flushed_before_the_rename(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import os

    order: list[str] = []
    real_fsync, real_rename = os.fsync, os.rename

    def fsync(fd: int) -> None:
        order.append("fsync")
        real_fsync(fd)

    def rename(src: Path, dst: Path) -> None:
        order.append("rename")
        real_rename(src, dst)

    monkeypatch.setattr(os, "fsync", fsync)
    monkeypatch.setattr(os, "rename", rename)
    write_history([row("a/x", "2026-01-01T00:00:00Z")], META, tmp_path / "history")
    at = order.index("rename")
    assert order[:at].count("fsync") >= 4  # history.json, week files, rows folder, working folder
    assert order[at + 1 :].count("fsync") == 1  # the parent folder


def test_a_killed_runs_working_folder_is_named_and_never_deleted(tmp_path: Path) -> None:
    from mcp_trust.replay.history_files import leftover_working_folders

    left = tmp_path / "history.building-123-1"
    left.mkdir()
    (left / "half.json").write_text("{")
    other = tmp_path / "unrelated"
    other.mkdir()
    write_history([row("a/x", "2026-01-01T00:00:00Z")], META, tmp_path / "history")
    assert leftover_working_folders(tmp_path / "history") == [left]
    assert (left / "half.json").exists() and other.exists()


def test_comparison_is_written_inside_the_same_atomic_step(tmp_path: Path) -> None:
    out = tmp_path / "history"
    write_history([row("a/x", "2026-01-01T00:00:00Z")], META, out, comparison=[{"label": "t"}])
    assert json.loads((out / "comparison.json").read_text()) == [{"label": "t"}]
    with pytest.raises(ValueError):
        write_history(
            [row("a/x", "2026-01-01T00:00:00Z")],
            META,
            tmp_path / "bad",
            comparison=[{"x": float("nan")}],
        )
    assert not (tmp_path / "bad").exists()
