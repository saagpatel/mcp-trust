"""The weekly job on a fake registry: dated copies, truncation, resume age and the diff."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from mcp_trust.replay.collector import Transient, collect, read_run
from mcp_trust.replay.compare import Check
from mcp_trust.replay.history import HistoryError
from mcp_trust.replay.weekly import diff_runs, previous_complete, render_changes, run_weekly

REG = "https://registry.example.test"
CHECK = Check("jan 20", datetime(2026, 1, 20, tzinfo=UTC), 2, "test")


def entry(name: str, version: str = "1.0.0", status: str = "active", at: str = "2026-01-10") -> Any:
    return {
        "server": {"name": name, "version": version},
        "_meta": {
            "io.modelcontextprotocol.registry/official": {
                "status": status,
                "publishedAt": f"{at}T00:00:00Z",
                "updatedAt": f"{at}T00:00:00Z",
                "statusChangedAt": f"{at}T00:00:00Z",
                "isLatest": True,
            }
        },
    }


def fake(entries: list[Any], fail_after: int | None = None) -> Any:
    calls = {"n": 0}

    def fetch(url: str) -> Any:
        calls["n"] += 1
        if fail_after is not None and calls["n"] > fail_after:
            raise Transient("http 503")
        index = int(url.split("cursor=c")[1]) if "cursor=c" in url else 0
        chunk = entries[index * 2 : index * 2 + 2]
        body: dict[str, Any] = {"servers": chunk, "metadata": {}}
        if (index + 1) * 2 < len(entries):
            body["metadata"]["nextCursor"] = f"c{index + 1}"
        return body

    return fetch


def clock(*moments: str) -> Any:
    times = iter(datetime.fromisoformat(m) for m in moments)
    last = [datetime(2026, 1, 1, tzinfo=UTC)]

    def now() -> datetime:
        last[0] = next(times, last[0])
        return last[0]

    return now


def read(tmp: Path, entries: list[Any], start: str) -> Path:
    out = collect(
        tmp,
        fetch=fake(entries),
        registry_url=REG,
        pause=0,
        sleep=lambda _s: None,
        now=clock(start, start, start),
    )
    assert out.complete
    return out.meta_path


FIRST = [entry("a/one"), entry("a/two"), entry("b/three"), entry("c/four", status="deleted")]
SECOND = [
    entry("a/one"),
    entry("a/two", status="deleted", at="2026-02-01"),
    entry("b/three"),
    entry("b/five", at="2026-02-02"),
    entry("b/six", at="2026-02-03"),
    entry("c/four", status="deleted"),
    entry("c/four", "2.0.0", at="2026-02-03"),
]


def test_diff_counts_arrivals_departures_and_publishers(tmp_path: Path) -> None:
    old = read_run(read(tmp_path, FIRST, "2026-01-15T00:00:00+00:00"))
    new = read_run(read(tmp_path, SECOND, "2026-02-05T00:00:00+00:00"))
    changes = diff_runs(old, new)
    assert (changes.listed_old, changes.listed_new) == (3, 5)
    assert (changes.arrived, changes.left) == (3, 1)
    assert changes.new_versions == 3
    assert changes.newly_deleted_versions == 1
    assert changes.gainers[0] == ("b", 2) and changes.losers[0] == ("a", -1)
    text = render_changes(changes)
    assert "+1" in text and "one name leaving and one arriving" in text


def test_diff_refuses_wrong_order_and_incomplete(tmp_path: Path) -> None:
    old = read_run(read(tmp_path, FIRST, "2026-01-15T00:00:00+00:00"))
    new = read_run(read(tmp_path, SECOND, "2026-02-05T00:00:00+00:00"))
    with pytest.raises(HistoryError, match="before"):
        diff_runs(new, old)
    with pytest.raises(HistoryError, match="before"):
        diff_runs(old, old)
    broken = type(new)({**new.meta, "complete": False}, new.rows)
    with pytest.raises(HistoryError, match="complete"):
        diff_runs(old, broken)


def test_weekly_writes_history_comparison_and_changes(tmp_path: Path) -> None:
    for entries, start in (
        (FIRST, "2026-01-15T00:00:00+00:00"),
        (SECOND, "2026-02-05T00:00:00+00:00"),
    ):
        code = run_weekly(
            tmp_path,
            [CHECK],
            fetch=fake(entries),
            registry_url=REG,
            pause=0,
            sleep=lambda _s: None,
            now=clock(start, start, start),
        )
        assert code == 0
    assert len(list(tmp_path.glob("registry-*.jsonl.gz"))) == 2
    assert (tmp_path / "history-latest" / "history.json").exists()
    assert (
        json.loads((tmp_path / "history-latest" / "comparison.json").read_text())[0]["label"]
        == "jan 20"
    )
    (changes,) = tmp_path.glob("changes-*.md")
    assert "Servers listed" in changes.read_text()


def test_truncated_read_is_marked_and_never_compared(tmp_path: Path) -> None:
    first = read(tmp_path, FIRST, "2026-01-15T00:00:00+00:00")
    code = run_weekly(
        tmp_path,
        [CHECK],
        fetch=fake(SECOND, fail_after=1),
        registry_url=REG,
        pause=0,
        sleep=lambda _s: None,
        now=clock("2026-02-05T00:00:00+00:00"),
    )
    assert code == 3
    assert not list(tmp_path.glob("changes-*.md")) and not (tmp_path / "history-latest").exists()
    metas = sorted(tmp_path.glob("registry-*.meta.json"))
    assert json.loads(metas[-1].read_text())["complete"] is False
    assert previous_complete(tmp_path, "registry-9999") == first


def test_unfinished_read_older_than_a_day_and_a_half_is_set_aside(tmp_path: Path) -> None:
    collect(
        tmp_path,
        fetch=fake(SECOND, fail_after=1),
        registry_url=REG,
        pause=0,
        sleep=lambda _s: None,
        now=clock("2026-02-01T00:00:00+00:00"),
    )
    assert list(tmp_path.glob("*.state.json"))
    out = collect(
        tmp_path,
        fetch=fake(SECOND),
        registry_url=REG,
        pause=0,
        sleep=lambda _s: None,
        now=clock("2026-02-08T00:00:00+00:00"),
    )
    assert out.complete and out.pages == 4
    assert list(tmp_path.glob("*.abandoned"))
    fresh = read_run(out.meta_path)
    assert len(fresh.rows) == len(SECOND)


def test_unfinished_read_within_a_day_resumes(tmp_path: Path) -> None:
    first = collect(
        tmp_path,
        fetch=fake(SECOND, fail_after=1),
        registry_url=REG,
        pause=0,
        sleep=lambda _s: None,
        now=clock("2026-02-01T00:00:00+00:00"),
    )
    assert not first.complete
    out = collect(
        tmp_path,
        fetch=fake(SECOND),
        registry_url=REG,
        pause=0,
        sleep=lambda _s: None,
        now=clock(str(datetime(2026, 2, 1, tzinfo=UTC) + timedelta(hours=5))),
    )
    assert out.complete and not list(tmp_path.glob("*.abandoned"))
