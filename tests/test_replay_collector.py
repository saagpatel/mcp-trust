"""Registry history collector: recorded-style pages only; nothing is fetched."""

from __future__ import annotations

import fcntl
import gzip
import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest

from mcp_trust.replay import collector
from mcp_trust.replay.collector import (
    CollectError,
    Transient,
    collect,
)
from mcp_trust.replay.snapshot import read_run

REG = "https://registry.example.test"
FIXED = datetime(2026, 1, 5, 12, 0, 0, tzinfo=UTC)


def entry(name: str, version: str = "1.0.0", status: str = "active", **meta: Any) -> dict[str, Any]:
    official = {
        "status": status,
        "publishedAt": "2026-01-05T10:00:00Z",
        "updatedAt": "2026-01-05T10:00:00Z",
        "statusChangedAt": "2026-01-05T10:00:00Z",
        "isLatest": True,
    }
    official.update(meta)
    return {
        "server": {
            "name": name,
            "version": version,
            "packages": [{"registryType": "npm", "transport": {"type": "stdio"}}],
            "remotes": [{"type": "streamable-http", "url": "https://x.test/mcp"}],
        },
        "_meta": {"io.modelcontextprotocol.registry/official": official},
    }


class Pages:
    """A fake registry: pages of entries keyed by cursor, with a request log."""

    def __init__(self, pages: list[list[Any]]) -> None:
        self.pages = pages
        self.urls: list[str] = []

    def __call__(self, url: str) -> Any:
        self.urls.append(url)
        query = parse_qs(urlsplit(url).query)
        index = int(query["cursor"][0].removeprefix("c")) if "cursor" in query else 0
        body: dict[str, Any] = {
            "servers": self.pages[index],
            "metadata": {"count": len(self.pages[index])},
        }
        if index + 1 < len(self.pages):
            body["metadata"]["nextCursor"] = f"c{index + 1}"
        return body


def pages(n: int) -> list[list[Any]]:
    return [[entry(f"io.test/s{i}-{j}") for j in range(3)] for i in range(n)]


def run(tmp: Path, fetch: Any, **kw: Any) -> collector.Outcome:
    # Each run in a folder starts a minute after the one before it.
    moment = FIXED + timedelta(minutes=len(list(tmp.glob("registry-*"))))
    kw.setdefault("now", lambda: moment)
    return collect(tmp, fetch=fetch, registry_url=REG, pause=0, sleep=lambda _s: None, **kw)


def test_complete_read_has_data_first_and_meta_last(tmp_path: Path) -> None:
    fake = Pages(pages(4))
    out = run(tmp_path, fake)
    assert out.complete and out.pages == 4 and out.rows == 12
    assert out.run_dir.parent == tmp_path and out.run_dir.name == "registry-20260105T120000Z"
    assert sorted(p.name for p in out.run_dir.iterdir()) == ["meta.json", "rows.jsonl.gz"]
    meta = json.loads((out.run_dir / "meta.json").read_text())
    assert meta["complete"] is True and meta["stop_reason"] == "end" and meta["pages"] == 4
    assert meta["started_at"] <= meta["ended_at"]
    assert len(read_run(out.run_dir).rows) == 12
    query = parse_qs(urlsplit(fake.urls[0]).query)
    assert query["include_deleted"] == ["true"] and "version" not in query
    assert query["limit"] == ["100"]


def test_cursor_is_url_encoded_and_unchanged(tmp_path: Path) -> None:
    seen: list[str] = []

    def fetch(url: str) -> Any:
        seen.append(url)
        if "cursor" in url:
            return {"servers": [entry("a/b")], "metadata": {}}
        return {"servers": [entry("a/b", "0.1")], "metadata": {"nextCursor": "a/b:1.0.0 x&y"}}

    run(tmp_path, fetch)
    assert seen[1].endswith("cursor=a%2Fb%3A1.0.0%20x%26y")


def test_page_cap_marks_truncated_and_refuses(tmp_path: Path) -> None:
    out = run(tmp_path, Pages(pages(6)), max_pages=2)
    assert not out.complete and out.reason == "page_cap" and out.pages == 2
    assert json.loads((out.run_dir / "meta.json").read_text())["complete"] is False
    with pytest.raises(CollectError, match="not marked complete"):
        read_run(out.run_dir)


def test_a_second_run_in_the_same_second_is_refused_before_it_fetches(tmp_path: Path) -> None:
    now = lambda: FIXED  # noqa: E731
    first = run(tmp_path, Pages(pages(2)), now=now)
    before = (first.run_dir / "rows.jsonl.gz").read_bytes()
    asked: list[str] = []
    with pytest.raises(CollectError, match="a run with this start time exists already"):
        run(tmp_path, asked.append, now=now)
    assert asked == [] and [p.name for p in tmp_path.glob("registry-*")] == [first.run_dir.name]
    assert (first.run_dir / "rows.jsonl.gz").read_bytes() == before


def test_cursor_repeated_anywhere_in_the_run_ends_it(tmp_path: Path) -> None:
    sequence = iter(["a", "b", "a"])

    counter = iter(range(100))

    def fetch(url: str) -> Any:
        servers = [entry(f"a/x{next(counter)}")]
        return {"servers": servers, "metadata": {"nextCursor": next(sequence)}}

    out = run(tmp_path, fetch)
    assert not out.complete and "repeated cursor" in out.reason and out.pages == 2
    with gzip.open(out.run_dir / "rows.jsonl.gz", "rt") as handle:
        assert len(handle.readlines()) == out.rows == 2


def test_cursors_that_are_not_clean_text_end_the_run(tmp_path: Path) -> None:
    for i, cursor in enumerate(("\ud800x", 123, {"a": 1}, ["a"])):
        out = run(
            tmp_path / str(i),
            lambda url, c=cursor: {"servers": [entry("a/b")], "metadata": {"nextCursor": c}},
        )
        assert not out.complete, cursor


def test_empty_pages_with_cursor_stop_the_read(tmp_path: Path) -> None:
    count = 0

    def fetch(url: str) -> Any:
        nonlocal count
        count += 1
        return {"servers": [], "metadata": {"nextCursor": f"n{count}"}}

    out = run(tmp_path, fetch)
    assert not out.complete and out.pages == 3


def test_empty_registry_and_bad_shapes_are_not_complete(tmp_path: Path) -> None:
    out = run(tmp_path / "a", lambda url: {"servers": [], "metadata": {}})
    assert not out.complete and "no rows" in out.reason
    with pytest.raises(CollectError):
        read_run(out.run_dir)
    assert "page shape" in run(tmp_path / "b", lambda url: {"servers": "nope"}).reason
    assert not run(tmp_path / "c", lambda url: [1, 2]).complete
    for i, tail in enumerate(({}, {"metadata": None}, {"metadata": []})):
        out = run(tmp_path / f"d{i}", lambda url, t=tail: {"servers": [entry("a/b")], **t})
        assert not out.complete, tail


def test_backoff_waits_grow_and_honor_retry_after(tmp_path: Path) -> None:
    waits: list[float] = []
    calls = 0

    def fetch(url: str) -> Any:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise Transient("http 429", 7.0)
        if calls < 4:
            raise Transient("http 503")
        return {"servers": [entry("a/b")], "metadata": {}}

    out = collect(tmp_path, fetch=fetch, registry_url=REG, pause=0, sleep=waits.append)
    assert out.complete and waits == [7.0, 4.0, 8.0]


def test_retries_run_out_and_the_run_is_marked_incomplete(tmp_path: Path) -> None:
    def fetch(url: str) -> Any:
        raise Transient("network URLError")

    out = run(tmp_path, fetch)
    assert not out.complete and out.pages == 0 and "error" in out.reason
    assert json.loads((out.run_dir / "meta.json").read_text())["complete"] is False


def test_odd_entries_are_counted_and_too_many_make_the_read_incomplete(tmp_path: Path) -> None:
    odd = [entry("a/ok"), {"server": {"name": "no-version"}}, "text", None, {"x": 1}]
    out = run(tmp_path, lambda url: {"servers": odd, "metadata": {}})
    meta = json.loads((out.run_dir / "meta.json").read_text())
    assert not out.complete and meta["rows"] == 1 and meta["skipped_entries"] == 4
    assert meta["complete"] is False and "4 of 5" in out.reason


def test_unfinished_folders_are_left_alone_counted_and_never_read(tmp_path: Path) -> None:
    keep = run(tmp_path, Pages(pages(2)))
    broken = tmp_path / "registry-20250101T000000Z"
    broken.mkdir()
    (broken / "rows.jsonl.gz.part").write_bytes(b"half")
    foreign = tmp_path / "registry-ui"
    foreign.mkdir()
    (foreign / "keep.txt").write_text("not ours")
    with pytest.raises(CollectError, match="not a snapshot"):
        read_run(broken)
    out = run(tmp_path, Pages(pages(2)))
    assert broken.exists() and (foreign / "keep.txt").read_text() == "not ours"
    assert (keep.run_dir / "meta.json").exists()
    assert out.unfinished == ("registry-20250101T000000Z",)
    assert "1 unfinished reads in" in collector.describe(out, tmp_path)
    assert "registry-20250101T000000Z" in collector.describe(out, tmp_path)
    assert "registry-ui" not in collector.describe(out, tmp_path)
    assert "can be deleted" in collector.describe(out, tmp_path)


def test_a_crash_between_data_and_metadata_leaves_no_snapshot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(path: Path, payload: dict[str, Any]) -> None:
        raise OSError("disk went away")

    monkeypatch.setattr(collector, "_write_meta", boom)
    with pytest.raises(OSError):
        run(tmp_path, Pages(pages(1)))
    (folder,) = [p for p in tmp_path.glob("registry-*")]
    assert (folder / "rows.jsonl.gz").exists() and not (folder / "meta.json").exists()
    with pytest.raises(CollectError):
        read_run(folder)
    monkeypatch.undo()
    out = run(tmp_path, Pages(pages(1)))
    # Rows under their final name without metadata: a copy that nobody can understand.
    assert not out.complete and "no usable earlier copy" in out.reason and folder.exists()
    assert out.unfinished == ()
    assert f"copy {folder.name} could not be used" in collector.describe(out, tmp_path)
    folder.rename(tmp_path / "aside")
    assert run(tmp_path, Pages(pages(1)), now=lambda: FIXED + timedelta(days=1)).complete


def test_second_reader_is_refused_and_the_lock_is_never_truncated(tmp_path: Path) -> None:
    lock_path = tmp_path / ".lock"
    lock_path.write_text("keep me")
    with lock_path.open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        with pytest.raises(collector.Busy, match="another read"):
            run(tmp_path, Pages(pages(2)))
    run(tmp_path, Pages(pages(1)))
    assert lock_path.read_text() == "keep me"


def test_a_lock_file_that_is_a_link_is_refused(tmp_path: Path) -> None:
    target = tmp_path / "elsewhere"
    target.write_text("precious")
    folder = tmp_path / "census"
    folder.mkdir()
    (folder / ".lock").symlink_to(target)
    with pytest.raises(CollectError, match="lock file"):
        run(folder, Pages(pages(1)))
    assert target.read_text() == "precious"


def test_many_unusable_entries_make_the_read_incomplete(tmp_path: Path) -> None:
    bad = [entry("a/good")] + [{"server": {"name": f"no-version-{i}"}} for i in range(99)]
    out = run(tmp_path, lambda url: {"servers": bad, "metadata": {}})
    assert not out.complete and out.skipped == 99 and "99 of 100" in out.reason
    assert "99 entries were unusable" in collector.describe(out, tmp_path)
    many = [entry(f"a/g{i}") for i in range(200)] + [{"x": 1}]
    assert run(tmp_path / "ok", lambda url: {"servers": many, "metadata": {}}).complete


def test_same_version_twice_is_stored_once_or_stops_the_run(tmp_path: Path) -> None:
    def twice(url: str) -> Any:
        if "cursor" in url:
            return {"servers": [entry("a/x"), entry("a/y")], "metadata": {}}
        return {"servers": [entry("a/x")], "metadata": {"nextCursor": "c1"}}

    out = run(tmp_path / "same", twice)
    meta = json.loads((out.run_dir / "meta.json").read_text())
    assert out.complete and out.rows == 2 and meta["duplicate_rows_dropped"] == 1

    def differ(url: str) -> Any:
        if "cursor" in url:
            return {"servers": [entry("a/x", status="deleted")], "metadata": {}}
        return {"servers": [entry("a/x")], "metadata": {"nextCursor": "c1"}}

    out = run(tmp_path / "differ", differ)
    assert not out.complete and "different content" in out.reason
    meta = json.loads((out.run_dir / "meta.json").read_text())
    with gzip.open(out.run_dir / "rows.jsonl.gz", "rt") as handle:
        assert len(handle.readlines()) == meta["rows"] == 1 and meta["pages"] == 1

    def same_page(url: str) -> Any:
        return {"servers": [entry("a/x"), entry("a/x", status="deleted")], "metadata": {}}

    out = run(tmp_path / "samepage", same_page)
    meta = json.loads((out.run_dir / "meta.json").read_text())
    with gzip.open(out.run_dir / "rows.jsonl.gz", "rt") as handle:
        assert not out.complete and len(handle.readlines()) == meta["rows"] == 0


def test_long_retry_after_stops_the_run_and_says_when_to_come_back(tmp_path: Path) -> None:
    def fetch(url: str) -> Any:
        raise Transient("http 429", 600.0)

    waits: list[float] = []
    out = collect(tmp_path, fetch=fetch, registry_url=REG, pause=0, sleep=waits.append)
    assert not out.complete and "600 seconds" in out.reason and waits == []


def test_cli_prints_a_message_and_its_own_exit_code_when_locked(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "registry_history_cli", Path(__file__).parents[1] / "scripts" / "registry_history.py"
    )
    assert spec and spec.loader
    cli = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cli)
    with (tmp_path / ".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        assert cli.main(["collect", "--dir", str(tmp_path)]) == 6
    err = capsys.readouterr().err
    assert "another read is using this folder" in err and "Traceback" not in err


def test_repeats_do_not_dilute_the_unusable_entry_rule(tmp_path: Path) -> None:
    unique = [entry(f"a/u{i}") for i in range(100)]
    bad = [{"x": 1}, {"y": 2}]

    def fetch(url: str) -> Any:
        if "cursor" in url:
            return {"servers": unique * 5, "metadata": {}}
        return {"servers": unique + bad, "metadata": {"nextCursor": "c1"}}

    out = run(tmp_path, fetch)
    assert not out.complete and "2 of 102" in out.reason


def test_an_unreadable_folder_is_skipped_not_listed_as_deletable(tmp_path: Path) -> None:
    if os.geteuid() == 0:
        pytest.skip("root can read a mode 000 folder")
    good = run(tmp_path, Pages(pages(1)))
    locked = tmp_path / "registry-20250101T000000Z"
    locked.mkdir()
    (locked / "meta.json").write_text("{}")
    (tmp_path / "registry-20250102T000000Z").mkdir()
    locked.chmod(0)
    try:
        assert [p.name for p in collector.unfinished_runs(tmp_path)] == [
            "registry-20250102T000000Z"
        ]
        assert good.run_dir.exists()
    finally:
        locked.chmod(0o700)


def test_cli_reports_file_system_errors_briefly(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "registry_history_cli2", Path(__file__).parents[1] / "scripts" / "registry_history.py"
    )
    assert spec and spec.loader
    cli = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cli)
    afile = tmp_path / "afile"
    afile.write_text("x")
    assert cli.main(["collect", "--dir", str(afile)]) == 5
    err = capsys.readouterr().err
    assert "Traceback" not in err and "cannot use" in err


@pytest.mark.parametrize("count", [0, 2, 100, True, "1", 1.0])
def test_a_page_with_another_count_than_it_says_ends_the_read(tmp_path: Path, count: Any) -> None:
    page = {"servers": [entry("a/b")], "metadata": {"count": count}}
    out = run(tmp_path, lambda url: page)
    assert not out.complete and f"says it has {count!r} entries and has 1" in out.reason
    # The count is optional in the registry API.
    assert run(tmp_path, lambda url: {**page, "metadata": {"count": None}}).complete


def test_a_copy_from_another_registry_is_no_measure(tmp_path: Path) -> None:
    def read(name: str, url: str) -> Any:
        page = {"servers": [entry(name)], "metadata": {}}
        moment = FIXED + timedelta(minutes=len(list(tmp_path.glob("registry-*"))))
        return collect(
            tmp_path, fetch=lambda _u: page, registry_url=url, pause=0, now=lambda: moment
        )

    assert read("a/one", REG).complete
    assert read("a/two", "https://other.example.test").complete
    assert not read("a/three", REG).complete
