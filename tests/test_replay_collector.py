"""Registry history collector: recorded-style pages only; nothing is fetched."""

from __future__ import annotations

import fcntl
import gzip
import http.client
import io
import json
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest

from mcp_trust.replay import collector
from mcp_trust.replay.collector import (
    CollectError,
    Transient,
    collect,
    http_fetcher,
    read_run,
    to_record,
)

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
        body: dict[str, Any] = {"servers": self.pages[index], "metadata": {"count": 1}}
        if index + 1 < len(self.pages):
            body["metadata"]["nextCursor"] = f"c{index + 1}"
        return body


def pages(n: int) -> list[list[Any]]:
    return [[entry(f"io.test/s{i}-{j}") for j in range(3)] for i in range(n)]


def run(tmp: Path, fetch: Any, **kw: Any) -> collector.Outcome:
    kw.setdefault("now", lambda: FIXED)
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


def test_two_runs_in_the_same_second_get_their_own_folders(tmp_path: Path) -> None:
    first = run(tmp_path, Pages(pages(2)))
    before = (first.run_dir / "rows.jsonl.gz").read_bytes()
    second = run(tmp_path, Pages(pages(6)), max_pages=1)
    third = run(tmp_path, Pages(pages(3)))
    assert len({first.run_dir, second.run_dir, third.run_dir}) == 3
    assert second.run_dir.name.endswith("-2") and third.run_dir.name.endswith("-3")
    assert (first.run_dir / "rows.jsonl.gz").read_bytes() == before
    assert read_run(first.run_dir).meta["pages"] == 2 and len(read_run(third.run_dir).rows) == 9


def test_cursor_repeated_anywhere_in_the_run_ends_it(tmp_path: Path) -> None:
    sequence = iter(["a", "b", "a"])

    def fetch(url: str) -> Any:
        return {"servers": [entry("a/x")], "metadata": {"nextCursor": next(sequence)}}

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


def test_odd_entries_are_skipped_and_counted(tmp_path: Path) -> None:
    odd = [entry("a/ok"), {"server": {"name": "no-version"}}, "text", None, {"x": 1}]
    out = run(tmp_path, lambda url: {"servers": odd, "metadata": {}})
    meta = json.loads((out.run_dir / "meta.json").read_text())
    assert out.complete and meta["rows"] == 1 and meta["skipped_entries"] == 4


def test_a_run_without_metadata_is_not_a_snapshot_and_the_next_run_deletes_it(
    tmp_path: Path,
) -> None:
    keep = run(tmp_path, Pages(pages(2)))
    broken = tmp_path / "registry-20250101T000000Z"
    broken.mkdir()
    (broken / "rows.jsonl.gz").write_bytes(b"half")
    with pytest.raises(CollectError, match="not a snapshot"):
        read_run(broken)
    run(tmp_path, Pages(pages(2)))
    assert not broken.exists() and (keep.run_dir / "meta.json").exists()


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
    assert out.complete and len(read_run(out.run_dir).rows) == 3


def test_second_reader_is_refused(tmp_path: Path) -> None:
    with (tmp_path / ".lock").open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        with pytest.raises(CollectError, match="another read"):
            run(tmp_path, Pages(pages(2)))


def test_read_run_refuses_bad_meta_and_bad_rows(tmp_path: Path) -> None:
    out = run(tmp_path, Pages(pages(2)))
    meta_path = out.run_dir / "meta.json"
    meta = json.loads(meta_path.read_text())
    meta["rows"] += 1
    meta_path.write_text(json.dumps(meta))
    with pytest.raises(CollectError, match="row count"):
        read_run(out.run_dir)
    meta["rows"] = True
    meta_path.write_text(json.dumps(meta))
    with pytest.raises(CollectError, match="rows"):
        read_run(out.run_dir)
    meta["rows"] = 6
    meta["complete"] = 1
    meta_path.write_text(json.dumps(meta))
    with pytest.raises(CollectError, match="not marked complete"):
        read_run(out.run_dir)
    meta["complete"] = True
    meta_path.write_text(json.dumps(meta))
    for bad in ("[1,2]", '{"name": 3, "version": "1"}', '{"name": "a/b"}', "not json"):
        with gzip.open(out.run_dir / "rows.jsonl.gz", "wt") as handle:
            handle.write(bad + "\n")
        meta["rows"] = 1
        meta_path.write_text(json.dumps(meta))
        with pytest.raises(CollectError):
            read_run(out.run_dir)
    (out.run_dir / "rows.jsonl.gz").write_bytes(b"not gzip")
    with pytest.raises(CollectError, match="not readable"):
        read_run(out.run_dir)


def test_to_record_keeps_text_as_data_and_odd_dates() -> None:
    row = to_record(entry("io.<b>x</b>/n", "1", publishedAt=None, status="deleted"))
    assert row is not None and row["name"] == "io.<b>x</b>/n" and row["published"] is None
    assert row["kinds"] == ["npm", "remote"] and row["transports"] == ["stdio", "streamable-http"]
    assert to_record({"server": {"name": "", "version": "1"}}) is None
    assert to_record({"server": {"name": "a", "version": 3}}) is None
    assert to_record({"server": {"name": "\ud800/b", "version": "1"}}) is None


def test_fetcher_refuses_other_hosts_and_plain_http() -> None:
    fetch = http_fetcher(REG)
    for url in ("https://evil.example.test/v0.1/servers", "http://registry.example.test/x"):
        with pytest.raises(CollectError):
            fetch(url)


def test_user_agent_is_generic() -> None:
    assert "@" not in collector.USER_AGENT and "github" not in collector.USER_AGENT.lower()


class _Socket:
    def __init__(self, data: bytes) -> None:
        self.data = data

    def makefile(self, mode: str) -> io.BytesIO:
        return io.BytesIO(self.data)


def _response(
    body: bytes, declared: int | None, encoding: str | None = None
) -> http.client.HTTPResponse:
    head = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
    if declared is not None:
        head += f"Content-Length: {declared}\r\n"
    if encoding:
        head += f"Content-Encoding: {encoding}\r\n"
    reply = http.client.HTTPResponse(_Socket(head.encode() + b"\r\n" + body))  # type: ignore[arg-type]
    reply.begin()
    return reply


def _serve(monkeypatch: pytest.MonkeyPatch, reply: http.client.HTTPResponse) -> Any:
    class Opener:
        def open(self, request: Any, timeout: float = 0) -> Any:
            return reply

    monkeypatch.setattr(urllib.request, "build_opener", lambda *a: Opener())
    return http_fetcher(REG)


def test_short_body_is_a_retryable_error_and_full_body_parses(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    body = json.dumps({"servers": [], "metadata": {}}).encode()
    url = REG + "/v0.1/servers"
    assert _serve(monkeypatch, _response(body, len(body)))(url) == {"servers": [], "metadata": {}}
    with pytest.raises(Transient, match="shorter"):
        _serve(monkeypatch, _response(body[:-5], len(body)))(url)
    packed = gzip.compress(body)
    assert _serve(monkeypatch, _response(packed, len(packed), "gzip"))(url)["servers"] == []
    with pytest.raises(Transient):
        _serve(monkeypatch, _response(packed[:-4], len(packed), "gzip"))(url)
    with pytest.raises(Transient):
        _serve(monkeypatch, _response(b"not gzip at all", 15, "gzip"))(url)


def test_odd_network_failures_become_retries_not_crashes(monkeypatch: pytest.MonkeyPatch) -> None:
    class Opener:
        def __init__(self, error: BaseException) -> None:
            self.error = error

        def open(self, request: Any, timeout: float = 0) -> Any:
            raise self.error

    for error in (http.client.IncompleteRead(b"x"), http.client.BadStatusLine("x")):
        monkeypatch.setattr(urllib.request, "build_opener", lambda *a, e=error: Opener(e))
        with pytest.raises(Transient):
            http_fetcher(REG)(REG + "/v0.1/servers")
