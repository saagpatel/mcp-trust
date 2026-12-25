"""Registry history collector: recorded-style pages only; nothing is fetched."""

from __future__ import annotations

import json
import os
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
        self.fail_after: int | None = None

    def __call__(self, url: str) -> Any:
        self.urls.append(url)
        query = parse_qs(urlsplit(url).query)
        index = int(query["cursor"][0].removeprefix("c")) if "cursor" in query else 0
        if self.fail_after is not None and len(self.urls) > self.fail_after:
            raise Transient("http 503")
        body: dict[str, Any] = {"servers": self.pages[index], "metadata": {"count": 1}}
        if index + 1 < len(self.pages):
            body["metadata"]["nextCursor"] = f"c{index + 1}"
        return body


def pages(n: int) -> list[list[Any]]:
    return [[entry(f"io.test/s{i}-{j}") for j in range(3)] for i in range(n)]


def run(tmp: Path, fetch: Any, **kw: Any) -> collector.Outcome:
    return collect(tmp, fetch=fetch, registry_url=REG, pause=0, sleep=lambda _s: None, **kw)


def test_complete_read_is_marked_and_loads(tmp_path: Path) -> None:
    fake = Pages(pages(4))
    out = run(tmp_path, fake)
    assert out.complete and out.pages == 4 and out.rows == 12
    meta = json.loads(out.meta_path.read_text())
    assert meta["complete"] is True and meta["stop_reason"] == "end"
    assert meta["started_at"] <= meta["ended_at"] and meta["pages"] == 4
    loaded = read_run(out.meta_path)
    assert len(loaded.rows) == 12
    assert not list(tmp_path.glob("*.state.json")) and not list(tmp_path.glob("*.part.*"))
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


def test_page_cap_marks_truncated_and_compare_refuses(tmp_path: Path) -> None:
    out = run(tmp_path, Pages(pages(6)), max_pages=2)
    assert not out.complete and out.reason == "page_cap" and out.pages == 2
    meta = json.loads(out.meta_path.read_text())
    assert meta["complete"] is False
    with pytest.raises(CollectError, match="not marked complete"):
        read_run(out.meta_path)


def test_resume_matches_an_uninterrupted_read(tmp_path: Path) -> None:
    whole = run(tmp_path / "whole", Pages(pages(5)))
    broken = Pages(pages(5))
    broken.fail_after = 2
    first = run(tmp_path / "split", broken)
    assert not first.complete and first.pages == 2 and "error" in first.reason
    second = run(tmp_path / "split", Pages(pages(5)))
    assert second.complete and second.pages == 5
    assert read_run(second.meta_path).rows == read_run(whole.meta_path).rows
    assert (
        json.loads(second.meta_path.read_text())["started_at"]
        == json.loads(first.meta_path.read_text())["started_at"]
    )


def test_resume_ignores_a_half_written_page(tmp_path: Path) -> None:
    broken = Pages(pages(4))
    broken.fail_after = 2
    first = run(tmp_path, broken)
    part = next(tmp_path.glob("*.part.jsonl.gz"))
    with part.open("ab") as handle:
        handle.write(b"\x1f\x8b garbage from a crash")
    second = run(tmp_path, Pages(pages(4)))
    assert second.complete and first.pages == 2
    assert len(read_run(second.meta_path).rows) == 12


def test_page_budget_leaves_the_read_resumable(tmp_path: Path) -> None:
    out = run(tmp_path, Pages(pages(5)), page_budget=2)
    assert not out.complete and out.reason == "page_budget"
    done = run(tmp_path, Pages(pages(5)))
    assert done.complete and done.pages == 5


def test_repeated_cursor_stops_the_read(tmp_path: Path) -> None:
    def fetch(url: str) -> Any:
        return {"servers": [entry("a/b")], "metadata": {"nextCursor": "same"}}

    out = run(tmp_path, fetch)
    assert not out.complete and "repeated cursor" in out.reason and out.pages <= 3


def test_empty_pages_with_cursor_stop_the_read(tmp_path: Path) -> None:
    count = 0

    def fetch(url: str) -> Any:
        nonlocal count
        count += 1
        return {"servers": [], "metadata": {"nextCursor": f"n{count}"}}

    out = run(tmp_path, fetch)
    assert not out.complete and out.pages == 3


def test_empty_registry_is_not_a_complete_read(tmp_path: Path) -> None:
    out = run(tmp_path, lambda url: {"servers": [], "metadata": {}})
    assert not out.complete and "no rows" in out.reason
    with pytest.raises(CollectError):
        read_run(out.meta_path)


def test_bad_page_shape_is_incomplete(tmp_path: Path) -> None:
    out = run(tmp_path, lambda url: {"servers": "nope"})
    assert not out.complete and "page shape" in out.reason
    out = run(tmp_path / "b", lambda url: [1, 2])
    assert not out.complete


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


def test_retries_run_out_and_the_read_stays_resumable(tmp_path: Path) -> None:
    def fetch(url: str) -> Any:
        raise Transient("network URLError")

    out = run(tmp_path, fetch)
    assert not out.complete and out.pages == 0 and list(tmp_path.glob("*.state.json"))


def test_odd_entries_are_skipped_and_counted(tmp_path: Path) -> None:
    odd = [entry("a/ok"), {"server": {"name": "no-version"}}, "text", None, {"x": 1}]
    out = run(tmp_path, lambda url: {"servers": odd, "metadata": {}})
    meta = json.loads(out.meta_path.read_text())
    assert out.complete and meta["rows"] == 1 and meta["skipped_entries"] == 4


def test_read_run_refuses_mismatched_files(tmp_path: Path) -> None:
    out = run(tmp_path, Pages(pages(2)))
    meta = json.loads(out.meta_path.read_text())
    meta["rows"] += 1
    out.meta_path.write_text(json.dumps(meta))
    with pytest.raises(CollectError, match="row count"):
        read_run(out.meta_path)
    meta["rows"] = True
    out.meta_path.write_text(json.dumps(meta))
    with pytest.raises(CollectError, match="rows"):
        read_run(out.meta_path)
    meta["rows"] = 6
    meta["complete"] = 1
    out.meta_path.write_text(json.dumps(meta))
    with pytest.raises(CollectError, match="not marked complete"):
        read_run(out.meta_path)


def test_to_record_keeps_text_as_data_and_odd_dates() -> None:
    row = to_record(entry("io.<b>x</b>/n", "1", publishedAt=None, status="deleted"))
    assert row is not None and row["name"] == "io.<b>x</b>/n" and row["published"] is None
    assert row["kinds"] == ["npm", "remote"] and row["transports"] == ["stdio", "streamable-http"]
    assert to_record({"server": {"name": "", "version": "1"}}) is None
    assert to_record({"server": {"name": "a", "version": 3}}) is None


def test_fetcher_refuses_other_hosts_and_plain_http() -> None:
    fetch = http_fetcher(REG)
    for url in ("https://evil.example.test/v0.1/servers", "http://registry.example.test/x"):
        with pytest.raises(CollectError):
            fetch(url)


def test_user_agent_is_generic() -> None:
    assert "@" not in collector.USER_AGENT and "github" not in collector.USER_AGENT.lower()
    assert os.path.basename(collector.__file__) == "collector.py"


def test_a_page_without_a_proper_end_is_never_complete(tmp_path: Path) -> None:
    for i, tail in enumerate(
        (
            {},
            {"metadata": None},
            {"metadata": {"nextCursor": 123}},
            {"metadata": {"nextCursor": {"a": 1}}},
            {"metadata": []},
        )
    ):
        out = run(tmp_path / str(i), lambda url, t=tail: {"servers": [entry("a/b")], **t})
        assert not out.complete, tail


def test_repeated_cursor_page_is_not_stored_twice(tmp_path: Path) -> None:
    calls = {"n": 0}

    def fetch(url: str) -> Any:
        calls["n"] += 1
        return {"servers": [entry(f"a/{calls['n']}")], "metadata": {"nextCursor": "c1"}}

    out = run(tmp_path, fetch)
    assert not out.complete
    import gzip

    with gzip.open(next(tmp_path.glob("*.part.jsonl.gz")), "rt") as handle:
        names = [json.loads(line)["name"] for line in handle]
    assert len(names) == len(set(names)) == out.rows


def test_second_reader_is_refused_and_fresh_sets_the_old_read_aside(tmp_path: Path) -> None:
    import fcntl

    with (tmp_path / ".lock").open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        with pytest.raises(CollectError, match="another read"):
            run(tmp_path, Pages(pages(2)))
    broken = Pages(pages(4))
    broken.fail_after = 1
    run(tmp_path, broken)
    done = run(tmp_path, Pages(pages(4)), resume=False)
    assert (
        done.complete
        and list(tmp_path.glob("*.abandoned"))
        and not list(tmp_path.glob("*.state.json"))
    )


def test_odd_network_failures_become_retries_not_crashes(monkeypatch: pytest.MonkeyPatch) -> None:
    import http.client
    import io
    import urllib.request

    class Opener:
        def __init__(self, error: BaseException) -> None:
            self.error = error

        def open(self, request: Any, timeout: float = 0) -> Any:
            raise self.error

    for error in (http.client.IncompleteRead(b"x"), http.client.BadStatusLine("x")):
        monkeypatch.setattr(urllib.request, "build_opener", lambda *a, e=error: Opener(e))
        with pytest.raises(Transient):
            http_fetcher(REG)(REG + "/v0.1/servers")

    class Body:
        headers = {"Content-Encoding": "gzip"}

        def __enter__(self) -> Body:
            return self

        def __exit__(self, *a: Any) -> None:
            return None

        def read(self, n: int) -> bytes:
            return b"not gzip at all"

    class Opener2:
        def open(self, request: Any, timeout: float = 0) -> Any:
            return Body()

    monkeypatch.setattr(urllib.request, "build_opener", lambda *a: Opener2())
    with pytest.raises(Transient):
        http_fetcher(REG)(REG + "/v0.1/servers")
    assert io.BytesIO  # keep import used
    assert to_record({"server": {"name": "\ud800/b", "version": "1"}}) is None
