"""Saved read format: loader and record reduction, on small synthetic folders."""

from __future__ import annotations

import gzip
import json
from pathlib import Path
from typing import Any

import pytest

from mcp_trust.replay import snapshot
from mcp_trust.replay.fetcher import CollectError
from mcp_trust.replay.snapshot import read_run, to_record


def entry(name: str, version: str = "1.0.0", status: str = "active", **meta: Any) -> Any:
    official = {"status": status, "publishedAt": "2026-01-05T10:00:00Z", "isLatest": True}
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


def make_run(tmp: Path, rows: int = 3) -> Path:
    folder = tmp / "registry-20260105T120000Z"
    folder.mkdir()
    with gzip.open(folder / "rows.jsonl.gz", "wt") as handle:
        for i in range(rows):
            handle.write(json.dumps({"name": f"a/s{i}", "version": "1"}) + "\n")
    meta = {
        "schema": snapshot.SCHEMA,
        "complete": True,
        "stop_reason": "end",
        "pages": 1,
        "rows": rows,
        "started_at": "2026-01-05T12:00:00Z",
        "ended_at": "2026-01-05T12:01:00Z",
    }
    (folder / "meta.json").write_text(json.dumps(meta))
    return folder


def test_read_run_refuses_bad_meta_and_bad_rows(tmp_path: Path) -> None:
    folder = make_run(tmp_path, 6)
    meta_path = folder / "meta.json"
    meta = json.loads(meta_path.read_text())
    meta["rows"] += 1
    meta_path.write_text(json.dumps(meta))
    with pytest.raises(CollectError, match="row count"):
        read_run(folder)
    meta["rows"] = True
    meta_path.write_text(json.dumps(meta))
    with pytest.raises(CollectError, match="rows"):
        read_run(folder)
    meta["rows"] = 6
    meta["complete"] = 1
    meta_path.write_text(json.dumps(meta))
    with pytest.raises(CollectError, match="not marked complete"):
        read_run(folder)
    meta["complete"] = True
    assert snapshot.SCHEMA == 4
    for old in (1, 2, 5, True, None):
        meta["schema"] = old
        meta_path.write_text(json.dumps(meta))
        with pytest.raises(CollectError, match="format version"):
            read_run(folder)
    meta["schema"] = 3
    meta_path.write_text(json.dumps(meta))
    assert read_run(folder).meta["schema"] == 3
    meta["schema"] = snapshot.SCHEMA
    meta["stop_reason"] = "page_cap"
    meta_path.write_text(json.dumps(meta))
    with pytest.raises(CollectError, match="did not stop"):
        read_run(folder)
    meta["stop_reason"] = "end"
    meta_path.write_text(json.dumps(meta))
    for bad in ("[1,2]", '{"name": 3, "version": "1"}', '{"name": "a/b"}', "not json"):
        with gzip.open(folder / "rows.jsonl.gz", "wt") as handle:
            handle.write(bad + "\n")
        meta["rows"] = 1
        meta_path.write_text(json.dumps(meta))
        with pytest.raises(CollectError):
            read_run(folder)
    (folder / "rows.jsonl.gz").write_bytes(b"not gzip")
    with pytest.raises(CollectError, match="not readable"):
        read_run(folder)


def test_to_record_keeps_text_as_data_and_odd_dates() -> None:
    row = to_record(entry("io.<b>x</b>/n", "1", publishedAt=None, status="deleted"))
    assert row is not None and row["name"] == "io.<b>x</b>/n" and row["published"] is None
    assert row["kinds"] == ["npm", "remote"] and row["transports"] == ["stdio", "streamable-http"]
    assert to_record({"server": {"name": "", "version": "1"}}) is None
    assert to_record({"server": {"name": "a", "version": 3}}) is None
    assert to_record({"server": {"name": "\ud800/b", "version": "1"}}) is None


def test_a_good_run_loads_and_a_folder_without_metadata_does_not(tmp_path: Path) -> None:
    folder = make_run(tmp_path)
    assert len(read_run(folder).rows) == 3
    (folder / "meta.json").unlink()
    with pytest.raises(CollectError, match="not a snapshot"):
        read_run(folder)


def test_deeply_nested_json_is_a_refusal_not_a_crash(tmp_path: Path) -> None:
    deep = "[" * 100_000 + "]" * 100_000
    folder = make_run(tmp_path)
    (folder / "meta.json").write_text(deep)
    with pytest.raises(CollectError):
        read_run(folder)
    (tmp_path / "x").mkdir()
    other = make_run(tmp_path / "x")
    with gzip.open(other / "rows.jsonl.gz", "wt") as handle:
        handle.write(deep + "\n")
    with pytest.raises(CollectError):
        read_run(other)
