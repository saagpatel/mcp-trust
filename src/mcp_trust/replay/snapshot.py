"""The saved shape of one registry read: rows, metadata and the loader that checks them.

A read is a folder holding ``rows.jsonl.gz`` and ``meta.json``. ``read_run`` loads it only
when the metadata says complete, names the current format version and a stop at the end of
the registry, and every row is a record with a text name and version.

Publisher and server names are text from strangers. They are stored as data.
"""

from __future__ import annotations

import gzip
import json
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from mcp_trust.replay.fetcher import CollectError

_OFFICIAL = "io.modelcontextprotocol.registry/official"
# Bumped when the rules for "complete" change. Only a read of this version is a baseline.
SCHEMA = 4
# Version 3 has the same rows. It can be read, but was never checked for lost names.
READABLE = (3, SCHEMA)
DATA_NAME = "rows.jsonl.gz"
META_NAME = "meta.json"


def _dict(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _text(value: object) -> str | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return None
    return value


def to_record(entry: object) -> dict[str, Any] | None:
    """One registry entry reduced to the stored row, or None when it has no name and version."""
    outer = _dict(entry)
    server = _dict(outer.get("server")) or outer
    name = _text(server.get("name"))
    version = _text(server.get("version"))
    if name is None or version is None:
        return None
    meta = _dict(_dict(outer.get("_meta")).get(_OFFICIAL))
    packages = [p for p in _list(server.get("packages")) if isinstance(p, dict)]
    remotes = [r for r in _list(server.get("remotes")) if isinstance(r, dict)]
    kinds = sorted({k for p in packages if (k := _text(p.get("registryType")))})
    transports = {t for p in packages if (t := _text(_dict(p.get("transport")).get("type")))}
    transports |= {t for r in remotes if (t := _text(r.get("type")))}
    if remotes:
        kinds = sorted({*kinds, "remote"})
    return {
        "name": name,
        "version": version,
        "published": _text(meta.get("publishedAt")),
        "updated": _text(meta.get("updatedAt")),
        "status": _text(meta.get("status")),
        "status_changed": _text(meta.get("statusChangedAt")),
        "latest": meta.get("isLatest") if isinstance(meta.get("isLatest"), bool) else None,
        "kinds": kinds,
        "transports": sorted(transports),
    }


def _list(value: object) -> list[Any]:
    return value if isinstance(value, list) else []


@dataclass(frozen=True)
class Run:
    meta: dict[str, Any]
    rows: list[dict[str, Any]]


def read_run(run_dir: Path) -> Run:
    """Load a finished read. Refuses anything not marked complete or not matching its meta."""
    try:
        meta = json.loads((run_dir / META_NAME).read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        raise CollectError("this folder has no readable metadata; it is not a snapshot") from None
    if not isinstance(meta, dict) or meta.get("complete") is not True:
        raise CollectError("this read is not marked complete; it is never compared")
    if isinstance(meta.get("schema"), bool) or meta.get("schema") not in READABLE:
        raise CollectError("this read has an unknown format version; it is refused")
    if meta.get("stop_reason") != "end":
        raise CollectError("this read did not stop at the end of the registry; it is refused")
    for key in ("pages", "rows"):
        value = meta.get(key)
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise CollectError(f"this read has no valid {key} count")
    data = run_dir / DATA_NAME
    if not data.exists():
        raise CollectError("the data file for this read is missing")
    rows: list[dict[str, Any]] = []
    try:
        with gzip.open(data, "rt", encoding="utf-8") as handle:
            for line in handle:
                if not line.strip():
                    continue
                row = json.loads(line)
                if (
                    not isinstance(row, dict)
                    or not isinstance(row.get("name"), str)
                    or not isinstance(row.get("version"), str)
                ):
                    raise CollectError("a row is not a record with a name and version; refused")
                rows.append(row)
    except (OSError, EOFError, ValueError, zlib.error, RecursionError):
        raise CollectError("the data file is not readable; the read is refused") from None
    if len(rows) != meta["rows"]:
        raise CollectError("the data file does not match its row count; the read is refused")
    return Run(meta, rows)
