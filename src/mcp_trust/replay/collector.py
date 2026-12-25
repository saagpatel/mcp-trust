"""Full read of the official MCP Registry, one row per server version.

Reads only the registry's public list endpoint, one request at a time, with a
pause between requests and backoff on errors inside the run. No listed server is
contacted. Deleted entries are included. A run that breaks off is marked incomplete (or,
if it left no metadata, it is only counted and reported), and the next run starts from page
one in a new folder. Nothing in this module deletes anything.

Each run has its own folder under the lock and never writes over an older one. The
data file is finished and renamed first; the metadata that says "complete" is
written last. A folder without that metadata is not a snapshot. A read counts as
complete only when the registry returns a last page with no next cursor.

Publisher and server names are text from strangers. They are stored as data.
"""

from __future__ import annotations

import fcntl
import gzip
import hashlib
import json
import os
import re
import time
import zlib
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote

from mcp_trust.replay.fetcher import (
    REGISTRY_URL,
    CollectError,
    Fetch,
    Transient,
    http_fetcher,
)

PAGE_LIMIT = 100
MAX_PAGES = 20_000
PAUSE_SECONDS = 0.25
MAX_RETRIES = 6
BACKOFF_CAP = 60.0
SKIP_LIMIT = 0.01
_OFFICIAL = "io.modelcontextprotocol.registry/official"
SCHEMA = 3
RUN_NAME = re.compile(r"registry-\d{8}T\d{6}Z(?:-\d+)?")
DATA_NAME = "rows.jsonl.gz"
META_NAME = "meta.json"
DEFAULT_DIR = Path("~/Library/Application Support/mcp-trust/census")


class Busy(CollectError):
    """Another read holds the folder lock."""


class RetryLater(CollectError):
    """The registry asked for a longer wait than a run will spend."""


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


def _stamp(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(frozen=True)
class Outcome:
    complete: bool
    reason: str
    pages: int
    rows: int
    run_dir: Path
    skipped: int = 0
    unfinished: tuple[str, ...] = ()


def _fsync_dir(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _write_meta(path: Path, payload: dict[str, Any]) -> None:
    tmp = path.with_name(path.name + ".tmp")
    with tmp.open("w", encoding="utf-8") as handle:
        handle.write(json.dumps(payload, indent=1, sort_keys=True))
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, path)
    _fsync_dir(path.parent)


def unfinished_runs(out_dir: Path) -> list[Path]:
    """Run folders (exact run-name pattern only) without metadata. Nothing here deletes them."""
    found: list[Path] = []
    for folder in sorted(out_dir.glob("registry-*")):
        try:
            if (
                RUN_NAME.fullmatch(folder.name)
                and folder.is_dir()
                and not folder.is_symlink()
                and not (folder / META_NAME).exists()
            ):
                found.append(folder)
        except OSError:
            continue  # an unreadable folder is not ours to judge
    return found


def describe(outcome: Outcome, out_dir: Path) -> str:
    state = "complete" if outcome.complete else f"incomplete ({outcome.reason})"
    text = f"{state}: {outcome.pages} pages, {outcome.rows} rows, folder {outcome.run_dir}"
    if outcome.skipped:
        text += f"; {outcome.skipped} entries were unusable"
    if outcome.unfinished:
        shown = ", ".join(outcome.unfinished[:10])
        more = f" and {len(outcome.unfinished) - 10} more" if len(outcome.unfinished) > 10 else ""
        text += (
            f"\n{len(outcome.unfinished)} unfinished reads in {out_dir} can be deleted "
            f"by hand: {shown}{more}"
        )
    return text


def _new_run_dir(out_dir: Path, started: datetime) -> Path:
    base = f"registry-{started.astimezone(UTC).strftime('%Y%m%dT%H%M%SZ')}"
    for counter in range(1, 1000):
        folder = out_dir / (base if counter == 1 else f"{base}-{counter}")
        try:
            folder.mkdir(exist_ok=False)
        except FileExistsError:
            continue
        return folder
    raise CollectError("could not allocate a run folder")


def collect(
    out_dir: Path,
    *,
    fetch: Fetch | None = None,
    registry_url: str = REGISTRY_URL,
    max_pages: int = MAX_PAGES,
    pause: float = PAUSE_SECONDS,
    sleep: Callable[[float], None] = time.sleep,
    now: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> Outcome:
    """Read the whole registry into a new folder and mark it complete only at the very end."""
    out_dir.mkdir(parents=True, exist_ok=True)
    try:
        descriptor = os.open(out_dir / ".lock", os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    except OSError:
        raise CollectError("the lock file cannot be opened safely") from None
    with os.fdopen(descriptor, "a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise Busy("another read is using this folder") from None
        leftovers = tuple(f.name for f in unfinished_runs(out_dir))
        outcome = _collect(
            out_dir, fetch or http_fetcher(registry_url), registry_url, max_pages, pause, sleep, now
        )
        return replace(outcome, unfinished=leftovers)


def _collect(
    out_dir: Path,
    fetcher: Fetch,
    registry_url: str,
    max_pages: int,
    pause: float,
    sleep: Callable[[float], None],
    now: Callable[[], datetime],
) -> Outcome:
    started = now()
    run_dir = _new_run_dir(out_dir, started)
    part = run_dir / (DATA_NAME + ".part")
    seen: set[str] = set()
    cursor: str | None = None
    pages = rows = skipped = duplicates = empty_streak = 0
    fingerprints: dict[tuple[str, str], bytes] = {}
    reason = "page_cap"
    with gzip.open(part, "wt", encoding="utf-8", compresslevel=6) as data:
        while pages < max_pages:
            url = f"{registry_url.rstrip('/')}/v0.1/servers?limit={PAGE_LIMIT}&include_deleted=true"
            if cursor:
                url += f"&cursor={quote(cursor, safe='')}"
            try:
                payload = _get(fetcher, url, sleep)
            except (Transient, CollectError) as exc:
                reason = f"error: {exc}"
                break
            servers = payload.get("servers") if isinstance(payload, dict) else None
            if not isinstance(servers, list):
                reason = "error: unexpected page shape"
                break
            metadata = payload.get("metadata")
            if not isinstance(metadata, dict):
                reason = "error: page has no metadata"
                break
            following = metadata.get("nextCursor")
            if following is not None and not isinstance(following, str):
                reason = "error: next cursor is not text"
                break
            if following:
                try:
                    following.encode("utf-8")
                except UnicodeEncodeError:
                    reason = "error: next cursor cannot be encoded"
                    break
                if following in seen:
                    reason = "error: repeated cursor"
                    break
            records = [r for e in servers if (r := to_record(e)) is not None]
            clash = False
            page_lines: list[str] = []
            page_prints: dict[tuple[str, str], bytes] = {}
            repeats = 0
            for record in records:
                line = json.dumps(record, sort_keys=True, separators=(",", ":"))
                digest = hashlib.blake2b(line.encode("utf-8"), digest_size=12).digest()
                key = (record["name"], record["version"])
                known = fingerprints.get(key, page_prints.get(key))
                if known is None:
                    page_prints[key] = digest
                    page_lines.append(line + "\n")
                elif known == digest:
                    repeats += 1
                else:
                    clash = True
                    break
            if clash:
                reason = "error: the same server version appeared twice with different content"
                break
            data.write("".join(page_lines))
            fingerprints.update(page_prints)
            duplicates += repeats
            stored = len(page_lines)
            pages += 1
            rows += stored
            skipped += len(servers) - len(records)
            empty_streak = empty_streak + 1 if not servers else 0
            if not following:
                reason = "end"
                break
            if empty_streak >= 3:
                reason = "error: empty pages with a next cursor"
                break
            seen.add(following)
            cursor = following
            sleep(pause)
    if reason == "end" and rows == 0:
        reason = "error: the registry returned no rows"
    if reason == "end" and skipped > SKIP_LIMIT * (rows + skipped):
        reason = f"error: {skipped} of {rows + skipped} entries were unusable"
    complete = reason == "end"
    with part.open("rb") as handle:
        os.fsync(handle.fileno())
    os.replace(part, run_dir / DATA_NAME)
    _fsync_dir(run_dir)
    meta: dict[str, Any] = {
        "schema": SCHEMA,
        "source": registry_url,
        "query": f"/v0.1/servers?limit={PAGE_LIMIT}&include_deleted=true",
        "started_at": _stamp(started),
        "ended_at": _stamp(now()),
        "pages": pages,
        "rows": rows,
        "skipped_entries": skipped,
        "duplicate_rows_dropped": duplicates,
        "complete": complete,
        "stop_reason": reason,
    }
    _write_meta(run_dir / META_NAME, meta)
    return Outcome(complete, reason, pages, rows, run_dir, skipped)


def _get(fetch: Fetch, url: str, sleep: Callable[[float], None]) -> Any:
    delay = 2.0
    for attempt in range(MAX_RETRIES + 1):
        try:
            return fetch(url)
        except Transient as exc:
            if exc.retry_after is not None and exc.retry_after > BACKOFF_CAP:
                raise RetryLater(
                    f"the registry asked for a wait of {int(exc.retry_after)} seconds; "
                    "come back after that"
                ) from None
            if attempt == MAX_RETRIES:
                raise
            wait = exc.retry_after if exc.retry_after is not None else delay
            sleep(min(max(wait, 0.0), BACKOFF_CAP))
            delay = min(delay * 2, BACKOFF_CAP)
    raise Transient("retries exhausted")


@dataclass(frozen=True)
class Run:
    meta: dict[str, Any]
    rows: list[dict[str, Any]]


def read_run(run_dir: Path) -> Run:
    """Load a finished read. Refuses anything not marked complete or not matching its meta."""
    try:
        meta = json.loads((run_dir / META_NAME).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise CollectError("this folder has no readable metadata; it is not a snapshot") from None
    if not isinstance(meta, dict) or meta.get("complete") is not True:
        raise CollectError("this read is not marked complete; it is never compared")
    if isinstance(meta.get("schema"), bool) or meta.get("schema") != SCHEMA:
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
    except (OSError, EOFError, ValueError, zlib.error):
        raise CollectError("the data file is not readable; the read is refused") from None
    if len(rows) != meta["rows"]:
        raise CollectError("the data file does not match its row count; the read is refused")
    return Run(meta, rows)
