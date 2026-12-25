"""Full read of the official MCP Registry, one row per server version.

Reads only the registry's public list endpoint, one request at a time, with a
pause between requests and backoff on errors inside the run. No listed server is
contacted. Deleted entries are included. A run that breaks off is marked incomplete (or,
if it left no metadata, it is only counted and reported), and the next run starts from page
one in a new folder. Nothing in this module deletes anything.

Each run has its own folder under the lock and never writes over an older one. The
data file is finished and renamed first; the metadata that says "complete" is
written last. A folder without that metadata is not a snapshot. A read counts as
complete only when the registry returns a last page with no next cursor, every page has
as many entries as it says, and nearly all names of the last complete copy are there.

Publisher and server names are text from strangers. They are stored as data.
"""

from __future__ import annotations

import fcntl
import gzip
import hashlib
import json
import os
import re
import stat
import time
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
from mcp_trust.replay.history import read_started
from mcp_trust.replay.snapshot import DATA_NAME, META_NAME, SCHEMA, Run, read_run, to_record

PAGE_LIMIT = 100
MAX_PAGES = 20_000
PAUSE_SECONDS = 0.25
MAX_RETRIES = 6
BACKOFF_CAP = 60.0
SKIP_LIMIT = 0.01
# Deleted servers stay in the list with a status, so names normally never go away.
LOST_LIMIT = 0.01
# Older folders can have a number at the end. New ones have none.
RUN_NAME = re.compile(r"registry-\d{8}T\d{6}Z(?:-\d+)?")
DEFAULT_DIR = Path("~/Library/Application Support/mcp-trust/census")


class Busy(CollectError):
    """Another read holds the folder lock."""


class RetryLater(CollectError):
    """The registry asked for a longer wait than a run will spend."""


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
    """Run folders (exact run-name pattern only) without metadata. Nothing here deletes them.

    Only a missing meta.json (FileNotFoundError from lstat) makes a folder unfinished; any
    other error, such as an unreadable folder, skips it: it is not ours to judge.
    """
    found: list[Path] = []
    for folder in sorted(out_dir.glob("registry-*")):
        if not RUN_NAME.fullmatch(folder.name):
            continue
        try:
            if not stat.S_ISDIR(os.lstat(folder).st_mode):
                continue
            os.lstat(folder / META_NAME)
        except FileNotFoundError:
            found.append(folder)
        except OSError:
            continue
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
    folder = out_dir / f"registry-{started.astimezone(UTC).strftime('%Y%m%dT%H%M%SZ')}"
    try:
        folder.mkdir(exist_ok=False)
    except FileExistsError:
        raise CollectError(
            f"a run with this start time exists already: {folder.name}; nothing was fetched"
        ) from None
    return folder


def previous_copies(out_dir: Path, before: datetime, source: str) -> list[Path]:
    """Complete copies of the current format from one registry, newest first.

    What a copy says about itself counts, not its folder's name: only a read that started
    before ``before`` is an earlier one.
    """
    found: list[tuple[datetime, str, Path]] = []
    for folder in out_dir.glob("registry-*"):
        try:
            if (
                not RUN_NAME.fullmatch(folder.name)
                or folder.is_symlink()
                or not (folder / DATA_NAME).is_file()
            ):
                continue
            meta = json.loads((folder / META_NAME).read_text(encoding="utf-8"))
        except (OSError, RecursionError, ValueError):
            continue
        if (
            isinstance(meta, dict)
            and meta.get("complete") is True
            and meta.get("schema") == SCHEMA
            and meta.get("stop_reason") == "end"
            and str(meta.get("source")).rstrip("/") == source.rstrip("/")
            and (started := read_started(meta)) is not None
            and started < before
        ):
            found.append((started, folder.name, folder))
    return [folder for _, _, folder in sorted(found, reverse=True)]


@dataclass(frozen=True)
class Baseline:
    """The copy that a read is checked against and compared with, if there is one."""

    folder: Path | None = None
    run: Run | None = None
    unusable: tuple[str, ...] = ()


def baseline(out_dir: Path, before: datetime, source: str) -> Baseline:
    """The newest earlier copy that can be read. The only place that picks one."""
    unusable: list[str] = []
    for folder in previous_copies(out_dir, before, source):
        try:
            return Baseline(folder, read_run(folder), tuple(unusable))
        except CollectError as exc:
            unusable.append(f"copy {folder.name} could not be used ({exc}); trying the one before")
    return Baseline(unusable=tuple(unusable))


def names_lost(earlier: Baseline, names: set[str]) -> str | None:
    """Why this read is too short, compared with the earlier copy, or None."""
    if earlier.folder is None or earlier.run is None:
        return None
    before = {row["name"] for row in earlier.run.rows}
    lost = len(before - names)
    if lost <= LOST_LIMIT * len(before):
        return None
    return (
        f"{lost} of the {len(before)} names in {earlier.folder.name} are gone; if the registry "
        "really dropped them, move the older copies to another folder and read again"
    )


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
            count = metadata.get("count")
            if count is not None and (type(count) is not int or count != len(servers)):
                reason = f"error: a page says it has {count!r} entries and has {len(servers)}"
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
    if reason == "end":
        names = {name for name, _version in fingerprints}
        began = started.astimezone(UTC).replace(microsecond=0)
        if lost := names_lost(baseline(out_dir, began, registry_url), names):
            reason = f"error: {lost}"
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
