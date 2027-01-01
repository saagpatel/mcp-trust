"""Full read of the official MCP Registry, one row per server version.

Reads only the registry's public list endpoint, one request at a time, with a
pause between requests and backoff on errors inside the run. No listed server is
contacted. Deleted entries are included. A run that breaks off is marked incomplete, and the
next run starts from page one in a new folder. A killed run leaves no metadata: without
finished rows its folder is only counted and reported, with them it is a copy that cannot be
used. Nothing in this module deletes anything.

Each run has its own folder under the lock and never writes over an older one. The
data file is finished and renamed first; the metadata that says "complete" is
written last. A folder without that metadata is not a snapshot. A read counts as
complete only when the registry returns a last page with no next cursor, every page has
as many entries as it says, nearly all names and versions have a usable publish time, and nearly
all names and versions of the last usable copy are there.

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
from collections.abc import Callable, Collection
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
from mcp_trust.replay.history import has_publish_time, read_started
from mcp_trust.replay.snapshot import DATA_NAME, META_NAME, SCHEMA, Run, read_run, to_record

PAGE_LIMIT = 100
MAX_PAGES = 20_000
PAUSE_SECONDS = 0.25
MAX_RETRIES = 6
BACKOFF_CAP = 60.0
SKIP_LIMIT = 0.01
# Deleted servers stay in the list with a status, so names and versions normally stay.
LOST_LIMIT = 0.01
# A history leaves out names without a usable publish time, so they would look like names that
# left. Chosen to match the limits above; a real read of 405,445 versions lacked none.
UNDATED_LIMIT = 0.01
# The rows while they are read. A stopped read leaves this file or nothing.
PART_NAME = DATA_NAME + ".part"
FINDER_NAME = ".DS_Store"  # macOS adds it to a folder that someone opened.
# Older folders can have a number at the end. New ones have none.
RUN_NAME = re.compile(r"registry-\d{8}T\d{6}Z(?:-\d+)?")
DEFAULT_DIR = Path("~/Library/Application Support/mcp-trust/census")


class Busy(CollectError):
    """Another read holds the folder lock."""


class RetryLater(CollectError):
    """The registry asked for a longer wait than a run will spend."""


def _stamp(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _digest(folder: Path) -> str:
    """The exact files of a copy, to notice when they change."""
    digest = hashlib.sha256()
    try:
        for name in (META_NAME, DATA_NAME):
            digest.update(hashlib.sha256((folder / name).read_bytes()).digest())
    except OSError:
        raise CollectError("its files cannot be read") from None
    return digest.hexdigest()


@dataclass(frozen=True)
class Baseline:
    """The earlier copy that a read is checked against and compared with, chosen once."""

    folder: Path | None = None
    digest: str = ""
    # The chosen copy and all older ones, newest first. The older ones were not opened.
    copies: tuple[Path, ...] = ()
    # What looks like a copy and cannot be used, one line each.
    unusable: tuple[str, ...] = ()

    def load(self) -> Run | None:
        """The rows of the chosen copy, exactly as they were when it was chosen."""
        if self.folder is None:
            return None
        try:
            if _digest(self.folder) == self.digest:
                return read_run(self.folder)
        except CollectError:
            pass
        raise CollectError(f"the earlier copy {self.folder.name} was moved or changed meanwhile")


@dataclass(frozen=True)
class Outcome:
    complete: bool
    reason: str
    pages: int
    rows: int
    run_dir: Path
    skipped: int = 0
    unfinished: tuple[str, ...] = ()
    baseline: Baseline = Baseline()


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
    """Run folders (exact run-name pattern only) of stopped reads. Nothing here deletes them.

    Such a folder is empty or holds only the unfinished rows. A folder that cannot be read
    is skipped: it is not ours to judge.
    """
    found: list[Path] = []
    for folder in sorted(out_dir.glob("registry-*")):
        if not RUN_NAME.fullmatch(folder.name):
            continue
        try:
            if not stat.S_ISDIR(os.lstat(folder).st_mode):
                continue
            present = set(os.listdir(folder)) - {FINDER_NAME}
        except OSError:
            continue
        if present <= {PART_NAME}:
            found.append(folder)
    return found


def describe(outcome: Outcome, out_dir: Path) -> str:
    state = "complete" if outcome.complete else f"incomplete ({outcome.reason})"
    text = f"{state}: {outcome.pages} pages, {outcome.rows} rows, folder {outcome.run_dir}"
    if outcome.skipped:
        text += f"; {outcome.skipped} entries were unusable"
    baseline = outcome.baseline
    text += "".join(f"\n{line}" for line in baseline.unusable)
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


def _start_of_copy(folder: Path, source: str) -> datetime | None:
    """When this copy was read. None when it is clearly no copy to compare with.

    Whatever is not clear is an error, never a reason to pass it over.
    """
    ours = RUN_NAME.fullmatch(folder.name)
    try:
        present = set(os.listdir(folder)) - {FINDER_NAME}
    except OSError as exc:
        if isinstance(exc, NotADirectoryError) and not ours:
            return None
        raise CollectError(
            "it cannot be opened as a folder; fix its permissions, or move it away"
        ) from None
    if present <= {PART_NAME} or not (ours or present & {META_NAME, DATA_NAME}):
        return None  # A stopped read, or a folder of something else.
    try:
        meta = json.loads((folder / META_NAME).read_text(encoding="utf-8"))
    except (OSError, RecursionError, ValueError):
        raise CollectError(f"its {META_NAME} cannot be read") from None
    if not isinstance(meta, dict):
        raise CollectError(f"its {META_NAME} is not an object")
    schema, stated = meta.get("schema"), meta.get("source")
    if type(schema) is int and 0 < schema < SCHEMA:
        return None
    if type(schema) is not int or schema != SCHEMA:
        raise CollectError("its format is unknown")
    if meta.get("complete") is False:
        return None
    if not isinstance(stated, str) or not stated:
        raise CollectError("it does not say which registry it is from")
    if stated.rstrip("/") != source.rstrip("/"):
        return None
    started = read_started(meta)
    if meta.get("complete") is not True or meta.get("stop_reason") != "end" or started is None:
        raise CollectError("it does not say clearly that and when it was read to the end")
    return started


def choose_baseline(out_dir: Path, now: datetime, source: str) -> Baseline:
    """Look at every copy once, before anything is fetched, and take the newest usable one.

    Copies without a single usable one are an error: nothing could check the new read.
    """
    copies: list[tuple[datetime, str, Path]] = []
    unusable: list[str] = []
    for folder in sorted(out_dir.iterdir()):
        try:
            started = _start_of_copy(folder, source)
        except CollectError as exc:
            unusable.append(f"copy {folder.name} could not be used ({exc})")
            continue
        if started is None:
            continue
        if started == now:
            raise CollectError(
                f"a run with this start time exists already: {folder.name}; nothing was fetched"
            )
        if started > now:
            unusable.append(
                f"copy {folder.name} could not be used (its start is in the future; check this "
                "Mac's clock before you move it)"
            )
        else:
            copies.append((started, folder.name, folder))
    ordered = tuple(folder for _, _, folder in sorted(copies, reverse=True))
    for position, folder in enumerate(ordered):
        try:
            digest = _digest(folder)
            read_run(folder)
        except CollectError as exc:
            unusable.append(f"copy {folder.name} could not be used ({exc})")
            continue
        return Baseline(folder, digest, ordered[position:], tuple(unusable))
    if unusable:
        raise CollectError(
            "there is no usable earlier copy to check a new read against, so nothing was "
            f"fetched: {'; '.join(unusable)}. Move these to another folder and run again"
        )
    return Baseline()


def too_undated(
    versions: Collection[tuple[str, str]], dated: Collection[tuple[str, str]]
) -> str | None:
    """Why this read cannot count as complete, judged by its publish times, or None."""
    for what, every, good in (
        ("names", {name for name, _ in versions}, {name for name, _ in dated}),
        ("versions", set(versions), set(dated)),
    ):
        missing = len(every - good)
        if missing > UNDATED_LIMIT * len(every):
            return (
                f"{missing} of the {len(every)} {what} have no usable publish time (missing, "
                "unreadable, before 2025 or in the future), and the history would leave them out; "
                "check this Mac's clock and run again. If it stays, the registry may give dates "
                "in another way now, and this check has to be changed before a read can count"
            )
    return None


def too_short(baseline: Baseline, versions: Collection[tuple[str, str]]) -> str | None:
    """Why this read cannot count as complete, judged by the earlier copy, or None."""
    try:
        earlier = baseline.load()
    except CollectError as exc:
        return f"{exc}, so nothing can check this read"
    if baseline.folder is None or earlier is None:
        return None
    before = {(row["name"], row["version"]) for row in earlier.rows}
    now = set(versions)
    for what, old, new in (
        ("names", {name for name, _ in before}, {name for name, _ in now}),
        ("versions", before, now),
    ):
        lost = len(old - new)
        if lost > LOST_LIMIT * len(old):
            return (
                f"{lost} of the {len(old)} {what} in {baseline.folder.name} are gone; if the "
                "registry really dropped them, move the older copies to another folder and run "
                "again"
            )
    return None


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
    baseline = choose_baseline(
        out_dir, started.astimezone(UTC).replace(microsecond=0), registry_url
    )
    run_dir = _new_run_dir(out_dir, started)
    part = run_dir / PART_NAME
    seen: set[str] = set()
    cursor: str | None = None
    pages = rows = skipped = duplicates = empty_streak = 0
    fingerprints: dict[tuple[str, str], bytes] = {}
    dated: set[tuple[str, str]] = set()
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
            fetched_at = now()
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
                    if has_publish_time(record, fetched_at):
                        dated.add(key)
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
        versions = fingerprints.keys()
        if problem := too_undated(versions, dated) or too_short(baseline, versions):
            reason = f"error: {problem}"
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
    return Outcome(complete, reason, pages, rows, run_dir, skipped, baseline=baseline)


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
