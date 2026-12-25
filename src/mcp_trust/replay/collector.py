"""Resumable full read of the official MCP Registry, one row per server version.

Reads only the registry's public list endpoint, one request at a time, with a
pause between requests and backoff on errors. No listed server is contacted.
Deleted entries are included. Every page is appended to a compressed part file
and a small state file records the cursor, so a stopped read resumes where it
stopped. A read counts as complete only when the registry returns a last page
with no next cursor; anything else is marked incomplete and is never compared.

Publisher and server names are text from strangers. They are stored as data.
"""

from __future__ import annotations

import fcntl
import gzip
import http.client
import io
import json
import math
import os
import time
import urllib.error
import urllib.request
import zlib
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

REGISTRY_URL = "https://registry.modelcontextprotocol.io"
PAGE_LIMIT = 100
MAX_PAGES = 20_000
PAUSE_SECONDS = 0.25
MAX_RETRIES = 6
BACKOFF_CAP = 60.0
MAX_PAGE_BYTES = 16 * 1024 * 1024
FETCH_TIMEOUT = 30.0
USER_AGENT = "mcp-registry-history-reader"
_OFFICIAL = "io.modelcontextprotocol.registry/official"
SCHEMA = 1
DEFAULT_DIR = Path("~/Library/Application Support/mcp-trust/census")


class CollectError(RuntimeError):
    """A read cannot continue and cannot be retried."""


class Transient(Exception):
    """A failure worth retrying after a pause."""

    def __init__(self, message: str, retry_after: float | None = None) -> None:
        super().__init__(message)
        self.retry_after = retry_after


Fetch = Callable[[str], Any]


def http_fetcher(registry_url: str = REGISTRY_URL) -> Fetch:
    """Bounded HTTPS JSON reads from the registry host only; no redirects elsewhere."""
    host = urlsplit(registry_url).hostname

    class _SameHost(urllib.request.HTTPRedirectHandler):
        def redirect_request(
            self, req: Any, fp: Any, code: int, msg: str, hdrs: Any, newurl: str
        ) -> Any:
            if urlsplit(newurl).scheme != "https" or urlsplit(newurl).hostname != host:
                raise CollectError("registry redirected off its host")
            return super().redirect_request(req, fp, code, msg, hdrs, newurl)

    opener = urllib.request.build_opener(_SameHost())

    def fetch(url: str) -> Any:
        parts = urlsplit(url)
        if parts.scheme != "https" or parts.hostname != host:
            raise CollectError("refusing a URL outside the registry host")
        request = urllib.request.Request(
            url,
            headers={
                "User-Agent": USER_AGENT,
                "Accept": "application/json",
                "Accept-Encoding": "gzip",
            },
        )
        try:
            with opener.open(request, timeout=FETCH_TIMEOUT) as response:
                raw = response.read(MAX_PAGE_BYTES + 1)
                gzipped = response.headers.get("Content-Encoding") == "gzip"
        except urllib.error.HTTPError as exc:
            if exc.code == 429 or exc.code >= 500:
                header = exc.headers.get("Retry-After") if exc.headers else None
                try:
                    wait = float(header) if header else None
                except ValueError:
                    wait = None
                if wait is not None and not math.isfinite(wait):
                    wait = None
                raise Transient(f"http {exc.code}", wait) from None
            raise CollectError(f"registry answered http {exc.code}") from None
        except (urllib.error.URLError, TimeoutError, OSError, http.client.HTTPException) as exc:
            raise Transient(f"network {type(exc).__name__}") from None
        try:
            if gzipped:
                with gzip.GzipFile(fileobj=io.BytesIO(raw)) as handle:
                    raw = handle.read(MAX_PAGE_BYTES + 1)
            if len(raw) > MAX_PAGE_BYTES:
                raise CollectError("a registry page exceeded the size cap")
            return json.loads(raw.decode("utf-8"))
        except (OSError, EOFError, UnicodeDecodeError, ValueError, zlib.error, RecursionError):
            raise Transient("page was not readable JSON") from None

    return fetch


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
    meta_path: Path


def _atomic_json(path: Path, payload: dict[str, Any]) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, indent=1, sort_keys=True), encoding="utf-8")
    os.replace(tmp, path)


def _set_aside(out_dir: Path, run_id: str) -> None:
    for leftover in out_dir.glob(f"{run_id}.*"):
        if leftover.name != f"{run_id}.meta.json" and not leftover.name.endswith(".abandoned"):
            leftover.rename(leftover.with_name(leftover.name + ".abandoned"))


def find_resumable(out_dir: Path) -> str | None:
    """The newest run id that has a state file and no finished data file."""
    states = sorted(out_dir.glob("registry-*.state.json"))
    for state in reversed(states):
        run_id = state.name.removesuffix(".state.json")
        if not (out_dir / f"{run_id}.jsonl.gz").exists():
            return run_id
    return None


def _collect(
    out_dir: Path,
    *,
    fetch: Fetch | None = None,
    registry_url: str = REGISTRY_URL,
    max_pages: int = MAX_PAGES,
    pause: float = PAUSE_SECONDS,
    sleep: Callable[[float], None] = time.sleep,
    now: Callable[[], datetime] = lambda: datetime.now(UTC),
    resume: bool = True,
    page_budget: int | None = None,
    max_resume_age: timedelta = timedelta(hours=36),
) -> Outcome:
    """Read the whole registry, or as much as ``page_budget`` pages, and save it.

    ``page_budget`` stops this call early and leaves the read resumable. It is
    for short proving reads; it never marks a read complete.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    fetcher = fetch or http_fetcher(registry_url)
    run_id = find_resumable(out_dir)
    if run_id is not None and not resume:
        _set_aside(out_dir, run_id)
        run_id = None
    if run_id is not None:
        try:
            saved = json.loads((out_dir / f"{run_id}.state.json").read_text(encoding="utf-8"))
            begun = datetime.strptime(saved["started_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
        except (OSError, ValueError, KeyError, TypeError):
            begun = None
        if begun is None or now() - begun > max_resume_age:
            # A read that spans days would mix two moments of the registry: set it aside.
            _set_aside(out_dir, run_id)
            run_id = None
    state: dict[str, Any]
    if run_id is None:
        started = now()
        run_id = f"registry-{started.astimezone(UTC).strftime('%Y%m%dT%H%M%SZ')}"
        state = {
            "schema": SCHEMA,
            "source": registry_url,
            "started_at": _stamp(started),
            "cursor": None,
            "pages": 0,
            "rows": 0,
            "skipped": 0,
            "part_bytes": 0,
        }
    else:
        state = json.loads((out_dir / f"{run_id}.state.json").read_text(encoding="utf-8"))
        if state.get("source") != registry_url or state.get("schema") != SCHEMA:
            raise CollectError("the saved read is for another source; move it aside")
    part = out_dir / f"{run_id}.part.jsonl.gz"
    state_path = out_dir / f"{run_id}.state.json"
    meta_path = out_dir / f"{run_id}.meta.json"
    if part.exists() and part.stat().st_size > state["part_bytes"]:
        os.truncate(part, state["part_bytes"])
    elif not part.exists() and state["part_bytes"]:
        raise CollectError("the saved read lost its data file; move the state aside")

    seen: set[str] = {state["cursor"]} if state["cursor"] else set()
    reason = "page_cap"
    fetched = 0
    empty_streak = 0
    while state["pages"] < max_pages:
        if page_budget is not None and fetched >= page_budget:
            reason = "page_budget"
            break
        url = f"{registry_url.rstrip('/')}/v0.1/servers?limit={PAGE_LIMIT}&include_deleted=true"
        if state["cursor"]:
            url += f"&cursor={quote(state['cursor'], safe='')}"
        try:
            payload = _get(fetcher, url, sleep)
        except Transient as exc:
            reason = f"error: {exc}"
            break
        except CollectError as exc:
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
        cursor = metadata.get("nextCursor")
        if cursor is not None and not isinstance(cursor, str):
            reason = "error: next cursor is not text"
            break
        if cursor and cursor in seen:
            reason = "error: repeated cursor"
            break
        records = [r for e in servers if (r := to_record(e)) is not None]
        lines = "".join(
            json.dumps(r, sort_keys=True, separators=(",", ":")) + "\n" for r in records
        )
        with part.open("ab") as handle:
            handle.write(gzip.compress(lines.encode("utf-8"), mtime=0))
            handle.flush()
            os.fsync(handle.fileno())
        state["pages"] += 1
        state["rows"] += len(records)
        state["skipped"] += len(servers) - len(records)
        state["part_bytes"] = part.stat().st_size
        fetched += 1
        empty_streak = empty_streak + 1 if not servers else 0
        if not cursor:
            state["cursor"] = None
            reason = "end"
            break
        if empty_streak >= 3:
            state["cursor"] = cursor
            reason = "error: empty pages with a next cursor"
            break
        seen.add(cursor)
        state["cursor"] = cursor
        _atomic_json(state_path, state)
        sleep(pause)
    else:
        reason = "page_cap"

    if reason == "end" and state["rows"] == 0:
        reason = "error: the registry returned no rows"
    complete = reason == "end"
    meta: dict[str, Any] = {
        "schema": SCHEMA,
        "source": registry_url,
        "query": f"/v0.1/servers?limit={PAGE_LIMIT}&include_deleted=true",
        "started_at": state["started_at"],
        "ended_at": _stamp(now()),
        "pages": state["pages"],
        "rows": state["rows"],
        "skipped_entries": state["skipped"],
        "complete": complete,
        "stop_reason": reason,
        "last_cursor": state["cursor"],
    }
    _atomic_json(meta_path, meta)
    if complete:
        os.replace(part, out_dir / f"{run_id}.jsonl.gz")
        state_path.unlink(missing_ok=True)
    else:
        _atomic_json(state_path, state)
    return Outcome(complete, reason, state["pages"], state["rows"], meta_path)


def collect(out_dir: Path, **kwargs: Any) -> Outcome:
    """Run one read while holding the folder lock; a second reader is refused."""
    out_dir.mkdir(parents=True, exist_ok=True)
    with (out_dir / ".lock").open("w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise CollectError("another read is using this folder") from None
        return _collect(out_dir, **kwargs)


def _get(fetch: Fetch, url: str, sleep: Callable[[float], None]) -> Any:
    delay = 2.0
    for attempt in range(MAX_RETRIES + 1):
        try:
            return fetch(url)
        except Transient as exc:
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


def read_run(meta_path: Path) -> Run:
    """Load a finished read. Refuses anything not marked complete or not matching its meta."""
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    if not isinstance(meta, dict) or meta.get("complete") is not True:
        raise CollectError("this read is not marked complete; it is never compared")
    for key in ("pages", "rows"):
        value = meta.get(key)
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise CollectError(f"this read has no valid {key} count")
    data = meta_path.with_name(meta_path.name.removesuffix(".meta.json") + ".jsonl.gz")
    if not data.exists():
        raise CollectError("the data file for this read is missing")
    rows: list[dict[str, Any]] = []
    with gzip.open(data, "rt", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                rows.append(json.loads(line))
    if len(rows) != meta["rows"]:
        raise CollectError("the data file does not match its row count; the read is refused")
    return Run(meta, rows)
