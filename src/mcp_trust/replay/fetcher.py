"""Bounded reads of the registry's public list: one page per call, never off its host.

Only the registry's own host and port are reached, over HTTPS, with no redirects
elsewhere. Failures worth retrying raise ``Transient`` (it carries the server's
Retry-After seconds when it sent a plain number); anything final raises ``CollectError``.
A page that arrives short of its declared length, or too slowly, is a retryable error,
never a page.

Time limits, stated plainly: the response headers wait at most the 30 second connection
timeout. The body has an overall deadline per page, checked after every read; one read
waits at most the same 30 seconds, so a page is cut off after the deadline plus at most
30 seconds.
"""

from __future__ import annotations

import gzip
import http.client
import io
import json
import time
import urllib.error
import urllib.request
import zlib
from collections.abc import Callable
from typing import Any
from urllib.parse import urlsplit

REGISTRY_URL = "https://registry.modelcontextprotocol.io"
MAX_PAGE_BYTES = 16 * 1024 * 1024
FETCH_TIMEOUT = 30.0
PAGE_DEADLINE = 120.0
CHUNK = 64 * 1024
USER_AGENT = "mcp-registry-history-reader"


class CollectError(RuntimeError):
    """A read cannot continue and cannot be retried."""


class Transient(Exception):
    """A failure worth retrying after a pause."""

    def __init__(self, message: str, retry_after: float | None = None) -> None:
        super().__init__(message)
        self.retry_after = retry_after


Fetch = Callable[[str], Any]


def _port(parts: Any) -> int:
    try:
        return parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError:
        raise CollectError("registry URL has an invalid port") from None


def _retry_after(header: str | None) -> float | None:
    """Seconds from a Retry-After made only of ASCII digits; dates and anything else: None."""
    if header is None:
        return None
    text = header.strip()
    if not text or not text.isascii() or not text.isdigit() or len(text) > 9:
        return None
    return float(int(text))


def http_fetcher(
    registry_url: str = REGISTRY_URL,
    *,
    clock: Callable[[], float] = time.monotonic,
    deadline: float = PAGE_DEADLINE,
) -> Fetch:
    """Bounded HTTPS JSON reads from the registry's own host and port; no other redirects."""
    home = urlsplit(registry_url)
    host, port = home.hostname, _port(home)

    def same_place(url: str) -> bool:
        try:
            parts = urlsplit(url)
            return parts.scheme == "https" and parts.hostname == host and _port(parts) == port
        except ValueError:
            return False

    class _SameHost(urllib.request.HTTPRedirectHandler):
        def redirect_request(
            self, req: Any, fp: Any, code: int, msg: str, hdrs: Any, newurl: str
        ) -> Any:
            if not same_place(newurl):
                raise CollectError("registry redirected off its host")
            return super().redirect_request(req, fp, code, msg, hdrs, newurl)

    opener = urllib.request.build_opener(_SameHost())

    def fetch(url: str) -> Any:
        if not same_place(url):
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
                gzipped = response.headers.get("Content-Encoding") == "gzip"
                declared = response.headers.get("Content-Length")
                raw = _read_body(response, clock, deadline)
        except urllib.error.HTTPError as exc:
            if exc.code == 429 or exc.code >= 500:
                header = exc.headers.get("Retry-After") if exc.headers else None
                raise Transient(f"http {exc.code}", _retry_after(header)) from None
            raise CollectError(f"registry answered http {exc.code}") from None
        except (urllib.error.URLError, TimeoutError, OSError, http.client.HTTPException) as exc:
            raise Transient(f"network {type(exc).__name__}") from None
        except ValueError:
            raise CollectError("registry sent an unusable response header or redirect") from None
        if declared is not None:
            declared = declared.strip()
            if not declared.isascii() or not declared.isdigit() or len(declared) > 12:
                raise Transient("bad Content-Length")
            if len(raw) != int(declared):
                raise Transient("page body was shorter than Content-Length")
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


def _read_body(response: Any, clock: Callable[[], float], deadline: float) -> bytes:
    """Read what has arrived, chunk by chunk, against an overall deadline for the page."""
    limit = clock() + deadline
    chunks: list[bytes] = []
    size = 0
    while True:
        chunk = response.read1(CHUNK)
        if not chunk:
            return b"".join(chunks)
        chunks.append(chunk)
        size += len(chunk)
        if size > MAX_PAGE_BYTES:
            raise CollectError("a registry page exceeded the size cap")
        if clock() > limit:
            raise Transient("page took too long to arrive")
