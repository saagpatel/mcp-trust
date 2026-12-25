"""Registry fetcher: in-memory responses only; nothing is fetched."""

from __future__ import annotations

import gzip
import http.client
import io
import json
import socket
import threading
import time
import urllib.request
from typing import Any

import pytest

from mcp_trust.replay import fetcher
from mcp_trust.replay.fetcher import CollectError, Transient, http_fetcher

REG = "https://registry.example.test"


def test_fetcher_refuses_other_hosts_and_plain_http() -> None:
    fetch = http_fetcher(REG)
    for url in ("https://evil.example.test/v0.1/servers", "http://registry.example.test/x"):
        with pytest.raises(CollectError):
            fetch(url)


def test_user_agent_is_generic() -> None:
    assert "@" not in fetcher.USER_AGENT and "github" not in fetcher.USER_AGENT.lower()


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


def _serve(
    monkeypatch: pytest.MonkeyPatch, reply: http.client.HTTPResponse, deadline: float = 120.0
) -> Any:
    class Opener:
        def open(self, request: Any, timeout: float = 0) -> Any:
            return reply

    monkeypatch.setattr(urllib.request, "build_opener", lambda *a: Opener())
    return http_fetcher(REG, deadline=deadline)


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


def test_bad_headers_and_redirects_are_errors_not_tracebacks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    url = REG + "/v0.1/servers"
    body = b"{}"
    for declared in ("\u00b2", "9" * 5000, "-1", "12abc", ""):
        reply = _response(body, None)
        reply.headers.add_header("Content-Length", declared)
        with pytest.raises(Transient, match="Content-Length"):
            _serve(monkeypatch, reply)(url)

    class Opener:
        def open(self, request: Any, timeout: float = 0) -> Any:
            raise ValueError("bad Location")

    monkeypatch.setattr(urllib.request, "build_opener", lambda *a: Opener())
    with pytest.raises(CollectError, match="unusable"):
        http_fetcher(REG)(url)


def test_redirects_must_keep_host_and_port() -> None:
    handler_holder: list[Any] = []

    def capture(*handlers: Any) -> Any:
        handler_holder.extend(handlers)
        return urllib.request.OpenerDirector()

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(urllib.request, "build_opener", capture)
        http_fetcher("https://registry.example.test")
    (handler,) = handler_holder
    request = urllib.request.Request("https://registry.example.test/a")
    for target in (
        "https://registry.example.test:8443/x",
        "https://evil.test/x",
        "http://registry.example.test/x",
        "https://[bad/x",
    ):
        with pytest.raises(CollectError):
            handler.redirect_request(request, io.BytesIO(), 302, "Found", {}, target)
    assert handler.redirect_request(
        request, io.BytesIO(), 302, "Found", {}, "https://registry.example.test:443/x"
    )


def test_a_dripping_body_hits_the_deadline_over_a_real_socket(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    near, far = socket.socketpair()

    def drip() -> None:
        try:
            far.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\n\r\n")
            for _ in range(400):
                time.sleep(0.05)
                far.sendall(b"x")
        except OSError:
            return

    threading.Thread(target=drip, daemon=True).start()
    reply = http.client.HTTPResponse(near)
    reply.begin()
    assert fetcher.CHUNK == 64 * 1024
    started = time.monotonic()
    try:
        with pytest.raises(Transient, match="too long"):
            _serve(monkeypatch, reply, deadline=0.3)(REG + "/v0.1/servers")
        assert time.monotonic() - started < 5
    finally:
        near.close()
        far.close()


def test_retry_after_is_read_safely() -> None:
    assert fetcher._retry_after("7") == 7.0 and fetcher._retry_after(" 30 ") == 30.0
    for bad in (
        None,
        "",
        "nan",
        "inf",
        "-5",
        "\u00b2",
        "1e3",
        "1_000",
        "+7",
        "7.5",
        "9" * 12,
        "Wed, 21 Oct 2026 07:28:00 GMT",
    ):
        assert fetcher._retry_after(bad) is None


def test_content_length_with_spaces_is_stripped_before_the_check(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    body = b"{}"
    reply = _response(body, None)
    reply.headers.add_header("Content-Length", f"  {len(body)}  ")
    assert _serve(monkeypatch, reply)(REG + "/v0.1/servers") == {}
