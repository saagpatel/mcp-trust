"""Read the whole tool list of one MCP server over its standard input and output.

Written without an MCP library, so that every page and every field is kept as it was sent.
Whatever the server does, reading ends at the deadline or at a fixed limit. Anything that
is not clearly a whole, quiet list raises ``Refused``.
"""

from __future__ import annotations

import contextlib
import json
import math
import os
import selectors
import signal
import subprocess
import time
from collections.abc import Iterator, Mapping
from typing import Any

PROTOCOL_VERSION = "2025-11-25"
MAX_BYTES = 16 * 1024 * 1024  # everything one server may print in one conversation
MAX_ANSWERS = 100  # requests of the server that get an answer
MAX_PAGES = 100
SETTLE_SECONDS = 1.0  # how long a list must stay unchanged after it was read
GRACE_SECONDS = 0.5  # what waits in the pipe at a time limit is still read, for this long


class Refused(RuntimeError):
    """There is no list to use. The text is ours, never the server's."""


def _once(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out = dict(pairs)
    if len(out) != len(pairs):
        raise Refused("the server sent an object that names a field twice")
    return out


def _finite(text: str) -> float:
    if not math.isfinite(number := float(text)):
        raise Refused("the server sent a number that is too large")
    return number


def _whole(text: str) -> int:
    _finite(text)
    return int(text)


def _no_constant(name: str) -> Any:
    raise ValueError(name)  # NaN and Infinity are not JSON


class Conversation:
    """One started server. ``argv`` must be a command that ends when it is killed."""

    def __init__(self, argv: list[str], env: Mapping[str, str], timeout: float) -> None:
        self.deadline = time.monotonic() + timeout
        self.list_changed = False
        self.stderr_tail = b""
        self._in, self._out = bytearray(), bytearray()
        self._searched = self._received = self._answers = self._last_id = 0
        self._open_id: int | None = None
        pipe = subprocess.PIPE
        self._process = subprocess.Popen(  # noqa: S603
            argv, stdin=pipe, stdout=pipe, stderr=pipe, env=dict(env), start_new_session=True
        )
        assert self._process.stdin and self._process.stdout and self._process.stderr
        self._pipes = (self._process.stdin, self._process.stdout, self._process.stderr)
        self._stdin = self._process.stdin.fileno()
        os.set_blocking(self._stdin, False)
        self._selector = selectors.DefaultSelector()
        self._selector.register(self._process.stdout, selectors.EVENT_READ, "stdout")
        self._selector.register(self._process.stderr, selectors.EVENT_READ, "stderr")

    def close(self) -> None:
        # macOS answers "not permitted" for the group of a process that has already ended.
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(self._process.pid, signal.SIGKILL)
        self._process.kill()
        self._process.wait()
        self._selector.close()
        for pipe in self._pipes:
            with contextlib.suppress(OSError):
                pipe.close()

    def _send(self, message: dict[str, Any]) -> None:
        """Queue a message. It is written while waiting, so a server that never reads its
        input cannot hold us up."""
        if not self._out:
            self._selector.register(self._stdin, selectors.EVENT_WRITE, "stdin")
        self._out += json.dumps({"jsonrpc": "2.0", **message}).encode("utf-8") + b"\n"

    def _transfer(self, key: selectors.SelectorKey) -> None:
        if key.data == "stdin":
            try:
                del self._out[: os.write(key.fd, self._out[:65536])]
            except BlockingIOError:
                return
            except OSError as exc:
                raise Refused("the server stopped before its list was read") from exc
            if not self._out:
                self._selector.unregister(key.fileobj)
            return
        chunk = os.read(key.fd, 65536)
        self._received += len(chunk)
        if self._received > MAX_BYTES:
            raise Refused(f"the server printed more than {MAX_BYTES} bytes")
        if key.data == "stderr":
            self.stderr_tail = (self.stderr_tail + chunk)[-2000:]
            if not chunk:
                self._selector.unregister(key.fileobj)
        elif not chunk:
            raise Refused("the server stopped before its list was read")
        self._in += chunk if key.data == "stdout" else b""

    def _message(self) -> dict[str, Any] | None:
        """The next whole line that has arrived."""
        cut = self._in.find(b"\n", self._searched)
        self._searched = len(self._in) if cut < 0 else 0
        if cut < 0:
            return None
        line = bytes(self._in[:cut])
        del self._in[: cut + 1]
        try:
            message = json.loads(
                line,
                object_pairs_hook=_once,
                parse_float=_finite,
                parse_int=_whole,
                parse_constant=_no_constant,
            )
        except (ValueError, RecursionError) as exc:
            raise Refused("the server printed a line that is not valid JSON") from exc
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            raise Refused("the server printed JSON that is not one MCP message")
        return message

    def _messages(self, until: float) -> Iterator[dict[str, Any]]:
        """Every message that arrives by ``until``. The pipe is always looked at once after
        that time too, so nothing that waits in it is missed after a hold-up."""
        end = None
        while end is None or time.monotonic() <= end:
            if (message := self._message()) is not None:
                yield message
                continue
            now = time.monotonic()
            if end is None and now >= until:
                end = now + GRACE_SECONDS
            keys = self._selector.select(max(0.0, until - now))
            if not keys and end is not None:
                return
            for key, _ in keys:
                self._transfer(key)
        raise Refused("timeout: the server was still sending at the time limit")

    def _answered(self, message: Mapping[str, Any]) -> bool:
        """Whether this answers our open request. A request of the server gets an answer
        like from a plain client; an answer to anything else is refused."""
        if "method" not in message:
            if type(message.get("id")) is not int or message["id"] != self._open_id:
                raise Refused("the server answered a request that is not open")
            self._open_id = None
            return True
        if message["method"] == "notifications/tools/list_changed":
            self.list_changed = True
        if "id" in message:
            asked = message["id"]
            if type(asked) is not int and not (isinstance(asked, str) and len(asked) <= 200):
                raise Refused("the server sent a request with an unusable id")
            self._answers += 1
            if self._answers > MAX_ANSWERS:
                raise Refused(f"the server sent more than {MAX_ANSWERS} requests")
            refusal = {"error": {"code": -32601, "message": "not supported"}}
            answer = {"result": {}} if message["method"] == "ping" else refusal
            self._send({"id": asked, **answer})
        return False

    def _request(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        self._last_id += 1
        self._open_id = self._last_id
        self._send({"id": self._open_id, "method": method, "params": params})
        for message in self._messages(self.deadline):
            if self._answered(message):
                result = message.get("result")
                if "error" in message or not isinstance(result, dict):
                    raise Refused(f"the server answered {method} with an error or no result")
                return result
        raise Refused(f"timeout: no answer to {method}")

    def initialize(self) -> dict[str, Any]:
        """Open the conversation; what the server says about itself."""
        params: dict[str, Any] = {"protocolVersion": PROTOCOL_VERSION, "capabilities": {}}
        params["clientInfo"] = {"name": "mcp-trust-capture", "version": "1"}
        result = self._request("initialize", params)
        self._send({"method": "notifications/initialized"})
        info = result.get("serverInfo")
        shown = dict(info) if isinstance(info, dict) else {}
        shown["protocol"] = result.get("protocolVersion")
        return {name: shown.get(name) for name in ("protocol", "name", "version")}

    def _all_pages(self) -> tuple[list[Any], int]:
        tools: list[Any] = []
        seen: set[str] = set()
        params: dict[str, Any] = {}
        for page in range(1, MAX_PAGES + 1):
            result = self._request("tools/list", params)
            if not isinstance(result.get("tools"), list):
                raise Refused(f"page {page} of the tool list holds no list of tools")
            tools += result["tools"]
            cursor = result.get("nextCursor")
            if cursor is None:
                return tools, page
            # An empty cursor is refused too: it does not say clearly that this is the end.
            if not isinstance(cursor, str) or not cursor or cursor in seen:
                raise Refused(f"page {page} of the tool list has an unusable or repeated cursor")
            seen.add(cursor)
            params = {"cursor": cursor}
        raise Refused(f"the tool list has more than {MAX_PAGES} pages")

    def changed(self) -> bool:
        """Listen for the whole settle time; whether the server has said that its list
        changed since the last reading began."""
        until = time.monotonic() + SETTLE_SECONDS
        if until > self.deadline:
            raise Refused("timeout: no time left to see whether the tool list changes")
        for message in self._messages(until):
            self._answered(message)
        if self._in:
            raise Refused("the server was still sending after its tool list")
        return self.list_changed

    def list_tools(self) -> tuple[list[Any], int]:
        """All pages and their number, read again when the list changed meanwhile."""
        for _ in range(3):
            self.list_changed = False
            tools, pages = self._all_pages()
            if not self.changed():
                return tools, pages
        raise Refused("the server kept changing its tool list while it was read")
