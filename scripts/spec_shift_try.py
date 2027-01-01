#!/usr/bin/env python3
"""Ask a stdio MCP server for its tools twice: the old way and the 2026-07-28 way.

Old way: ``initialize`` with client capabilities, ``notifications/initialized``,
then ``tools/list``. New way: no hello; every request carries the protocol
version, client info and capabilities in ``params._meta``.

This runs whatever command it is given. Give it an isolated command (see
``spec_shift_box.py``), never a stranger's server directly. Standard library only.
"""

from __future__ import annotations

import json
import queue
import subprocess
import tempfile
import threading
import time
from typing import Any

OLD_VERSION = "2025-11-25"
NEW_VERSION = "2026-07-28"
_META = "io.modelcontextprotocol/"
CLIENT = {"name": "mcp-trust-spec-shift-trial", "version": "1"}
# Everything a client can offer, so that no tool is missing for lack of an offer.
CAPABILITIES: dict[str, Any] = {
    "roots": {"listChanged": True},
    "sampling": {},
    "elicitation": {"form": {}, "url": {}},
    "tasks": {"requests": {"sampling": {"createMessage": {}}, "elicitation": {"create": {}}}},
}


class NoAnswerError(Exception):
    """The server exited or did not answer in time."""


class Session:
    """One server process, spoken to line by line. Every frame is kept."""

    def __init__(self, command: list[str], *, root: str, timeout: float) -> None:
        self.root = root
        self.timeout = timeout
        self.frames: list[dict[str, Any]] = []
        self.stderr = tempfile.TemporaryFile(mode="w+")
        self.process = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=self.stderr,
            text=True,
        )
        self.lines: queue.Queue[str | None] = queue.Queue()
        self._next_id = 0
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self) -> None:
        assert self.process.stdout is not None
        for line in self.process.stdout:
            self.lines.put(line)
        self.lines.put(None)

    def send(self, message: dict[str, Any]) -> None:
        self.frames.append({"sent": message})
        assert self.process.stdin is not None
        try:
            self.process.stdin.write(json.dumps(message) + "\n")
            self.process.stdin.flush()
        except (BrokenPipeError, OSError) as exc:
            raise NoAnswerError("the server closed its input") from exc

    def _receive(self, deadline: float) -> dict[str, Any] | None:
        """Next message, answering the server's own requests. None at the deadline."""
        while (left := deadline - time.monotonic()) > 0:
            try:
                line = self.lines.get(timeout=left)
            except queue.Empty:
                break
            if line is None:
                raise NoAnswerError("the server exited")
            try:
                message = json.loads(line)
            except ValueError:
                self.frames.append({"received_not_json": line[:500]})
                continue
            if not isinstance(message, dict):
                continue
            self.frames.append({"received": message})
            if "method" in message and "id" in message:
                self._answer(message)
                continue
            return message
        return None

    def _answer(self, request: dict[str, Any]) -> None:
        reply: dict[str, Any] = {"jsonrpc": "2.0", "id": request["id"]}
        if request["method"] == "roots/list":
            reply["result"] = {"roots": [{"uri": f"file://{self.root}", "name": "trial"}]}
        elif request["method"] == "ping":
            reply["result"] = {}
        else:
            reply["error"] = {"code": -32601, "message": "not offered in this trial"}
        self.send(reply)

    def request(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        self._next_id += 1
        wanted = self._next_id
        self.send({"jsonrpc": "2.0", "id": wanted, "method": method, "params": params})
        deadline = time.monotonic() + self.timeout
        while (message := self._receive(deadline)) is not None:
            if message.get("id") == wanted:
                return message
        raise NoAnswerError(f"no answer to {method} in {self.timeout:.0f} s")

    def settle(self, seconds: float) -> None:
        """Let a server finish what it starts after the hello, answering it."""
        deadline = time.monotonic() + seconds
        while self._receive(deadline) is not None:
            pass

    def close(self) -> str:
        """Stop the server and return the end of what it wrote to stderr."""
        if self.process.stdin is not None:
            try:
                self.process.stdin.close()
            except OSError:
                pass
        try:
            self.process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
        self.stderr.seek(0)
        tail = self.stderr.read()[-2000:]
        self.stderr.close()
        return tail


def trial(
    command: list[str],
    way: str,
    *,
    root: str,
    call: str,
    arguments: dict[str, Any],
    timeout: float = 30.0,
    settle: float = 2.0,
) -> dict[str, Any]:
    """Run one way (``old`` or ``new``) and say what happened.

    ``status`` is ``answered`` (tools were listed), ``refused`` (the server
    returned an error for the hello or the list) or ``no_answer``.
    """
    meta: dict[str, Any] = {}
    if way == "new":
        meta = {
            "_meta": {
                f"{_META}protocolVersion": NEW_VERSION,
                f"{_META}clientInfo": CLIENT,
                f"{_META}clientCapabilities": CAPABILITIES,
            }
        }
    record: dict[str, Any] = {"way": way, "tools": [], "call": None, "error": None}
    session = Session(command, root=root, timeout=timeout)
    try:
        if way == "old":
            hello = session.request(
                "initialize",
                {
                    "protocolVersion": OLD_VERSION,
                    "capabilities": CAPABILITIES,
                    "clientInfo": CLIENT,
                },
            )
            if "error" in hello:
                return record | {"status": "refused", "error": hello["error"]}
            session.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
            session.settle(settle)
        names: list[str] = []
        cursor: str | None = None
        for _page in range(20):
            reply = session.request("tools/list", meta | ({"cursor": cursor} if cursor else {}))
            if "error" in reply:
                return record | {"status": "refused", "error": reply["error"]}
            names += [tool["name"] for tool in reply["result"]["tools"]]
            cursor = reply["result"].get("nextCursor")
            if not cursor:
                break
        else:
            return record | {"status": "no_answer", "error": "tool list did not end"}
        record |= {"status": "answered", "tools": sorted(names)}
        reply = session.request("tools/call", meta | {"name": call, "arguments": arguments})
        result = reply.get("result", {})
        record["call"] = {
            "name": call,
            "ok": "error" not in reply and not result.get("isError", False),
            "text": " ".join(
                part.get("text", "") for part in result.get("content", []) if isinstance(part, dict)
            )[:1000],
            "error": reply.get("error"),
        }
        return record
    except (NoAnswerError, KeyError, TypeError) as exc:
        if record.get("status") == "answered":
            record["call"] = {"name": call, "ok": False, "text": "", "error": str(exc)}
            return record
        return record | {"status": "no_answer", "error": str(exc)}
    finally:
        record["stderr_tail"] = session.close()
        record["frames"] = session.frames


def compare(old: dict[str, Any], new: dict[str, Any], *, text_varies: bool = False) -> str:
    """One word for the pair.

    A server that does not answer the old way tells us nothing, so it is never
    a pass: ``could_not_run``.
    """
    if old["status"] != "answered" or not old["tools"] or not (old["call"] or {}).get("ok"):
        return "could_not_run"
    if new["status"] != "answered":
        return "refuses_new_way"
    if set(old["tools"]) - set(new["tools"]):
        return "loses_tools"
    new_call = new["call"] or {}
    if not new_call.get("ok"):
        return "call_fails"
    if not text_varies and new_call.get("text") != old["call"].get("text"):
        return "answers_differ"
    if set(new["tools"]) - set(old["tools"]):
        return "answers_differ"
    return "same"
