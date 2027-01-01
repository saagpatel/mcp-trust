#!/usr/bin/env python3
"""Ask a stdio MCP server for its tools twice: the old way and the 2026-07-28 way.

Old way: ``initialize`` with client capabilities, ``notifications/initialized``,
then ``tools/list``. New way: no hello; every request carries the protocol
version, client info and capabilities in ``params._meta``.

The server is treated as hostile: what it may write is bounded, and every
record keeps what was sent, what came back and the end of its error output,
however the trial ends.

This runs whatever command it is given. Give it an isolated command (see
``spec_shift_box.py``), never a stranger's server directly. Standard library only.
"""

from __future__ import annotations

import hashlib
import json
import math
import queue
import re
import subprocess
import threading
import time
from collections.abc import Callable
from typing import Any

OLD_VERSION = "2025-11-25"
NEW_VERSION = "2026-07-28"
# The revisions that open with a hello. Anything else it answers is not the old way.
HANDSHAKE_VERSIONS = ("2024-11-05", "2025-03-26", "2025-06-18", OLD_VERSION)
_TIMESTAMP = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d(:\d\d(\.\d+)?)?(Z|[+-]\d\d:\d\d)?")
_META = "io.modelcontextprotocol/"
CLIENT = {"name": "mcp-trust-spec-shift-trial", "version": "1"}
# Everything a client can offer, so that no tool is missing for lack of an offer.
CAPABILITIES: dict[str, Any] = {
    "roots": {"listChanged": True},
    "sampling": {},
    "elicitation": {"form": {}, "url": {}},
    "tasks": {"requests": {"sampling": {"createMessage": {}}, "elicitation": {"create": {}}}},
}

# Budgets for one server process. Far above anything an honest tool list needs.
MAX_LINE = 1_000_000
MAX_OUTPUT = 4_000_000
MAX_MESSAGES = 500
MAX_DEPTH = 32  # nesting of one message
MAX_SERVER_REQUESTS = 50
STDERR_TAIL = 4_000


class NoAnswerError(Exception):
    """The server exited or did not answer in time."""


class LimitError(Exception):
    """The server wrote more than a trial allows."""


class MalformedError(Exception):
    """The server's answer does not have the shape the protocol requires."""

    def __init__(self, reason: str, line: str = "") -> None:
        super().__init__(reason)
        self.line = line  # the start of what the server wrote, where one line is at fault


def _no_constant(name: str) -> Any:
    raise MalformedError(f"{name} is not JSON")


def _finite(text: str) -> float:
    number = float(text)
    if not math.isfinite(number):  # 1e999 parses to infinity, which is not JSON
        raise MalformedError(f"{text[:40]} is not a number JSON can carry")
    return number


def _too_deep(value: Any) -> bool:
    """Walked without recursion: the value is the server's to choose."""
    stack = [(value, 1)]
    while stack:
        item, depth = stack.pop()
        if depth > MAX_DEPTH:
            return True
        if isinstance(item, dict):
            stack += [(child, depth + 1) for child in item.values()]
        elif isinstance(item, list):
            stack += [(child, depth + 1) for child in item]
    return False


def _fault(message: Any, awaited: set[int]) -> str | None:
    """What keeps *message* from being a protocol message, or None if it is one."""
    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
        return "not a JSON-RPC 2.0 message"
    ident = message.get("id")
    if "method" in message:
        if not isinstance(message["method"], str) or "result" in message or "error" in message:
            return "neither a request nor a notification"
        if "id" in message and type(ident) not in (str, int):
            return "a request with an unusable id"
        return None
    if ("result" in message) == ("error" in message):
        return "not exactly one of a result and an error"
    if type(ident) is not int or ident not in awaited:
        return "an answer to nothing that was asked"
    awaited.discard(ident)
    return None


class Session:
    """One server process, spoken to line by line.

    Every line it writes is counted and judged where it is read, whether or not
    anyone is still waiting for it.
    """

    def __init__(
        self,
        command: list[str],
        *,
        root: str,
        timeout: float,
        env: dict[str, str] | None = None,
    ) -> None:
        self.root = root
        self.timeout = timeout
        self.frames: list[dict[str, Any]] = []
        self.process = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )
        self.lines: queue.Queue[dict[str, Any] | Exception | None] = queue.Queue(maxsize=32)
        self._stderr = bytearray()
        self.flooded = False  # wrote more than a trial allows, on either stream
        self.broken: str | None = None  # wrote something that is not the protocol
        self._awaited: set[int] = set()  # requests that have no answer yet
        self._next_id = 0
        self._server_requests = 0
        # Ends a server that stops reading its input, which would block a write.
        self._watchdog = threading.Timer(timeout * 4, self.process.kill)
        self._watchdog.daemon = True
        self._watchdog.start()
        self._closed = threading.Event()
        self._errors = threading.Thread(target=self._read_errors, daemon=True)
        self._errors.start()
        self._reader = threading.Thread(target=self._read, daemon=True)
        self._reader.start()

    def _put(self, item: dict[str, Any] | Exception | None) -> None:
        """Queue one item; once the session is closed, drop it."""
        while not self._closed.is_set():
            try:
                self.lines.put(item, timeout=0.1)
                return
            except queue.Full:
                pass

    def _stop_flood(self, why: str) -> None:
        # Noted here as well: nobody may be left to take it off the queue.
        self.flooded = True
        self.process.kill()
        self._put(LimitError(why))

    def _read(self) -> None:
        stream = self.process.stdout
        assert stream is not None
        total = count = 0
        while line := stream.readline(MAX_LINE + 1):
            total += len(line)
            count += 1
            if len(line) > MAX_LINE or total > MAX_OUTPUT:
                return self._stop_flood("the server wrote more than a trial allows")
            if count > MAX_MESSAGES:
                return self._stop_flood("more messages than a trial allows")
            # Read on after the last reply, so that what follows is still judged.
            self._put(self._judge(line))
        self._put(None)

    def _judge(self, line: bytes) -> dict[str, Any] | Exception:
        """The message on *line*, or what is wrong with it."""
        try:
            message = json.loads(line, parse_constant=_no_constant, parse_float=_finite)
            if _too_deep(message):
                raise RecursionError
            fault = _fault(message, self._awaited)
        except RecursionError:
            self.flooded = True
            return LimitError("a message is nested more deeply than a trial allows")
        except (ValueError, MalformedError) as exc:
            fault = str(exc) if isinstance(exc, MalformedError) else "not JSON"
        if fault is None:
            return message
        reason = f"the server wrote a line that is not the protocol: {fault}"
        self.broken = self.broken or reason
        return MalformedError(reason, line[:500].decode(errors="replace"))

    def _read_errors(self) -> None:
        stream = self.process.stderr
        assert stream is not None
        total = 0
        while chunk := stream.read1(4096):  # type: ignore[union-attr]
            total += len(chunk)
            if total > MAX_OUTPUT and not self.flooded:
                self.flooded = True
                self.process.kill()
            self._stderr += chunk
            del self._stderr[:-STDERR_TAIL]

    def _keep(self, frame: dict[str, Any]) -> None:
        if len(self.frames) >= MAX_MESSAGES:
            raise LimitError("more messages than a trial allows")
        self.frames.append(frame)

    def send(self, message: dict[str, Any]) -> None:
        self._keep({"sent": message})
        assert self.process.stdin is not None
        try:
            self.process.stdin.write((json.dumps(message) + "\n").encode())
            self.process.stdin.flush()
        except (BrokenPipeError, OSError) as exc:
            raise NoAnswerError("the server closed its input") from exc

    def _receive(self, deadline: float) -> dict[str, Any] | None:
        """The next answer, serving the server's own requests. None at the deadline."""
        while (left := deadline - time.monotonic()) > 0:
            try:
                item = self.lines.get(timeout=left)
            except queue.Empty:
                break
            if item is None:
                raise NoAnswerError("the server exited")
            if isinstance(item, MalformedError):
                self._keep({"received_not_protocol": item.line})
            if isinstance(item, Exception):
                raise item
            self._keep({"received": item})
            if "method" not in item:
                return item
            if "id" in item:
                self._answer(item)
        return None

    def _answer(self, request: dict[str, Any]) -> None:
        self._server_requests += 1
        if self._server_requests > MAX_SERVER_REQUESTS:
            raise LimitError("the server asked more than a trial allows")
        reply: dict[str, Any] = {"jsonrpc": "2.0", "id": request["id"]}
        if request["method"] == "roots/list":
            reply["result"] = {"roots": [{"uri": f"file://{self.root}", "name": "trial"}]}
        elif request["method"] == "ping":
            reply["result"] = {}
        else:
            reply["error"] = {"code": -32601, "message": "not offered in this trial"}
        self.send(reply)

    def request(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        """The server's ``result`` or ``error`` object for one request, checked."""
        self._next_id += 1
        wanted = self._next_id
        self._awaited.add(wanted)  # before it is sent, so its answer is known on arrival
        self.send({"jsonrpc": "2.0", "id": wanted, "method": method, "params": params})
        deadline = time.monotonic() + self.timeout
        if (message := self._receive(deadline)) is not None:
            return _checked(method, message)
        raise NoAnswerError(f"no answer to {method} in {self.timeout:.0f} s")

    def settle(self, seconds: float) -> None:
        """Let a server finish what it starts after the hello, answering it."""
        deadline = time.monotonic() + seconds
        while self._receive(deadline) is not None:
            pass

    def close(self) -> dict[str, Any]:
        """Stop the server; return its exit code and the end of its error output."""
        if self.process.stdin is not None:
            try:
                self.process.stdin.close()
            except OSError:
                pass
        self._closed.set()  # the reader now discards, so the server can finish writing
        stopped = False
        try:
            self.process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            stopped = True  # it stayed up, so its exit code is ours and says nothing
            self.process.kill()
            self.process.wait()
        self._watchdog.cancel()
        self._watchdog.join(timeout=5)
        self._reader.join(timeout=5)
        self._errors.join(timeout=5)
        if self._reader.is_alive():
            self.broken = self.broken or "the server's output was not read to its end"
        return {
            "exit_code": self.process.returncode,
            "crashed": not stopped and self.process.returncode != 0,
            "stderr_tail": bytes(self._stderr).decode(errors="replace"),
        }


def _checked(method: str, message: dict[str, Any]) -> dict[str, Any]:
    """The ``result`` or ``error`` of a well-formed JSON-RPC 2.0 answer."""
    parts = [key for key in ("result", "error") if key in message]
    if message.get("jsonrpc") != "2.0" or len(parts) != 1:
        raise MalformedError(f"the answer to {method} is not a JSON-RPC result or error")
    value = message[parts[0]]
    if not isinstance(value, dict):
        raise MalformedError(f"the {parts[0]} for {method} is not an object")
    if parts == ["error"] and (
        type(value.get("code")) is not int or not isinstance(value.get("message"), str)
    ):
        raise MalformedError(f"the error for {method} has no code and message")
    return {parts[0]: value}


def _next_cursor(result: dict[str, Any]) -> str | None:
    cursor = result.get("nextCursor")
    if cursor is not None and not isinstance(cursor, str):
        raise MalformedError("tools/list returned a cursor that is not text")
    return cursor


# The required fields of each content block the protocol defines.
_BLOCK_FIELDS: dict[str, tuple[tuple[str, type], ...]] = {
    "text": (("text", str),),
    "image": (("data", str), ("mimeType", str)),
    "audio": (("data", str), ("mimeType", str)),
    "resource_link": (("uri", str), ("name", str)),
    "resource": (("resource", dict),),
}


def _texts_of(content: Any) -> list[str]:
    """The text of the text blocks; every block must be what it says it is."""
    if not isinstance(content, list):
        raise MalformedError("the call returned no content")
    texts: list[str] = []
    for part in content:
        kind = part.get("type") if isinstance(part, dict) else None
        if not isinstance(kind, str) or kind not in _BLOCK_FIELDS:
            raise MalformedError("the call returned a block of no known type")
        fields = _BLOCK_FIELDS[kind]
        if not all(isinstance(part.get(key), wanted) for key, wanted in fields):
            raise MalformedError(f"the call returned a malformed {kind} block")
        if kind == "resource":
            held = part["resource"]
            if not isinstance(held.get("uri"), str) or not (
                isinstance(held.get("text"), str) or isinstance(held.get("blob"), str)
            ):
                raise MalformedError("the call returned a resource with no uri or content")
        if kind == "text":
            texts.append(part["text"])
    return texts


def _digests(result: dict[str, Any]) -> tuple[str, str]:
    """A mark of the whole answer, and one that leaves timestamps out.

    Everything the server returned counts except what only the envelope adds.
    """
    kept = {k: v for k, v in result.items() if k not in ("_meta", "resultType", "isError")}
    whole = json.dumps(kept, sort_keys=True, separators=(",", ":"))
    return (
        hashlib.sha256(whole.encode()).hexdigest(),
        hashlib.sha256(_TIMESTAMP.sub("<time>", whole).encode()).hexdigest(),
    )


def _object_schema(schema: Any) -> bool:
    if not isinstance(schema, dict) or schema.get("type") != "object":
        return False
    properties, required = schema.get("properties", {}), schema.get("required", [])
    return (
        isinstance(properties, dict)
        and all(isinstance(value, (dict, bool)) for value in properties.values())
        and isinstance(required, list)
        and all(isinstance(name, str) for name in required)
    )


def _declared(result: dict[str, Any]) -> list[tuple[str, str]]:
    """Each listed tool's name and input schema; both are required."""
    if result.get("resultType", "complete") != "complete":
        raise MalformedError("tools/list did not return a complete result")
    tools = result.get("tools")
    if not isinstance(tools, list) or not all(
        isinstance(tool, dict)
        and isinstance(tool.get("name"), str)
        and tool["name"]
        and _object_schema(tool.get("inputSchema"))
        for tool in tools
    ):
        raise MalformedError("tools/list did not return named tools with an input schema")
    return [(tool["name"], json.dumps(tool["inputSchema"], sort_keys=True)) for tool in tools]


def _call(session: Session, name: str, params: dict[str, Any]) -> dict[str, Any]:
    """One tool call, as ``ok``, ``error``, ``malformed``, ``no_answer`` or ``limit``."""
    call: dict[str, Any] = {
        "name": name,
        "outcome": "ok",
        "text": "",
        "digest": None,
        "steady_digest": None,
        "error": None,
    }
    try:
        reply = session.request("tools/call", params)
        if "error" in reply:
            return call | {"outcome": "error", "error": reply["error"]}
        result = reply["result"]
        if result.get("resultType", "complete") != "complete":
            raise MalformedError("the call did not return a complete result")
        failed = result.get("isError", False)
        if not isinstance(failed, bool):
            raise MalformedError("isError is neither true nor false")
        texts = _texts_of(result.get("content"))
        call["text"] = " ".join(texts)  # all of it: what judges it must see the end
        if failed:  # a failure the server states stays one, with or without words
            return call | {"outcome": "error", "error": "isError"}
        if not "".join(texts).strip():
            raise MalformedError("the call returned no text")
        call["digest"], call["steady_digest"] = _digests(result)
        return call
    except MalformedError as exc:
        return call | {"outcome": "malformed", "error": str(exc)}
    except NoAnswerError as exc:
        return call | {"outcome": "no_answer", "error": str(exc)}
    except LimitError as exc:
        return call | {"outcome": "limit", "error": str(exc)}


def _converse(
    session: Session,
    record: dict[str, Any],
    call: str,
    arguments: dict[str, Any],
    settle: float,
) -> None:
    """Fill in *record*. It is updated in place so nothing gathered can be lost."""
    meta: dict[str, Any] = {}
    if record["way"] == "new":
        meta = {
            "_meta": {
                f"{_META}protocolVersion": NEW_VERSION,
                f"{_META}clientInfo": CLIENT,
                f"{_META}clientCapabilities": CAPABILITIES,
            }
        }
    else:
        hello = session.request(
            "initialize",
            {"protocolVersion": OLD_VERSION, "capabilities": CAPABILITIES, "clientInfo": CLIENT},
        )
        if "error" in hello:
            record.update(status="refused", error=hello["error"])
            return
        if hello["result"].get("protocolVersion") not in HANDSHAKE_VERSIONS:
            raise MalformedError("initialize agreed no protocol version that has a hello")
        who = hello["result"].get("serverInfo")
        if not isinstance(hello["result"].get("capabilities"), dict) or not (
            isinstance(who, dict)
            and isinstance(who.get("name"), str)
            and isinstance(who.get("version"), str)
        ):
            raise MalformedError("initialize did not say who the server is and what it can do")
        session.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        session.settle(settle)
    listed: list[tuple[str, str]] = []
    cursor: str | None = None
    for _page in range(20):
        page = {} if cursor is None else {"cursor": cursor}
        reply = session.request("tools/list", meta | page)
        if "error" in reply:
            record.update(status="refused", error=reply["error"])
            return
        listed += _declared(reply["result"])
        cursor = _next_cursor(reply["result"])
        if cursor is None:
            break
    else:
        raise MalformedError("the tool list did not end")
    if len({name for name, _ in listed}) != len(listed):
        raise MalformedError("tools/list named a tool twice")
    schemas = hashlib.sha256(json.dumps(sorted(listed)).encode()).hexdigest()
    record.update(status="answered", tools=sorted(name for name, _ in listed), schemas=schemas)
    record["call"] = _call(session, call, meta | {"name": call, "arguments": arguments})


def trial(
    command: list[str],
    way: str,
    *,
    root: str,
    call: str,
    arguments: dict[str, Any],
    timeout: float = 30.0,
    settle: float = 2.0,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Run one way (``old`` or ``new``) and say what happened.

    ``status`` is ``answered`` (tools were listed), ``refused`` (the server
    returned a protocol error for the hello or the list), ``no_answer``,
    ``malformed``, ``crashed`` (it answered, then ended badly by itself) or
    ``resource_limit``.
    """
    record: dict[str, Any] = {
        "way": way,
        "status": "no_answer",
        "tools": [],
        "call": None,
        "error": None,
    }
    session = Session(command, root=root, timeout=timeout, env=env)
    try:
        _converse(session, record, call, arguments, settle)
    except NoAnswerError as exc:
        record.update(status="no_answer", error=str(exc))
    except MalformedError as exc:
        record.update(status="malformed", error=str(exc))
    except LimitError as exc:
        record.update(status="resource_limit", error=str(exc))
    finally:
        record.update(session.close())
        record["frames"] = session.frames
    # Read after close, when all of it has been counted: a good answer does not excuse it.
    if record["crashed"] and record["status"] in ("answered", "refused"):
        record.update(status="crashed", error=f"the server ended with {record['exit_code']}")
    if session.broken:  # one bad line anywhere, and this trial judges nothing
        record.update(status="malformed", error=session.broken)
    if session.flooded:
        record.update(status="resource_limit", error="the server wrote more than a trial allows")
    return record


def compare(
    old: dict[str, Any],
    new: dict[str, Any],
    *,
    text_varies: bool = False,
    expect: frozenset[str] = frozenset(),
    answer_is: Callable[[str], bool] | None = None,
) -> str:
    """One word for the pair. ``text_varies`` lets timestamps differ, nothing else.

    A server that does not work the old way tells us nothing (``could_not_run``).
    Only a protocol answer counts against the new way; silence, a crash or a
    garbled reply is ``inconclusive``.
    """
    old_call = old.get("call") or {}
    if (
        old["status"] != "answered"
        or not old["tools"]
        or old_call.get("outcome") != "ok"
        or expect - set(old["tools"])
        or (answer_is is not None and not answer_is(old_call.get("text", "")))
    ):
        return "could_not_run"
    if new["status"] == "refused":
        return "refuses_new_way"
    if new["status"] != "answered":
        return "inconclusive"
    if set(old["tools"]) - set(new["tools"]):
        return "loses_tools"
    new_call = new.get("call") or {}
    if new_call.get("outcome") == "error":
        return "call_fails"
    if new_call.get("outcome") != "ok" or (
        answer_is is not None and not answer_is(new_call.get("text", ""))
    ):
        return "inconclusive"
    mark = "steady_digest" if text_varies else "digest"
    if new_call.get(mark) != old_call.get(mark):
        return "answers_differ"
    if set(new["tools"]) - set(old["tools"]) or new.get("schemas") != old.get("schemas"):
        return "answers_differ"
    return "same"
