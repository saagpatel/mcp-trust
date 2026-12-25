"""Capture raw tool lists from servers in closed containers (see docs/REGRADE-HARNESS.md).

Each server is started twice, in two separate containers. A list is written only when both
gave the whole list with the same canonical hash. Every other outcome leaves a ``.failed``
note with the reason, in the form the cause table reads. Nothing is graded here.

Launch, limits, the check of the running container and its proven removal come from the scan
engine. The list is read without an MCP library, so every page and field is kept as sent.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import selectors
import signal
import subprocess
import tempfile
import time
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from mcp_trust.core.models import ServerSource, SourceKind
from mcp_trust.engine.credentials import build_dummy_env
from mcp_trust.engine.mcpaudit import docker_launch_spec, docker_process_title
from mcp_trust.engine.sandbox import DockerSandbox, DockerSandboxCleanupError
from mcp_trust.regrade import baseline as bl
from mcp_trust.regrade import harness as h
from mcp_trust.regrade import withheld
from mcp_trust.regrade.runner import FAILED_SUFFIX

# Not the schema of a raw list, so that no single capture can be graded by mistake.
ATTEMPT_SCHEMA = "McpTrustCaptureAttemptV1"
PROTOCOL_VERSION = "2025-11-25"
MAX_BYTES = 16 * 1024 * 1024  # everything one server may print in one capture
MAX_PAGES = 100
SETTLE_SECONDS = 1.0
# Only the standard library of the image is loaded (-I -S), nothing of the examined packages.
NETWORK_PROBE = (
    "import socket\n"
    "try:\n    socket.create_connection(('1.1.1.1', 443), 5).close()\n"
    "except OSError:\n    print('closed')\nelse:\n    print('reached')\n"
)


class Refused(RuntimeError):
    """This capture gives no list. The text is ours, never the server's."""


class StopAll(RuntimeError):
    """The closed network or the removal of a container is not proven: start nothing more."""


@dataclass
class CaptureSandbox(DockerSandbox):
    """The engine's locked-down container, never pulled, with an extra label to find it by."""

    label: str = "mcp-trust-capture=1"

    def wrap(self, command: str, args: list[str]) -> tuple[str, list[str]]:
        docker, wrapped = super().wrap(command, args)
        at = wrapped.index("run") + 1
        return docker, [*wrapped[:at], "--pull", "never", "--label", self.label, *wrapped[at:]]

    def remove(self, *, settled: bool) -> None:
        """Remove the container and prove it absent. When the Docker command that makes it
        did not end by itself, wait first: the daemon may still be making it."""
        try:
            if not settled:
                time.sleep(SETTLE_SECONDS)
            self.cleanup_owned_container()
        except DockerSandboxCleanupError as exc:
            raise StopAll(f"{exc} (container {self.container_name})") from exc


def _no_constant(name: str) -> Any:
    raise ValueError(name)  # NaN and Infinity are not JSON


class Session:
    """One MCP conversation over the standard input and output of an attached container."""

    def __init__(self, argv: list[str], env: Mapping[str, str], timeout: float) -> None:
        self.deadline = time.monotonic() + timeout
        self.list_changed = False
        self.stderr_tail = b""
        self._buffer = bytearray()
        self._received = self._last_id = 0
        pipe = subprocess.PIPE
        self._process = subprocess.Popen(  # noqa: S603
            argv, stdin=pipe, stdout=pipe, stderr=pipe, env=dict(env), start_new_session=True
        )
        assert self._process.stdin and self._process.stdout and self._process.stderr
        self._stdin = self._process.stdin
        self._pipes = (self._process.stdin, self._process.stdout, self._process.stderr)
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
        line = json.dumps({"jsonrpc": "2.0", **message}).encode("utf-8") + b"\n"
        try:
            self._stdin.write(line)
            self._stdin.flush()
        except OSError as exc:
            raise Refused("the server stopped before its list was read") from exc

    def _message(self, until: float) -> dict[str, Any] | None:
        """The next message, or None when ``until`` has passed without one."""
        while True:
            cut = self._buffer.find(b"\n")
            if cut >= 0:
                line = bytes(self._buffer[:cut])
                del self._buffer[: cut + 1]
                try:
                    message = json.loads(line, parse_constant=_no_constant)
                except (ValueError, RecursionError) as exc:
                    raise Refused("the server printed a line that is not valid JSON") from exc
                if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
                    raise Refused("the server printed JSON that is not one MCP message")
                return message
            wait = until - time.monotonic()
            if wait <= 0:
                return None
            for key, _ in self._selector.select(wait):
                chunk = os.read(key.fd, 65536)
                if not chunk:
                    self._selector.unregister(key.fileobj)
                    if key.data == "stdout":
                        raise Refused("the server stopped before its list was read")
                    continue
                self._received += len(chunk)
                if self._received > MAX_BYTES:
                    raise Refused(f"the server printed more than {MAX_BYTES} bytes")
                if key.data == "stdout":
                    self._buffer += chunk
                else:
                    self.stderr_tail = (self.stderr_tail + chunk)[-2000:]

    def _handle_unasked(self, message: Mapping[str, Any]) -> None:
        """Note a changed list, and answer a request of the server like a plain client."""
        if message.get("method") == "notifications/tools/list_changed":
            self.list_changed = True
        if "method" in message and "id" in message:
            refusal = {"error": {"code": -32601, "message": "not supported"}}
            answer = {"result": {}} if message["method"] == "ping" else refusal
            self._send({"id": message["id"], **answer})

    def _request(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        self._last_id += 1
        self._send({"id": self._last_id, "method": method, "params": params})
        while (message := self._message(self.deadline)) is not None:
            if "method" in message or message.get("id") != self._last_id:
                self._handle_unasked(message)
                continue
            result = message.get("result")
            if "error" in message or not isinstance(result, dict):
                raise Refused(f"the server answered {method} with an error or no result")
            return result
        raise Refused(f"timeout: no answer to {method}")

    def initialize(self) -> dict[str, str]:
        params: dict[str, Any] = {"protocolVersion": PROTOCOL_VERSION, "capabilities": {}}
        params["clientInfo"] = {"name": "mcp-trust-capture", "version": "1"}
        result = self._request("initialize", params)
        self._send({"method": "notifications/initialized"})
        info = result.get("serverInfo")
        shown = dict(info) if isinstance(info, dict) else {}
        shown["protocol"] = result.get("protocolVersion")
        return {k: h.printable(shown.get(k), 80) for k in ("protocol", "name", "version")}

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

    def list_tools(self) -> tuple[list[Any], int]:
        """All pages, read again when the server says that its list changed meanwhile."""
        for _ in range(3):
            self.list_changed = False
            tools, pages = self._all_pages()
            until = min(self.deadline, time.monotonic() + SETTLE_SECONDS)
            while (message := self._message(until)) is not None:
                self._handle_unasked(message)
            if not self.list_changed:
                return tools, pages
        raise Refused("the server kept changing its tool list while it was read")


def prove_closed_network(image: str, host: str, label: str) -> dict[str, str]:
    """The same image and limits, only the network differs: it must decide what is reached."""
    seen = {}
    for network, wanted in (("bridge", "reached"), ("none", "closed")):
        sandbox = CaptureSandbox(image=image, network=network, host=host, label=label)
        settled, env = False, sandbox._docker_cli_env()
        docker, args = sandbox.wrap(sandbox.attestor_executable, ["-I", "-S", "-c", NETWORK_PROBE])
        try:
            done = subprocess.run([docker, *args], capture_output=True, timeout=60, env=env)  # noqa: S603
            settled = True
            answer = done.stdout.decode().strip() or f"exit {done.returncode}"
        except (OSError, subprocess.TimeoutExpired) as exc:
            answer = type(exc).__name__
        finally:
            sandbox.remove(settled=settled)
        seen[network] = h.printable(answer, 40)
        if answer != wanted:
            raise StopAll(f"closed network not proven for {image}, wanted {wanted}: {seen}")
    return seen


def check_list(raw: dict[str, Any]) -> str:
    """The canonical hash of a list the harness accepts and would grade."""
    with tempfile.TemporaryDirectory(prefix="capture-") as tmp:
        path = Path(tmp) / "raw.json"
        path.write_text(json.dumps(raw, allow_nan=False), encoding="utf-8")
        loaded = h.load_raw(path)
    if reason := h.untested_reason(loaded):
        raise Refused(reason)
    return h.input_sha256(loaded)


def capture_once(
    slug: str, source: ServerSource, image: str, *, host: str, label: str, timeout: float
) -> dict[str, Any]:
    """One container, one list. Returns what happened; only StopAll and signals are raised."""
    env = build_dummy_env(source.env_keys)
    sandbox = CaptureSandbox(image=image, network="none", host=host, env=env, label=label)
    attempt: dict[str, Any] = {"schema": ATTEMPT_SCHEMA, "server_id": slug, "image": image}
    session: Session | None = None
    try:
        docker, start = sandbox.prepare_owned_container(
            *docker_launch_spec(source),
            allow_python_console_script=source.kind == SourceKind.PYPI,
            allowed_process_title=docker_process_title(source),
        )
        session = Session([docker, *start], sandbox._docker_cli_env(), timeout)
        attempt["server"] = session.initialize()
        tools, attempt["pages"] = session.list_tools()
        # While the server still runs: the limits, the closed network and its command line.
        readback = sandbox.capture_runtime_readback()
        attempt |= {k: readback[k] for k in ("image_id", "container_identity_digest", "controls")}
        raw = {"schema": h.RAW_SCHEMA, "server_id": slug, "source": "recorded"}
        attempt["raw"] = {**raw, "scan_status": "connected", "complete": True, "tools": tools}
        attempt["input_sha256"] = check_list(attempt["raw"])
    except (RuntimeError, OSError, ValueError) as exc:
        if isinstance(exc, RecursionError):
            attempt.pop("raw", None)  # nested too deep to be written down
        # An OS error keeps only its type: its text can hold a private path.
        text = type(exc).__name__ if isinstance(exc, OSError) else h.printable(exc)
        attempt["refused"] = text or "unknown"
    finally:
        try:
            if session is not None:
                session.close()
                attempt["stderr_tail"] = session.stderr_tail.decode("utf-8", "replace")
        finally:
            sandbox.remove(settled=session is not None)
    return attempt


def compare(pair: list[dict[str, Any]]) -> dict[str, Any]:
    """The list both captures agree on."""
    if "refused" in pair[-1]:
        raise Refused(f"capture {len(pair)}: {pair[-1]['refused']}")
    first, second = pair
    if first["container_identity_digest"] == second["container_identity_digest"]:
        raise Refused("both captures came from one container")
    if first["image_id"] != second["image_id"]:
        raise Refused("the image changed between the two captures")
    if first["input_sha256"] != second["input_sha256"]:
        raise Refused("the two captures gave different tool lists")
    return first["raw"]


def targets(images: list[str], only: list[str]) -> dict[str, tuple[ServerSource, str]]:
    """The rescannable published entries with their images, narrowed by the two filters."""
    default = bl._load_json(bl.REFRESH_POLICY_PATH)["default_sandbox_image"]
    allowed = withheld.rescannable_published()
    found = {}
    for entry in bl._load_json(bl.SEED_PATH):
        if entry["slug"] in allowed:
            source = ServerSource.model_validate(entry["source"])
            found[entry["slug"]] = (source, source.sandbox_image or default)
    known_images = {image for _, image in found.values()}
    if unknown := (set(only) - set(found)) | (set(images) - known_images):
        raise ValueError("not a rescannable published entry or its image: " + ", ".join(unknown))
    chosen = [s for s in found if s in (only or found) and found[s][1] in (images or known_images)]
    return {slug: found[slug] for slug in sorted(chosen, key=lambda s: (found[s][1], s))}


_SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)


def _stop(signum: int, frame: Any) -> None:
    """Unwind, so the container is removed. Later signals cannot stop that removal."""
    for number in _SIGNALS:
        signal.signal(number, signal.SIG_IGN)
    raise KeyboardInterrupt


def capture_entry(
    slug: str, source: ServerSource, image: str, out: Path, notes: Path, **options: Any
) -> bool:
    """Capture one entry twice; write its list, or a note that says why there is none."""
    attempts, note = out / "attempts", notes / f"{slug}{FAILED_SUFFIX}"
    pair: list[dict[str, Any]] = []
    while len(pair) < 2 and not any("refused" in attempt for attempt in pair):
        attempt = capture_once(slug, source, image, **options)
        number = len(list(attempts.glob(f"{slug}.*.json"))) + 1
        with (attempts / f"{slug}.{number}.json").open("x", encoding="utf-8") as file:
            file.write(json.dumps(attempt, sort_keys=True) + "\n")
        pair.append(attempt)
    try:
        raw = compare(pair)
    except Refused as exc:
        note.write_text(f"{h.printable(exc)}\n", encoding="utf-8")
        print(f"REFUSED {slug}: {h.printable(exc)}")
        return False
    with (out / f"{slug}.json").open("x", encoding="utf-8") as file:
        file.write(json.dumps(raw, sort_keys=True) + "\n")
    note.unlink(missing_ok=True)
    size = f"{len(raw['tools'])} tools, {pair[0]['pages']} page(s)"
    print(f"CAPTURED {slug}: {size}, {pair[0]['input_sha256']}")
    return True


def main(argv: list[str] | None = None) -> int:
    """Capture each tool list twice in closed containers and write the lists that agree."""
    parser = argparse.ArgumentParser(description=main.__doc__)
    parser.add_argument("--out", type=Path, required=True, help="folder for the raw lists")
    parser.add_argument("--notes", type=Path, help="folder for failure notes (default: --out)")
    parser.add_argument("--image", action="append", default=[], help="only entries of this image")
    parser.add_argument("--only", action="append", default=[], help="only this entry")
    parser.add_argument("--timeout", type=float, default=60.0, help="seconds for each capture")
    parser.add_argument("--label", default="mcp-trust-capture=1", help="label for containers")
    socket = os.environ.get("MCP_TRUST_DOCKER_HOST") or os.environ.get("DOCKER_HOST")
    parser.add_argument("--docker-host", default=socket, help="unix:// socket (or DOCKER_HOST)")
    args = parser.parse_args(argv)
    if not args.docker_host:
        parser.error("name the Docker socket: this never uses whatever Docker is the default")
    notes = args.notes or args.out
    options = {"host": args.docker_host, "label": args.label}
    proven: set[str] = set()
    captured = 0
    previous = {number: signal.signal(number, _stop) for number in _SIGNALS}
    try:
        chosen = targets(args.image, args.only)
        for folder in (args.out / "attempts", notes):
            folder.mkdir(parents=True, exist_ok=True)
        for slug, (source, image) in chosen.items():
            if (args.out / f"{slug}.json").exists():
                print(f"SKIPPED {slug}: its list is already there and is never overwritten")
                continue
            if image not in proven:
                print(f"network of {image}: {prove_closed_network(image, **options)}")
                proven.add(image)
            more = {"timeout": args.timeout, **options}
            captured += capture_entry(slug, source, image, args.out, notes, **more)
    except (StopAll, ValueError, OSError) as exc:
        shown = type(exc).__name__ if isinstance(exc, OSError) else h.printable(exc, 400)
        print(f"STOPPED: {shown}")
        return 2
    except KeyboardInterrupt:
        print("INTERRUPTED: the running container was removed")
        return 130
    finally:
        for number, handler in previous.items():
            signal.signal(number, handler)
    print(f"{captured} of {len(chosen)} captured twice with the same hash")
    return 0 if captured == len(chosen) else 1


if __name__ == "__main__":
    raise SystemExit(main())
