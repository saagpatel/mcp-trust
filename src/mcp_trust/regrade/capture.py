"""Capture raw tool lists from servers in closed containers (see docs/REGRADE-HARNESS.md).

Each server is started twice, in two separate containers. A list is written only when both
gave the whole list with the same canonical hash. Every other outcome leaves a ``.failed``
note with the reason, in the form the cause table reads. Nothing is graded here.

Launch, limits, the check of the running container and its removal come from the scan engine.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import signal
import subprocess
import tempfile
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from mcp_trust.core.models import ServerSource, SourceKind
from mcp_trust.engine.credentials import build_dummy_env
from mcp_trust.engine.mcpaudit import docker_launch_spec, docker_process_title
from mcp_trust.engine.sandbox import DockerSandbox, DockerSandboxCleanupError
from mcp_trust.regrade import baseline as bl
from mcp_trust.regrade import harness as h
from mcp_trust.regrade import withheld
from mcp_trust.regrade.conversation import Conversation, Refused
from mcp_trust.regrade.runner import FAILED_SUFFIX

# Not the schema of a raw list, so that no single capture can be graded by mistake.
ATTEMPT_SCHEMA = "McpTrustCaptureAttemptV1"
# The last line of our failure notes. The folder is shared, and other notes are not ours to touch.
NOTE_MARK = "written by mcp_trust.regrade.capture"
# A create that was cut off may still finish in the daemon. The engine gives a create 10
# seconds and then looks for 2 more; we look for as long as both together.
LATE_CREATE_SECONDS = 12.0
# Only the standard library of the image is loaded (-I -S), nothing of the examined packages.
NETWORK_PROBE = (
    "import socket\n"
    "try:\n    socket.create_connection(('1.1.1.1', 443), 5).close()\n"
    "except OSError:\n    print('closed')\nelse:\n    print('reached')\n"
)


class StopAll(Exception):
    """The closed network or the removal of a container is not proven: start nothing more."""


class _Signals:
    """Ctrl-C, SIGTERM and SIGHUP interrupt only inside ``allowed()``. At any other time,
    above all while a container is removed, they are remembered for the next ``allowed()``."""

    def __enter__(self) -> _Signals:
        self.asked = self._armed = False
        numbers = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
        self._previous = {number: signal.signal(number, self._note) for number in numbers}
        return self

    def __exit__(self, *_: object) -> None:
        for number, handler in self._previous.items():
            signal.signal(number, handler)

    def _note(self, *_: object) -> None:
        self.asked = True
        if self._armed:
            self._armed = False
            raise KeyboardInterrupt

    @contextlib.contextmanager
    def allowed(self) -> Iterator[None]:
        self._armed = True
        try:
            if self.asked:
                raise KeyboardInterrupt
            yield
        finally:
            self._armed = False


SIGNALS = _Signals()


@dataclass
class CaptureSandbox(DockerSandbox):
    """The engine's locked-down container, never pulled, with an extra label to find it by."""

    label: str = "mcp-trust-capture=1"
    _cut_off: bool = field(default=False, init=False, repr=False)
    _removed: bool = field(default=False, init=False, repr=False)

    def wrap(self, command: str, args: list[str]) -> tuple[str, list[str]]:
        docker, wrapped = super().wrap(command, args)
        at = wrapped.index("run") + 1
        return docker, [*wrapped[:at], "--pull", "never", "--label", self.label, *wrapped[at:]]

    @staticmethod
    def _docker_cli_env() -> dict[str, str]:
        """Without the user's Docker configuration: the client would copy the proxy
        settings in it into every container."""
        return {**DockerSandbox._docker_cli_env(), "DOCKER_CONFIG": "/var/empty"}

    def docker(self, command: list[str], **options: Any) -> subprocess.CompletedProcess[str]:
        """Run a Docker command of the engine or our own, out of reach of a Ctrl-C in the
        terminal. Notes whether a container may exist that nobody has seen."""
        makes = "run" in command[:4] or "create" in command[:5]
        removes = "rm" in command[:5]
        if removes:  # with the volumes that an image may declare
            at = command.index("rm") + 1
            command = [*command[:at], "--volumes", *command[at:]]
        self._cut_off = self._cut_off or makes
        options |= {"stdin": subprocess.DEVNULL, "start_new_session": True}
        done = subprocess.run(command, **options)  # noqa: S603
        if makes:  # a code of `run` below 125 is the one of the program: it has ended
            self._cut_off = done.returncode not in range(125 if "run" in command else 1)
        self._removed = self._removed or (removes and done.returncode == 0)
        return done

    def ask(self, *args: str, timeout: float) -> str:
        """The output of one own Docker command; what went wrong if there is none."""
        options = {"capture_output": True, "text": True, "timeout": timeout}
        try:
            done = self.docker([*args], env=self._docker_cli_env(), **options)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return type(exc).__name__
        return h.printable(done.stdout.strip(), 80) or f"exit {done.returncode}"

    def remove(self) -> None:
        """Remove the container and prove it absent. After a create that was cut off,
        absence is proven only once that container has been seen and removed."""
        until = time.monotonic() + LATE_CREATE_SECONDS
        try:
            self.cleanup_owned_container(runner=self.docker)
            while self._cut_off and not self._removed and time.monotonic() < until:
                time.sleep(0.1)
                self.cleanup_owned_container(runner=self.docker)
            why = "its creation was cut off, and it may still appear"
            proven = self._removed or not self._cut_off
        except DockerSandboxCleanupError as exc:
            why, proven = str(exc), False
        if not proven:
            raise StopAll(f"not proven that container {self.container_name} is gone: {why}")


def prove_closed_network(image: str, host: str, label: str) -> str:
    """The id of the image, after showing that the network alone decides what it reaches.

    Servers are started by this id, so a tag that moves later changes nothing.
    """
    sandbox = CaptureSandbox(image=image, host=host, label=label)
    look = sandbox._docker_command("image", "inspect", "--format", "{{.Id}}", image)
    with SIGNALS.allowed():
        image_id = sandbox.ask(*look, timeout=30)
    if re.fullmatch(r"sha256:[0-9a-f]{64}", image_id) is None:
        raise StopAll(f"no image {image}: {image_id}")
    seen = {}
    for network, wanted in (("bridge", "reached"), ("none", "closed")):
        sandbox = CaptureSandbox(image=image_id, network=network, host=host, label=label)
        docker, args = sandbox.wrap(sandbox.attestor_executable, ["-I", "-S", "-c", NETWORK_PROBE])
        try:
            with SIGNALS.allowed():
                seen[network] = sandbox.ask(docker, *args, timeout=60)
        finally:
            sandbox.remove()
        if seen[network] != wanted:
            raise StopAll(f"closed network not proven for {image}, wanted {wanted}: {seen}")
    print(f"network of {image}: {seen} for {image_id}")
    return image_id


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
    session: Conversation | None = None
    try:
        with SIGNALS.allowed():
            docker, start = sandbox.prepare_owned_container(
                *docker_launch_spec(source),
                allow_python_console_script=source.kind == SourceKind.PYPI,
                allowed_process_title=docker_process_title(source),
                runner=sandbox.docker,
            )
            session = Conversation([docker, *start], sandbox._docker_cli_env(), timeout)
            info = session.initialize()
            attempt["server"] = {name: h.printable(value, 80) for name, value in info.items()}
            tools, attempt["pages"] = session.list_tools()
            # While the server still runs: the limits, the closed network, its command line.
            readback = sandbox.capture_runtime_readback(runner=sandbox.docker)
            if session.changed():
                raise Refused("the tool list changed after it was read")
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
            sandbox.remove()
    return attempt


def compare(pair: list[dict[str, Any]]) -> dict[str, Any]:
    """The list both captures agree on."""
    if "refused" in pair[-1]:
        raise Refused(f"capture {len(pair)}: {pair[-1]['refused']}")
    first, second = pair
    if first["container_identity_digest"] == second["container_identity_digest"]:
        raise Refused("both captures came from one container")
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


def put(path: Path, text: str) -> None:
    """Write a whole new file or none. An existing file is never replaced."""
    handle, part = tempfile.mkstemp(prefix=".part-", dir=path.parent)
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as file:
            file.write(text)
        os.link(part, path)
    finally:
        os.unlink(part)


def clear_note(note: Path) -> bool:
    """Remove our own earlier note. False when there is a note that is not ours."""
    text = note.read_text(encoding="utf-8", errors="replace") if note.exists() else NOTE_MARK
    if not text.strip().endswith(NOTE_MARK):
        print(f"KEPT {note.name}: this note was not written here")
        return False
    note.unlink(missing_ok=True)
    return True


def capture_entry(
    slug: str, source: ServerSource, image: str, out: Path, notes: Path, **options: Any
) -> bool:
    """Capture one entry twice; write its list, or a note that says why there is none."""
    attempts, note = out / "attempts", notes / f"{slug}{FAILED_SUFFIX}"
    pair: list[dict[str, Any]] = []
    while len(pair) < 2 and not any("refused" in attempt for attempt in pair):
        attempt = capture_once(slug, source, image, **options)
        number = len(list(attempts.glob(f"{slug}.*.json"))) + 1
        text = json.dumps(attempt, sort_keys=True, allow_nan=False)
        put(attempts / f"{slug}.{number}.json", text + "\n")
        pair.append(attempt)
    try:
        raw = compare(pair)
    except Refused as exc:
        if clear_note(note):
            put(note, f"{h.printable(exc)}\n{NOTE_MARK}\n")
        print(f"REFUSED {slug}: {h.printable(exc)}")
        return False
    put(out / f"{slug}.json", json.dumps(raw, sort_keys=True, allow_nan=False) + "\n")
    clear_note(note)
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
    proven: dict[str, str] = {}
    captured = 0
    try:
        chosen = targets(args.image, args.only)
        for folder in (args.out / "attempts", notes):
            folder.mkdir(parents=True, exist_ok=True)
        with SIGNALS:
            for slug, (source, image) in chosen.items():
                if (args.out / f"{slug}.json").exists():
                    print(f"SKIPPED {slug}: its list is already there and is never overwritten")
                    continue
                if image not in proven:
                    proven[image] = prove_closed_network(image, **options)
                more = {"timeout": args.timeout, **options}
                captured += capture_entry(slug, source, proven[image], args.out, notes, **more)
            if SIGNALS.asked:
                raise KeyboardInterrupt
    except (StopAll, RuntimeError, ValueError, OSError) as exc:
        shown = type(exc).__name__ if isinstance(exc, OSError) else h.printable(exc, 400)
        print(f"STOPPED: {shown}")
        return 2
    except KeyboardInterrupt:
        print("INTERRUPTED: every container of this run is proven gone")
        return 130
    print(f"{captured} of {len(chosen)} captured twice with the same hash")
    return 0 if captured == len(chosen) else 1


if __name__ == "__main__":
    raise SystemExit(main())
