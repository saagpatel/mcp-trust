#!/usr/bin/env python3
"""Run the three spec-shift rulings, and one control, in a closed throwaway box.

For each server: build an image that only installs it (npm with install scripts
off, Python from wheels only), save the list of installed parts, then talk to it
in a container with no network, no shared folders, a read-only disk and no rights.
The box is a colima profile of its own with no folder of this Mac shared into it,
and it is deleted afterwards.

This downloads and runs other people's packages. Run it only when the operator
has said so.

    python3 scripts/spec_shift_box.py --out /some/private/folder
    python3 scripts/spec_shift_box.py --out /some/folder --as-of 2026-07-18
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

from spec_shift_try import compare, trial  # noqa: E402  # pyright: ignore[reportMissingImports]

PROFILE = "p9-box"
DOCKER = ["docker", "--context", f"colima-{PROFILE}"]
NODE = "node@sha256:3638d9a6fe4030bd716be989438248074489337ba3275657f93595428be4fc03"
PYTHON = "python@sha256:2e32f7d302adc1c37428355c1e646897c0c53f4fd60b6a551245fb90ee129f91"
ISOLATION = (
    "--network none --read-only --cap-drop ALL --security-opt no-new-privileges "
    "--pids-limit 256 --memory 1g --cpus 1 --user 65534:65534 "
    "--tmpfs /tmp:rw,mode=1777,size=256m --env HOME=/tmp --workdir /tmp"
).split()


@dataclass(frozen=True)
class Server:
    name: str
    kind: str  # "npm" or "pypi"
    package: str
    version: str
    command: tuple[str, ...]
    call: str
    arguments: dict[str, Any] = field(default_factory=dict)
    text_varies: bool = False


CONTROL = Server(
    "control-time",
    "pypi",
    "mcp-server-time",
    "2026.7.10",
    ("mcp-server-time",),
    "get_current_time",
    {"timezone": "UTC"},
    text_varies=True,
)
SERVERS = (
    Server(
        "everything",
        "npm",
        "@modelcontextprotocol/server-everything",
        "2026.7.4",
        ("mcp-server-everything",),
        "echo",
        {"message": "hello"},
    ),
    Server(
        "filesystem",
        "npm",
        "@modelcontextprotocol/server-filesystem",
        "2026.7.10",
        ("mcp-server-filesystem", "/scan"),
        "list_allowed_directories",
    ),
    Server(
        "basic-memory",
        "pypi",
        "basic-memory",
        "0.22.1",
        ("basic-memory", "mcp"),
        "list_memory_projects",
    ),
)

Run = Callable[..., "subprocess.CompletedProcess[str]"]


def dockerfile(server: Server, as_of: str | None) -> str:
    """The fetch step: install only. No package code runs while it is built."""
    if server.kind == "npm":
        before = f" --before={as_of}" if as_of else ""
        return (
            f"FROM {NODE}\nWORKDIR /opt/p\n"
            "RUN npm install --ignore-scripts --no-audit --no-fund --omit=dev"
            f"{before} {server.package}@{server.version}\n"
            "RUN mkdir -p /scan\nENV PATH=/opt/p/node_modules/.bin:$PATH\n"
        )
    older = f" --exclude-newer {as_of}" if as_of else ""
    return (
        f"FROM {PYTHON}\n"
        "RUN pip install --no-cache-dir --only-binary=:all: uv==0.13.9\n"
        "RUN uv pip install --system --no-cache --only-binary :all:"
        f"{older} {server.package}=={server.version}\n"
    )


def parts_command(server: Server) -> list[str]:
    if server.kind == "npm":
        return ["npm", "ls", "--all", "--json", "--prefix", "/opt/p"]
    return ["uv", "pip", "freeze", "--system"]


def run_command(server: Server, image: str, way: str) -> list[str]:
    name = f"{image}-{way}"
    return [
        *DOCKER,
        "run",
        "--interactive",
        "--rm",
        "--name",
        name,
        *ISOLATION,
        image,
        *server.command,
    ]


def _must(run: Run, command: Sequence[str], timeout: float = 900) -> str:
    done = run(list(command), capture_output=True, text=True, timeout=timeout)
    if done.returncode != 0:
        raise RuntimeError(f"{' '.join(command[:6])} failed: {done.stderr[-1500:]}")
    return done.stdout


def try_server(server: Server, out: Path, as_of: str | None, run: Run) -> dict[str, Any]:
    image = f"p9-{server.name}"
    entry: dict[str, Any] = {
        "server": server.name,
        "package": server.package,
        "version": server.version,
        "as_of": as_of,
        "tried_at": datetime.now(UTC).isoformat(timespec="seconds"),
    }
    with tempfile.TemporaryDirectory() as context:  # holds the Dockerfile and nothing else
        (Path(context) / "Dockerfile").write_text(dockerfile(server, as_of))
        try:
            _must(run, [*DOCKER, "build", "--tag", image, context])
        except (RuntimeError, subprocess.TimeoutExpired) as exc:
            return entry | {"result": "could_not_run", "why": str(exc)[-600:]}
    try:
        parts = _must(run, [*DOCKER, "run", "--rm", *ISOLATION, image, *parts_command(server)])
        (out / f"{server.name}.parts.txt").write_text(parts)
        records = []
        for way in ("old", "new"):
            record = trial(
                run_command(server, image, way),
                way,
                root="/tmp",
                call=server.call,
                arguments=server.arguments,
                timeout=90,
            )
            run([*DOCKER, "rm", "--force", f"{image}-{way}"], capture_output=True, text=True)
            (out / f"{server.name}.{way}.json").write_text(json.dumps(record, indent=1))
            records.append(record)
        old, new = records
        entry["result"] = compare(old, new, text_varies=server.text_varies)
        for record in records:
            entry[record["way"]] = {
                key: record[key] for key in ("status", "tools", "call", "error")
            }
        return entry
    finally:
        run([*DOCKER, "image", "rm", "--force", image], capture_output=True, text=True)


def run_all(
    out: Path, as_of: str | None, run: Run, only: str | None = None
) -> list[dict[str, Any]]:
    """Control first. If it does not pass in two tries, no ruling is tried."""
    results: list[dict[str, Any]] = []
    # The control needs today's parts: on July 18 parts it must refuse the new way.
    for _attempt in (1, 2):
        control = try_server(CONTROL, out, None, run)
        results.append(control)
        if control["result"] == "same":
            break
    else:
        return results
    for server in SERVERS:
        if only is None or server.name == only:
            results.append(try_server(server, out, as_of, run))
    return results


def check_closed(run: Run) -> None:
    """Refuse to go on if this Mac's home folder can be seen from inside the box."""
    probe = f'test ! -e "{Path.home()}" && echo closed'
    done = run(
        ["colima", "ssh", "--profile", PROFILE, "--", "sh", "-c", probe],
        capture_output=True,
        text=True,
        timeout=120,
    )
    if done.stdout.strip() != "closed":
        raise SystemExit("REFUSED: could not show that the box cannot see the home folder")


def main(argv: Sequence[str] | None = None, run: Run = subprocess.run) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0] if __doc__ else None)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--as-of", help="install parts as they were on this date (YYYY-MM-DD)")
    parser.add_argument("--only", choices=[s.name for s in SERVERS])
    args = parser.parse_args(argv)
    args.out.mkdir(parents=True, exist_ok=True)
    start = "colima start --profile p9-box --mount none --cpus 2 --memory 4 --disk 15"
    _must(run, [*start.split(), "--activate=false"], timeout=1200)
    try:
        check_closed(run)
        results = run_all(args.out, args.as_of, run, args.only)
    finally:
        run(
            ["colima", "delete", "--profile", PROFILE, "--force", "--data"],
            capture_output=True,
            text=True,
        )
    (args.out / "summary.json").write_text(json.dumps(results, indent=1))
    for entry in results:
        print(f"{entry['server']:14} {entry['package']} {entry['version']}: {entry['result']}")
    return 0 if results[-1]["server"] != CONTROL.name else 1


if __name__ == "__main__":
    raise SystemExit(main())
