#!/usr/bin/env python3
"""Run the three spec-shift rulings, and one control, in a closed throwaway box.

For each server: build an image that only installs it (npm with install scripts
off, Python from wheels only), save the list of installed parts, then talk to it
in a container with no network, no shared folders, a read-only disk and no rights.
The box is a colima profile made for this run, with no folder of this Mac shared
into it. Only that profile is deleted afterwards.

This downloads and runs other people's packages. Run it only when the operator
has said so. Each run writes a folder of its own under ``--out``.

    python3 scripts/spec_shift_box.py --out /some/private/folder
    python3 scripts/spec_shift_box.py --out /some/folder --only basic-memory --as-of 2026-07-18
"""

from __future__ import annotations

import argparse
import json
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

from spec_shift_try import compare, trial  # noqa: E402  # pyright: ignore[reportMissingImports]

NODE = "node@sha256:3638d9a6fe4030bd716be989438248074489337ba3275657f93595428be4fc03"
PYTHON = "python@sha256:2e32f7d302adc1c37428355c1e646897c0c53f4fd60b6a551245fb90ee129f91"
ISOLATION = (
    "--network none --read-only --cap-drop ALL --security-opt no-new-privileges "
    "--pids-limit 256 --memory 1g --cpus 1 --user 65534:65534 "
    "--tmpfs /tmp:rw,mode=1777,size=256m --env HOME=/tmp --workdir /tmp"
).split()
START_FLAGS = (
    "--mount none --cpus 2 --memory 4 --disk 15 --activate=false --ssh-config=false".split()
)
# Colima's downloaded VM image. Removed afterwards only if this run filled it.
CACHE = Path.home() / "Library" / "Caches" / "colima"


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
    expect: frozenset[str] = frozenset()


CONTROL = Server(
    "control-time",
    "pypi",
    "mcp-server-time",
    "2026.7.10",
    ("mcp-server-time",),
    "get_current_time",
    {"timezone": "UTC"},
    text_varies=True,
    expect=frozenset({"get_current_time", "convert_time"}),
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


def day(text: str) -> str:
    """A date as ``YYYY-MM-DD`` and nothing else: it goes into a build command."""
    if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", text):
        raise argparse.ArgumentTypeError("give the date as YYYY-MM-DD")
    try:
        return date.fromisoformat(text).isoformat()
    except ValueError as exc:
        raise argparse.ArgumentTypeError("that date does not exist") from exc


def docker(profile: str) -> list[str]:
    return ["docker", "--context", f"colima-{profile}"]


def dockerfile(server: Server, as_of: str | None) -> str:
    """The fetch step: install only. No package code runs while it is built."""
    if server.kind == "npm":
        before = f" --before={day(as_of)}" if as_of else ""
        return (
            f"FROM {NODE}\nWORKDIR /opt/p\n"
            "RUN npm install --ignore-scripts --no-audit --no-fund --omit=dev"
            f"{before} {server.package}@{server.version}\n"
            "RUN mkdir -p /scan\nENV PATH=/opt/p/node_modules/.bin:$PATH\n"
        )
    older = f" --exclude-newer {day(as_of)}" if as_of else ""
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


def run_command(profile: str, server: Server, image: str, way: str) -> list[str]:
    return [
        *docker(profile),
        "run",
        "--interactive",
        "--rm",
        "--name",
        f"{image}-{way}",
        *ISOLATION,
        image,
        *server.command,
    ]


def _must(run: Run, command: Sequence[str], timeout: float = 900) -> str:
    done = run(list(command), capture_output=True, text=True, timeout=timeout)
    if done.returncode != 0:
        raise RuntimeError(f"{' '.join(command[:6])} failed: {done.stderr[-1500:]}")
    return done.stdout


def _tidy(run: Run, command: Sequence[str]) -> None:
    """A clean-up step whose failure must not cost the results already gathered."""
    try:
        run(list(command), capture_output=True, text=True, timeout=300)
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"clean-up failed: {' '.join(command[:6])}: {exc}", file=sys.stderr)


def try_server(
    profile: str, server: Server, out: Path, label: str, as_of: str | None, run: Run
) -> dict[str, Any]:
    """Install, list the parts, ask both ways. *label* names this attempt's files."""
    image = f"p9-{server.name}"
    entry: dict[str, Any] = {
        "server": server.name,
        "package": server.package,
        "version": server.version,
        "as_of": as_of,
        "tried_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "files": label,
    }
    try:
        with tempfile.TemporaryDirectory() as context:  # holds the Dockerfile only
            (Path(context) / "Dockerfile").write_text(dockerfile(server, as_of))
            _must(run, [*docker(profile), "build", "--tag", image, context])
        parts = _must(
            run, [*docker(profile), "run", "--rm", *ISOLATION, image, *parts_command(server)]
        )
        (out / f"{label}.parts.txt").write_text(parts)
        records = []
        for way in ("old", "new"):
            try:
                record = trial(
                    run_command(profile, server, image, way),
                    way,
                    root="/tmp",
                    call=server.call,
                    arguments=server.arguments,
                    timeout=90,
                )
            finally:
                _tidy(run, [*docker(profile), "rm", "--force", f"{image}-{way}"])
            (out / f"{label}.{way}.json").write_text(json.dumps(record, indent=1))
            records.append(record)
        old, new = records
        entry["result"] = compare(old, new, text_varies=server.text_varies, expect=server.expect)
        for record in records:
            entry[record["way"]] = {
                key: record.get(key)
                for key in ("status", "tools", "call", "error", "exit_code", "stderr_tail")
            }
        return entry
    except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
        return entry | {"result": "could_not_run", "why": str(exc)[-1500:]}
    finally:
        _tidy(run, [*docker(profile), "image", "rm", "--force", image])


def run_all(
    profile: str, out: Path, as_of: str | None, run: Run, only: str | None = None
) -> list[dict[str, Any]]:
    """Control first. If it does not pass in two tries, no ruling is tried."""
    results: list[dict[str, Any]] = []

    def keep(entry: dict[str, Any]) -> dict[str, Any]:
        results.append(entry)
        (out / "summary.json").write_text(json.dumps(results, indent=1))
        return entry

    # The control needs today's parts: older ones must refuse the new way.
    for attempt in (1, 2):
        label = f"{CONTROL.name}-{attempt}"
        if keep(try_server(profile, CONTROL, out, label, None, run))["result"] == "same":
            break
    else:
        return results
    for server in SERVERS:
        if only is None or server.name == only:
            keep(try_server(profile, server, out, server.name, as_of, run))
    return results


def profiles(run: Run) -> set[str]:
    """Names of the colima profiles that exist now."""
    listed = _must(run, ["colima", "list", "--json"], timeout=60)
    return {json.loads(line)["name"] for line in listed.splitlines() if line.strip()}


def check_closed(profile: str, run: Run) -> None:
    """Refuse to go on if the box can see the home folder or has any shared folder."""
    probe = (
        f'test ! -e "{Path.home()}" && '
        "! grep -q -E ' (virtiofs|9p|fuse[.]sshfs) ' /proc/mounts && echo closed"
    )
    done = run(
        ["colima", "ssh", "--profile", profile, "--", "sh", "-c", probe],
        capture_output=True,
        text=True,
        timeout=120,
    )
    if done.stdout.strip() != "closed":
        raise SystemExit("REFUSED: could not show that the box shares nothing with this Mac")


def _cache_is_empty() -> bool:
    return not CACHE.exists() or not any(path.is_file() for path in CACHE.rglob("*"))


def main(argv: Sequence[str] | None = None, run: Run = subprocess.run) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0] if __doc__ else None)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--as-of", type=day, help="install parts as of this date (YYYY-MM-DD)")
    parser.add_argument("--only", choices=[s.name for s in SERVERS])
    parser.add_argument("--profile", help="colima profile to create; must not exist yet")
    args = parser.parse_args(argv)
    profile = args.profile or f"p9-box-{secrets.token_hex(4)}"
    if profile in profiles(run):
        raise SystemExit(f"REFUSED: the colima profile {profile!r} already exists")
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    out = args.out / f"{stamp}-{profile}"
    out.mkdir(parents=True)
    cache_was_empty = _cache_is_empty()

    # From here the profile is this run's: it did not exist a moment ago.
    try:
        _must(run, ["colima", "start", "--profile", profile, *START_FLAGS], timeout=1200)
        check_closed(profile, run)
        results = run_all(profile, out, args.as_of, run, args.only)
    finally:
        _tidy(run, ["colima", "delete", "--profile", profile, "--force", "--data"])
        if cache_was_empty and CACHE.exists():
            shutil.rmtree(CACHE / "caches", ignore_errors=True)
        left = profile in profiles(run)
        print(f"box {profile}: {'STILL THERE' if left else 'deleted'}; output in {out}")

    for entry in results:
        print(f"{entry['server']:14} {entry['package']} {entry['version']}: {entry['result']}")
    return 0 if results[-1]["server"] != CONTROL.name else 1


if __name__ == "__main__":
    raise SystemExit(main())
