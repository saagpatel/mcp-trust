#!/usr/bin/env python3
"""Run the three spec-shift rulings, and one control, in a closed throwaway box.

For each server: build an image that only installs it (npm with install scripts
off, Python from wheels only), save the list of installed parts, then talk to it
in a container with no network, no shared folders, a read-only disk and no rights.
The box is a colima profile made for this run under a random name, with no folder
of this Mac shared into it. Only a box this run started is deleted; if starting it
fails, the command to remove what is left is printed instead. Colima's image cache
is shared with other profiles and is left where it is.

This downloads and runs other people's packages. Run it only when the operator
has said so. Each run writes a folder of its own under ``--out``.

As of 2027-01-01 the control does not start with today's parts
(docs/spec-shift-trial/RESULTS.md), so this runner stops before any ruling is tried.
Choosing another control is the operator's decision.

    python3 scripts/spec_shift_box.py --out /some/private/folder
    python3 scripts/spec_shift_box.py --out /some/folder --only basic-memory --as-of 2026-07-18
"""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import signal
import subprocess
import sys
import tempfile
import threading
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

from spec_shift_try import compare, trial  # noqa: E402  # pyright: ignore[reportMissingImports]

NODE = "node@sha256:3638d9a6fe4030bd716be989438248074489337ba3275657f93595428be4fc03"
PYTHON = "python@sha256:2e32f7d302adc1c37428355c1e646897c0c53f4fd60b6a551245fb90ee129f91"
ISOLATION = (
    "--network none --read-only --cap-drop ALL --security-opt no-new-privileges "
    "--pids-limit 256 --memory 1g --cpus 1 --user 65534:65534 --log-driver none "
    "--tmpfs /tmp:rw,mode=1777,size=256m --env HOME=/tmp --workdir /tmp"
).split()
START_FLAGS = (
    "--mount none --cpus 2 --memory 4 --disk 15 --activate=false --ssh-config=false".split()
)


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
    answer_is: Callable[[str], bool] | None = None  # what the answer must be on both paths


def utc_time(text: str) -> bool:
    """True if *text* is the time server's answer for UTC: a real, zoned moment."""
    try:
        answer = json.loads(text)
        moment = datetime.fromisoformat(answer["datetime"])
        return answer["timezone"] == "UTC" and moment.utcoffset() == timedelta(0)
    except (ValueError, TypeError, KeyError, RecursionError):
        return False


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
    answer_is=utc_time,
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


# What one command may hand back to this Mac: package code can influence some of it.
MAX_STDOUT = 4_000_000
STDERR_TAIL = 64_000


def bounded_run(
    command: list[str],
    *,
    timeout: float,
    capture_output: bool = True,
    text: bool = True,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    """``subprocess.run`` for captured text, holding a bounded amount in memory.

    Too much standard output kills the command and fails it. Only the end of the
    error output is kept.
    """
    del capture_output, text  # always both; the names match subprocess.run
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
    out, err = bytearray(), bytearray()
    over = threading.Event()

    def read_out() -> None:
        assert process.stdout is not None
        while chunk := process.stdout.read1(65536):  # type: ignore[union-attr]
            if len(out) + len(chunk) > MAX_STDOUT:
                over.set()
                process.kill()
                return
            out.extend(chunk)

    def read_err() -> None:
        assert process.stderr is not None
        while chunk := process.stderr.read1(65536):  # type: ignore[union-attr]
            err.extend(chunk)
            del err[:-STDERR_TAIL]

    readers = [threading.Thread(target=f, daemon=True) for f in (read_out, read_err)]
    for reader in readers:
        reader.start()
    try:
        process.wait(timeout=timeout)
    except BaseException:
        process.kill()
        process.wait()
        raise
    finally:
        for reader in readers:
            reader.join(timeout=10)
    code, said = process.returncode, err.decode(errors="replace")
    if over.is_set():
        code, said = 1, said + "\noutput limit: more than a run may hand back"
    return subprocess.CompletedProcess(command, code, out.decode(errors="replace"), said)


def day(text: str) -> str:
    """A date as ``YYYY-MM-DD`` and nothing else: it goes into a build command."""
    if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", text):
        raise argparse.ArgumentTypeError("give the date as YYYY-MM-DD")
    try:
        return date.fromisoformat(text).isoformat()
    except ValueError as exc:
        raise argparse.ArgumentTypeError("that date does not exist") from exc


# Where Homebrew keeps the build plugin, and where the programs used here are.
PLUGINS = "/opt/homebrew/lib/docker/cli-plugins"
SYSTEM_PATH = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"


def socket_of(profile: str) -> str:
    return f"unix://{Path.home()}/.colima/{profile}/docker.sock"


def docker(profile: str) -> list[str]:
    return ["docker", "--host", socket_of(profile)]


@contextmanager
def docker_env(profile: str) -> Iterator[dict[str, str]]:
    """Everything the Docker client is given, in a home of its own.

    Nothing is inherited: a builder, a host or a proxy set up on this Mac must not
    decide where package code runs or what it is told.
    """
    with tempfile.TemporaryDirectory() as home:
        config = Path(home) / ".docker"
        config.mkdir()
        (config / "config.json").write_text(json.dumps({"cliPluginsExtraDirs": [PLUGINS]}))
        yield {
            "PATH": SYSTEM_PATH,
            "HOME": home,
            "DOCKER_CONFIG": str(config),
            "DOCKER_HOST": socket_of(profile),
        }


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
    """List what was installed, by absolute path: PATH starts with package files."""
    if server.kind == "npm":
        npm = "/usr/local/lib/node_modules/npm/bin/npm-cli.js"
        return ["/usr/local/bin/node", npm, "ls", "--all", "--json", "--prefix", "/opt/p"]
    # -I -S: no site hooks, so no installed file runs while its name is read.
    listing = (
        "import sysconfig; from importlib.metadata import distributions as d; "
        "print(*sorted(f'{x.name}=={x.version}' for x in "
        "d(path=[sysconfig.get_paths()['purelib']])), sep=chr(10))"
    )
    return ["/usr/local/bin/python3", "-I", "-S", "-c", listing]


def run_command(profile: str, server: Server, image: str, way: str) -> list[str]:
    return [
        *docker(profile),
        "run",
        "--pull",
        "never",  # only what was built in this box
        "--interactive",
        "--rm",
        "--name",
        f"{image}-{way}",
        *ISOLATION,
        image,
        *server.command,
    ]


def _must(
    run: Run,
    command: Sequence[str],
    timeout: float = 900,
    env: dict[str, str] | None = None,
) -> str:
    given: dict[str, Any] = {} if env is None else {"env": env}
    done = run(list(command), capture_output=True, text=True, timeout=timeout, **given)
    if done.returncode != 0:
        raise RuntimeError(f"{' '.join(command[:6])} failed: {done.stderr[-1500:]}")
    return done.stdout


def _tidy(run: Run, command: Sequence[str], env: dict[str, str] | None = None) -> bool:
    """A clean-up step whose failure must not cost the results already gathered."""
    given: dict[str, Any] = {} if env is None else {"env": env}
    try:
        done = run(list(command), capture_output=True, text=True, timeout=300, **given)
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"clean-up failed: {' '.join(command[:6])}: {exc}", file=sys.stderr)
        return False
    return done.returncode == 0


def _write_whole(path: Path, text: str) -> None:
    """Replace *path* in one step, so an interrupted write leaves the old file."""
    draft = path.with_name(path.name + ".new")
    draft.write_text(text)
    os.replace(draft, path)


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
    with docker_env(profile) as env:
        try:
            with tempfile.TemporaryDirectory() as context:  # holds the Dockerfile only
                (Path(context) / "Dockerfile").write_text(dockerfile(server, as_of))
                build = [*docker(profile), "buildx", "build", "--builder", "default", "--load"]
                _must(run, [*build, "--tag", image, context], env=env)
            listing = [*docker(profile), "run", "--pull", "never", "--rm", *ISOLATION, image]
            parts = _must(run, [*listing, *parts_command(server)], env=env)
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
                        env=env,
                    )
                finally:
                    _tidy(run, [*docker(profile), "rm", "--force", f"{image}-{way}"], env)
                # Compact: indenting what a server nested can multiply its size.
                evidence = json.dumps(record, separators=(",", ":"), allow_nan=False)
                (out / f"{label}.{way}.json").write_text(evidence)
                records.append(record)
            old, new = records
            entry["result"] = compare(
                old,
                new,
                text_varies=server.text_varies,
                expect=server.expect,
                answer_is=server.answer_is,
            )
            for record in records:
                kept = {
                    key: record.get(key)
                    for key in ("status", "tools", "call", "error", "exit_code", "stderr_tail")
                }
                if kept["call"]:  # the summary keeps the start; the record's own file keeps all
                    kept["call"] = kept["call"] | {"text": kept["call"]["text"][:1000]}
                entry[record["way"]] = kept
            return entry
        except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
            return entry | {"result": "could_not_run", "why": str(exc)[-1500:]}
        finally:
            _tidy(run, [*docker(profile), "image", "rm", "--force", image], env)


def run_all(
    profile: str, out: Path, as_of: str | None, run: Run, only: str | None = None
) -> list[dict[str, Any]]:
    """Control first. If it does not pass in two tries, no ruling is tried."""
    results: list[dict[str, Any]] = []

    def keep(entry: dict[str, Any]) -> dict[str, Any]:
        results.append(entry)
        _write_whole(out / "summary.json", json.dumps(results, separators=(",", ":")))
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
    names: set[str] = set()
    for line in listed.splitlines():
        if line.strip():
            record = json.loads(line)
            name = record.get("name") if isinstance(record, dict) else None
            if not isinstance(name, str) or not name:
                raise ValueError("colima list returned a record with no name")
            names.add(name)
    return names


def check_closed(profile: str, run: Run) -> None:
    """Refuse to go on unless the box is shown to share nothing with this Mac.

    ``grep`` must say it found no shared mount (exit 1). A match, or a mount list
    it could not read, refuses.
    """
    probe = (
        f'test ! -e "{Path.home()}" || exit 1; '
        "grep -q -E ' (virtiofs|9p|fuse[.]sshfs) ' /proc/mounts; "
        '[ "$?" -eq 1 ] && echo closed'
    )
    done = run(
        ["colima", "ssh", "--profile", profile, "--", "sh", "-c", probe],
        capture_output=True,
        text=True,
        timeout=120,
    )
    if done.returncode != 0 or done.stdout.strip() != "closed":
        raise SystemExit("REFUSED: could not show that the box shares nothing with this Mac")


def delete_box(profile: str, run: Run) -> bool:
    """Delete this run's box. True only if the deletion succeeded and it is gone."""
    removed = _tidy(run, ["colima", "delete", "--profile", profile, "--force", "--data"])
    try:
        return removed and profile not in profiles(run)
    except (RuntimeError, OSError, ValueError, KeyError, subprocess.SubprocessError):
        return False


def complete(results: list[dict[str, Any]]) -> bool:
    """True if at least one ruling was tried and every one tried got an answer."""
    rulings = [entry["result"] for entry in results if entry["server"] != CONTROL.name]
    return bool(rulings) and not {"could_not_run", "inconclusive"} & set(rulings)


_ENDINGS = (signal.SIGTERM, signal.SIGHUP)


def _stop(signum: int, _frame: object) -> None:
    raise SystemExit(128 + signum)


@contextmanager
def _unwinding() -> Iterator[None]:
    """Let SIGTERM and SIGHUP end a run by way of its clean-up."""
    before = {s: signal.getsignal(s) for s in (signal.SIGINT, *_ENDINGS)}
    try:
        for signum in _ENDINGS:
            signal.signal(signum, _stop)
        yield
    finally:
        for signum, handler in before.items():
            signal.signal(signum, handler)


def main(argv: Sequence[str] | None = None, run: Run = bounded_run) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0] if __doc__ else None)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--as-of", type=day, help="install parts as of this date (YYYY-MM-DD)")
    parser.add_argument("--only", choices=[s.name for s in SERVERS])
    args = parser.parse_args(argv)
    profile = f"p9-box-{secrets.token_hex(8)}"
    if profile in profiles(run):
        raise SystemExit(f"REFUSED: the colima profile {profile!r} already exists")
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    out = args.out / f"{stamp}-{profile}"
    out.mkdir(parents=True)
    remove = f"colima delete --profile {profile} --data"

    with _unwinding():
        try:
            _must(run, ["colima", "start", "--profile", profile, *START_FLAGS], timeout=1200)
        except BaseException:
            # A start that failed does not show the profile is ours, so nothing is deleted.
            print(
                f"box {profile} did not start. Look at `colima list`; if it is there, "
                f"remove it with: {remove}",
                file=sys.stderr,
            )
            raise

        gone = False
        try:
            # On record before anything runs, in case this process is killed outright.
            print(f"box {profile} started; if this run dies, remove it with: {remove}", flush=True)
            _write_whole(out / "box.json", json.dumps({"profile": profile, "deleted": False}))
            check_closed(profile, run)
            results = run_all(profile, out, args.as_of, run, args.only)
        finally:
            for signum in (signal.SIGINT, *_ENDINGS):  # the clean-up is not interrupted
                signal.signal(signum, signal.SIG_IGN)
            gone = delete_box(profile, run)
            # Said first: writing the receipt can fail, and the command must not be lost.
            state = "deleted" if gone else f"NOT SHOWN DELETED, remove with: {remove}"
            print(f"box {profile}: {state}; output in {out}")
            _write_whole(out / "box.json", json.dumps({"profile": profile, "deleted": gone}))

    for entry in results:
        print(f"{entry['server']:14} {entry['package']} {entry['version']}: {entry['result']}")
    return 0 if gone and complete(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
