"""Run the harness: isolated scanner environments and the command line."""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import signal
import subprocess
import tempfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from mcp_trust.core.models import _validate_slug_value
from mcp_trust.regrade.harness import (
    NOT_TESTED,
    RawListError,
    Runner,
    load_raw,
    printable,
    side_by_side,
    untested_reason,
)

FAILED_SUFFIX = ".failed"
WORKER = Path(__file__).parent / "assets" / "scan_worker.py"
_ENV_KEEP = ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "UV_CACHE_DIR", "UV_PYTHON_INSTALL_DIR")


class _Interruption:
    """Turns SIGINT, SIGTERM and SIGHUP into KeyboardInterrupt, but only while ``armed``.

    A signal before that is kept in ``asked``. So none can fall between the start of the
    scanner and the moment its process is known, when nobody could end it.
    """

    def __init__(self) -> None:
        self.armed = self.asked = False
        self._previous: dict[int, Any] = {}

    def _stop(self, signum: int, frame: Any) -> None:
        self.asked = True
        if self.armed:
            raise KeyboardInterrupt

    def __enter__(self) -> _Interruption:
        for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            try:
                self._previous[signum] = signal.signal(signum, self._stop)
            except ValueError:  # not the main thread
                break
        return self

    def __exit__(self, *_exc: object) -> None:
        self.armed = False
        for signum, handler in self._previous.items():
            signal.signal(signum, handler)


def uv_runner(requirement: str, *, timeout: float = 300.0, offline: bool = False) -> Runner:
    """A runner that grades in a fresh isolated environment with ``requirement`` installed.

    ``requirement`` is a pip requirement such as ``mcp-audits==3.0.0`` or a path to a
    local wheel (its hash is recorded). The command runs outside any project, with only
    the environment it needs, and never builds from source. On a timeout the whole
    process group is ended.
    """
    wheel = Path(requirement)
    wheel_sha = hashlib.sha256(wheel.read_bytes()).hexdigest() if wheel.is_file() else None

    def run(raw_path: Path) -> Mapping[str, Any]:
        cmd = ["uv", "run", "--no-project", "--isolated", "--no-build", "--with", requirement]
        if offline:
            cmd.append("--offline")
        cmd += ["python", "-I", str(WORKER), str(Path(raw_path).resolve())]
        env = {k: os.environ[k] for k in _ENV_KEEP if k in os.environ}
        with tempfile.TemporaryDirectory() as cwd, _Interruption() as interruption:
            proc = subprocess.Popen(  # noqa: S603
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                cwd=cwd,
                env=env,
                start_new_session=True,
            )
            try:
                interruption.armed = True
                if interruption.asked:
                    raise KeyboardInterrupt
                stdout, _ = proc.communicate(timeout=timeout)
            except BaseException:  # timeout, Ctrl-C, SIGTERM: end the whole process group
                interruption.armed = False  # a second signal must not stop this
                # Gone already. On macOS ending a group whose leader has ended raises
                # PermissionError, as when a child in a session of its own holds the output.
                with contextlib.suppress(ProcessLookupError, PermissionError):
                    os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
                raise
        if proc.returncode != 0:
            raise RuntimeError(f"scanner worker exited {proc.returncode}")
        out = json.loads(stdout)
        if not isinstance(out, dict):
            raise RuntimeError("scanner worker printed no object")
        # Only the file name of a local wheel is recorded, never its path on this machine.
        shown = wheel.name if wheel_sha else requirement
        return {**out, "requirement": shown, "requirement_sha256": wheel_sha}

    return run


def _refuse_missing_results(path: Path, receipt: Mapping[str, Any]) -> None:
    """A list that could be graded but has a scanner without a result is a failed run.

    Such a receipt is not written, so a retry can write it. A list that is
    not gradable (the server never ran, no tools) is a real "not tested" and is written.
    """
    if untested_reason(load_raw(path)) is not None:
        return
    missing = [
        f"{label} ({run.get('reason')})"
        for label, run in sorted(receipt["runs"].items())
        if run["status"] == NOT_TESTED
    ]
    if missing:
        raise RuntimeError(f"no result from scanner run(s): {'; '.join(missing)}")


def _reason(exc: Exception) -> str:
    """Printable reason. For an OS error only its type: its text can hold a private path."""
    return type(exc).__name__ if isinstance(exc, OSError) else printable(exc)


def _record_failure(out: Path, path: Path, exc: Exception) -> None:
    """Leave a note that this list was scanned and failed, so a table can tell it from
    a list nobody scanned. Not a receipt: it holds only the reason. A malformed list is
    noted under its server's name, or under its file name if it holds no usable name."""
    if isinstance(exc, FileExistsError):
        return  # the receipt already exists; the list did not fail
    try:
        name = _validate_slug_value(json.loads(path.read_text(encoding="utf-8"))["server_id"])
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        name = path.name  # with its ending, so it is never the name of a server
    try:
        (out / f"{name}{FAILED_SUFFIX}").write_text(f"{_reason(exc)}\n", encoding="utf-8")
    except OSError as error:
        print(f"no failure note for {printable(path.name)}: {type(error).__name__}")


def main(argv: list[str] | None = None) -> int:
    """Grade saved raw tool lists with two scanner requirements and write one receipt each."""
    import argparse

    parser = argparse.ArgumentParser(description=main.__doc__)
    parser.add_argument("raw", nargs="+", type=Path, help="saved raw tool list files")
    parser.add_argument("--old", default="mcp-audits==2.7.0")
    parser.add_argument("--new", default="mcp-audits==3.0.0")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--offline", action="store_true", help="use only the local uv cache")
    args = parser.parse_args(argv)
    args.out.mkdir(parents=True, exist_ok=True)
    runners = {
        label: (uv_runner(req, offline=args.offline), req.split("==")[1] if "==" in req else None)
        for label, req in (("old", args.old), ("new", args.new))
    }
    failed = 0
    for path in args.raw:
        try:
            result = side_by_side(path, runners)
            _refuse_missing_results(path, result)
            target = args.out / f"{result['server_id']}.json"
            with target.open("x", encoding="utf-8") as handle:  # never overwrite a receipt
                handle.write(json.dumps(result, indent=1, sort_keys=True) + "\n")
        except (RawListError, FileExistsError, OSError, ValueError, RuntimeError) as exc:
            print(f"FAILED {printable(path.name)}: {type(exc).__name__}: {_reason(exc)}")
            _record_failure(args.out, path, exc)
            failed += 1
            continue
        for name in (result["server_id"], path.name):
            (args.out / f"{name}{FAILED_SUFFIX}").unlink(missing_ok=True)
        print(target)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
