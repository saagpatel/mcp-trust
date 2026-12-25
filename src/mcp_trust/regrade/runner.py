"""Run the harness: isolated scanner environments and the command line."""

from __future__ import annotations

import hashlib
import json
import os
import signal
import subprocess
import tempfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from mcp_trust.regrade.harness import RawListError, Runner, side_by_side

WORKER = Path(__file__).parent / "assets" / "scan_worker.py"
_ENV_KEEP = ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "UV_CACHE_DIR", "UV_PYTHON_INSTALL_DIR")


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
        with tempfile.TemporaryDirectory() as cwd:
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
                stdout, _ = proc.communicate(timeout=timeout)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.communicate()
                raise
        if proc.returncode != 0:
            raise RuntimeError(f"scanner worker exited {proc.returncode}")
        out = json.loads(stdout)
        if not isinstance(out, dict):
            raise RuntimeError("scanner worker printed no object")
        return {**out, "requirement": requirement, "requirement_sha256": wheel_sha}

    return run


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
            target = args.out / f"{result['server_id']}.json"
            with target.open("x", encoding="utf-8") as handle:  # never overwrite a receipt
                handle.write(json.dumps(result, indent=1, sort_keys=True) + "\n")
        except (RawListError, FileExistsError, OSError, ValueError) as exc:
            print(f"FAILED {path.name}: {type(exc).__name__}: {exc}")
            failed += 1
            continue
        print(target)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
