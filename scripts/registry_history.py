#!/usr/bin/env python3
"""Save a dated, compressed read of the whole MCP registry, deleted entries included.

    uv run python scripts/registry_history.py collect [--dir DIR]

One request at a time, with a pause and backoff. A run that stops early is marked
incomplete and the next run starts over. Raw copies stay on this machine, out of git.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from mcp_trust.replay.collector import DEFAULT_DIR, Busy, CollectError, collect, describe


def main(argv: list[str] | None = None) -> int:
    try:
        return _main(argv)
    except OSError as exc:
        print(
            f"cannot use that folder or file: {exc.strerror or type(exc).__name__}", file=sys.stderr
        )
        return 5


def _main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else "")
    sub = parser.add_subparsers(dest="command", required=True)
    gather = sub.add_parser("collect", help="read the registry and save a dated copy")
    gather.add_argument("--dir", type=Path, default=DEFAULT_DIR.expanduser())
    args = parser.parse_args(argv)
    if args.command == "collect":
        try:
            outcome = collect(args.dir)
        except Busy as exc:
            print(f"not started: {exc}", file=sys.stderr)
            return 6
        except CollectError as exc:
            print(f"refused: {exc}", file=sys.stderr)
            return 5
        print(describe(outcome, args.dir))
        return 0 if outcome.complete else 3
    return 2


if __name__ == "__main__":
    sys.exit(main())
