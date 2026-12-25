#!/usr/bin/env python3
"""Save a dated, compressed read of the whole MCP registry, deleted entries included.

    uv run python scripts/registry_history.py collect [--dir DIR] [--page-budget N]

One request at a time, with a pause and backoff. A stopped read resumes from its
saved cursor on the next run. Raw copies stay on this machine, out of git.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from mcp_trust.replay.collector import DEFAULT_DIR, collect


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else "")
    sub = parser.add_subparsers(dest="command", required=True)
    gather = sub.add_parser("collect", help="read the registry and save a dated copy")
    gather.add_argument("--dir", type=Path, default=DEFAULT_DIR.expanduser())
    gather.add_argument("--page-budget", type=int, default=None, help="stop after N pages")
    gather.add_argument("--fresh", action="store_true", help="ignore a saved unfinished read")
    args = parser.parse_args(argv)
    if args.command == "collect":
        outcome = collect(args.dir, resume=not args.fresh, page_budget=args.page_budget)
        state = "complete" if outcome.complete else f"incomplete ({outcome.reason})"
        print(f"{state}: {outcome.pages} pages, {outcome.rows} rows, meta {outcome.meta_path}")
        return 0 if outcome.complete else 3
    return 2


if __name__ == "__main__":
    sys.exit(main())
