#!/usr/bin/env python3
"""Save a dated, compressed read of the whole MCP registry, deleted entries included.

    uv run python scripts/registry_history.py collect [--dir DIR] [--page-budget N]
    uv run python scripts/registry_history.py build --meta FILE --out DIR
    uv run python scripts/registry_history.py compare --meta FILE

One request at a time, with a pause and backoff. A stopped read resumes from its
saved cursor on the next run. Raw copies stay on this machine, out of git.
"""

from __future__ import annotations

import argparse
import sys
from datetime import UTC, datetime
from pathlib import Path

from mcp_trust.replay.collector import DEFAULT_DIR, CollectError, collect, read_run
from mcp_trust.replay.compare import FALLBACK_LIMIT, TOLERANCE, Check, compare
from mcp_trust.replay.history import HistoryError, write_history

# Two numbers stated by another public tracker (apitracker.io/mcp-growth, read Dec 24 2026).
# Only these two figures are used; none of its series is copied.
SOURCE = "apitracker.io/mcp-growth"
CHECKS = (
    Check("Oct 17 2026 18:24 UTC", datetime(2026, 10, 17, 18, 24, tzinfo=UTC), 44_805, SOURCE),
    Check("Dec 8 2026 07:21 UTC", datetime(2026, 12, 8, 7, 21, tzinfo=UTC), 84_377, SOURCE),
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else "")
    sub = parser.add_subparsers(dest="command", required=True)
    gather = sub.add_parser("collect", help="read the registry and save a dated copy")
    gather.add_argument("--dir", type=Path, default=DEFAULT_DIR.expanduser())
    gather.add_argument("--page-budget", type=int, default=None, help="stop after N pages")
    gather.add_argument("--fresh", action="store_true", help="ignore a saved unfinished read")
    built = sub.add_parser("build", help="write the weekly history and row files")
    built.add_argument("--meta", type=Path, required=True)
    built.add_argument("--out", type=Path, required=True)
    built.add_argument("--no-rows", action="store_true")
    cmp = sub.add_parser("compare", help="compare two dates with another tracker")
    cmp.add_argument("--meta", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.command in ("build", "compare"):
        try:
            run = read_run(args.meta)
            if args.command == "build":
                history = write_history(run.rows, run.meta, args.out, with_rows=not args.no_rows)
                print(f"history: {len(history['frames'])} frames, {history['servers']} servers")
                print(f"set aside: {history['notes']}")
                return 0
            ok = True
            for result in compare(run.rows, run.meta, list(CHECKS)):
                print(
                    f"{result.check.label}: ours {result.ours}, theirs {result.check.expected}, "
                    f"difference {result.difference:+.2%} "
                    f"({'within' if result.within else 'OUTSIDE'} {TOLERANCE:.0%})"
                )
                for label, value in result.variants.items():
                    print(f"    {label}: {value}")
                ok = ok and result.within
                if abs(result.difference) > FALLBACK_LIMIT:
                    print("    more than 10 percent off: publish only from the first saved copy on")
            return 0 if ok else 4
        except (CollectError, HistoryError) as exc:
            print(f"refused: {exc}", file=sys.stderr)
            return 5
    if args.command == "collect":
        outcome = collect(args.dir, resume=not args.fresh, page_budget=args.page_budget)
        state = "complete" if outcome.complete else f"incomplete ({outcome.reason})"
        print(f"{state}: {outcome.pages} pages, {outcome.rows} rows, meta {outcome.meta_path}")
        return 0 if outcome.complete else 3
    return 2


if __name__ == "__main__":
    sys.exit(main())
