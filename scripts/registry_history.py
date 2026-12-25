#!/usr/bin/env python3
"""Save a dated, compressed read of the whole MCP registry, deleted entries included.

    uv run python scripts/registry_history.py collect [--dir DIR]
    uv run python scripts/registry_history.py build --run RUN_DIR --out DIR
    uv run python scripts/registry_history.py compare --run RUN_DIR
    uv run python scripts/registry_history.py page --data DIR --out SITE_DIR [--run RUN_DIR]
    uv run python scripts/registry_history.py weekly [--dir DIR]

One request at a time, with a pause and backoff. A run that stops early is marked
incomplete and the next run starts over. Raw copies stay on this machine, out of git.

Exit codes: 0 done, 2 wrong command line, 3 incomplete read, 4 a compared date is outside the
tolerance, 5 refused input or an unusable folder, 6 another read is running.
"""

from __future__ import annotations

import argparse
import sys
from datetime import UTC, datetime
from pathlib import Path

from mcp_trust.replay.collector import (
    DEFAULT_DIR,
    Busy,
    CollectError,
    collect,
    describe,
)
from mcp_trust.replay.compare import FALLBACK_LIMIT, TOLERANCE, Check, compare
from mcp_trust.replay.history import HistoryError
from mcp_trust.replay.history_files import leftover_working_folders
from mcp_trust.replay.page import write_page
from mcp_trust.replay.snapshot import read_run
from mcp_trust.replay.weekly import compare_each, comparison_payload, publish_outputs, run_weekly

# Two numbers stated by another public tracker (apitracker.io/mcp-growth, read Dec 24 2026).
# Only these two figures are used; none of its series is copied.
SOURCE = "apitracker.io/mcp-growth"
CHECKS = (
    Check(
        "Oct 17 2026 18:24 UTC",
        datetime(2026, 10, 17, 18, 24, tzinfo=UTC),
        44_805,
        SOURCE,
        "figure stated for Oct 17 2026 at 18:24 UTC",
    ),
    Check(
        "Dec 8 2026 07:21 UTC",
        datetime(2026, 12, 8, 7, 21, tzinfo=UTC),
        84_377,
        SOURCE,
        "figure stated for Dec 8 2026 at 07:21 UTC (its table also shows 84,394)",
    ),
)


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
    built = sub.add_parser("build", help="write the weekly history and row files")
    built.add_argument("--run", type=Path, required=True)
    built.add_argument("--out", type=Path, required=True)
    built.add_argument("--no-rows", action="store_true")
    cmp = sub.add_parser("compare", help="compare two dates with another tracker")
    cmp.add_argument("--run", type=Path, required=True)
    pg = sub.add_parser("page", help="write the replay page from a history folder")
    pg.add_argument("--data", type=Path, required=True)
    pg.add_argument("--out", type=Path, required=True)
    pg.add_argument(
        "--run",
        type=Path,
        default=None,
        help="the read behind the history: adds the two-date comparison (with units) to the page",
    )
    wk = sub.add_parser("weekly", help="the weekly job: copy, history, what changed")
    wk.add_argument("--dir", type=Path, default=DEFAULT_DIR.expanduser())
    args = parser.parse_args(argv)
    if args.command == "weekly":
        try:
            return run_weekly(args.dir, list(CHECKS))
        except Busy as exc:
            print(f"not started: {exc}", file=sys.stderr)
            return 6
        except (CollectError, HistoryError) as exc:
            print(f"refused: {exc}", file=sys.stderr)
            return 5
    if args.command == "page":
        try:
            comparison = None
            if args.run is not None:
                run = read_run(args.run)
                comparison = comparison_payload(compare_each(run, list(CHECKS)))
            print(write_page(args.data, args.out, comparison))
        except (FileExistsError, ValueError, CollectError, HistoryError) as exc:
            print(f"refused: {exc}", file=sys.stderr)
            return 5
        finally:
            for left in leftover_working_folders(args.out):
                print(f"left over from an earlier killed build, can be deleted by hand: {left}")
        return 0
    if args.command in ("build", "compare"):
        try:
            run = read_run(args.run)
            if args.command == "build":
                try:
                    history = publish_outputs(
                        run, args.out, list(CHECKS), with_rows=not args.no_rows
                    )
                finally:
                    for left in leftover_working_folders(args.out):
                        print(
                            f"left over from an earlier killed run, can be deleted by hand: {left}"
                        )
                print(
                    f"history: {len(history['frames'])} frames; "
                    f"{history['servers']} servers ever seen, "
                    f"{history['listed_at_read']} listed at the time of the read"
                )
                print(f"set aside: {history['notes']}")
                return 0
            ok = True
            for result in compare(run.rows, run.meta, list(CHECKS)):
                print(
                    f"{result.check.label}: ours {result.ours}, theirs {result.check.expected}, "
                    f"difference {result.difference:+.2%} "
                    f"({'within' if result.within else 'OUTSIDE'} {TOLERANCE:.0%})"
                )
                print(f"    ours counts: {result.our_unit}")
                print(f"    theirs: {result.check.their_wording}; {result.check.their_unit}")
                for label, value in result.variants.items():
                    print(f"    {label}: {value}")
                if result.notes:
                    print(f"    set aside: {result.notes}")
                ok = ok and result.within
                if abs(result.difference) > FALLBACK_LIMIT:
                    print("    more than 10 percent off: publish only from the first saved copy on")
            return 0 if ok else 4
        except (CollectError, HistoryError) as exc:
            print(f"refused: {exc}", file=sys.stderr)
            return 5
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
