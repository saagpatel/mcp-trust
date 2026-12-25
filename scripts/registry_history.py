#!/usr/bin/env python3
"""Save a dated, compressed read of the whole MCP registry, deleted entries included.

    uv run python scripts/registry_history.py collect [--dir DIR]
    uv run python scripts/registry_history.py build --run RUN_DIR --out DIR
    uv run python scripts/registry_history.py compare --run RUN_DIR
    uv run python scripts/registry_history.py page --data HISTORY_DIR --out SITE_DIR
    uv run python scripts/registry_history.py weekly [--dir DIR] [--receipt FILE]

One request at a time, with a pause and backoff. A run that stops early is marked
incomplete and the next run starts over. Raw copies stay on this machine, out of git.

Exit codes: 0 done, 2 wrong command line, 3 incomplete read, 4 a compared date is outside the
tolerance (the compare command only; the weekly job prints the result and goes on), 5 refused
input or an unusable folder, 6 another read is running.

``--receipt`` replaces FILE with a small JSON note on how the weekly job ended, for a monitor:
launchd forgets the last exit code at every restart. It is written on failure and when the job
is told to stop too, but not after a hard kill; then the old note only gets older.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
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
from mcp_trust.replay.weekly import publish_outputs, run_weekly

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


def _weekly(folder: Path) -> int:
    try:
        return run_weekly(folder, list(CHECKS))
    except Busy as exc:
        print(f"not started: {exc}", file=sys.stderr)
        return 6
    except (CollectError, HistoryError) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 5


def _with_receipt(folder: Path, receipt: Path) -> int:
    def stop(number: int, _frame: object) -> None:
        raise SystemExit(128 + number)

    before = signal.signal(signal.SIGTERM, stop)
    code = 1
    try:
        code = _weekly(folder)
    except OSError:
        code = 5
        raise
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 1
        raise
    finally:
        # A second request to stop must not end the run before the note is there.
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        try:
            write_receipt(receipt, code)
        finally:
            signal.signal(signal.SIGTERM, before)
    return code


def write_receipt(path: Path, code: int) -> None:
    note = {
        "automation_id": "com.mcp-trust.registry-history",
        "observed_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "completed": code == 0,
        "exit_code": code,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    unfinished = path.with_name(f"{path.name}.tmp-{os.getpid()}")
    try:
        unfinished.write_text(json.dumps(note, indent=2) + "\n", encoding="utf-8")
        os.replace(unfinished, path)
    finally:
        unfinished.unlink(missing_ok=True)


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
    wk = sub.add_parser("weekly", help="the weekly job: copy, history, what changed")
    wk.add_argument("--dir", type=Path, default=DEFAULT_DIR.expanduser())
    wk.add_argument("--receipt", type=Path, help="write how the run ended to this JSON file")
    args = parser.parse_args(argv)
    if args.command == "weekly":
        return _weekly(args.dir) if args.receipt is None else _with_receipt(args.dir, args.receipt)
    if args.command == "page":
        try:
            if not (args.data / "history.json").exists():
                raise HistoryError(
                    f"{args.data} has no history.json; if it belongs to a complete read, build "
                    "one with: scripts/registry_history.py build --run RUN_DIR --out DIR"
                )
            print(write_page(args.data, args.out))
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
