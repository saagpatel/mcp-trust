#!/usr/bin/env python3
"""Add one server's exam result, from two runs that agree, to the published list."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path

from mcp_trust.core.right_answers import parse_right_answers, replace_entry, summarize_runs

ROOT = Path(__file__).resolve().parents[1]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("slug", help="The server's slug in this registry.")
    parser.add_argument("questions", type=Path, help="The questions file that was used.")
    parser.add_argument("first", type=Path)
    parser.add_argument("second", type=Path)
    parser.add_argument(
        "--rechecked",
        action="append",
        default=[],
        help="A wrong answer that you confirmed by hand.",
    )
    parser.add_argument("--out", type=Path, default=ROOT / "right-answers.json")
    args = parser.parse_args(argv)
    try:
        asked, first, second = (
            json.loads(path.read_text(encoding="utf-8"))
            for path in (args.questions, args.first, args.second)
        )
        entry = summarize_runs(
            args.slug,
            (args.questions.stem, asked),
            (first, second),
            rechecked=args.rechecked,
            now=datetime.now(tz=UTC),
        )
        old = json.loads(args.out.read_text(encoding="utf-8")) if args.out.exists() else []
        entries = replace_entry(parse_right_answers(old), entry)
        text = json.dumps([asdict(entries[slug]) for slug in sorted(entries)], indent=2)
    except (AttributeError, KeyError, OSError, TypeError, ValueError) as exc:
        reason = str(exc) if isinstance(exc, (OSError, ValueError)) else f"malformed: {exc!r}"
        print(f"refused: {reason}", file=sys.stderr)
        return 1
    args.out.write_text(text + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
