#!/usr/bin/env python3
"""Add one server's exam result, from two runs that agree, to the published list."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from mcp_trust.core.right_answers import parse_right_answers, summarize_runs

ROOT = Path(__file__).resolve().parents[1]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("slug", help="The server's slug in this registry.")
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
        runs = [json.loads(path.read_text(encoding="utf-8")) for path in (args.first, args.second)]
        entry = summarize_runs(args.slug, runs[0], runs[1], rechecked=args.rechecked)
        old = json.loads(args.out.read_text(encoding="utf-8")) if args.out.exists() else []
        kept = [item for item in old if item.get("slug") != args.slug]
        entries = sorted([*kept, entry], key=lambda item: item["slug"])
        parse_right_answers(entries)
    except (OSError, KeyError, TypeError, ValueError) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    args.out.write_text(json.dumps(entries, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
