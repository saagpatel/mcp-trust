#!/usr/bin/env python3
"""Add one server's exam result, from two runs that agree, to the published list."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import urllib.request
from dataclasses import asdict
from datetime import UTC, datetime
from http.client import HTTPException
from pathlib import Path

from mcp_trust.catalog.seed import load_seed
from mcp_trust.core.right_answers import (
    REPOSITORY,
    RightAnswersError,
    match_catalog,
    parse_right_answers,
    questions_path,
    replace_entry,
    summarize_runs,
)

ROOT = Path(__file__).resolve().parents[1]
MAX_BYTES = 10 * 1024 * 1024


def fetch(url: str) -> bytes:
    """The whole file at exactly this address. Anything less is an error."""
    with urllib.request.urlopen(url, timeout=30) as response:
        if response.status != 200 or response.geturl() != url:
            raise RightAnswersError(
                f"{url} answered with status {response.status} from {response.geturl()}"
            )
        content = response.read(MAX_BYTES + 1)
        if len(content) > MAX_BYTES:
            raise RightAnswersError(f"the public file is larger than {MAX_BYTES} bytes")
        # A read with a limit does not say when the answer was cut short. Chunks do.
        if not response.chunked and response.headers["Content-Length"] != str(len(content)):
            raise RightAnswersError(f"{url} did not arrive completely, or gave no length")
    return content


def check_public(commit: str, name: str, used: bytes) -> None:
    """Refuse unless the public repository holds these very questions at this commit."""
    url = f"https://raw.githubusercontent.com/{REPOSITORY}/{commit}/{questions_path(name)}"
    try:
        public = fetch(url)
    except (OSError, HTTPException) as exc:
        raise RightAnswersError(f"cannot read the public questions, {url}: {exc}") from exc
    if public != used:
        raise RightAnswersError(f"the public questions are not the ones that were used: {url}")


def head(root: Path) -> str:
    command = ["git", "-C", str(root), "rev-parse", "HEAD"]
    done = subprocess.run(command, capture_output=True, text=True, check=False)
    return done.stdout.strip()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("slug", help="The server's slug in this registry.")
    parser.add_argument(
        "questions",
        type=Path,
        help="The questions file that was used. The public repository must hold it at the "
        "commit, as correctness/questions/NAME.json.",
    )
    parser.add_argument("first", type=Path)
    parser.add_argument("second", type=Path)
    parser.add_argument(
        "--rechecked",
        action="append",
        default=[],
        help="A wrong answer that you confirmed by hand.",
    )
    parser.add_argument("--commit", help="The commit that the page links to. Default: HEAD.")
    parser.add_argument("--out", type=Path, default=ROOT / "right-answers.json")
    args = parser.parse_args(argv)
    try:
        used = args.questions.read_bytes()
        asked, first, second = (
            json.loads(content)
            for content in (used, args.first.read_bytes(), args.second.read_bytes())
        )
        name, commit = args.questions.stem, args.commit or head(ROOT)
        entry = summarize_runs(
            args.slug,
            (name, commit, asked),
            (first, second),
            rechecked=args.rechecked,
            now=datetime.now(tz=UTC),
        )
        server = {server.slug: server for server in load_seed()}.get(entry.slug)
        if server is None:
            raise RightAnswersError(f"{entry.slug} is not in the catalog")
        match_catalog(entry, server)
        check_public(commit, name, used)
        old = json.loads(args.out.read_text(encoding="utf-8")) if args.out.exists() else []
        entries = replace_entry(parse_right_answers(old), entry)
        text = json.dumps([asdict(entries[slug]) for slug in sorted(entries)], indent=2)
        args.out.write_text(text + "\n", encoding="utf-8")
    except (AttributeError, KeyError, OSError, RecursionError, TypeError, ValueError) as exc:
        reason = str(exc) if isinstance(exc, (OSError, ValueError)) else f"malformed: {exc!r}"
        print(f"refused: {reason}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
