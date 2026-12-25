#!/usr/bin/env python3
"""Add one server's exam result, from two runs that agree, to the published list."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from dataclasses import asdict
from datetime import UTC, datetime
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
# The ways to write the address of one GitHub repository.
_GITHUB = re.compile(
    r"(?:https://(?:[^@/]+@)?github\.com/|(?:ssh://)?git@github\.com[:/])(.+?)(?:\.git)?/?",
    re.IGNORECASE,
)


def _git(root: Path, *args: str, content: bytes | None = None) -> str | None:
    """What git answers, or None when it reports an error."""
    command = ["git", "-C", str(root), *args]
    done = subprocess.run(command, input=content, capture_output=True, check=False)
    return None if done.returncode else done.stdout.decode().strip()


def public_main(root: Path) -> str:
    """The main branch of the repository that the page links to, whatever its remote is called."""
    for remote in (_git(root, "remote") or "").splitlines():
        address = _GITHUB.fullmatch(_git(root, "remote", "get-url", remote) or "")
        if address and address[1].lower() == REPOSITORY.lower():
            return f"refs/remotes/{remote}/main"
    raise RightAnswersError(f"no git remote of this checkout is github.com/{REPOSITORY}")


def commit_of(path: str, content: bytes, root: Path) -> str:
    """A commit on the public main branch that holds these very questions at ``path``.

    It is the newest one that brought the file into this state. Later commits can hold the
    same file; a link to any of them shows the same questions.
    """
    main = public_main(root)
    used = _git(root, "hash-object", "--stdin", content=content)
    commits = _git(root, "log", "--format=%H", main, "--", path) or ""
    for commit in commits.split():
        if used and _git(root, "rev-parse", "--verify", "--quiet", f"{commit}:{path}") == used:
            return commit
    raise RightAnswersError(
        f"{main} never held {path} as it was used, so the page could not link to it "
        "(git fetch brings it up to date)"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("slug", help="The server's slug in this registry.")
    parser.add_argument(
        "questions",
        type=Path,
        help="The questions file that was used. The public main branch must hold it, now or "
        "in its history, as correctness/questions/NAME.json.",
    )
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
        used = args.questions.read_bytes()
        asked, first, second = (
            json.loads(content)
            for content in (used, args.first.read_bytes(), args.second.read_bytes())
        )
        # One path for the check and for the link, whatever the given file is called.
        name = args.questions.stem
        entry = summarize_runs(
            args.slug,
            (name, commit_of(questions_path(name), used, ROOT), asked),
            (first, second),
            rechecked=args.rechecked,
            now=datetime.now(tz=UTC),
        )
        server = {server.slug: server for server in load_seed()}.get(entry.slug)
        if server is None:
            raise RightAnswersError(f"{entry.slug} is not in the catalog")
        match_catalog(entry, server)
        old = json.loads(args.out.read_text(encoding="utf-8")) if args.out.exists() else []
        entries = replace_entry(parse_right_answers(old), entry)
        text = json.dumps([asdict(entries[slug]) for slug in sorted(entries)], indent=2)
    except (AttributeError, KeyError, OSError, RecursionError, TypeError, ValueError) as exc:
        reason = str(exc) if isinstance(exc, (OSError, ValueError)) else f"malformed: {exc!r}"
        print(f"refused: {reason}", file=sys.stderr)
        return 1
    args.out.write_text(text + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
