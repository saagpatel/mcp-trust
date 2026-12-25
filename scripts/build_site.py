#!/usr/bin/env python3
"""Regenerate the static MCP Trust catalog from the registry database.

This is the low-ops "rebuild the catalog" entrypoint, mirroring the
portfolio-index static-generator pattern. It runs:

    seed (if empty) → [optional: --demo-fill] → build static site → verify

HONEST BY DEFAULT: the rebuild fabricates no grades. A server with no real scan
on record is rendered as ``unscanned`` (no letter grade), never invented. The
deterministic ``StubEngine`` only runs when ``--demo-fill`` is passed (for local
demos), and every grade it produces is loudly labelled as demo data on every
page. Real grades come from the separately-gated, sandboxed ``mcpaudit`` engine
run via ``mcp-trust scan`` before this script — those are preserved untouched.

Usage::

    uv run python scripts/build_site.py [--db PATH | --candidate DIR] [--out DIR]

Exits non-zero if the verification gate fails, so a scheduled job can detect a
broken build.
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
import uuid
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path

from mcp_trust.catalog.seed import seed_into
from mcp_trust.core import grading
from mcp_trust.core.governance import MASKED_BADGE_MESSAGE
from mcp_trust.core.models import ScanRecord
from mcp_trust.core.right_answers import RightAnswers, RightAnswersError, parse_right_answers
from mcp_trust.engine.stub import StubEngine
from mcp_trust.refresh import verified_masked_scan_slugs
from mcp_trust.site.generator import generate_site
from mcp_trust.store.db import connect, init_schema
from mcp_trust.store.repository import ScanRepository, ServerRepository

_REPO_ROOT = Path(__file__).resolve().parents[1]
_DEFAULT_DB = "./registry.db"
_DEFAULT_OUT = "./site"
_DEFAULT_CORRECTIONS = "./corrections.json"
_DEFAULT_RIGHT_ANSWERS = "./right-answers.json"
_DEFAULT_MASKED = str(_REPO_ROOT / "masked-grades.json")
_DEFAULT_SEED = str(_REPO_ROOT / "src" / "mcp_trust" / "catalog" / "seed_servers.json")
_PLACEHOLDER_BASE_URL = "https://mcp-trust.example"
_GOVERNANCE_PAGES = (
    ("ui", "methodology", "index.html"),
    ("ui", "dispute", "index.html"),
    ("ui", "corrections", "index.html"),
)


def _stub_scan_unscanned(server_repo: ServerRepository, scan_repo: ScanRepository) -> int:
    """Stub-scan every server that has no scan yet. Returns the count scanned."""
    engine = StubEngine()
    latest = scan_repo.latest_all()
    scanned = 0
    for server in server_repo.list():
        if server.slug in latest:
            continue
        result = engine.scan(server.source)
        scan_repo.record(
            ScanRecord(
                id=uuid.uuid4().hex,
                server_slug=server.slug,
                engine_name=result.engine_name,
                engine_version=result.engine_version,
                grade=grading.grade(result.risk),
                transparency=grading.transparency(result.risk),
                risk=result.risk,
                findings=result.findings,
                evidence=result.evidence,
                scanned_at=datetime.now(tz=UTC),
                report_ref=None,
            )
        )
        scanned += 1
    return scanned


def _load_corrections(path: str) -> list[dict]:
    """Load the public corrections log. Missing file = empty log; a malformed
    file fails the build loudly rather than silently publishing without it."""
    try:
        raw = Path(path).read_text(encoding="utf-8")
    except FileNotFoundError:
        return []
    loaded = json.loads(raw)
    if not isinstance(loaded, list):
        raise ValueError(f"corrections log must be a JSON list, got {type(loaded).__name__}")
    return loaded


def _load_right_answers(path: str) -> dict[str, RightAnswers]:
    """Load correctness exam results. Missing file = none; an unreadable one fails the build."""
    try:
        loaded = json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except OSError as exc:
        raise RightAnswersError(f"right answers cannot be read: {exc}") from exc
    except (RecursionError, ValueError) as exc:
        raise RightAnswersError(f"right answers are not JSON: {exc}") from exc
    return parse_right_answers(loaded)


def _load_masked_slugs(path: str) -> set[str]:
    """Load masking fail-closed; missing, malformed, or duplicate input fails."""
    try:
        raw = Path(path).read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        raise ValueError("masked-grades input is missing") from exc
    loaded = json.loads(raw)
    if (
        not isinstance(loaded, list)
        or not all(isinstance(slug, str) and slug for slug in loaded)
        or len(loaded) != len(set(loaded))
    ):
        raise ValueError("masked-grades list must be a unique JSON list of slug strings")
    return set(loaded)


def _connect_read_only(path: Path) -> sqlite3.Connection:
    """Open an immutable candidate database without creating journals or schema."""
    conn = sqlite3.connect(
        f"{path.resolve().as_uri()}?mode=ro&immutable=1",
        uri=True,
        check_same_thread=False,
    )
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def _verify(
    build,
    *,
    servers,
    scanned_slugs,
    masked_slugs=frozenset(),
    masked_scan_succeeded_slugs=frozenset(),
) -> list[str]:
    """Return a list of verification failures (empty == passed)."""
    failures: list[str] = []
    out = build.out_dir
    catalog_slugs = {server.slug for server in servers}

    # Masking floor: every operator-masked slug must exist in the catalog (a
    # typo'd slug would otherwise leave the real entry silently unmasked), and
    # a masked, scanned entry's badge must actually read as withheld.
    for slug in sorted(masked_slugs):
        if slug not in catalog_slugs:
            failures.append(f"masked slug {slug!r} is not in the catalog (typo?)")
            continue
        if slug in scanned_slugs or slug in masked_scan_succeeded_slugs:
            badge = out / "servers" / slug / "badge.json"
            if badge.is_file():
                message = json.loads(badge.read_text(encoding="utf-8")).get("message")
                if message != MASKED_BADGE_MESSAGE:
                    failures.append(
                        f"{slug} is masked but its badge says {message!r}, "
                        f"not {MASKED_BADGE_MESSAGE!r}"
                    )

    index = out / "index.html"
    if not index.is_file():
        failures.append("index.html is missing")
    elif build.demo_count and "DEMO DATA" not in index.read_text(encoding="utf-8"):
        failures.append("catalog has demo data but no DEMO banner")

    if not (out / "404.html").is_file():
        failures.append("404.html is missing")

    # Governance floor: the methodology, dispute, and corrections pages must
    # ship with every build — a public grade without its disclosure surface
    # fails the build, it doesn't quietly deploy.
    for rel_path in _GOVERNANCE_PAGES:
        if not out.joinpath(*rel_path).is_file():
            failures.append(f"governance page missing: {'/'.join(rel_path)}")

    for server in servers:
        detail = out / "ui" / "servers" / server.slug / "index.html"
        badge = out / "servers" / server.slug / "badge.json"
        if not detail.is_file():
            failures.append(f"detail page missing for {server.slug}")
        if not badge.is_file():
            failures.append(f"badge.json missing for {server.slug}")
            continue
        message = json.loads(badge.read_text(encoding="utf-8")).get("message")
        if message is None:
            failures.append(f"badge.json malformed for {server.slug}")
        elif (
            server.slug not in scanned_slugs
            and server.slug not in masked_scan_succeeded_slugs
            and message != "unscanned"
        ):
            # Honesty floor: a server with no scan must never show a letter grade.
            failures.append(
                f"{server.slug} has no scan but badge says {message!r}, not 'unscanned'"
            )

    return failures


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--db", help="Registry SQLite path.")
    source.add_argument(
        "--candidate",
        help=(
            "Immutable refresh-candidate directory. The full candidate and reviewed "
            "inputs must verify as current and publication-ready before any site is built."
        ),
    )
    parser.add_argument(
        "--seed",
        default=_DEFAULT_SEED,
        help="Reviewed catalog seed bound to --candidate verification.",
    )
    parser.add_argument("--out", default=_DEFAULT_OUT, help="Static site output directory.")
    parser.add_argument(
        "--base-url",
        default=_PLACEHOLDER_BASE_URL,
        help="Absolute deployment URL for badge-embed snippets.",
    )
    parser.add_argument(
        "--corrections",
        default=_DEFAULT_CORRECTIONS,
        help="Path to the public corrections-log JSON (a list; missing file = empty log).",
    )
    parser.add_argument(
        "--right-answers",
        default=_DEFAULT_RIGHT_ANSWERS,
        help="Path to the correctness exam results JSON (a list; missing file = no column).",
    )
    parser.add_argument(
        "--masked-grades",
        default=_DEFAULT_MASKED,
        help=(
            "Path to the masked-grades JSON (a list of slugs whose published "
            "grade is withheld pending governance review; missing file = none)."
        ),
    )
    parser.add_argument(
        "--demo-fill",
        action="store_true",
        help=(
            "Stub-scan any server with no real scan so it gets a (loudly "
            "labelled) demo grade. For local demos only — OFF by default so the "
            "production rebuild never fabricates a grade."
        ),
    )
    args = parser.parse_args(argv)

    now = datetime.now(tz=UTC)
    masked_slugs = _load_masked_slugs(args.masked_grades)
    masked_scan_succeeded_slugs: set[str] = set()
    candidate = Path(args.candidate) if args.candidate else None
    if candidate is not None:
        if args.demo_fill:
            parser.error("--demo-fill cannot be used with an immutable refresh candidate")
        masked_scan_succeeded_slugs = set(
            verified_masked_scan_slugs(
                candidate,
                seed_path=Path(args.seed),
                masked_path=Path(args.masked_grades),
                repo_root=_REPO_ROOT,
                now=now,
            )
        )
        db_path = candidate / "registry.db"
        connection = _connect_read_only(db_path)
    else:
        db_path = Path(args.db or _DEFAULT_DB)
        connection = connect(db_path)

    with closing(connection) as conn:
        if candidate is None:
            init_schema(conn)
        server_repo = ServerRepository(conn)
        scan_repo = ScanRepository(conn)

        if candidate is None and not server_repo.list():
            seeded = seed_into(server_repo)
            print(f"Seeded {seeded} server(s) into {db_path}.")

        if args.demo_fill:
            newly_scanned = _stub_scan_unscanned(server_repo, scan_repo)
            if newly_scanned:
                print(
                    f"Stub-scanned {newly_scanned} previously-unscanned server(s) "
                    "(--demo-fill: grades are demo data, labelled on every page)."
                )

        # Demo scans are created after the initial admission timestamp. Render
        # against a fresh clock value so those just-written records cannot be
        # misclassified as future-dated evidence by a few microseconds.
        render_now = datetime.now(tz=UTC)
        corrections = _load_corrections(args.corrections)
        try:
            build = generate_site(
                conn,
                args.out,
                base_url=args.base_url,
                now=render_now,
                corrections=corrections,
                masked_slugs=masked_slugs,
                masked_scan_succeeded_slugs=masked_scan_succeeded_slugs,
                right_answers=_load_right_answers(args.right_answers),
            )
        except RightAnswersError as exc:
            print(f"right answers refused: {exc}", file=sys.stderr)
            return 1
        print(
            f"Built static site for {build.server_count} server(s) "
            f"({build.scanned_count} scanned, {build.stale_count} stale, "
            f"{build.masked_count} masked) "
            f"→ {build.out_dir} [{len(build.pages)} files]."
        )

        failures = _verify(
            build,
            servers=server_repo.list(),
            scanned_slugs=set(scan_repo.latest_all()),
            masked_slugs=masked_slugs,
            masked_scan_succeeded_slugs=masked_scan_succeeded_slugs,
        )

    if failures:
        print("VERIFY FAILED:", file=sys.stderr)
        for failure in failures:
            print(f"  - {failure}", file=sys.stderr)
        return 1

    print("VERIFY OK — every server has a detail page and badge; demo data is labelled.")
    if args.base_url == _PLACEHOLDER_BASE_URL:
        print(
            "Note: placeholder --base-url; badge embeds resolve only once deployed "
            "at the real host."
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
