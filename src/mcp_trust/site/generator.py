"""Static catalog generator.

Reads the registry's stored servers and latest scans and writes a self-contained
static site:

- ``index.html``                       — the catalog table (``/``)
- ``ui/servers/<slug>/index.html``     — one detail page per server
- ``servers/<slug>/badge.json``        — one shields.io endpoint per server
- ``ui/methodology/index.html``        — grading methodology (governance)
- ``ui/dispute/index.html``            — dispute / right-of-reply policy
- ``ui/corrections/index.html``        — public corrections log
- ``ui/right-answers/index.html``      — correctness exam, only with results
- ``404.html``                         — generic not-found page

Paths mirror the absolute links the ``web`` renderers already emit, so on a
clean-URL host (Vercel) ``/ui/servers/<slug>`` and ``/servers/<slug>/badge.json``
resolve to these files with no rewriting.

HONESTY is enforced here, not left to the template: every page built from
demo/stub data carries a loud banner, and badges/grades are gated by
:func:`mcp_trust.core.provenance.classify`.
"""

from __future__ import annotations

import json
import shutil
import sqlite3
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from mcp_trust.api.web import (
    render_catalog,
    render_corrections,
    render_detail,
    render_dispute,
    render_methodology,
    render_not_found,
    render_right_answers,
)
from mcp_trust.core import spec_shift
from mcp_trust.core.drift import corpus_history_totals
from mcp_trust.core.governance import FreshnessState, assess_scan_freshness
from mcp_trust.core.models import ScanRecord, TrustGrade
from mcp_trust.core.provenance import (
    DEMO_DISCLOSURE,
    ScanProvenance,
    classify,
    is_made_up,
)
from mcp_trust.core.public_projection import project_public_summary
from mcp_trust.core.right_answers import RightAnswers, shown_results
from mcp_trust.rubric import is_uncalibrated_engine
from mcp_trust.site.badges import badge_payload
from mcp_trust.store.repository import ScanRepository, ServerRepository

# The loud label shown whenever any rendered grade is demo/stub data.
# Subtrees the generator fully owns and rebuilds, so stale pages never linger.
# Everything else in the output dir (e.g. a user's vercel.json) is left untouched.
# Slug safety (no path separators / traversal) is enforced upstream by the
# Server model + repository, so the generator renders already-trusted slugs.
_MANAGED_DIRS = ("ui", "servers")


@dataclass(frozen=True)
class SiteBuild:
    """Result of one site build."""

    out_dir: Path
    pages: tuple[Path, ...]
    server_count: int
    scanned_count: int
    demo_count: int
    stale_count: int = 0
    masked_count: int = 0


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _clean_managed(out_dir: Path) -> None:
    """Remove generator-owned subtrees before a rebuild (orphan-page hygiene)."""
    for name in _MANAGED_DIRS:
        target = out_dir / name
        # Guard against a symlink at the managed path: rmtree on a symlinked dir
        # is platform-dependent (may delete the link target or crash). Only a
        # real directory we own is rebuilt.
        if target.is_dir() and not target.is_symlink():
            shutil.rmtree(target)


def generate_site(
    conn: sqlite3.Connection,
    out_dir: str | Path,
    *,
    base_url: str,
    now: datetime | None = None,
    corrections: list[dict] | None = None,
    masked_slugs: set[str] | None = None,
    masked_scan_succeeded_slugs: set[str] | None = None,
    right_answers: Mapping[str, RightAnswers] | None = None,
) -> SiteBuild:
    """Generate the static catalog from *conn* into *out_dir*.

    Parameters
    ----------
    conn:
        Open SQLite connection to the registry database (read-only access).
    out_dir:
        Destination directory. Created if absent. Generator-owned subtrees are
        rebuilt; unmanaged files are preserved.
    base_url:
        Absolute deployment base URL (no trailing slash needed) used to build
        shields.io badge-embed snippets, e.g. ``https://mcp-trust.example``.
    now:
        Build timestamp used for grade-staleness rendering. Defaults to the
        current UTC time; tests pass a fixed value for determinism.
    corrections:
        Public corrections-log entries (see :func:`render_corrections`).
    masked_slugs:
        Slugs whose published grade is operator-withheld pending governance
        review: pages and badges render "withheld / under review" instead of
        the letter grade. Slugs must exist in the catalog (the build script's
        verify gate enforces this).
    masked_scan_succeeded_slugs:
        Operator-masked slugs with a verified, grade-free proof of scan success.
        These render the neutral review state even though their grade-bearing
        scan rows were deliberately removed from the publication database.
    right_answers:
        Correctness exam results by slug. They add one catalog column and one page,
        and touch no grade, badge or detail page. Without any, nothing is added.
        Results of operator-masked servers are left out, and with a warning those for another
        version than the catalog entry. A result for another package, for a server outside
        the catalog or with a date after ``now`` stops the build.
    """
    out_dir = Path(out_dir)
    base_url = base_url.rstrip("/")
    if now is None:
        now = datetime.now(tz=UTC)
    if masked_slugs is None:
        masked_slugs = set()
    if masked_scan_succeeded_slugs is None:
        masked_scan_succeeded_slugs = set()
    if not masked_scan_succeeded_slugs <= masked_slugs:
        raise ValueError("verified masked scans must also be operator-masked")
    server_repo = ServerRepository(conn)
    scan_repo = ScanRepository(conn)

    servers = server_repo.list()
    shown = shown_results(right_answers, servers, masked_slugs, today=now.astimezone(UTC).date())
    latest_readback = scan_repo.latest_all_readback()
    latest = latest_readback.records

    _clean_managed(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    pages: list[Path] = []
    server_count = 0
    scanned_count = 0
    demo_count = 0
    stale_count = 0
    masked_count = 0
    rows: list[dict] = []
    # Kept so the corpus aggregate on the methodology page is a sum over exactly
    # the histories the detail pages rendered, counted in the same build.
    histories: list[list[ScanRecord]] = []

    for srv in servers:
        scan = latest.get(srv.slug)
        unknown_scan = srv.slug in latest_readback.unreadable_slugs
        newer_engine_scan = False
        if scan is not None and is_uncalibrated_engine(scan.engine_name, scan.engine_version):
            # Same fail-closed path as an unreadable record: no grade, no detail.
            scan = None
            unknown_scan = True
            newer_engine_scan = True
        unknown_history = False
        if unknown_scan:
            history = []
        else:
            try:
                history = [
                    item
                    for item in scan_repo.history(srv.slug)
                    if not is_uncalibrated_engine(item.engine_name, item.engine_version)
                ]
            except (TypeError, ValueError):
                history = []
                unknown_history = True
        if srv.slug not in masked_slugs:  # masked grades are in no total
            histories.append(history)
        provenance = ScanProvenance.UNKNOWN if unknown_scan else classify(scan)
        server_count += 1
        masked_scan_succeeded = srv.slug in masked_scan_succeeded_slugs
        if scan is not None or masked_scan_succeeded:
            scanned_count += 1
        if provenance is ScanProvenance.DEMO:
            demo_count += 1
        freshness = assess_scan_freshness(
            scan.scanned_at if scan is not None else None,
            now,
            scan_exists=scan is not None,
        )
        stale = freshness.state is FreshnessState.STALE
        freshness_unknown = freshness.state is FreshnessState.UNKNOWN
        if stale:
            stale_count += 1
        operator_masked = srv.slug in masked_slugs
        scan_masked = operator_masked and (scan is not None or masked_scan_succeeded)
        if operator_masked:
            masked_count += 1

        grade = (
            "unknown" if unknown_scan else str(scan.grade) if scan else str(TrustGrade.UNSCANNED)
        )
        row = project_public_summary(
            srv,
            scan,
            now=now,
            operator_masked=operator_masked,
            unreadable=unknown_scan,
        )
        if masked_scan_succeeded and scan is None:
            row.update(
                {
                    "grade": "under review",
                    "masked": True,
                    "grade_withheld": True,
                }
            )
        rows.append(spec_shift.with_source_match(row, srv.source))

        page_banner = DEMO_DISCLOSURE if provenance is ScanProvenance.DEMO else None
        detail_path = out_dir / "ui" / "servers" / srv.slug / "index.html"
        _write(
            detail_path,
            render_detail(
                srv,
                scan,
                base_url=base_url,
                banner=page_banner,
                now=now,
                masked=operator_masked,
                masked_scan_succeeded=masked_scan_succeeded,
                unknown_scan=unknown_scan,
                unknown_history=unknown_history,
                history=history,
                newer_engine_scan=newer_engine_scan,
            ),
        )
        pages.append(detail_path)

        badge_path = out_dir / "servers" / srv.slug / "badge.json"
        _write(
            badge_path,
            json.dumps(
                badge_payload(
                    "unknown" if freshness_unknown else grade,
                    ScanProvenance.UNKNOWN if freshness_unknown else provenance,
                    stale=stale,
                    made_up=is_made_up(scan),
                    masked=scan_masked,
                    masked_scan_succeeded=masked_scan_succeeded,
                    historical_at=(
                        scan.scanned_at if scan is not None and not freshness_unknown else None
                    ),
                ),
                indent=2,
            )
            + "\n",
        )
        pages.append(badge_path)

    index_path = out_dir / "index.html"
    _write(
        index_path,
        render_catalog(
            rows,
            banner=DEMO_DISCLOSURE if demo_count else None,
            now=now,
            right_answers=shown,
        ),
    )
    pages.append(index_path)

    # Governance pages: methodology, dispute policy, corrections log.
    for rel_path, content in (
        (
            ("ui", "methodology", "index.html"),
            render_methodology(history_totals=corpus_history_totals(histories)),
        ),
        (("ui", "dispute", "index.html"), render_dispute()),
        (("ui", "corrections", "index.html"), render_corrections(corrections or [])),
    ):
        page_path = out_dir.joinpath(*rel_path)
        _write(page_path, content)
        pages.append(page_path)

    if shown:
        page_path = out_dir / "ui" / "right-answers" / "index.html"
        _write(page_path, render_right_answers(shown))
        pages.append(page_path)

    notfound_path = out_dir / "404.html"
    _write(notfound_path, render_not_found("unknown"))
    pages.append(notfound_path)

    return SiteBuild(
        out_dir=out_dir,
        pages=tuple(pages),
        server_count=server_count,
        scanned_count=scanned_count,
        demo_count=demo_count,
        stale_count=stale_count,
        masked_count=masked_count,
    )
